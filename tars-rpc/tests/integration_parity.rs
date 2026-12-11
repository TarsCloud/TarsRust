//! Integration tests for Wave 2B (`Communicator`, `ServantProxy`, `Application` wiring).

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::Mutex;
use tokio::net::TcpListener;

use tars_core::{Context, Result, TarsError};
use tars_protocol::{Endpoint, RequestPacket, ResponsePacket, ServantInstance};
use tars_registry::registry::Registrar;
use tars_registry::stat::{StatConfig, StatReporter};
use tars_rpc::{
    with_set, Application, Communicator, Destroyable, DispatchFuture, TarsDispatch, TarsProtocol,
};
use tars_transport::filter::Filters;
use tars_transport::transport::{TarsServer, TarsServerConfig};
use tars_util::selector::HashType;
use tars_util::util::appcache::AppCache;

/// Simple `TarsDispatch` implementation echoing `s_func_name`, `s_buffer`, and recording trace/dye.
struct EchoDispatch {
    tag: String,
    hits: Arc<AtomicUsize>,
    last_trace: Arc<Mutex<Option<String>>>,
    last_dye: Arc<Mutex<Option<String>>>,
}

impl TarsDispatch for EchoDispatch {
    fn dispatch<'a>(&'a self, ctx: &'a Context, req: &'a RequestPacket) -> DispatchFuture<'a> {
        let tag = self.tag.clone();
        let hits = Arc::clone(&self.hits);
        let last_trace = Arc::clone(&self.last_trace);
        let last_dye = Arc::clone(&self.last_dye);
        let ctx = ctx.clone();
        let req = req.clone();
        Box::pin(async move {
            hits.fetch_add(1, Ordering::SeqCst);
            *last_trace.lock() = ctx.get_trace_key();
            *last_dye.lock() = ctx.get_dyeing_key();
            ctx.set_res_status_value("x-node", tag.clone());
            Ok(ResponsePacket::success(req.i_request_id, tag.into_bytes()))
        })
    }
}

/// Mock `Registrar` supporting normal queries, SET queries, failure injection, and register/deregister tracking.
struct MockRegistrar {
    default_eps: Mutex<Vec<Endpoint>>,
    set_eps: Mutex<HashMap<String, Vec<Endpoint>>>,
    fail_queries: AtomicBool,
    registered: Mutex<Vec<String>>,
    deregistered: Mutex<Vec<String>>,
}

impl MockRegistrar {
    fn new() -> Self {
        Self {
            default_eps: Mutex::new(Vec::new()),
            set_eps: Mutex::new(HashMap::new()),
            fail_queries: AtomicBool::new(false),
            registered: Mutex::new(Vec::new()),
            deregistered: Mutex::new(Vec::new()),
        }
    }
}

impl Registrar for MockRegistrar {
    fn register<'life0, 'life1, 'async_trait>(
        &'life0 self,
        servant: &'life1 ServantInstance,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        self.registered.lock().push(servant.servant.clone());
        Box::pin(async { Ok(()) })
    }

    fn deregister<'life0, 'life1, 'async_trait>(
        &'life0 self,
        servant: &'life1 ServantInstance,
    ) -> Pin<Box<dyn Future<Output = Result<()>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        self.deregistered.lock().push(servant.servant.clone());
        Box::pin(async { Ok(()) })
    }

    fn query_servant<'life0, 'life1, 'async_trait>(
        &'life0 self,
        _id: &'life1 str,
    ) -> Pin<Box<dyn Future<Output = Result<(Vec<Endpoint>, Vec<Endpoint>)>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        if self.fail_queries.load(Ordering::Acquire) {
            return Box::pin(async { Err(TarsError::ConnectionClosed) });
        }
        let eps = self.default_eps.lock().clone();
        Box::pin(async move { Ok((eps, vec![])) })
    }

    fn query_servant_by_set<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        _id: &'life1 str,
        set: &'life2 str,
    ) -> Pin<Box<dyn Future<Output = Result<(Vec<Endpoint>, Vec<Endpoint>)>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        if self.fail_queries.load(Ordering::Acquire) {
            return Box::pin(async { Err(TarsError::ConnectionClosed) });
        }
        let eps = self
            .set_eps
            .lock()
            .get(set)
            .cloned()
            .unwrap_or_default();
        Box::pin(async move { Ok((eps, vec![])) })
    }
}

async fn spawn_echo_server(
    tag: &str,
) -> (
    std::net::SocketAddr,
    Arc<TarsServer>,
    Arc<AtomicUsize>,
    Arc<Mutex<Option<String>>>,
    Arc<Mutex<Option<String>>>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let last_trace = Arc::new(Mutex::new(None));
    let last_dye = Arc::new(Mutex::new(None));
    let proto = TarsProtocol::new(EchoDispatch {
        tag: tag.to_string(),
        hits: Arc::clone(&hits),
        last_trace: Arc::clone(&last_trace),
        last_dye: Arc::clone(&last_dye),
    });
    let server = TarsServer::new(Arc::new(proto), TarsServerConfig::tcp(&addr.to_string()));
    let s_run = Arc::clone(&server);
    let handle = tokio::spawn(async move {
        let _ = s_run.serve_listener(listener).await;
    });
    (addr, server, hits, last_trace, last_dye, handle)
}

#[tokio::test]
async fn test_client_filter_modifies_hash_before_adapter_selection() {
    let (addr1, s1, _h1, _t1, _d1, j1) = spawn_echo_server("nodeA").await;
    let (addr2, s2, _h2, _t2, _d2, j2) = spawn_echo_server("nodeB").await;

    let comm = Communicator::new();
    let obj = format!(
        "Demo.HashServer.HashObj@tcp -h {} -p {}:tcp -h {} -p {}",
        addr1.ip(),
        addr1.port(),
        addr2.ip(),
        addr2.port()
    );

    // Pre-filter sets `is_hash = true`, `hash_type = ModHash`, `hash_code = 0` BEFORE select_adapter!
    let mut filters = Filters::new();
    filters.register_pre_client_filter(Arc::new(|ctx, mut msg, invoke, timeout| {
        Box::pin(async move {
            msg.is_hash = true;
            msg.hash_type = HashType::ModHash;
            msg.hash_code = 0;
            invoke(ctx, msg, timeout).await
        })
    }));
    comm.set_filters(Arc::new(filters));

    let proxy = comm.string_to_proxy(&obj).unwrap();

    // Every single call must deterministically land on the exact same node (hash_code=0 mod 2)!
    let mut seen_nodes = std::collections::HashSet::new();
    for _ in 0..8 {
        let rsp = proxy
            .invoke(Context::new(), "echo", vec![], HashMap::new(), HashMap::new())
            .await
            .unwrap();
        seen_nodes.insert(String::from_utf8(rsp.s_buffer.to_vec()).unwrap());
    }
    assert_eq!(
        seen_nodes.len(),
        1,
        "client pre-filter hash override must pin all calls to one endpoint, got {:?}",
        seen_nodes
    );

    s1.shutdown().await;
    s2.shutdown().await;
    let _ = j1.await;
    let _ = j2.await;
}

#[tokio::test]
async fn test_communicator_set_routing_appcache_fallback_and_trace_propagation() {
    let (addr_def, s_def, _hd, last_trace, last_dye, jd) = spawn_echo_server("default").await;
    let (addr_set, s_set, _hs, _ts, _ds, js) = spawn_echo_server("set-sz-a-1").await;

    let tmp_dir = std::env::temp_dir().join(format!(
        "tars_wave2b_appcache_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    let cache_path = AppCache::cache_path(&tmp_dir, "TestServer");

    let reg = Arc::new(MockRegistrar::new());
    *reg.default_eps.lock() = vec![Endpoint::tcp(addr_def.ip().to_string(), addr_def.port())];
    reg.set_eps.lock().insert(
        "sz.a.1".to_string(),
        vec![Endpoint::tcp(addr_set.ip().to_string(), addr_set.port())],
    );

    let comm = Communicator::new();
    comm.set_registrar(Arc::clone(&reg) as Arc<dyn Registrar>);
    comm.set_app_cache_path(Some(cache_path.clone()));

    // 1. Default route -> default server + saves `.tarsdat` AppCache
    let p_default = comm
        .string_to_proxy_async("Demo.SetServer.SetObj")
        .await
        .unwrap();
    let mut ctx = Context::new();
    ctx.set_dyeing_key("dye-user-42");
    // Structured 2-part TarsTrace key -> ServantProxy generates child span_id & propagates `<traceID>|<spanID>`
    ctx.set_trace_key("f.2-ee824ad0eb4dacf56b29d230a229c584|030019ac00001079");
    let rsp_def = p_default
        .invoke(ctx, "echo", vec![], HashMap::new(), HashMap::new())
        .await
        .unwrap();
    assert_eq!(String::from_utf8(rsp_def.s_buffer.to_vec()).unwrap(), "default");
    assert_eq!(*last_dye.lock(), Some("dye-user-42".to_string()));
    let got_trace = last_trace.lock().clone().expect("trace key must propagate");
    assert!(
        got_trace.starts_with("f.2-ee824ad0eb4dacf56b29d230a229c584|"),
        "got trace: {}",
        got_trace
    );
    // Child span ID should be generated (different from parent span)
    assert_ne!(
        got_trace,
        "f.2-ee824ad0eb4dacf56b29d230a229c584|030019ac00001079"
    );

    // 2. Explicit `with_set("sz.a.1")` routes to SET endpoint and creates separate pool
    let p_set = comm
        .string_to_proxy_async_with_opts("Demo.SetServer.SetObj", &[with_set("sz.a.1")])
        .await
        .unwrap();
    let rsp_set = p_set
        .invoke(Context::new(), "echo", vec![], HashMap::new(), HashMap::new())
        .await
        .unwrap();
    assert_eq!(String::from_utf8(rsp_set.s_buffer.to_vec()).unwrap(), "set-sz-a-1");
    assert!(!Arc::ptr_eq(p_default.pool(), p_set.pool()));

    // 3. New Communicator with failing registry falls back to persisted `.tarsdat` AppCache!
    reg.fail_queries.store(true, Ordering::Release);
    let comm2 = Communicator::new();
    comm2.set_registrar(Arc::clone(&reg) as Arc<dyn Registrar>);
    comm2.set_app_cache_path(Some(cache_path.clone()));

    let p_cached = comm2
        .string_to_proxy_async("Demo.SetServer.SetObj")
        .await
        .expect("should fall back to .tarsdat AppCache when registry fails");
    let rsp_cached = p_cached
        .invoke(Context::new(), "echo", vec![], HashMap::new(), HashMap::new())
        .await
        .unwrap();
    assert_eq!(String::from_utf8(rsp_cached.s_buffer.to_vec()).unwrap(), "default");

    s_def.shutdown().await;
    s_set.shutdown().await;
    let _ = jd.await;
    let _ = js.await;
    let _ = std::fs::remove_dir_all(&tmp_dir);
}

#[tokio::test]
async fn test_stat_reporter_wired_via_communicator_and_application_registrar_lifecycle() {
    // 1. Mock StatObj server capturing `reportMicMsg` calls via Communicator::create_stat_invoker
    let (stat_addr, stat_svr, stat_hits, _, _, stat_jh) = spawn_echo_server("stat").await;

    // 2. Real Application with `add_servant_with_dispatch`, `with_registrar`, and `Destroyable`
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app_port = l.local_addr().unwrap().port();
    drop(l);

    let reg = Arc::new(MockRegistrar::new());
    let destroyed = Arc::new(AtomicBool::new(false));
    struct MarkDestroy(Arc<AtomicBool>);
    impl Destroyable for MarkDestroy {
        fn destroy(&self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let app = Arc::new(Application::new().with_registrar(Arc::clone(&reg) as Arc<dyn Registrar>));
    app.register_destroyable(Arc::new(MarkDestroy(Arc::clone(&destroyed))));

    let svc_hits = Arc::new(AtomicUsize::new(0));
    app.add_servant_with_dispatch(
        "Demo.App.EchoObj",
        EchoDispatch {
            tag: "app-dispatch".to_string(),
            hits: Arc::clone(&svc_hits),
            last_trace: Arc::new(Mutex::new(None)),
            last_dye: Arc::new(Mutex::new(None)),
        },
        Some(&format!("127.0.0.1:{}", app_port)),
    )
    .unwrap();

    // Wire StatReporter backed by Communicator::create_stat_invoker targeting our mock StatObj
    let stat_obj = format!(
        "tars.tarsstat.StatObj@tcp -h {} -p {}",
        stat_addr.ip(),
        stat_addr.port()
    );
    let stat_cfg = StatConfig {
        report_interval_ms: 80,
        stat_obj: stat_obj.clone(),
        app: "Demo".to_string(),
        server: "App".to_string(),
        ..StatConfig::default()
    };
    let invoker = app.communicator().create_stat_invoker(stat_obj);
    let (reporter, handle) = StatReporter::new_with_invoker(stat_cfg, invoker);
    app.set_stat_reporter(Arc::new(reporter));
    let stat_task = tokio::spawn(async move {
        handle.run().await;
    });

    let app_run = Arc::clone(&app);
    let run_jh = tokio::spawn(async move {
        app_run.run().await.unwrap();
    });

    tokio::time::sleep(Duration::from_millis(80)).await;

    // Call the dispatched servant via app.communicator() (both normal & oneway)
    let echo_obj = format!("Demo.App.EchoObj@tcp -h 127.0.0.1 -p {}", app_port);
    let proxy = app.communicator().string_to_proxy(&echo_obj).unwrap();
    let rsp = proxy
        .invoke(Context::new(), "hello", vec![], HashMap::new(), HashMap::new())
        .await
        .unwrap();
    assert_eq!(String::from_utf8(rsp.s_buffer.to_vec()).unwrap(), "app-dispatch");

    proxy
        .invoke_oneway(Context::new(), "hello", vec![], HashMap::new(), HashMap::new())
        .await
        .unwrap();

    // Wait for periodic StatReporter flush to invoke mock StatObj via Communicator
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(
        stat_hits.load(Ordering::SeqCst) >= 1,
        "StatReporter should have reported stats via Communicator invoker"
    );

    // Trigger graceful shutdown -> must deregister adapter and run Destroyable hook
    app.signal_shutdown();
    tokio::time::timeout(Duration::from_secs(3), run_jh)
        .await
        .unwrap()
        .unwrap();

    assert!(destroyed.load(Ordering::SeqCst), "Destroyable hook must run on shutdown");
    assert_eq!(reg.registered.lock().as_slice(), &["Demo.App.EchoObj"]);
    assert_eq!(reg.deregistered.lock().as_slice(), &["Demo.App.EchoObj"]);

    // Drop Application -> drops StatReporter -> background stat_task exits cleanly (no Arc cycle!)
    drop(proxy);
    drop(app);
    tokio::time::timeout(Duration::from_secs(2), stat_task)
        .await
        .expect("StatReportHandle task must exit cleanly without Arc cycle leak")
        .unwrap();

    stat_svr.shutdown().await;
    let _ = stat_jh.await;
}
