use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use hello_rs::hello::test_app::{Hello, HelloProxy, HelloServant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use tars_core::{consts, Context, Result, TarsError};
use tars_protocol::Endpoint;
use tars_registry::registry::DirectRegistrar;
use tars_rpc::communicator::Communicator;
use tars_transport::filter::Filters;
use tars_transport::transport::{AsyncSimpleTarsClient, TarsServer, TarsServerConfig};

struct DelayedHello {
    delay: Duration,
    hits: Arc<AtomicUsize>,
}

#[async_trait]
impl Hello for DelayedHello {
    async fn hello(&self, ctx: &Context, no: i32, name: String) -> Result<String> {
        self.hits.fetch_add(1, Ordering::Relaxed);
        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }
        let dye = ctx.dyeing_key().unwrap_or("");
        let trace = ctx.trace_key().unwrap_or("");
        let custom = ctx.get("x-req-id").unwrap_or_default();
        Ok(format!(
            "#{}:{}|dye={}|trace={}|custom={}",
            no, name, dye, trace, custom
        ))
    }
}

async fn spawn_server(
    delay: Duration,
    max_invoke: i32,
) -> (
    std::net::SocketAddr,
    Arc<TarsServer>,
    Arc<AtomicUsize>,
    tokio::task::JoinHandle<()>,
) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let servant = HelloServant::new(DelayedHello {
        delay,
        hits: Arc::clone(&hits),
    });
    let cfg = TarsServerConfig::tcp(&addr.to_string()).with_max_invoke(max_invoke);
    let server = TarsServer::new(Arc::new(servant), cfg);
    let server_run = Arc::clone(&server);
    let handle = tokio::spawn(async move {
        let _ = server_run.serve_listener(listener).await;
    });
    (addr, server, hits, handle)
}

#[tokio::test]
async fn p1_single_connection_handles_requests_concurrently() {
    let (addr, server, _hits, handle) = spawn_server(Duration::from_millis(150), 100).await;

    let comm = Communicator::new();
    let obj = format!("Test.HelloServer.HelloObj@tcp -h {} -p {}", addr.ip(), addr.port());
    let proxy = HelloProxy::new(comm.string_to_proxy(&obj).unwrap());

    // Warm up connection
    let _ = proxy.hello(Context::new(), 0, "warm".into()).await.unwrap();

    let start = Instant::now();
    let mut tasks = Vec::new();
    for i in 1..=5 {
        let p = proxy.clone();
        tasks.push(tokio::spawn(async move {
            p.hello(Context::new(), i, format!("u{}", i)).await
        }));
    }
    for t in tasks {
        assert!(t.await.unwrap().is_ok());
    }
    let elapsed = start.elapsed();
    // Serial would take >= 750ms; concurrent should finish well under 500ms
    assert!(
        elapsed < Duration::from_millis(500),
        "expected concurrent handling (<500ms), took {:?}",
        elapsed
    );

    server.shutdown().await;
    let _ = handle.await;
}

#[tokio::test]
async fn p2_overload_returns_minus_9_immediately() {
    let (addr, server, _hits, handle) = spawn_server(Duration::from_millis(400), 1).await;

    let comm = Communicator::new();
    let obj = format!("Test.HelloServer.HelloObj@tcp -h {} -p {}", addr.ip(), addr.port());
    let sp = comm.string_to_proxy(&obj).unwrap();
    sp.set_timeout(2000);
    let proxy = HelloProxy::new(sp);

    let p1 = proxy.clone();
    let t1 = tokio::spawn(async move { p1.hello(Context::new(), 1, "slow".into()).await });
    // Let first request occupy the single invoke slot on the server
    tokio::time::sleep(Duration::from_millis(50)).await;

    let start = Instant::now();
    let err = proxy.hello(Context::new(), 2, "second".into()).await.unwrap_err();
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_millis(300),
        "overload must fail fast, took {:?}",
        elapsed
    );
    assert!(
        matches!(err, TarsError::ServerError { code, .. } if code == consts::TARS_SERVER_OVERLOAD),
        "expected ServerError(-9), got {:?}",
        err
    );

    assert!(t1.await.unwrap().is_ok());
    server.shutdown().await;
    let _ = handle.await;
}

#[tokio::test]
async fn a1_client_self_heals_after_server_outage_longer_than_1s() {
    let (addr, server, _hits, handle) = spawn_server(Duration::ZERO, 100).await;

    let comm = Communicator::new();
    let obj = format!("Test.HelloServer.HelloObj@tcp -h {} -p {}", addr.ip(), addr.port());
    let sp = comm.string_to_proxy(&obj).unwrap();
    sp.set_timeout(1500);
    let proxy = HelloProxy::new(sp);

    assert!(proxy.hello(Context::new(), 1, "before".into()).await.is_ok());

    // Stop server completely and wait > 1s (previously client died permanently after ~0.6s)
    server.shutdown().await;
    let _ = handle.await;
    tokio::time::sleep(Duration::from_millis(1100)).await;

    // Restart server on the exact same address
    let listener = TcpListener::bind(addr).await.unwrap();
    let servant = HelloServant::new(DelayedHello {
        delay: Duration::ZERO,
        hits: Arc::new(AtomicUsize::new(0)),
    });
    let server2 = TarsServer::new(Arc::new(servant), TarsServerConfig::tcp(&addr.to_string()));
    let s2 = Arc::clone(&server2);
    let handle2 = tokio::spawn(async move {
        let _ = s2.serve_listener(listener).await;
    });

    // Retry briefly while reconnect completes; must self-heal without recreating client
    let mut recovered = false;
    for _ in 0..10 {
        if proxy.hello(Context::new(), 2, "after".into()).await.is_ok() {
            recovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(recovered, "client did not self-heal after server restart");

    server2.shutdown().await;
    let _ = handle2.await;
}

#[tokio::test]
async fn a2_cancelled_invocations_do_not_leak_queue_len() {
    let (addr, server, _hits, handle) = spawn_server(Duration::from_millis(500), 1000).await;

    let comm = Communicator::new();
    let obj = format!("Test.HelloServer.HelloObj@tcp -h {} -p {}", addr.ip(), addr.port());
    let sp = comm.string_to_proxy(&obj).unwrap();
    let proxy = HelloProxy::new(Arc::clone(&sp));

    // Cancel 100 calls mid-await
    for i in 0..100 {
        let _ = tokio::time::timeout(
            Duration::from_millis(2),
            proxy.hello(Context::new(), i, "cancel".into()),
        )
        .await;
    }

    assert_eq!(sp.queue_len(), 0, "queue_len leaked after cancellations");

    server.shutdown().await;
    let _ = handle.await;
}

#[tokio::test]
async fn a8_caller_deadline_is_respected_and_not_overwritten() {
    let (addr, server, _hits, handle) = spawn_server(Duration::from_millis(600), 100).await;

    let comm = Communicator::new();
    let obj = format!("Test.HelloServer.HelloObj@tcp -h {} -p {}", addr.ip(), addr.port());
    let sp = comm.string_to_proxy(&obj).unwrap();
    sp.set_timeout(5000);
    let proxy = HelloProxy::new(sp);

    let ctx = Context::with_timeout(Duration::from_millis(80));
    let start = Instant::now();
    let err = proxy.hello(ctx, 1, "tight-deadline".into()).await.unwrap_err();
    let elapsed = start.elapsed();

    assert!(matches!(err, TarsError::Timeout(_)), "expected Timeout, got {:?}", err);
    assert!(
        elapsed < Duration::from_millis(400),
        "caller deadline was overwritten by default timeout (took {:?})",
        elapsed
    );

    server.shutdown().await;
    let _ = handle.await;
}

#[tokio::test]
async fn c5_c6_unknown_func_oneway_and_context_propagation() {
    let (addr, server, hits, handle) = spawn_server(Duration::ZERO, 100).await;

    let comm = Communicator::new();
    let obj = format!("Test.HelloServer.HelloObj@tcp -h {} -p {}", addr.ip(), addr.port());
    let sp = comm.string_to_proxy(&obj).unwrap();
    let proxy = HelloProxy::new(Arc::clone(&sp));

    // C6: Context values, dyeing_key, trace_key propagate end-to-end
    let mut ctx = Context::new();
    ctx.set("x-req-id", "abc-123");
    ctx.set_dyeing_key("dye-key-1");
    ctx.set_trace_key("trace-key-1");
    let res = proxy.hello(ctx, 7, "world".into()).await.unwrap();
    assert_eq!(res, "#7:world|dye=dye-key-1|trace=trace-key-1|custom=abc-123");

    // Unknown method returns BaseF.tars TARS_SERVER_NO_FUNC_ERR (-3), not -99
    let err = sp
        .invoke(Context::new(), "noSuchMethod", vec![], HashMap::new(), HashMap::new())
        .await
        .unwrap_err();
    assert!(
        matches!(err, TarsError::ServerError { code, .. } if code == consts::TARS_SERVER_NO_FUNC_ERR),
        "expected NO_FUNC_ERR (-3), got {:?}",
        err
    );

    // C5: Oneway request dispatches on server and receives no response frame
    let before = hits.load(Ordering::Relaxed);
    let mut buf = tars_core::codec::Buffer::new();
    tars_core::codec::TarsEncode::encode(&9i32, &mut buf, 1).unwrap();
    tars_core::codec::TarsEncode::encode(&"oneway", &mut buf, 2).unwrap();
    sp.invoke_oneway(
        Context::new(),
        "hello",
        buf.to_bytes(),
        HashMap::new(),
        HashMap::new(),
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(hits.load(Ordering::Relaxed), before + 1);

    server.shutdown().await;
    let _ = handle.await;
}

#[tokio::test]
async fn s5_and_a6_simple_client_invalid_len_and_cancel_safety() {
    // Mock server: 1st connection sends invalid pkg_len=2 (S5); 2nd delays so client cancels (A6);
    // 3rd replies with a valid ResponsePacket.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        // Conn 1: send pkg_len = 2 (< 4)
        let (mut s1, _) = listener.accept().await.unwrap();
        let mut hdr = [0u8; 4];
        let _ = s1.read_exact(&mut hdr).await;
        let req_len = u32::from_be_bytes(hdr) as usize;
        let mut body = vec![0u8; req_len.saturating_sub(4)];
        let _ = s1.read_exact(&mut body).await;
        let _ = s1.write_all(&2u32.to_be_bytes()).await;

        // Conn 2: accept and stall so client cancels mid-flight
        let (mut s2, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        let _ = s2.read(&mut buf).await;
        tokio::time::sleep(Duration::from_millis(300)).await;

        // Conn 3: accept and return valid ResponsePacket
        let (mut s3, _) = listener.accept().await.unwrap();
        let mut hdr = [0u8; 4];
        s3.read_exact(&mut hdr).await.unwrap();
        let req_len = u32::from_be_bytes(hdr) as usize;
        let mut body = vec![0u8; req_len.saturating_sub(4)];
        s3.read_exact(&mut body).await.unwrap();
        let rsp = tars_protocol::ResponsePacket::success(1, vec![1, 2, 3])
            .encode()
            .unwrap();
        s3.write_all(&rsp).await.unwrap();
    });

    let client = AsyncSimpleTarsClient::connect(&addr.to_string()).await.unwrap();
    let req = tars_protocol::RequestPacket::new();

    // S5: pkg_len = 2 must return Protocol error instead of underflow panic
    let err = client.invoke(&req).await.unwrap_err();
    assert!(matches!(err, TarsError::Protocol(_)), "got {:?}", err);

    // A6: cancelling mid-flight must NOT poison client address with empty dummy
    let cancelled = tokio::time::timeout(Duration::from_millis(30), client.invoke(&req)).await;
    assert!(cancelled.is_err());

    // Subsequent call on the SAME client must cleanly reconnect and succeed!
    let rsp = client.invoke(&req).await.unwrap();
    assert_eq!(&rsp.s_buffer[..], &[1, 2, 3]);

    let _ = server_task.await;
}

#[tokio::test]
async fn p1_registry_discovery_and_client_filter_middleware_work() {
    let (addr, server, _hits, handle) = spawn_server(Duration::ZERO, 100).await;

    let comm = Communicator::new();
    let registrar = Arc::new(DirectRegistrar::new(vec![Endpoint::tcp(
        addr.ip().to_string(),
        addr.port(),
    )]));
    comm.set_registrar(registrar);

    let filter_calls = Arc::new(AtomicUsize::new(0));
    let fc = Arc::clone(&filter_calls);
    let mut filters = Filters::new();
    filters.use_client_middleware(Arc::new(move |next| {
        let fc = Arc::clone(&fc);
        Arc::new(move |ctx, msg, invoke, timeout| {
            fc.fetch_add(1, Ordering::Relaxed);
            let next = Arc::clone(&next);
            Box::pin(async move { next(ctx, msg, invoke, timeout).await })
        })
    }));
    comm.set_filters(Arc::new(filters));

    // Resolve purely by service name via registry (no @endpoint)
    let sp = comm
        .string_to_proxy_async("Test.HelloServer.HelloObj")
        .await
        .unwrap();
    let proxy = HelloProxy::new(sp);

    let res = proxy.hello(Context::new(), 42, "reg".into()).await.unwrap();
    assert!(res.starts_with("#42:reg"));
    assert_eq!(filter_calls.load(Ordering::Relaxed), 1);

    server.shutdown().await;
    let _ = handle.await;
}

// ============================================================================
// Wave 2B End-to-End TarsGo Parity Tests
// ============================================================================

struct EchoMetaHello {
    hits: Arc<AtomicUsize>,
}

#[async_trait]
impl Hello for EchoMetaHello {
    async fn hello(&self, ctx: &Context, no: i32, name: String) -> Result<String> {
        self.hits.fetch_add(1, Ordering::Relaxed);
        let req_st = ctx.req_status_value("x-client-status").unwrap_or_default();
        let req_ctx = ctx.get("x-client-ctx").unwrap_or_default();
        ctx.set_res_status_value("x-srv-status", format!("st:{}", req_st));
        ctx.set_res_context_value("x-srv-ctx", format!("ctx:{}", req_ctx));
        Ok(format!("echo#{}:{}", no, name))
    }
}

#[tokio::test]
async fn parity_udp_rpc_and_tars_ping() {
    // 1. UDP server + UDP client RPC + UDP tars_ping
    let udp_sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let udp_addr = udp_sock.local_addr().unwrap();
    let udp_hits = Arc::new(AtomicUsize::new(0));
    let udp_servant = HelloServant::new(EchoMetaHello {
        hits: Arc::clone(&udp_hits),
    });
    let udp_cfg = TarsServerConfig::udp(&udp_addr.to_string());
    let udp_server = TarsServer::new(Arc::new(udp_servant), udp_cfg);
    let udp_run = Arc::clone(&udp_server);
    let udp_handle = tokio::spawn(async move {
        let _ = udp_run.serve_udp_socket(udp_sock).await;
    });

    let comm = Communicator::new();
    let udp_obj = format!(
        "Test.HelloServer.HelloObj@udp -h {} -p {}",
        udp_addr.ip(),
        udp_addr.port()
    );
    let udp_sp = comm.string_to_proxy(&udp_obj).unwrap();
    let udp_proxy = HelloProxy::new(Arc::clone(&udp_sp));

    let reply = udp_proxy
        .hello(Context::new(), 11, "udp-world".into())
        .await
        .unwrap();
    assert_eq!(reply, "echo#11:udp-world");
    assert_eq!(udp_hits.load(Ordering::Relaxed), 1);

    // UDP tars_ping short-circuits at protocol layer without hitting business handler
    let ping_rsp = udp_sp
        .invoke(
            Context::new(),
            "tars_ping",
            vec![],
            HashMap::new(),
            HashMap::new(),
        )
        .await
        .unwrap();
    assert!(ping_rsp.is_success());
    assert_eq!(udp_hits.load(Ordering::Relaxed), 1);

    udp_server.shutdown().await;
    let _ = udp_handle.await;

    // 2. TCP tars_ping
    let (tcp_addr, tcp_server, tcp_hits, tcp_handle) = spawn_server(Duration::ZERO, 100).await;
    let tcp_obj = format!(
        "Test.HelloServer.HelloObj@tcp -h {} -p {}",
        tcp_addr.ip(),
        tcp_addr.port()
    );
    let tcp_sp = comm.string_to_proxy(&tcp_obj).unwrap();
    let ping_rsp = tcp_sp
        .invoke(
            Context::new(),
            "tars_ping",
            vec![],
            HashMap::new(),
            HashMap::new(),
        )
        .await
        .unwrap();
    assert!(ping_rsp.is_success());
    assert_eq!(tcp_hits.load(Ordering::Relaxed), 0);

    tcp_server.shutdown().await;
    let _ = tcp_handle.await;
}

#[tokio::test]
async fn parity_tup_v3_and_oneway_through_filters() {
    let (addr, server, hits, handle) = spawn_server(Duration::ZERO, 100).await;

    // 1. TUP v3 request/response over live TCP server using UniAttribute
    let mut tup_req = tars_protocol::UniAttribute::new();
    let mut no_buf = tars_core::codec::Buffer::new();
    tars_core::codec::TarsEncode::encode(&42i32, &mut no_buf, 0).unwrap();
    tup_req.put_buffer("no", no_buf.to_bytes());
    let mut name_buf = tars_core::codec::Buffer::new();
    tars_core::codec::TarsEncode::encode(&"tup-user".to_string(), &mut name_buf, 0).unwrap();
    tup_req.put_buffer("name", name_buf.to_bytes());

    let mut req_body = tars_core::codec::Buffer::new();
    tup_req.encode(&mut req_body).unwrap();

    let mut req_pkt = tars_protocol::RequestPacket::new();
    req_pkt.i_version = consts::TUP_VERSION;
    req_pkt.i_request_id = 77;
    req_pkt.s_servant_name = "Test.HelloServer.HelloObj".to_string();
    req_pkt.s_func_name = "hello".to_string();
    req_pkt.s_buffer = req_body.into_bytes();
    req_pkt.i_timeout = 3000;
    let raw_req = req_pkt.encode().unwrap();

    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(&raw_req).await.unwrap();

    let mut len_hdr = [0u8; 4];
    stream.read_exact(&mut len_hdr).await.unwrap();
    let total_len = u32::from_be_bytes(len_hdr) as usize;
    let mut frame = vec![0u8; total_len];
    frame[..4].copy_from_slice(&len_hdr);
    stream.read_exact(&mut frame[4..]).await.unwrap();

    // TUP v3 replies are encoded in RequestPacket wire format (matching TarsGo)
    let tup_rsp_pkt = tars_protocol::RequestPacket::decode_framed(&frame).unwrap();
    assert_eq!(tup_rsp_pkt.i_version, consts::TUP_VERSION);
    assert_eq!(tup_rsp_pkt.i_request_id, 77);
    let mut rsp_reader = tars_core::codec::Reader::new(&tup_rsp_pkt.s_buffer);
    let rsp_uni = tars_protocol::UniAttribute::decode(&mut rsp_reader).unwrap();
    let ret_bytes = rsp_uni.get_buffer("tars_ret").unwrap();
    let mut ret_reader = tars_core::codec::Reader::new(ret_bytes);
    let ret_str: String =
        tars_core::codec::TarsDecode::decode(&mut ret_reader, 0, true).unwrap();
    assert!(ret_str.starts_with("#42:tup-user"), "got {}", ret_str);

    // 2. Generated `hello_oneway` runs through unified client filter chain
    let comm = Communicator::new();
    let filter_hits = Arc::new(AtomicUsize::new(0));
    let fh = Arc::clone(&filter_hits);
    let mut filters = Filters::new();
    filters.use_client_middleware(Arc::new(move |next| {
        let fh = Arc::clone(&fh);
        Arc::new(move |ctx, msg, invoke, timeout| {
            fh.fetch_add(1, Ordering::SeqCst);
            let next = Arc::clone(&next);
            Box::pin(async move { next(ctx, msg, invoke, timeout).await })
        })
    }));
    comm.set_filters(Arc::new(filters));

    let obj = format!(
        "Test.HelloServer.HelloObj@tcp -h {} -p {}",
        addr.ip(),
        addr.port()
    );
    let proxy = HelloProxy::new(comm.string_to_proxy(&obj).unwrap());
    let before = hits.load(Ordering::Relaxed);
    proxy
        .hello_oneway(Context::new(), 99, "oneway-filtered".into())
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert_eq!(filter_hits.load(Ordering::SeqCst), 1);
    assert_eq!(hits.load(Ordering::Relaxed), before + 1);

    server.shutdown().await;
    let _ = handle.await;
}

#[tokio::test]
async fn parity_context_req_res_status_context_and_server_ip_writeback() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let servant = HelloServant::new(EchoMetaHello {
        hits: Arc::clone(&hits),
    });
    let server = TarsServer::new(Arc::new(servant), TarsServerConfig::tcp(&addr.to_string()));
    let s_run = Arc::clone(&server);
    let handle = tokio::spawn(async move {
        let _ = s_run.serve_listener(listener).await;
    });

    let comm = Communicator::new();
    let obj = format!(
        "Test.HelloServer.HelloObj@tcp -h {} -p {}",
        addr.ip(),
        addr.port()
    );
    let proxy = HelloProxy::new(comm.string_to_proxy(&obj).unwrap());

    let ctx = Context::new();
    ctx.set("x-client-ctx", "hello-ctx");
    ctx.set_req_status_value("x-client-status", "hello-st");

    let reply = proxy
        .hello(ctx.clone(), 5, "meta".into())
        .await
        .unwrap();
    assert_eq!(reply, "echo#5:meta");
    // Shared Context state receives server_ip, server_port, res_status, res_context writebacks!
    assert_eq!(ctx.server_ip(), Some("127.0.0.1".to_string()));
    assert_eq!(ctx.server_port(), Some(addr.port()));
    assert_eq!(
        ctx.res_status_value("x-srv-status"),
        Some("st:hello-st".to_string())
    );
    assert_eq!(
        ctx.res_context_value("x-srv-ctx"),
        Some("ctx:hello-ctx".to_string())
    );

    server.shutdown().await;
    let _ = handle.await;
}

#[tokio::test]
async fn parity_application_conf_filters_admin_and_http_server() {
    // Pick 3 free ephemeral ports for HelloObj, AdminObj, and HttpObj
    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hello_port = l1.local_addr().unwrap().port();
    drop(l1);
    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let admin_port = l2.local_addr().unwrap().port();
    drop(l2);
    let l3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = l3.local_addr().unwrap().port();
    drop(l3);

    let conf_str = format!(
        r#"
<tars>
    <application>
        <server>
            app=Test
            server=HelloServer
            localip=127.0.0.1
            local=tcp -h 127.0.0.1 -p {admin_port} -t 3000
            logLevel=INFO
            gracedowntimeout=3000
            <Test.HelloServer.HelloObjAdapter>
                endpoint=tcp -h 127.0.0.1 -p {hello_port} -t 60000
                servant=Test.HelloServer.HelloObj
                protocol=tars
                maxconns=100
                queuecap=1000
            </Test.HelloServer.HelloObjAdapter>
            <Test.HelloServer.HttpObjAdapter>
                endpoint=tcp -h 127.0.0.1 -p {http_port} -t 60000
                servant=Test.HelloServer.HttpObj
                protocol=not_tars
            </Test.HelloServer.HttpObjAdapter>
        </server>
        <client>
            stat=
            async-invoke-timeout=3000
            objqueuemax=20000
        </client>
    </application>
</tars>
"#
    );

    let conf = tars_util::Conf::from_string(&conf_str).unwrap();
    let app = Arc::new(tars_rpc::Application::from_conf(&conf).unwrap());

    // Wire client AND server filter middlewares directly on Application
    let client_mw_hits = Arc::new(AtomicUsize::new(0));
    let server_mw_hits = Arc::new(AtomicUsize::new(0));
    let cmw = Arc::clone(&client_mw_hits);
    let smw = Arc::clone(&server_mw_hits);

    app.use_client_filter_middleware(Arc::new(move |next| {
        let cmw = Arc::clone(&cmw);
        Arc::new(move |ctx, msg, invoke, timeout| {
            cmw.fetch_add(1, Ordering::SeqCst);
            let next = Arc::clone(&next);
            Box::pin(async move { next(ctx, msg, invoke, timeout).await })
        })
    }));

    // Register servant from .conf adapter
    let hits = Arc::new(AtomicUsize::new(0));
    app.add_servant_from_config(
        "Test.HelloServer.HelloObj",
        HelloServant::new(EchoMetaHello {
            hits: Arc::clone(&hits),
        }),
    )
    .unwrap();

    // Register server filter AFTER add_servant to verify live Arc<RwLock<Filters>> sharing!
    app.use_server_filter_middleware(Arc::new(move |next| {
        let smw = Arc::clone(&smw);
        Arc::new(move |ctx, disp, imp, req, wc| {
            smw.fetch_add(1, Ordering::SeqCst);
            let next = Arc::clone(&next);
            Box::pin(async move { next(ctx, disp, imp, req, wc).await })
        })
    }));

    // Register custom admin command
    app.register_admin(
        "custom.ping",
        Arc::new(|cmd: &str| Ok(format!("pong:{}", cmd))),
    );

    // Register HTTP servant from .conf adapter
    let mux = Arc::new(tars_rpc::TarsHttpMux::new());
    mux.handle_func("/hello", |req| {
        let ip = req.real_ip();
        tars_rpc::HttpResponse::text(200, format!("hi-http:{}", ip))
    });
    app.add_http_servant("Test.HelloServer.HttpObj", mux, None)
        .unwrap();

    let app_run = Arc::clone(&app);
    let run_handle = tokio::spawn(async move {
        app_run.run().await.unwrap();
    });

    // Wait briefly for servers to bind
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 1. Call HelloObj via Application's Communicator -> both client & server filters must fire!
    let hello_obj = format!("Test.HelloServer.HelloObj@tcp -h 127.0.0.1 -p {}", hello_port);
    let hello_proxy = HelloProxy::new(app.communicator().string_to_proxy(&hello_obj).unwrap());
    let reply = hello_proxy
        .hello(Context::new(), 1, "app-wired".into())
        .await
        .unwrap();
    assert_eq!(reply, "echo#1:app-wired");
    assert_eq!(client_mw_hits.load(Ordering::SeqCst), 1);
    assert_eq!(server_mw_hits.load(Ordering::SeqCst), 1);

    // 2. Call auto-registered AdminObj commands over real TCP RPC!
    let admin_obj = format!("AdminObj@tcp -h 127.0.0.1 -p {}", admin_port);
    let admin_proxy = app.communicator().string_to_proxy(&admin_obj).unwrap();

    // `tars.viewversion`
    let req_buf = tars_protocol::protocol::adminf::encode_notify_req("tars.viewversion").unwrap();
    let rsp = admin_proxy
        .invoke(Context::new(), "notify", req_buf, HashMap::new(), HashMap::new())
        .await
        .unwrap();
    let ver = tars_protocol::protocol::adminf::decode_notify_rsp(&rsp.s_buffer).unwrap();
    assert!(!ver.is_empty());

    // Custom admin command `custom.ping`
    let req_buf = tars_protocol::protocol::adminf::encode_notify_req("custom.ping arg1").unwrap();
    let rsp = admin_proxy
        .invoke(Context::new(), "notify", req_buf, HashMap::new(), HashMap::new())
        .await
        .unwrap();
    let custom_out = tars_protocol::protocol::adminf::decode_notify_rsp(&rsp.s_buffer).unwrap();
    assert_eq!(custom_out, "pong:custom.ping arg1");

    // 3. Send HTTP/1.1 request to TarsHttpServer with X-Real-IP
    let mut http_stream = tokio::net::TcpStream::connect(format!("127.0.0.1:{}", http_port))
        .await
        .unwrap();
    http_stream
        .write_all(b"GET /hello HTTP/1.1\r\nHost: localhost\r\nX-Real-IP: 10.9.8.7\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut http_resp = Vec::new();
    http_stream.read_to_end(&mut http_resp).await.unwrap();
    let http_text = String::from_utf8_lossy(&http_resp);
    assert!(http_text.starts_with("HTTP/1.1 200 OK"), "got: {}", http_text);
    assert!(http_text.contains("hi-http:10.9.8.7"), "got: {}", http_text);

    // 4. Trigger graceful shutdown via AdminF::shutdown RPC!
    let _ = admin_proxy
        .invoke(Context::new(), "shutdown", vec![], HashMap::new(), HashMap::new())
        .await
        .unwrap();

    tokio::time::timeout(Duration::from_secs(3), run_handle)
        .await
        .expect("Application::run did not exit after AdminF::shutdown")
        .unwrap();
    assert_eq!(app.state(), tars_rpc::AppState::Stopped);
}

#[tokio::test]
async fn parity_reconnect_graceful_drain() {
    // Server takes 200ms per request; on shutdown it broadcasts `_reconnect_` while draining!
    let (addr, server, _hits, handle) = spawn_server(Duration::from_millis(200), 100).await;

    let comm = Communicator::new();
    let obj = format!(
        "Test.HelloServer.HelloObj@tcp -h {} -p {}",
        addr.ip(),
        addr.port()
    );
    let sp = comm.string_to_proxy(&obj).unwrap();
    let proxy = HelloProxy::new(Arc::clone(&sp));

    // Warm up connection and capture initial TarsClient pointer
    let _ = proxy.hello(Context::new(), 0, "warm".into()).await.unwrap();
    let ep = Endpoint::tcp(addr.ip().to_string(), addr.port());
    let adapter = sp.get_adapter(&ep).unwrap();
    let client_before_ptr = Arc::as_ptr(&adapter.client());

    // Start an in-flight 200ms RPC
    let p_inflight = proxy.clone();
    let inflight = tokio::spawn(async move {
        p_inflight
            .hello(Context::new(), 7, "draining".into())
            .await
    });

    // Wait 40ms so request is in-flight on server, then initiate graceful shutdown
    tokio::time::sleep(Duration::from_millis(40)).await;
    server.shutdown().await;
    let _ = handle.await;

    // In-flight RPC must complete cleanly during graceful drain!
    let drained_res = inflight.await.unwrap().unwrap();
    assert!(drained_res.starts_with("#7:draining"), "got {}", drained_res);

    // AdapterProxy must have swapped its TarsClient upon receiving `_reconnect_`!
    let client_after_ptr = Arc::as_ptr(&adapter.client());
    assert_ne!(
        client_before_ptr, client_after_ptr,
        "AdapterProxy did not swap TarsClient upon receiving _reconnect_"
    );
}

#[tokio::test]
async fn parity_adapter_circuit_breaker_trip_recovery_and_reset() {
    // Bind ephemeral port, verify live RPC, then shut down server and trip circuit breaker
    let (addr, server, _hits, handle) = spawn_server(Duration::ZERO, 100).await;

    let comm = Communicator::new();
    let obj = format!(
        "Test.HelloServer.HelloObj@tcp -h {} -p {}",
        addr.ip(),
        addr.port()
    );
    let sp = comm.string_to_proxy(&obj).unwrap();
    sp.set_timeout(200);
    let proxy = HelloProxy::new(Arc::clone(&sp));

    let ep = Endpoint::tcp(addr.ip().to_string(), addr.port());
    assert!(proxy.hello(Context::new(), 1, "live".into()).await.is_ok());

    // Stop server completely so failures accumulate
    server.shutdown().await;
    let _ = handle.await;

    // Trigger FAIL_N failures and wait past FAIL_INTERVAL (5s) so circuit breaker trips
    let adp = sp.get_adapter(&ep).unwrap();
    for _ in 0..consts::FAIL_N {
        adp.fail_add();
    }
    tokio::time::sleep(Duration::from_millis(5200)).await;

    // Drive health check sweep -> trips circuit breaker and removes ep from selectors
    sp.check_status_once().await;
    assert!(!adp.is_active(), "adapter should be tripped inactive");
    assert!(
        sp.endpoints().is_empty(),
        "tripped endpoint should be removed from active selectors"
    );

    // Restart server on the exact same address
    let listener = TcpListener::bind(addr).await.unwrap();
    let servant = HelloServant::new(DelayedHello {
        delay: Duration::ZERO,
        hits: Arc::new(AtomicUsize::new(0)),
    });
    let server2 = TarsServer::new(Arc::new(servant), TarsServerConfig::tcp(&addr.to_string()));
    let s2_run = Arc::clone(&server2);
    let handle2 = tokio::spawn(async move {
        let _ = s2_run.serve_listener(listener).await;
    });

    // Probe call through fallback selector succeeds -> calls `adapter.reset()` & re-adds ep!
    let mut recovered = false;
    for _ in 0..10 {
        if proxy.hello(Context::new(), 2, "recovered".into()).await.is_ok() {
            recovered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(80)).await;
    }
    assert!(recovered, "probe call did not recover against restarted server");
    assert!(adp.is_active(), "adapter.reset() must restore active status");
    assert_eq!(
        sp.endpoints().len(),
        1,
        "recovered endpoint must be re-added to active selectors"
    );

    // Subsequent status check must NOT immediately re-trip the reset adapter
    sp.check_status_once().await;
    assert!(adp.is_active());

    server2.shutdown().await;
    let _ = handle2.await;
}
