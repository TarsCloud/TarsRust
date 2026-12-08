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
    assert_eq!(rsp.s_buffer, vec![1, 2, 3]);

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
