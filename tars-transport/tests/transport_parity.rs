//! Integration tests verifying TarsGo parity for `tars-transport`:
//! - UDP server & client (normal, oneway, overload, handle_timeout)
//! - TCP `invoke_num` + `idle_timeout` (client & server)
//! - `max_invoke = 0` (unlimited) & `PackageStatus::Error` cleanup (`do_close`)
//! - `TarsClient::grace_close`, `TarsClient::reconnect`, enqueue `write_timeout`, `send_fail_queue`
//! - `_reconnect_` broadcast & graceful shutdown drain
//! - `TarsServer::is_zombie`
//! - Encrypted PEM TLS (AES-256-CBC, DES-EDE3-CBC, PKCS#8 PBES2) + end-to-end TLS RPC

use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Notify;

use tars_core::codec::PackageStatus;
use tars_core::{consts, Context, TarsError};
use tars_protocol::{RequestPacket, ResponsePacket};
use tars_transport::transport::{
    create_client_tls_config, create_server_tls_config, decrypt_pem_data,
    load_private_key_from_pem, ClientProtocol, ServerProtocolHandler, TarsClient, TarsClientConfig,
    TarsServer, TarsServerConfig,
};

// ============================================================================
// Shared test protocol fixtures
// ============================================================================

struct EchoServerHandler {
    delay: Duration,
    close_msg: Vec<u8>,
    do_close_hits: Arc<AtomicUsize>,
    invoke_hits: Arc<AtomicUsize>,
    last_recv_ts: Arc<AtomicI64>,
    suppress_oneway: bool,
}

impl EchoServerHandler {
    fn new(delay: Duration) -> Self {
        Self {
            delay,
            close_msg: Vec::new(),
            do_close_hits: Arc::new(AtomicUsize::new(0)),
            invoke_hits: Arc::new(AtomicUsize::new(0)),
            last_recv_ts: Arc::new(AtomicI64::new(0)),
            suppress_oneway: true,
        }
    }
}

#[async_trait::async_trait]
impl ServerProtocolHandler for EchoServerHandler {
    fn parse_package(&self, buff: &[u8]) -> (usize, PackageStatus) {
        tars_core::codec::parse_package(buff)
    }

    async fn invoke(&self, ctx: &mut Context, pkg: &[u8]) -> Vec<u8> {
        self.invoke_hits.fetch_add(1, Ordering::SeqCst);
        self.last_recv_ts.store(ctx.recv_pkg_ts(), Ordering::SeqCst);

        let req = match RequestPacket::decode(pkg) {
            Ok(r) => r,
            Err(_) => {
                return ResponsePacket::error(0, consts::TARS_SERVER_DECODE_ERR, "decode err")
                    .encode()
                    .unwrap_or_default();
            }
        };

        ctx.set_packet_type(req.c_packet_type);

        if !self.delay.is_zero() {
            tokio::time::sleep(self.delay).await;
        }

        if self.suppress_oneway && req.c_packet_type == consts::TARS_ONEWAY {
            // Return non-empty bytes intentionally to verify server suppresses reply on TARS_ONEWAY
            return ResponsePacket::success(req.i_request_id, b"should-not-be-sent".to_vec())
                .encode()
                .unwrap_or_default();
        }

        ResponsePacket::success(req.i_request_id, req.s_buffer)
            .encode()
            .unwrap_or_default()
    }

    fn invoke_timeout(&self, pkg: &[u8]) -> Vec<u8> {
        let req_id = RequestPacket::decode(pkg).map(|r| r.i_request_id).unwrap_or(0);
        ResponsePacket::error(req_id, consts::TARS_INVOKE_TIMEOUT, "handle timeout")
            .encode()
            .unwrap_or_default()
    }

    fn get_close_msg(&self) -> Vec<u8> {
        self.close_msg.clone()
    }

    fn do_close(&self, ctx: &Context) {
        assert!(ctx.client_ip().is_some(), "do_close ctx should carry client_ip");
        self.do_close_hits.fetch_add(1, Ordering::SeqCst);
    }
}

struct CollectingClientProtocol {
    received: Arc<Mutex<Vec<ResponsePacket>>>,
    notify: Arc<Notify>,
    disconnects: Arc<AtomicUsize>,
}

impl CollectingClientProtocol {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            received: Arc::new(Mutex::new(Vec::new())),
            notify: Arc::new(Notify::new()),
            disconnects: Arc::new(AtomicUsize::new(0)),
        })
    }

    async fn wait_for_count(&self, expected: usize, timeout: Duration) -> Vec<ResponsePacket> {
        let deadline = Instant::now() + timeout;
        loop {
            {
                let guard = self.received.lock();
                if guard.len() >= expected {
                    return guard.clone();
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return self.received.lock().clone();
            }
            let _ = tokio::time::timeout(remaining.min(Duration::from_millis(50)), self.notify.notified()).await;
        }
    }
}

impl ClientProtocol for CollectingClientProtocol {
    fn parse_package(&self, buff: &[u8]) -> (usize, PackageStatus) {
        tars_core::codec::parse_package(buff)
    }

    fn recv(&self, pkg: Vec<u8>) {
        if let Ok(resp) = ResponsePacket::decode(&pkg) {
            self.received.lock().push(resp);
            self.notify.notify_waiters();
        }
    }

    fn on_disconnect(&self) {
        self.disconnects.fetch_add(1, Ordering::SeqCst);
    }
}

fn make_request_bytes(req_id: i32, payload: &[u8], oneway: bool) -> Vec<u8> {
    let mut req = RequestPacket::new();
    req.i_request_id = req_id;
    req.s_servant_name = "Test.EchoObj".to_string();
    req.s_func_name = "echo".to_string();
    req.s_buffer = payload.to_vec().into();
    req.c_packet_type = if oneway {
        consts::TARS_ONEWAY
    } else {
        consts::TARS_NORMAL
    };
    req.encode().unwrap()
}

// ============================================================================
// 1. UDP Server & Client tests
// ============================================================================

#[tokio::test]
async fn test_udp_server_and_client_roundtrip_and_oneway() {
    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp_sock.local_addr().unwrap();

    let handler = Arc::new(EchoServerHandler::new(Duration::ZERO));
    let invoke_hits = Arc::clone(&handler.invoke_hits);
    let last_recv_ts = Arc::clone(&handler.last_recv_ts);

    let server_cfg = TarsServerConfig::udp(&addr.to_string());
    let server = TarsServer::new(handler, server_cfg);
    let srv_run = Arc::clone(&server);
    let srv_handle = tokio::spawn(async move {
        let _ = srv_run.serve_udp_socket(udp_sock).await;
    });

    let client_proto = CollectingClientProtocol::new();
    let client_cfg = TarsClientConfig::udp().with_idle_timeout(Duration::from_secs(10));
    let client = TarsClient::new(&addr.to_string(), client_proto.clone(), client_cfg);

    // Normal UDP request/response
    let req1 = make_request_bytes(101, b"hello-udp", false);
    client.send(req1).await.unwrap();

    let resps = client_proto.wait_for_count(1, Duration::from_secs(2)).await;
    assert_eq!(resps.len(), 1);
    assert_eq!(resps[0].i_request_id, 101);
    assert_eq!(&resps[0].s_buffer[..], b"hello-udp");
    assert_eq!(client.invoke_count(), 0);
    assert!(last_recv_ts.load(Ordering::SeqCst) > 1_500_000_000_000);

    // Oneway UDP request: server handles it, suppresses reply, client invoke_count returns to 0
    let req2 = make_request_bytes(102, b"oneway-udp", true);
    client.send_oneway(req2).await.unwrap();
    tokio::time::sleep(Duration::from_millis(80)).await;

    assert_eq!(invoke_hits.load(Ordering::SeqCst), 2);
    assert_eq!(client_proto.received.lock().len(), 1, "oneway must not receive a reply");
    assert_eq!(client.invoke_count(), 0);

    client.grace_close(Duration::from_secs(1)).await;
    assert!(client.is_closed());

    server.shutdown().await;
    let _ = srv_handle.await;
    assert_eq!(server.connection_count(), 0);
    assert_eq!(server.invoke_count(), 0);
}

#[tokio::test]
async fn test_udp_server_handle_timeout_and_overload() {
    let udp_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp_sock.local_addr().unwrap();

    let handler = Arc::new(EchoServerHandler::new(Duration::from_millis(250)));
    let server_cfg = TarsServerConfig::udp(&addr.to_string())
        .with_max_invoke(1)
        .with_handle_timeout(Duration::from_millis(80));
    let server = TarsServer::new(handler, server_cfg);
    let srv_run = Arc::clone(&server);
    let srv_handle = tokio::spawn(async move {
        let _ = srv_run.serve_udp_socket(udp_sock).await;
    });

    let client_proto = CollectingClientProtocol::new();
    let client = TarsClient::new(&addr.to_string(), client_proto.clone(), TarsClientConfig::udp());

    // First request occupies the single invoke slot and times out at 80ms;
    // second request sent immediately hits max_invoke=1 and returns OVERLOAD (-9)
    client.send(make_request_bytes(1, b"slow", false)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    client.send(make_request_bytes(2, b"overload", false)).await.unwrap();

    let resps = client_proto.wait_for_count(2, Duration::from_secs(2)).await;
    assert_eq!(resps.len(), 2);
    let r1 = resps.iter().find(|r| r.i_request_id == 1).unwrap();
    let r2 = resps.iter().find(|r| r.i_request_id == 2).unwrap();
    assert_eq!(r1.i_ret, consts::TARS_INVOKE_TIMEOUT);
    assert_eq!(r2.i_ret, consts::TARS_SERVER_OVERLOAD);

    client.close();
    server.shutdown().await;
    let _ = srv_handle.await;
}

// ============================================================================
// 2. TCP invoke_num + idle_timeout (client & server)
// ============================================================================

#[tokio::test]
async fn test_tcp_client_invoke_num_prevents_idle_kill_during_long_rpc() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Server takes 260ms per RPC; both client and server have idle_timeout = 100ms!
    // Neither side should close the connection while the RPC is in flight.
    let handler = Arc::new(EchoServerHandler::new(Duration::from_millis(260)));
    let do_close_hits = Arc::clone(&handler.do_close_hits);
    let server_cfg = TarsServerConfig::tcp(&addr.to_string())
        .with_read_timeout(Duration::ZERO)
        .with_idle_timeout(Duration::from_millis(120));
    let server = TarsServer::new(handler, server_cfg);
    let srv_run = Arc::clone(&server);
    let srv_handle = tokio::spawn(async move {
        let _ = srv_run.serve_listener(listener).await;
    });

    let client_proto = CollectingClientProtocol::new();
    let client_cfg = TarsClientConfig::tcp()
        .with_idle_timeout(Duration::from_millis(120))
        .with_read_timeout(Duration::from_millis(50));
    let client = TarsClient::new(&addr.to_string(), client_proto.clone(), client_cfg);

    client.send(make_request_bytes(7, b"long-rpc", false)).await.unwrap();

    // After 60ms (write already finished, still waiting for response): invoke_count MUST still be 1!
    tokio::time::sleep(Duration::from_millis(60)).await;
    assert_eq!(
        client.invoke_count(),
        1,
        "invoke_num must stay 1 until PackageFull response arrives"
    );

    // Response arrives after 260ms (> 120ms idle_timeout on both client and server)
    let resps = client_proto.wait_for_count(1, Duration::from_secs(2)).await;
    assert_eq!(resps.len(), 1);
    assert_eq!(resps[0].i_request_id, 7);
    assert_eq!(&resps[0].s_buffer[..], b"long-rpc");
    assert_eq!(client.invoke_count(), 0);
    assert_eq!(client_proto.disconnects.load(Ordering::SeqCst), 0);

    // Now stay idle > 120ms: connection should be closed cleanly by idle_timeout
    tokio::time::sleep(Duration::from_millis(260)).await;
    assert!(
        do_close_hits.load(Ordering::SeqCst) >= 1,
        "server should close idle connection once conn_in_flight == 0"
    );

    // Next RPC transparently reconnects and succeeds
    client.send(make_request_bytes(8, b"after-idle", false)).await.unwrap();
    let resps = client_proto.wait_for_count(2, Duration::from_secs(2)).await;
    assert_eq!(resps.len(), 2);
    assert_eq!(resps[1].i_request_id, 8);
    assert_eq!(&resps[1].s_buffer[..], b"after-idle");

    client.close();
    server.shutdown().await;
    let _ = srv_handle.await;
}

// ============================================================================
// 3. max_invoke == 0 (unlimited) & PackageStatus::Error cleanup
// ============================================================================

#[tokio::test]
async fn test_server_max_invoke_zero_is_unlimited() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handler = Arc::new(EchoServerHandler::new(Duration::from_millis(40)));
    let server_cfg = TarsServerConfig::tcp(&addr.to_string()).with_max_invoke(0);
    assert_eq!(server_cfg.max_invoke, 0);
    let server = TarsServer::new(handler, server_cfg);
    let srv_run = Arc::clone(&server);
    let srv_handle = tokio::spawn(async move {
        let _ = srv_run.serve_listener(listener).await;
    });

    let client_proto = CollectingClientProtocol::new();
    let client = TarsClient::new(&addr.to_string(), client_proto.clone(), TarsClientConfig::tcp());

    for id in 1..=5 {
        client
            .send(make_request_bytes(id, format!("p{}", id).as_bytes(), false))
            .await
            .unwrap();
    }

    let resps = client_proto.wait_for_count(5, Duration::from_secs(2)).await;
    assert_eq!(resps.len(), 5);
    for r in &resps {
        assert_eq!(r.i_ret, 0, "max_invoke=0 must not reject requests");
    }

    client.close();
    server.shutdown().await;
    let _ = srv_handle.await;
}

#[tokio::test]
async fn test_server_package_error_still_runs_do_close_cleanup() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handler = Arc::new(EchoServerHandler::new(Duration::ZERO));
    let do_close_hits = Arc::clone(&handler.do_close_hits);
    let server = TarsServer::new(handler, TarsServerConfig::tcp(&addr.to_string()));
    let srv_run = Arc::clone(&server);
    let srv_handle = tokio::spawn(async move {
        let _ = srv_run.serve_listener(listener).await;
    });

    // Send an invalid length header (pkg_len = 2 < 4) which triggers PackageStatus::Error
    let mut raw = TcpStream::connect(addr).await.unwrap();
    raw.write_all(&2u32.to_be_bytes()).await.unwrap();
    drop(raw);

    tokio::time::sleep(Duration::from_millis(120)).await;
    assert_eq!(
        do_close_hits.load(Ordering::SeqCst),
        1,
        "PackageStatus::Error must still run do_close cleanup"
    );
    assert_eq!(server.connection_count(), 0);

    server.shutdown().await;
    let _ = srv_handle.await;
}

// ============================================================================
// 4. grace_close, reconnect, write_timeout enqueue, send_fail_queue
// ============================================================================

#[tokio::test]
async fn test_client_grace_close_waits_for_in_flight_rpc() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handler = Arc::new(EchoServerHandler::new(Duration::from_millis(200)));
    let server = TarsServer::new(handler, TarsServerConfig::tcp(&addr.to_string()));
    let srv_run = Arc::clone(&server);
    let srv_handle = tokio::spawn(async move {
        let _ = srv_run.serve_listener(listener).await;
    });

    let client_proto = CollectingClientProtocol::new();
    let client = TarsClient::new(&addr.to_string(), client_proto.clone(), TarsClientConfig::tcp());

    client.send(make_request_bytes(42, b"grace", false)).await.unwrap();
    assert_eq!(client.invoke_count(), 1);

    // Start grace_close immediately while RPC is still running (200ms)
    let start = Instant::now();
    client.grace_close(Duration::from_secs(2)).await;
    let elapsed = start.elapsed();

    assert!(client.is_closed());
    assert!(
        elapsed >= Duration::from_millis(150),
        "grace_close must wait for in-flight RPC (only waited {:?})",
        elapsed
    );
    let resps = client_proto.received.lock().clone();
    assert_eq!(resps.len(), 1, "in-flight RPC response must arrive before close");
    assert_eq!(resps[0].i_request_id, 42);

    // New sends after grace_close are rejected
    assert!(matches!(
        client.send(make_request_bytes(43, b"nope", false)).await,
        Err(TarsError::ConnectionClosed)
    ));

    server.shutdown().await;
    let _ = srv_handle.await;
}

#[tokio::test]
async fn test_client_reconnect_probes_real_connectivity() {
    // Bind and drop a listener to obtain a closed local port
    let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = tmp.local_addr().unwrap();
    drop(tmp);

    let proto = CollectingClientProtocol::new();
    let cfg = TarsClientConfig::tcp().with_dial_timeout(Duration::from_millis(300));
    let client = TarsClient::new(&closed_addr.to_string(), proto.clone(), cfg);

    // Reconnect against closed port MUST fail with an error
    let probe_err = client.reconnect().await;
    assert!(probe_err.is_err(), "reconnect() must verify actual TCP dial");

    // Start a real server on the same port and probe again
    let listener = TcpListener::bind(closed_addr).await.unwrap();
    let server = TarsServer::new(
        Arc::new(EchoServerHandler::new(Duration::ZERO)),
        TarsServerConfig::tcp(&closed_addr.to_string()),
    );
    let srv_run = Arc::clone(&server);
    let srv_handle = tokio::spawn(async move {
        let _ = srv_run.serve_listener(listener).await;
    });

    assert!(client.reconnect().await.is_ok(), "reconnect() must succeed when server is reachable");
    client.send(make_request_bytes(99, b"probed", false)).await.unwrap();
    let resps = proto.wait_for_count(1, Duration::from_secs(2)).await;
    assert_eq!(resps.len(), 1);
    assert_eq!(&resps[0].s_buffer[..], b"probed");

    client.close();
    server.shutdown().await;
    let _ = srv_handle.await;
}

#[tokio::test]
async fn test_client_enqueue_write_timeout() {
    // Closed port so send_rx is not drained while client is failing to dial
    let tmp = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_addr = tmp.local_addr().unwrap();
    drop(tmp);

    let proto = CollectingClientProtocol::new();
    let cfg = TarsClientConfig::tcp()
        .with_queue_len(1)
        .with_write_timeout(Duration::from_millis(80))
        .with_dial_timeout(Duration::from_millis(500));
    let client = TarsClient::new(&closed_addr.to_string(), proto, cfg);

    // Fill the 1-slot channel
    client.send(make_request_bytes(1, b"first", false)).await.unwrap();

    // Second send must time out within write_timeout instead of hanging forever
    let start = Instant::now();
    let err = client.send(make_request_bytes(2, b"second", false)).await.unwrap_err();
    assert!(matches!(err, TarsError::Timeout(_)), "expected Timeout, got {:?}", err);
    assert!(start.elapsed() < Duration::from_millis(400));
    // invoke_count must not leak on enqueue timeout
    assert_eq!(client.invoke_count(), 1);

    client.close();
}

// ============================================================================
// 5. _reconnect_ broadcast & graceful shutdown drain
// ============================================================================

#[tokio::test]
async fn test_server_shutdown_broadcasts_reconnect_and_drains_in_flight() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Build standard Tars `_reconnect_` close message
    let mut close_pkt = ResponsePacket::new();
    close_pkt.i_version = consts::TARS_VERSION;
    close_pkt.i_request_id = 0;
    close_pkt.s_result_desc = consts::RECONNECT_MSG.to_string();
    let close_bytes = close_pkt.encode().unwrap();

    let mut handler = EchoServerHandler::new(Duration::from_millis(200));
    handler.close_msg = close_bytes;
    let handler = Arc::new(handler);

    let server_cfg = TarsServerConfig::tcp(&addr.to_string())
        .with_gracedown_timeout(Duration::from_secs(5));
    let server = TarsServer::new(handler, server_cfg);
    let srv_run = Arc::clone(&server);
    let srv_handle = tokio::spawn(async move {
        let _ = srv_run.serve_listener(listener).await;
    });

    let client_proto = CollectingClientProtocol::new();
    let client = TarsClient::new(&addr.to_string(), client_proto.clone(), TarsClientConfig::tcp());

    // Send a 200ms in-flight RPC
    client.send(make_request_bytes(55, b"drain-me", false)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Trigger server graceful shutdown while RPC is still executing
    server.shutdown().await;
    let _ = srv_handle.await;

    let resps = client_proto.wait_for_count(2, Duration::from_secs(2)).await;
    let has_reconnect = resps
        .iter()
        .any(|r| r.i_request_id == 0 && r.s_result_desc == consts::RECONNECT_MSG);
    let has_rpc_reply = resps
        .iter()
        .any(|r| r.i_request_id == 55 && r.s_buffer.as_ref() == b"drain-me");

    assert!(has_reconnect, "server shutdown must broadcast _reconnect_ to active clients; got {:?}", resps);
    assert!(has_rpc_reply, "server shutdown must drain in-flight RPC response before closing; got {:?}", resps);
    assert_eq!(server.invoke_count(), 0);
    assert_eq!(server.connection_count(), 0);

    client.close();
}

// ============================================================================
// 6. TarsServer::is_zombie
// ============================================================================

#[tokio::test]
async fn test_server_is_zombie_detection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let handler = Arc::new(EchoServerHandler::new(Duration::from_millis(250)));
    let server = TarsServer::new(
        handler,
        TarsServerConfig::tcp(&addr.to_string()).with_max_invoke(1),
    );
    let srv_run = Arc::clone(&server);
    let srv_handle = tokio::spawn(async move {
        let _ = srv_run.serve_listener(listener).await;
    });

    // Not saturated -> never zombie
    assert!(!server.is_zombie(Duration::from_millis(50)));

    let client_proto = CollectingClientProtocol::new();
    let client = TarsClient::new(&addr.to_string(), client_proto.clone(), TarsClientConfig::tcp());
    client.send(make_request_bytes(1, b"hang", false)).await.unwrap();

    // Wait until handler is running and saturates max_invoke=1
    tokio::time::sleep(Duration::from_millis(30)).await;
    assert_eq!(server.invoke_count(), 1);
    assert!(!server.is_zombie(Duration::from_millis(120)));

    // After >120ms with no progress while saturated -> zombie!
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(server.is_zombie(Duration::from_millis(100)));

    // Once RPC finishes -> no longer zombie
    let _ = client_proto.wait_for_count(1, Duration::from_secs(2)).await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!server.is_zombie(Duration::from_millis(100)));

    client.close();
    server.shutdown().await;
    let _ = srv_handle.await;
}

// ============================================================================
// 7. Encrypted PEM TLS + End-to-End TLS Server/Client
// ============================================================================

const TEST_CA_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIBbzCCARSgAwIBAgIUVkNaxUlR+DEnKD4oJWXdb+f7xFswCgYIKoZIzj0EAwIw\n\
FTETMBEGA1UEAwwKVGFyc1Rlc3RDQTAeFw0yNjEyMDgxMTIwMjJaFw0zNjEyMDUx\n\
MTIwMjJaMBUxEzARBgNVBAMMClRhcnNUZXN0Q0EwWTATBgcqhkjOPQIBBggqhkjO\n\
PQMBBwNCAAReLW0tmICsYggucrE1KGCp5VMdbFg3ziB0M+nQreyrforYnA+LhYU/\n\
wssPiflQESPw22IPlVYoPp6qI2huy9ego0IwQDAdBgNVHQ4EFgQU+b3THAzgT4Af\n\
/SV0585lBVTzZWIwDwYDVR0TAQH/BAUwAwEB/zAOBgNVHQ8BAf8EBAMCAQYwCgYI\n\
KoZIzj0EAwIDSQAwRgIhAKCG2/K2dNqGsDTq2pj5NaCg6SWJChpselSc3m2sKMz1\n\
AiEArq+xpArbPqbU3qPdO+FDX6uJpCUAdGRGrUGtkN1tZiI=\n\
-----END CERTIFICATE-----\n";

const TEST_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----\n\
MIIBhjCCASygAwIBAgIUIJAgYmWPJA5D914vC3PlTEQWwNgwCgYIKoZIzj0EAwIw\n\
FTETMBEGA1UEAwwKVGFyc1Rlc3RDQTAeFw0yNjEyMDgxMTIwMjJaFw0zNjEyMDUx\n\
MTIwMjJaMBQxEjAQBgNVBAMMCWxvY2FsaG9zdDBZMBMGByqGSM49AgEGCCqGSM49\n\
AwEHA0IABN6h6ezKGPzRPDD82+1BeI5Bgy64h2GyB79by5L88Xlcy1dM7SX76928\n\
eMFux9jGWcXOJngRS/Gl+YhpvpVP9iWjWzBZMAwGA1UdEwEB/wQCMAAwDgYDVR0P\n\
AQH/BAQDAgeAMB0GA1UdJQQWMBQGCCsGAQUFBwMBBggrBgEFBQcDAjAaBgNVHREE\n\
EzARgglsb2NhbGhvc3SHBH8AAAEwCgYIKoZIzj0EAwIDSAAwRQIgRjb/J91NueKG\n\
eOeNKF2OVVw9IDXfLreP0rSh0W8Ml70CIQC2T2TC7jnlfp1dZsH9RsY/t5LbLn5O\n\
6T90yWcnccUO3w==\n\
-----END CERTIFICATE-----\n";

const TEST_KEY_PLAIN_PEM: &str = "\
-----BEGIN PRIVATE KEY-----\n\
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgBLvLE1TtfsO7dRXs\n\
bGNcYj9IDxm/T8m6ut0skAswOiGhRANCAATeoensyhj80Tww/NvtQXiOQYMuuIdh\n\
sge/W8uS/PF5XMtXTO0l++vdvHjBbsfYxlnFziZ4EUvxpfmIab6VT/Yl\n\
-----END PRIVATE KEY-----\n";

const TEST_KEY_AES256_PEM: &str = "\
-----BEGIN EC PRIVATE KEY-----\n\
Proc-Type: 4,ENCRYPTED\n\
DEK-Info: AES-256-CBC,B398F2DCB5FAB921A9D1BEE5E899EACF\n\
\n\
mDTqPwPfTHzh81HXFTDWte0iOrPFhl5ecFtySp2R67GOuxnwfkdSJom8rCqqJiK+\n\
H9kZbwK2zRmILwNh1V1/PqcQyqwm2dnptXY+pK88Fv/1ILSLiKQvt20JhfdHpmnt\n\
bngXM7719PaFkbft824X2Hj2JujZDkvHnAVH8BPwSYY=\n\
-----END EC PRIVATE KEY-----\n";

const TEST_KEY_DES3_PEM: &str = "\
-----BEGIN EC PRIVATE KEY-----\n\
Proc-Type: 4,ENCRYPTED\n\
DEK-Info: DES-EDE3-CBC,D080A58768937876\n\
\n\
/Swg14q4jyFYXefHKCIyJ00kLfiSKqFa4IgQk7oM9TJHTc/BVA86+XFprREzFmCT\n\
VjtuxJeHSvjvFXouknybuN2u48UfxRRiFjz8OIKPXrEbVk6VjcOquGwVDt0iQ48a\n\
vi5b38a5AwqyRkaTCQz7h+pYfr89MbUBE0FXRL95hLY=\n\
-----END EC PRIVATE KEY-----\n";

const TEST_KEY_PKCS8_PEM: &str = "\
-----BEGIN ENCRYPTED PRIVATE KEY-----\n\
MIH0MF8GCSqGSIb3DQEFDTBSMDEGCSqGSIb3DQEFDDAkBBAyabixGRs0ZpWLL5yW\n\
JOcaAgIIADAMBggqhkiG9w0CCQUAMB0GCWCGSAFlAwQBKgQQ0zD4ZFMcm3m6mj20\n\
/k6TUwSBkJ9QGfMGV3t30ds2fL2ZrdvQqdAjFzQWBBKjRiHOUvzJ/PJav5Bdv1W5\n\
OltLf2VyeOQe1n9fdA8icS167IpVIn8Y5JUX597bG3V0qvI1Bf1jb+ajwdN0qPUV\n\
lZ+V54DPlu8s2OCbu1LTa3AnxYJ2nen0pF64kU3XKl4aALmD7a0Fc8Ad4ypQCxHD\n\
E+Y1hvo15A==\n\
-----END ENCRYPTED PRIVATE KEY-----\n";

const TEST_PASS: &str = "tars-secret-123";

#[test]
fn test_encrypted_pem_decryption_formats() {
    // 1. Legacy OpenSSL AES-256-CBC
    assert!(load_private_key_from_pem(TEST_KEY_AES256_PEM.as_bytes(), TEST_PASS).is_ok());
    // 2. Legacy OpenSSL DES-EDE3-CBC
    assert!(load_private_key_from_pem(TEST_KEY_DES3_PEM.as_bytes(), TEST_PASS).is_ok());
    // 3. Modern PKCS#8 PBES2 (PBKDF2-HMAC-SHA256 + AES-256-CBC)
    assert!(load_private_key_from_pem(TEST_KEY_PKCS8_PEM.as_bytes(), TEST_PASS).is_ok());
    // 4. Unencrypted PEM with non-empty password still succeeds
    assert!(load_private_key_from_pem(TEST_KEY_PLAIN_PEM.as_bytes(), TEST_PASS).is_ok());
    // 5. Wrong password or missing password fails cleanly
    assert!(decrypt_pem_data(TEST_KEY_AES256_PEM.as_bytes(), b"wrong-pass").is_err());
    assert!(decrypt_pem_data(TEST_KEY_AES256_PEM.as_bytes(), b"").is_err());
    assert!(decrypt_pem_data(TEST_KEY_PKCS8_PEM.as_bytes(), b"wrong-pass").is_err());
}

#[tokio::test]
async fn test_tls_end_to_end_with_encrypted_key_and_tarsgo_configs() {
    let dir = std::env::temp_dir().join(format!(
        "tars_transport_tls_test_{}",
        std::process::id()
    ));
    let _ = std::fs::create_dir_all(&dir);
    let ca_path = dir.join("ca.crt");
    let cert_path = dir.join("server.crt");
    let key_path = dir.join("server_aes256.key");
    let key_pkcs8_path = dir.join("server_pkcs8.key");
    std::fs::write(&ca_path, TEST_CA_CERT_PEM).unwrap();
    std::fs::write(&cert_path, TEST_CERT_PEM).unwrap();
    std::fs::write(&key_path, TEST_KEY_AES256_PEM).unwrap();
    std::fs::write(&key_pkcs8_path, TEST_KEY_PKCS8_PEM).unwrap();

    // Server uses TarsGo-compatible `create_server_tls_config` with encrypted PEM key + mTLS,
    // AND attaches `tls_config` to a `tcp` server config to verify `is_ssl() || tls_config.is_some()`!
    let server_tls = create_server_tls_config(
        ca_path.to_str().unwrap(),
        cert_path.to_str().unwrap(),
        key_path.to_str().unwrap(),
        true,
        TEST_PASS,
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_cfg = TarsServerConfig::tcp(&addr.to_string()).with_tls_config(Arc::new(server_tls));
    let server = TarsServer::new(Arc::new(EchoServerHandler::new(Duration::ZERO)), server_cfg);
    let srv_run = Arc::clone(&server);
    let srv_handle = tokio::spawn(async move {
        let _ = srv_run.serve_listener(listener).await;
    });

    // Client 1: mTLS verified against CA cert, using PKCS#8 encrypted client key
    let client_tls_verified = create_client_tls_config(
        ca_path.to_str().unwrap(),
        cert_path.to_str().unwrap(),
        key_pkcs8_path.to_str().unwrap(),
        TEST_PASS,
    )
    .unwrap();
    let proto1 = CollectingClientProtocol::new();
    let client1 = TarsClient::new(
        &addr.to_string(),
        proto1.clone(),
        TarsClientConfig::ssl(Arc::new(client_tls_verified)),
    );
    client1
        .send(make_request_bytes(1, b"tls-mtls-verified", false))
        .await
        .unwrap();
    let r1 = proto1.wait_for_count(1, Duration::from_secs(3)).await;
    assert_eq!(r1.len(), 1);
    assert_eq!(&r1[0].s_buffer[..], b"tls-mtls-verified");

    // Client 2: empty CA -> skips server cert verification (matching TarsGo NewClientTlsConfig("", ...)),
    // still presents client cert/key for mTLS
    let client_tls_skip = create_client_tls_config(
        "",
        cert_path.to_str().unwrap(),
        key_path.to_str().unwrap(),
        TEST_PASS,
    )
    .unwrap();
    let proto2 = CollectingClientProtocol::new();
    let client2 = TarsClient::new(
        &addr.to_string(),
        proto2.clone(),
        TarsClientConfig::ssl(Arc::new(client_tls_skip)),
    );
    client2
        .send(make_request_bytes(2, b"tls-skip-ca", false))
        .await
        .unwrap();
    let r2 = proto2.wait_for_count(1, Duration::from_secs(3)).await;
    assert_eq!(r2.len(), 1);
    assert_eq!(&r2[0].s_buffer[..], b"tls-skip-ca");

    client1.close();
    client2.close();
    server.shutdown().await;
    let _ = srv_handle.await;

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_tarsgo_aligned_config_defaults() {
    let client_cfg = TarsClientConfig::default();
    assert_eq!(client_cfg.read_timeout, Duration::from_millis(100));
    assert_eq!(client_cfg.write_timeout, Duration::from_secs(3));
    assert_eq!(client_cfg.dial_timeout, Duration::from_secs(3));
    assert_eq!(client_cfg.idle_timeout, Duration::from_secs(600));
    assert_eq!(client_cfg.queue_len, 10_000);

    let server_cfg = TarsServerConfig::default();
    assert_eq!(server_cfg.max_invoke, 0);
    assert_eq!(server_cfg.accept_timeout, Duration::from_millis(500));
    assert_eq!(server_cfg.read_timeout, Duration::ZERO);
    assert_eq!(server_cfg.write_timeout, Duration::ZERO);
    assert_eq!(server_cfg.handle_timeout, Duration::ZERO);
    assert_eq!(server_cfg.idle_timeout, Duration::from_secs(600));
    assert_eq!(server_cfg.gracedown_timeout, Duration::from_secs(60));
    assert_eq!(server_cfg.queue_cap, 10_000_000);
    assert_eq!(server_cfg.tcp_read_buffer, 128 * 1024 * 1024);
    assert_eq!(server_cfg.tcp_write_buffer, 128 * 1024 * 1024);
}

#[tokio::test]
async fn test_client_send_fail_queue_retries_on_reconnect() {
    use tokio::io::AsyncReadExt;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    // Server accepts conn 1, drops it immediately without reading (causing write/read failure),
    // then accepts conn 2 and echoes the retried packet.
    let srv = tokio::spawn(async move {
        // Conn 1: accept and drop immediately with SO_LINGER/reset-like abrupt drop
        let (s1, _) = listener.accept().await.unwrap();
        drop(s1);

        // Conn 2: accept and echo
        let (mut s2, _) = listener.accept().await.unwrap();
        let mut hdr = [0u8; 4];
        s2.read_exact(&mut hdr).await.unwrap();
        let len = u32::from_be_bytes(hdr) as usize;
        let mut body = vec![0u8; len - 4];
        s2.read_exact(&mut body).await.unwrap();
        let mut full = Vec::with_capacity(len);
        full.extend_from_slice(&hdr);
        full.extend_from_slice(&body);
        let req = RequestPacket::decode(&full).unwrap();
        let rsp = ResponsePacket::success(req.i_request_id, req.s_buffer)
            .encode()
            .unwrap();
        s2.write_all(&rsp).await.unwrap();
        // Keep socket alive briefly so client reads response cleanly
        tokio::time::sleep(Duration::from_millis(150)).await;
    });

    let proto = CollectingClientProtocol::new();
    let client = TarsClient::new(&addr.to_string(), proto.clone(), TarsClientConfig::tcp());

    // Wait briefly for initial connect/drop or send immediately; either way client recovers and delivers
    tokio::time::sleep(Duration::from_millis(20)).await;
    client
        .send(make_request_bytes(77, b"retry-me", false))
        .await
        .unwrap();

    let resps = proto.wait_for_count(1, Duration::from_secs(3)).await;
    assert_eq!(resps.len(), 1);
    assert_eq!(resps[0].i_request_id, 77);
    assert_eq!(&resps[0].s_buffer[..], b"retry-me");
    assert_eq!(client.invoke_count(), 0);

    client.close();
    let _ = srv.await;
}

// ============================================================================
// 11. Optimistic inline poll promotes Poll::Pending slow requests concurrently
// ============================================================================

#[tokio::test]
async fn test_server_inline_poll_promotes_slow_requests_concurrently() {
    struct MixedSpeedHandler;

    #[async_trait::async_trait]
    impl ServerProtocolHandler for MixedSpeedHandler {
        fn parse_package(&self, buff: &[u8]) -> (usize, PackageStatus) {
            tars_core::codec::parse_package(buff)
        }

        async fn invoke(&self, _ctx: &mut Context, pkg: &[u8]) -> Vec<u8> {
            let req = RequestPacket::decode(pkg).unwrap();
            if req.s_buffer.as_ref() == b"slow" {
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            ResponsePacket::success(req.i_request_id, req.s_buffer)
                .encode()
                .unwrap()
        }

        fn invoke_timeout(&self, pkg: &[u8]) -> Vec<u8> {
            let id = RequestPacket::decode(pkg)
                .map(|r| r.i_request_id)
                .unwrap_or(0);
            ResponsePacket::timeout(id).encode().unwrap()
        }

        fn get_close_msg(&self) -> Vec<u8> {
            vec![]
        }

        fn do_close(&self, _ctx: &Context) {}
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = TarsServer::new(Arc::new(MixedSpeedHandler), TarsServerConfig::tcp(&addr.to_string()));
    let srv_handle = tokio::spawn({
        let s = server.clone();
        async move {
            let _ = s.serve_listener(listener).await;
        }
    });

    let proto = CollectingClientProtocol::new();
    let client = TarsClient::new(&addr.to_string(), proto.clone(), TarsClientConfig::tcp());
    client.reconnect().await.unwrap();

    let start = Instant::now();
    // Fire 5 slow (150ms) requests + 1 fast request pipelined on the SAME single TCP connection
    for id in 1..=5 {
        client
            .send(make_request_bytes(id, b"slow", false))
            .await
            .unwrap();
    }
    client
        .send(make_request_bytes(6, b"fast", false))
        .await
        .unwrap();

    // The fast request must overtake the 5 slow requests and arrive well before 150ms
    let first_batch = proto.wait_for_count(1, Duration::from_secs(2)).await;
    assert_eq!(first_batch[0].i_request_id, 6);
    assert_eq!(&first_batch[0].s_buffer[..], b"fast");
    assert!(
        start.elapsed() < Duration::from_millis(120),
        "fast request was head-of-line blocked by slow requests: {:?}",
        start.elapsed()
    );

    // All 6 responses (including 5 x 150ms slow requests) must complete concurrently in << 750ms
    let all = proto.wait_for_count(6, Duration::from_secs(2)).await;
    let total_elapsed = start.elapsed();
    assert_eq!(all.len(), 6);
    assert!(
        total_elapsed < Duration::from_millis(450),
        "5 concurrent 150ms requests serialized instead of running concurrently: {:?}",
        total_elapsed
    );

    client.close();
    server.shutdown_with_timeout(Duration::from_secs(1)).await;
    let _ = srv_handle.await;
}

// ============================================================================
// 12. P1 #3: Server clears `fresh_recv_ts` when time elapses in a burst
// ============================================================================

#[tokio::test]
async fn test_server_batch_timestamp_not_reused_as_fresh_after_delay() {
    struct FreshCheckHandler;

    #[async_trait::async_trait]
    impl ServerProtocolHandler for FreshCheckHandler {
        fn parse_package(&self, buff: &[u8]) -> (usize, PackageStatus) {
            tars_core::codec::parse_package(buff)
        }

        async fn invoke(&self, ctx: &mut Context, pkg: &[u8]) -> Vec<u8> {
            let req = RequestPacket::decode(pkg).unwrap();
            if req.i_request_id == 1 {
                // Synchronous inline delay (blocks the inline poll for 25ms)
                std::thread::sleep(Duration::from_millis(25));
            }
            let flag = if ctx.has_fresh_recv_ts() { b"fresh" } else { b"stale" };
            ResponsePacket::success(req.i_request_id, flag.to_vec())
                .encode()
                .unwrap()
        }

        fn invoke_timeout(&self, pkg: &[u8]) -> Vec<u8> {
            let id = RequestPacket::decode(pkg).map(|r| r.i_request_id).unwrap_or(0);
            ResponsePacket::timeout(id).encode().unwrap()
        }

        fn get_close_msg(&self) -> Vec<u8> {
            vec![]
        }

        fn do_close(&self, _ctx: &Context) {}
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = TarsServer::new(Arc::new(FreshCheckHandler), TarsServerConfig::tcp(&addr.to_string()));
    let srv_handle = tokio::spawn({
        let s = server.clone();
        async move {
            let _ = s.serve_listener(listener).await;
        }
    });

    // Send 2 frames coalesced in a SINGLE TCP write so both arrive in the same `read_buf`
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut coalesced = make_request_bytes(1, b"first", false);
    coalesced.extend_from_slice(&make_request_bytes(2, b"second", false));
    stream.write_all(&coalesced).await.unwrap();

    let mut buf = bytes::BytesMut::with_capacity(4096);
    let mut resps = Vec::new();
    while resps.len() < 2 {
        let n = tokio::time::timeout(Duration::from_secs(2), tokio::io::AsyncReadExt::read_buf(&mut stream, &mut buf))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        loop {
            let (len, status) = tars_core::codec::parse_package(&buf);
            if status == PackageStatus::Full {
                let frame = buf.split_to(len);
                resps.push(ResponsePacket::decode_framed(&frame).unwrap());
            } else {
                break;
            }
        }
    }

    assert_eq!(resps[0].i_request_id, 1);
    assert_eq!(&resps[0].s_buffer[..], b"fresh");
    assert_eq!(resps[1].i_request_id, 2);
    assert_eq!(
        &resps[1].s_buffer[..],
        b"stale",
        "2nd frame after 25ms delay must NOT reuse fresh_recv_ts=true"
    );

    drop(stream);
    server.shutdown_with_timeout(Duration::from_secs(1)).await;
    let _ = srv_handle.await;
}

// ============================================================================
// 13. P1 #4: Blocked large write does not HOL-block reading subsequent requests
// ============================================================================

#[tokio::test]
async fn test_server_large_write_does_not_hol_block_subsequent_requests() {
    use std::sync::atomic::AtomicBool;

    let second_seen = Arc::new(tokio::sync::Notify::new());
    let second_seen_flag = Arc::new(AtomicBool::new(false));

    struct BigThenSmallHandler {
        seen: Arc<tokio::sync::Notify>,
        flag: Arc<AtomicBool>,
    }

    #[async_trait::async_trait]
    impl ServerProtocolHandler for BigThenSmallHandler {
        fn parse_package(&self, buff: &[u8]) -> (usize, PackageStatus) {
            tars_core::codec::parse_package(buff)
        }

        async fn invoke(&self, _ctx: &mut Context, pkg: &[u8]) -> Vec<u8> {
            let req = RequestPacket::decode(pkg).unwrap();
            if req.i_request_id <= 16 {
                // Return 128 KiB per response (16 * 128 KiB = 2 MiB -> fills kernel TCP sendbuf)
                ResponsePacket::success(req.i_request_id, vec![0xABu8; 128 * 1024])
                    .encode()
                    .unwrap()
            } else {
                self.flag.store(true, Ordering::Release);
                self.seen.notify_one();
                ResponsePacket::success(req.i_request_id, b"ok".to_vec())
                    .encode()
                    .unwrap()
            }
        }

        fn invoke_timeout(&self, pkg: &[u8]) -> Vec<u8> {
            let id = RequestPacket::decode(pkg).map(|r| r.i_request_id).unwrap_or(0);
            ResponsePacket::timeout(id).encode().unwrap()
        }

        fn get_close_msg(&self) -> Vec<u8> {
            vec![]
        }

        fn do_close(&self, _ctx: &Context) {}
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = TarsServer::new(
        Arc::new(BigThenSmallHandler {
            seen: Arc::clone(&second_seen),
            flag: Arc::clone(&second_seen_flag),
        }),
        TarsServerConfig::tcp(&addr.to_string()),
    );
    let srv_handle = tokio::spawn({
        let s = server.clone();
        async move {
            let _ = s.serve_listener(listener).await;
        }
    });

    // Connect a raw TCP client that intentionally DOES NOT READ yet so the server's
    // socket send buffer fills up during the 16 x 128 KiB (2 MiB) responses (< 4 MiB watermark).
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    for id in 1..=16 {
        stream.write_all(&make_request_bytes(id, b"big", false)).await.unwrap();
    }
    tokio::time::sleep(Duration::from_millis(30)).await;
    // Now send request #17 while the client STILL hasn't read a single byte!
    stream.write_all(&make_request_bytes(17, b"small", false)).await.unwrap();

    // Without non-blocking write queue, the server task would be stuck in `write_all().await`
    // and request #17 would NEVER reach the handler. With non-blocking queue, it runs immediately!
    let wait_res = tokio::time::timeout(Duration::from_secs(2), async {
        if !second_seen_flag.load(Ordering::Acquire) {
            second_seen.notified().await;
        }
    })
    .await;
    assert!(
        wait_res.is_ok(),
        "subsequent request #17 was head-of-line blocked by pending large writes!"
    );

    drop(stream);
    server.shutdown_with_timeout(Duration::from_secs(1)).await;
    let _ = srv_handle.await;
}

// ============================================================================
// 14. P1 #5: Per-connection async task concurrency is bounded by `queue_cap`
// ============================================================================

#[tokio::test]
async fn test_server_per_connection_async_concurrency_bounded_by_queue_cap() {
    use std::sync::atomic::AtomicUsize;

    let active = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));

    struct ConcurrencyTrackingHandler {
        active: Arc<AtomicUsize>,
        peak: Arc<AtomicUsize>,
    }

    #[async_trait::async_trait]
    impl ServerProtocolHandler for ConcurrencyTrackingHandler {
        fn parse_package(&self, buff: &[u8]) -> (usize, PackageStatus) {
            tars_core::codec::parse_package(buff)
        }

        async fn invoke(&self, _ctx: &mut Context, pkg: &[u8]) -> Vec<u8> {
            let cur = self.active.fetch_add(1, Ordering::AcqRel) + 1;
            self.peak.fetch_max(cur, Ordering::AcqRel);
            tokio::time::sleep(Duration::from_millis(30)).await;
            self.active.fetch_sub(1, Ordering::AcqRel);
            let req = RequestPacket::decode(pkg).unwrap();
            ResponsePacket::success(req.i_request_id, b"ok".to_vec())
                .encode()
                .unwrap()
        }

        fn invoke_timeout(&self, pkg: &[u8]) -> Vec<u8> {
            let id = RequestPacket::decode(pkg).map(|r| r.i_request_id).unwrap_or(0);
            ResponsePacket::timeout(id).encode().unwrap()
        }

        fn get_close_msg(&self) -> Vec<u8> {
            vec![]
        }

        fn do_close(&self, _ctx: &Context) {}
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let mut cfg = TarsServerConfig::tcp(&addr.to_string());
    cfg.queue_cap = 64;
    let server = TarsServer::new(
        Arc::new(ConcurrencyTrackingHandler {
            active: Arc::clone(&active),
            peak: Arc::clone(&peak),
        }),
        cfg,
    );
    let srv_handle = tokio::spawn({
        let s = server.clone();
        async move {
            let _ = s.serve_listener(listener).await;
        }
    });

    let proto = CollectingClientProtocol::new();
    let client = TarsClient::new(&addr.to_string(), proto.clone(), TarsClientConfig::tcp());
    client.reconnect().await.unwrap();

    // Blast 200 slow async requests over a single TCP connection with queue_cap = 64
    for id in 1..=200 {
        client
            .send(make_request_bytes(id, b"slow", false))
            .await
            .unwrap();
    }

    let all = proto.wait_for_count(200, Duration::from_secs(5)).await;
    assert_eq!(all.len(), 200);
    let max_seen = peak.load(Ordering::Acquire);
    assert!(
        max_seen <= 64,
        "per-connection async concurrency exceeded queue_cap=64: peak={}",
        max_seen
    );
    assert!(
        max_seen >= 16,
        "expected concurrent async execution up to cap, got peak={}",
        max_seen
    );

    client.close();
    server.shutdown_with_timeout(Duration::from_secs(1)).await;
    let _ = srv_handle.await;
}
