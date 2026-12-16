//! Server-to-client Push protocol (`PushServer` & `PushClient`),
//! aligned with `TarsGo/tars/protocol/push/server.go` and `client.go`.
//!
//! Wire format:
//! - Client-to-server handshake / requests use standard framed [`RequestPacket`]
//!   (`s_func_name = "push"` for connect, `"tars_ping"` for keep-alive).
//! - Server replies to client requests with [`ResponsePacket`] matching `i_request_id`.
//! - Server-initiated push frames use [`ResponsePacket`] with `i_request_id = 0` and
//!   payload in `s_buffer` (matching `TarsGo/tars/protocol/push/server.go:35-38`).

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, Notify};
use tokio::task::JoinHandle;
use tracing::{debug, info, warn};

use tars_core::codec::{parse_package, PackageStatus};
use tars_core::{consts, Context, Result, TarsError};
use tars_protocol::{RequestPacket, ResponsePacket};
use tars_transport::transport::{
    create_server_tls_config, create_tcp_listener, create_tls_acceptor, unregister_listen_fd,
    ClientProtocol, TarsClient, TarsClientConfig,
};
use tars_util::TlsConfig;

/// Boxed future returned by [`PushServerHandler`] callbacks.
pub type PushFuture<'a> = Pin<Box<dyn Future<Output = Vec<u8>> + Send + 'a>>;

/// Callback invoked by [`PushClient`] whenever a server-pushed message arrives.
pub type PushCallback = Arc<dyn Fn(Vec<u8>) + Send + Sync>;

/// Server-side push lifecycle handler (aligned with `TarsGo/tars/protocol/push/server.go:19-22`).
pub trait PushServerHandler: Send + Sync {
    /// Called when a client sends its initial connect/subscribe payload (`s_func_name = "push"`).
    /// `ctx.raw_conn_id()` identifies this connection for subsequent [`PushServer::send`] calls.
    fn on_connect<'a>(&'a self, ctx: &'a Context, req: &'a [u8]) -> PushFuture<'a>;

    /// Called when a client disconnects.
    fn on_close(&self, ctx: &Context);

    /// Called for subsequent requests on an already-connected push stream.
    /// Defaults to delegating to [`on_connect`](Self::on_connect).
    fn on_request<'a>(&'a self, ctx: &'a Context, req: &'a [u8]) -> PushFuture<'a> {
        self.on_connect(ctx, req)
    }
}

/// Server-side push manager tracking connected clients by `raw_conn_id` and supporting
/// asynchronous server-to-client push via [`send`](Self::send) / [`broadcast`](Self::broadcast).
pub struct PushServer {
    address: String,
    handler: Arc<dyn PushServerHandler>,
    tls_config: Option<TlsConfig>,
    next_conn_id: AtomicU64,
    conns: RwLock<HashMap<u64, mpsc::Sender<Vec<u8>>>>,
    closed: AtomicBool,
    active_conns: AtomicI32,
    shutdown_notify: Notify,
    queue_cap: usize,
}

impl PushServer {
    /// Create a new TCP `PushServer` listening on `address`.
    pub fn new(address: impl Into<String>, handler: Arc<dyn PushServerHandler>) -> Arc<Self> {
        Arc::new(Self {
            address: address.into(),
            handler,
            tls_config: None,
            next_conn_id: AtomicU64::new(1),
            conns: RwLock::new(HashMap::new()),
            closed: AtomicBool::new(false),
            active_conns: AtomicI32::new(0),
            shutdown_notify: Notify::new(),
            queue_cap: 1024,
        })
    }

    /// Create a TLS-enabled `PushServer` listening on `address`.
    pub fn with_tls(
        address: impl Into<String>,
        handler: Arc<dyn PushServerHandler>,
        tls_config: TlsConfig,
    ) -> Arc<Self> {
        Arc::new(Self {
            address: address.into(),
            handler,
            tls_config: Some(tls_config),
            next_conn_id: AtomicU64::new(1),
            conns: RwLock::new(HashMap::new()),
            closed: AtomicBool::new(false),
            active_conns: AtomicI32::new(0),
            shutdown_notify: Notify::new(),
            queue_cap: 1024,
        })
    }

    /// Push on the TCP session of a regular generated RPC servant.
    pub fn send_current(ctx: &Context, data: &[u8]) -> Result<()> {
        ctx.send_push_frame(Self::encode_push_packet(data)?)
    }

    /// Encode a push message as a framed `ResponsePacket` with `i_request_id = 0`
    /// (matching `TarsGo/tars/protocol/push/server.go:35-38`).
    pub fn encode_push_packet(data: &[u8]) -> Result<Vec<u8>> {
        let rsp = ResponsePacket {
            i_version: consts::TARS_VERSION,
            c_packet_type: consts::TARS_NORMAL,
            i_request_id: 0,
            i_message_type: 0,
            i_ret: consts::TARS_SERVER_SUCCESS,
            s_buffer: bytes::Bytes::copy_from_slice(data),
            status: HashMap::new(),
            s_result_desc: String::new(),
            context: HashMap::new(),
        };
        rsp.encode()
    }

    /// Push `data` to a specific connected client identified by `conn_id` (`ctx.raw_conn_id()`).
    pub fn send(&self, conn_id: u64, data: &[u8]) -> Result<()> {
        let tx = self
            .conns
            .read()
            .get(&conn_id)
            .cloned()
            .ok_or(TarsError::ConnectionClosed)?;
        let framed = Self::encode_push_packet(data)?;
        tx.try_send(framed).map_err(|e| match e {
            mpsc::error::TrySendError::Full(_) => TarsError::QueueFull,
            mpsc::error::TrySendError::Closed(_) => TarsError::ConnectionClosed,
        })
    }

    /// Push `data` asynchronously to a specific connected client identified by `conn_id`.
    pub async fn send_async(&self, conn_id: u64, data: &[u8]) -> Result<()> {
        let tx = self
            .conns
            .read()
            .get(&conn_id)
            .cloned()
            .ok_or(TarsError::ConnectionClosed)?;
        let framed = Self::encode_push_packet(data)?;
        tx.send(framed)
            .await
            .map_err(|_| TarsError::ConnectionClosed)
    }

    /// Broadcast `data` to all currently connected clients. Returns number of clients queued.
    pub fn broadcast(&self, data: &[u8]) -> Result<usize> {
        let framed = Self::encode_push_packet(data)?;
        let senders: Vec<mpsc::Sender<Vec<u8>>> = self.conns.read().values().cloned().collect();
        let mut count = 0;
        for tx in senders {
            if tx.try_send(framed.clone()).is_ok() {
                count += 1;
            }
        }
        Ok(count)
    }

    /// List all currently connected `raw_conn_id` values.
    pub fn connected_ids(&self) -> Vec<u64> {
        self.conns.read().keys().copied().collect()
    }

    /// Number of currently tracked push connections.
    pub fn connection_count(&self) -> usize {
        self.conns.read().len()
    }

    /// Whether server shutdown has been initiated.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Bind and start serving push connections (integrating with `grace::create_tcp_listener`).
    pub async fn serve(self: Arc<Self>) -> Result<()> {
        let listener = create_tcp_listener(&self.address).await?;
        let res = Arc::clone(&self).serve_listener(listener).await;
        unregister_listen_fd("tcp", &self.address);
        res
    }

    /// Serve push connections on an already-bound [`TcpListener`].
    pub async fn serve_listener(self: Arc<Self>, listener: TcpListener) -> Result<()> {
        let local_addr = listener.local_addr()?;
        let tls_acceptor = match &self.tls_config {
            Some(tls) if tls.is_server_enabled() => {
                let server_cfg = create_server_tls_config(
                    &tls.ca,
                    &tls.cert,
                    &tls.key,
                    tls.verify_client,
                    &tls.ciphers,
                )?;
                info!("Push TLS server listening on {}", local_addr);
                Some(create_tls_acceptor(Arc::new(server_cfg)))
            }
            _ => {
                info!("Push server listening on {}", local_addr);
                None
            }
        };

        loop {
            if self.closed.load(Ordering::Acquire) {
                break;
            }

            let accept_res = tokio::select! {
                _ = self.shutdown_notify.notified() => break,
                res = listener.accept() => res,
            };

            match accept_res {
                Ok((stream, peer_addr)) => {
                    let _ = stream.set_nodelay(true);
                    let server = Arc::clone(&self);
                    let acceptor = tls_acceptor.clone();
                    server.active_conns.fetch_add(1, Ordering::AcqRel);

                    tokio::spawn(async move {
                        struct ConnGuard(Arc<PushServer>);
                        impl Drop for ConnGuard {
                            fn drop(&mut self) {
                                self.0.active_conns.fetch_sub(1, Ordering::AcqRel);
                            }
                        }
                        let _guard = ConnGuard(Arc::clone(&server));

                        if let Some(acc) = acceptor {
                            match tokio::time::timeout(Duration::from_secs(10), acc.accept(stream))
                                .await
                            {
                                Ok(Ok(tls_stream)) => {
                                    server.handle_stream(tls_stream, peer_addr).await;
                                }
                                Ok(Err(e)) => {
                                    warn!(peer = %peer_addr, err = %e, "Push TLS handshake failed");
                                }
                                Err(_) => {
                                    warn!(peer = %peer_addr, "Push TLS handshake timed out");
                                }
                            }
                        } else {
                            server.handle_stream(stream, peer_addr).await;
                        }
                    });
                }
                Err(e) => {
                    if self.closed.load(Ordering::Acquire) {
                        break;
                    }
                    warn!(err = %e, "Push server accept error");
                }
            }
        }

        Ok(())
    }

    /// Gracefully shutdown the push server, broadcasting `_reconnect_` to connected clients.
    pub async fn shutdown(&self) {
        self.closed.store(true, Ordering::Release);
        if let Ok(close_msg) = ResponsePacket::close_msg().encode() {
            let senders: Vec<mpsc::Sender<Vec<u8>>> = self.conns.read().values().cloned().collect();
            for tx in senders {
                let _ = tx.try_send(close_msg.clone());
            }
        }
        self.shutdown_notify.notify_waiters();

        let start = Instant::now();
        while self.active_conns.load(Ordering::Acquire) > 0
            && start.elapsed() < Duration::from_secs(5)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn handle_stream<S>(self: &Arc<Self>, stream: S, peer_addr: SocketAddr)
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let (tx, mut rx) = mpsc::channel::<Vec<u8>>(self.queue_cap);
        self.conns.write().insert(conn_id, tx.clone());

        let (mut read_half, mut write_half) = tokio::io::split(stream);
        let writer_handle = tokio::spawn(async move {
            while let Some(frame) = rx.recv().await {
                if write_half.write_all(&frame).await.is_err() {
                    break;
                }
            }
            let _ = write_half.shutdown().await;
        });

        let conn_ctx = Context::new();
        conn_ctx.set_peer_addr(peer_addr);
        conn_ctx.set_raw_conn_id(conn_id);

        let mut buf: Vec<u8> = Vec::with_capacity(4096);
        let mut tmp = [0u8; 4096];
        let mut connected_seen = false;

        'read_loop: loop {
            if self.closed.load(Ordering::Acquire) || tx.is_closed() {
                break;
            }

            let read_res = tokio::select! {
                _ = self.shutdown_notify.notified() => break 'read_loop,
                res = read_half.read(&mut tmp) => res,
            };

            match read_res {
                Ok(0) => break 'read_loop,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    loop {
                        let (pkg_len, status) = parse_package(&buf);
                        match status {
                            PackageStatus::Full => {
                                let pkg: Vec<u8> = buf.drain(..pkg_len).collect();
                                let rsp_bytes = self
                                    .process_request(&conn_ctx, &pkg, &mut connected_seen)
                                    .await;
                                if !rsp_bytes.is_empty() && tx.send(rsp_bytes).await.is_err() {
                                    break 'read_loop;
                                }
                            }
                            PackageStatus::Less => break,
                            PackageStatus::Error => {
                                debug!(peer = %peer_addr, conn_id, "Push package parse error");
                                break 'read_loop;
                            }
                        }
                    }
                }
                Err(e) => {
                    debug!(peer = %peer_addr, conn_id, err = %e, "Push read error");
                    break 'read_loop;
                }
            }
        }

        self.conns.write().remove(&conn_id);
        drop(tx);
        let _ = tokio::time::timeout(Duration::from_secs(2), writer_handle).await;
        self.handler.on_close(&conn_ctx);
    }

    async fn process_request(
        &self,
        ctx: &Context,
        pkg: &[u8],
        connected_seen: &mut bool,
    ) -> Vec<u8> {
        let req = match RequestPacket::decode_framed(pkg) {
            Ok(req) => req,
            Err(_) => {
                return ResponsePacket::error(0, 1, "decode request package error")
                    .encode()
                    .unwrap_or_default();
            }
        };

        let mut rsp = ResponsePacket::success(req.i_request_id, Vec::new());
        rsp.i_version = req.i_version;
        rsp.c_packet_type = req.c_packet_type;

        if req.s_func_name != "tars_ping" {
            let payload = if !*connected_seen || req.s_func_name == "push" {
                *connected_seen = true;
                self.handler.on_connect(ctx, &req.s_buffer).await
            } else {
                self.handler.on_request(ctx, &req.s_buffer).await
            };
            rsp.s_buffer = payload.into();
        }

        if req.c_packet_type == consts::TARS_ONEWAY {
            return Vec::new();
        }

        rsp.encode().unwrap_or_default()
    }
}

/// Internal [`ClientProtocol`] adapter routing request-id responses to pending callers and
/// `i_request_id == 0` push frames to the user's [`PushCallback`].
struct PushClientProtocol {
    callback: PushCallback,
    pending: Mutex<HashMap<i32, oneshot::Sender<Result<ResponsePacket>>>>,
}

impl PushClientProtocol {
    fn new(callback: PushCallback) -> Self {
        Self {
            callback,
            pending: Mutex::new(HashMap::new()),
        }
    }

    fn register(&self, request_id: i32) -> oneshot::Receiver<Result<ResponsePacket>> {
        let (tx, rx) = oneshot::channel();
        self.pending.lock().insert(request_id, tx);
        rx
    }

    fn unregister(&self, request_id: i32) {
        self.pending.lock().remove(&request_id);
    }
}

impl ClientProtocol for PushClientProtocol {
    fn parse_package(&self, buff: &[u8]) -> (usize, PackageStatus) {
        parse_package(buff)
    }

    fn recv(&self, pkg: Vec<u8>) {
        let rsp = match ResponsePacket::decode_framed(&pkg) {
            Ok(r) => r,
            Err(e) => {
                warn!(err = %e, "PushClient failed to decode ResponsePacket");
                return;
            }
        };

        if rsp.i_request_id == 0 {
            if rsp.s_result_desc == consts::RECONNECT_MSG {
                debug!("PushClient received _reconnect_ notice from server");
                return;
            }
            let cb = Arc::clone(&self.callback);
            let data = rsp.s_buffer.to_vec();
            // Dispatch asynchronously so a slow user callback never stalls the read loop.
            tokio::spawn(async move {
                cb(data);
            });
            return;
        }

        if let Some(tx) = self.pending.lock().remove(&rsp.i_request_id) {
            let _ = tx.send(Ok(rsp));
        }
    }

    fn on_disconnect(&self) {
        let waiters: Vec<_> = self.pending.lock().drain().collect();
        for (_, tx) in waiters {
            let _ = tx.send(Err(TarsError::ConnectionClosed));
        }
    }
}

/// Client-side push wrapper around [`TarsClient`] with push callback and optional auto-keepalive
/// (aligned with `TarsGo/tars/protocol/push/client.go`).
pub struct PushClient {
    client: Arc<TarsClient>,
    protocol: Arc<PushClientProtocol>,
    next_req_id: AtomicI32,
    timeout: Mutex<Duration>,
    closed: AtomicBool,
    close_notify: Arc<Notify>,
}

impl PushClient {
    /// Create a new `PushClient` connecting to `address` with `callback` for server-pushed payloads.
    pub fn new(address: &str, config: TarsClientConfig, callback: PushCallback) -> Arc<Self> {
        let protocol = Arc::new(PushClientProtocol::new(callback));
        let client = TarsClient::new(address, protocol.clone(), config);
        Arc::new(Self {
            client,
            protocol,
            next_req_id: AtomicI32::new(1),
            timeout: Mutex::new(Duration::from_secs(3)),
            closed: AtomicBool::new(false),
            close_notify: Arc::new(Notify::new()),
        })
    }

    /// Set request/connect timeout.
    pub fn set_timeout(&self, timeout: Duration) {
        *self.timeout.lock() = timeout;
    }

    /// Current request timeout.
    pub fn timeout(&self) -> Duration {
        *self.timeout.lock()
    }

    fn gen_req_id(&self) -> i32 {
        loop {
            let cur = self.next_req_id.load(Ordering::Relaxed);
            let next = if cur >= i32::MAX - 1 { 1 } else { cur + 1 };
            if self
                .next_req_id
                .compare_exchange(cur, next, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
                && next != 0
            {
                return next;
            }
        }
    }

    /// Connect to the push server with an initial handshake payload (`s_func_name = "push"`).
    pub async fn connect(&self, req: Vec<u8>) -> Result<Vec<u8>> {
        self.request("push", req).await
    }

    /// Send a named request over the push connection and await its reply.
    pub async fn request(&self, func_name: &str, payload: Vec<u8>) -> Result<Vec<u8>> {
        if self.closed.load(Ordering::Acquire) {
            return Err(TarsError::ConnectionClosed);
        }

        let timeout = self.timeout();
        let req_id = self.gen_req_id();
        let mut pkt = RequestPacket::new();
        pkt.i_version = consts::TARS_VERSION;
        pkt.c_packet_type = consts::TARS_NORMAL;
        pkt.i_request_id = req_id;
        pkt.s_func_name = func_name.to_string();
        pkt.s_buffer = payload.into();
        pkt.i_timeout = timeout.as_millis().min(i32::MAX as u128) as i32;

        let encoded = pkt.encode()?;
        let rx = self.protocol.register(req_id);

        if let Err(e) = self.client.send(encoded).await {
            self.protocol.unregister(req_id);
            return Err(e);
        }

        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(Ok(rsp))) => {
                if rsp.is_success() {
                    Ok(rsp.s_buffer.to_vec())
                } else {
                    Err(TarsError::server(rsp.i_ret, rsp.s_result_desc))
                }
            }
            Ok(Ok(Err(e))) => Err(e),
            Ok(Err(_)) => Err(TarsError::ConnectionClosed),
            Err(_) => {
                self.protocol.unregister(req_id);
                self.client.dec_invoke_num();
                Err(TarsError::Timeout(timeout.as_millis() as u64))
            }
        }
    }

    /// Send a single `tars_ping` keep-alive probe over the push connection.
    pub async fn ping(&self) -> Result<()> {
        let _ = self.request("tars_ping", Vec::new()).await?;
        Ok(())
    }

    /// Spawn a background task periodically sending `tars_ping` every `interval` until [`close`](Self::close).
    pub fn start_auto_keepalive(self: &Arc<Self>, interval: Duration) -> JoinHandle<()> {
        let weak = Arc::downgrade(self);
        let notify = Arc::clone(&self.close_notify);
        let interval = interval.max(Duration::from_millis(20));

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = notify.notified() => break,
                    _ = ticker.tick() => {
                        let Some(client) = weak.upgrade() else {
                            break;
                        };
                        if client.is_closed() {
                            break;
                        }
                        if let Err(e) = client.ping().await {
                            debug!(err = %e, "PushClient keepalive ping failed");
                        }
                    }
                }
            }
        })
    }

    /// Whether the underlying transport is currently connected.
    pub fn is_connected(&self) -> bool {
        self.client.is_connected()
    }

    /// Whether this client has been closed.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire) || self.client.is_closed()
    }

    /// Close the push client and stop any running auto-keepalive task.
    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.close_notify.notify_waiters();
            self.client.close();
        }
    }
}

impl Drop for PushClient {
    fn drop(&mut self) {
        self.close();
    }
}
