//! Tars client transport implementation (TCP, TLS, and UDP)
//!
//! Aligns with `TarsGo/tars/transport/tarsclient.go`.

use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::net::{TcpSocket, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Notify};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tracing::{debug, error, info, warn};

use tars_core::codec::{PackageStatus, PacketBuf};
use tars_core::{Result, TarsError};

use super::grace::apply_tcp_socket_options;
use super::tls::parse_server_name;
use super::{write_packet_batch, ClientProtocol, TarsClientConfig, MAX_PACKET_BATCH};

/// Initial and maximum reconnect backoff durations
const INITIAL_RECONNECT_BACKOFF_MS: u64 = 50;
const MAX_RECONNECT_BACKOFF_MS: u64 = 2000;
/// Maximum UDP datagram buffer size
const UDP_BUF_SIZE: usize = 65535;
/// Maximum retries for a failed write via `send_fail_queue`
const MAX_SEND_RETRY: u8 = 1;
/// Maximum total payload bytes coalesced into a single client `write_vectored` batch (128 KiB)
/// so multiple large payloads do not block interleaved small RPCs on the same connection.
const MAX_CLIENT_WRITE_BATCH_BYTES: usize = 128 * 1024;

/// Message to be sent
struct SendMessage {
    data: PacketBuf,
    retry: u8,
    oneway: bool,
    /// True when `TarsClient` itself incremented `invoke_num` for this message and is responsible
    /// for decrementing it; false when the caller (e.g. `AdapterProxy` / `ResponseSlotTable`)
    /// owns exact 1-to-1 `invoke_num` accounting.
    counted: bool,
}

/// Reason why an active connection loop ended
enum DisconnectReason {
    Closed,
    Idle,
}

/// Optional pre-established transport produced by `TarsClient::reconnect()`.
enum Preconnected {
    Tcp(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
    Udp(UdpSocket),
}

/// Apply an optional timeout: `Duration::ZERO` means no deadline.
///
/// Optimistically polls `fut` once before allocating/registering a Tokio `Sleep` timer so
/// synchronously ready non-blocking socket writes/reads bypass the timer wheel completely.
fn optional_timeout<F: Future>(dur: Duration, fut: F) -> OptimisticTimeout<F> {
    OptimisticTimeout {
        dur,
        fut,
        sleep: None,
    }
}

struct OptimisticTimeout<F> {
    dur: Duration,
    fut: F,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<F: Future> Future for OptimisticTimeout<F> {
    type Output = std::result::Result<F::Output, ()>;

    fn poll(
        self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Self::Output> {
        // SAFETY: `fut` is structurally pinned; `dur` and `sleep` (`Option<Pin<Box<_>>>`) are Unpin.
        let this = unsafe { self.get_unchecked_mut() };
        let fut = unsafe { Pin::new_unchecked(&mut this.fut) };
        if let std::task::Poll::Ready(out) = fut.poll(cx) {
            return std::task::Poll::Ready(Ok(out));
        }
        if this.dur.is_zero() {
            return std::task::Poll::Pending;
        }
        let sleep = this
            .sleep
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(this.dur)));
        match sleep.as_mut().poll(cx) {
            std::task::Poll::Ready(()) => std::task::Poll::Ready(Err(())),
            std::task::Poll::Pending => std::task::Poll::Pending,
        }
    }
}

/// Helper to decrement an `AtomicI32` saturating at 0. Returns the new value.
fn saturating_dec(counter: &AtomicI32, amount: i32) -> i32 {
    if amount <= 0 {
        return counter.load(Ordering::Acquire);
    }
    let mut cur = counter.load(Ordering::Acquire);
    loop {
        if cur <= 0 {
            return 0;
        }
        let next = (cur - amount).max(0);
        match counter.compare_exchange_weak(cur, next, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return next,
            Err(actual) => cur = actual,
        }
    }
}

/// Tars client for managing a TCP, TLS, or UDP connection to a remote endpoint.
pub struct TarsClient {
    /// Remote address
    address: String,
    /// Client configuration
    config: TarsClientConfig,
    /// Protocol handler
    protocol: Arc<dyn ClientProtocol>,
    /// Send channel
    send_tx: mpsc::Sender<SendMessage>,
    /// 1-slot retry queue for failed writes (matching `TarsGo/tars/transport/tarsclient.go:37,166,194`)
    send_fail_queue: Mutex<Option<SendMessage>>,
    /// Close flag
    closed: AtomicBool,
    /// Draining flag (set during `grace_close` to reject new sends while waiting for in-flight RPCs)
    draining: AtomicBool,
    /// Whether the underlying transport is currently connected
    connected: AtomicBool,
    /// Number of queued/in-flight invokes (incremented on send, decremented on response/cleanup)
    invoke_num: AtomicI32,
    /// Monotonic epoch base for lock-free millisecond timestamps
    epoch: Instant,
    /// Last activity timestamp in milliseconds since `epoch`
    last_activity_ms: AtomicU64,
    /// Pre-connected socket established by `reconnect()` for handoff to `connection_loop`
    preconnected: Mutex<Option<Preconnected>>,
    /// Immediate shutdown notifier
    close_notify: Arc<Notify>,
    /// Reconnect wake-up notifier
    wake_notify: Arc<Notify>,
    /// Notified whenever `invoke_num` reaches 0 (wakes `grace_close`)
    invoke_zero_notify: Arc<Notify>,
}

impl TarsClient {
    /// Create a new TarsClient
    pub fn new(
        address: &str,
        protocol: Arc<dyn ClientProtocol>,
        config: TarsClientConfig,
    ) -> Arc<Self> {
        let queue_len = config.queue_len.max(1);
        let (send_tx, send_rx) = mpsc::channel(queue_len);

        let client = Arc::new(Self {
            address: address.to_string(),
            config,
            protocol,
            send_tx,
            send_fail_queue: Mutex::new(None),
            closed: AtomicBool::new(false),
            draining: AtomicBool::new(false),
            connected: AtomicBool::new(false),
            invoke_num: AtomicI32::new(0),
            epoch: Instant::now(),
            last_activity_ms: AtomicU64::new(0),
            preconnected: Mutex::new(None),
            close_notify: Arc::new(Notify::new()),
            wake_notify: Arc::new(Notify::new()),
            invoke_zero_notify: Arc::new(Notify::new()),
        });

        // Hold a Weak reference in the background task so dropping all external Arc<TarsClient>
        // handles triggers Drop -> close() immediately without an Arc reference cycle (A5).
        let weak_client = Arc::downgrade(&client);
        tokio::spawn(async move {
            Self::connection_loop(weak_client, send_rx).await;
        });

        client
    }

    #[inline]
    fn touch_activity(&self) {
        let ms = self.epoch.elapsed().as_millis() as u64;
        if self.last_activity_ms.load(Ordering::Relaxed) != ms {
            self.last_activity_ms.store(ms, Ordering::Relaxed);
        }
    }

    #[inline]
    fn idle_elapsed(&self) -> Duration {
        let last = self.last_activity_ms.load(Ordering::Relaxed);
        let now = self.epoch.elapsed().as_millis() as u64;
        Duration::from_millis(now.saturating_sub(last))
    }

    /// Send a request to the remote endpoint (expects a response; `invoke_num` is decremented
    /// when a `PackageStatus::Full` response is received or via `dec_invoke_num()`).
    pub async fn send(&self, data: Vec<u8>) -> Result<()> {
        self.send_internal(PacketBuf::from(data), false, true).await
    }

    /// Send a zero-copy [`PacketBuf`] request to the remote endpoint.
    pub async fn send_packet(&self, data: PacketBuf) -> Result<()> {
        self.send_internal(data, false, true).await
    }

    /// Send a zero-copy [`PacketBuf`] two-way request whose `invoke_num` is already accounted for
    /// 1-to-1 by the protocol layer (`ClientProtocol::manages_invoke_accounting() == true`).
    pub async fn send_packet_uncounted(&self, data: PacketBuf) -> Result<()> {
        self.send_internal(data, false, false).await
    }

    /// Send a one-way request (no response expected; `invoke_num` is decremented once written).
    pub async fn send_oneway(&self, data: Vec<u8>) -> Result<()> {
        self.send_internal(PacketBuf::from(data), true, true).await
    }

    /// Send a zero-copy [`PacketBuf`] one-way request.
    pub async fn send_oneway_packet(&self, data: PacketBuf) -> Result<()> {
        self.send_internal(data, true, true).await
    }

    async fn send_internal(&self, data: PacketBuf, oneway: bool, counted: bool) -> Result<()> {
        if self.closed.load(Ordering::Acquire) || self.draining.load(Ordering::Acquire) {
            return Err(TarsError::ConnectionClosed);
        }

        if counted {
            self.invoke_num.fetch_add(1, Ordering::AcqRel);
        }
        let is_connected = self.connected.load(Ordering::Acquire);
        if !is_connected {
            self.touch_activity();
        }

        let msg = SendMessage {
            data,
            retry: 0,
            oneway,
            counted,
        };

        let enqueue_res = match self.send_tx.try_send(msg) {
            Ok(()) => Ok(()),
            Err(mpsc::error::TrySendError::Closed(_)) => Err(TarsError::ConnectionClosed),
            Err(mpsc::error::TrySendError::Full(msg)) => {
                match optional_timeout(self.config.write_timeout, self.send_tx.send(msg)).await {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(_)) => Err(TarsError::ConnectionClosed),
                    Err(_) => Err(TarsError::Timeout(
                        self.config.write_timeout.as_millis() as u64,
                    )),
                }
            }
        };

        if let Err(e) = enqueue_res {
            if counted {
                self.dec_invoke_num();
            }
            return Err(e);
        }

        // Only wake `wake_notify` if the connection loop is disconnected/backing off;
        // when connected (or idle-waiting on `send_rx`), enqueueing to `send_tx` wakes it directly.
        if !is_connected || !self.connected.load(Ordering::Acquire) {
            self.wake_notify.notify_one();
        }
        Ok(())
    }

    /// Increment in-flight invoke count (used to compensate when a server-initiated push
    /// or `_reconnect_` frame does not correspond to a client RPC response).
    pub fn inc_invoke_num(&self) {
        self.invoke_num.fetch_add(1, Ordering::AcqRel);
    }

    /// Decrement in-flight invoke count (saturating at 0).
    ///
    /// Useful for callers that cancel/timeout an RPC or send one-way packets via `send()`.
    pub fn dec_invoke_num(&self) {
        if saturating_dec(&self.invoke_num, 1) == 0 {
            self.invoke_zero_notify.notify_waiters();
        }
    }

    fn dec_invoke_num_by(&self, amount: i32) {
        if saturating_dec(&self.invoke_num, amount) == 0 {
            self.invoke_zero_notify.notify_waiters();
        }
    }

    /// Check if client is closed
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Check if the underlying transport is currently connected
    pub fn is_connected(&self) -> bool {
        self.connected.load(Ordering::Acquire)
    }

    /// Get pending/in-flight invoke count
    pub fn invoke_count(&self) -> i32 {
        self.invoke_num.load(Ordering::Acquire)
    }

    /// Close the client immediately
    pub fn close(&self) {
        self.draining.store(true, Ordering::Release);
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.connected.store(false, Ordering::Release);
            *self.preconnected.lock() = None;
            if let Some(evicted) = self.send_fail_queue.lock().take() {
                if evicted.counted {
                    self.dec_invoke_num();
                }
            }
            self.close_notify.notify_waiters();
            self.invoke_zero_notify.notify_waiters();
            self.protocol.on_disconnect();
        }
    }

    /// Gracefully close the client, waiting up to `timeout` for all in-flight invokes
    /// (`invoke_num <= 0`) to finish before closing the socket
    /// (matching `TarsGo/tars/transport/tarsclient.go:108-123`).
    pub async fn grace_close(&self, timeout: Duration) {
        self.draining.store(true, Ordering::Release);

        let deadline = Instant::now() + timeout;
        while self.invoke_num.load(Ordering::Acquire) > 0 && !self.closed.load(Ordering::Acquire) {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                debug!(
                    "GraceClose to {} timed out with {} in-flight invokes",
                    self.address,
                    self.invoke_num.load(Ordering::Acquire)
                );
                break;
            }
            let wait = remaining.min(Duration::from_millis(50));
            tokio::select! {
                _ = self.invoke_zero_notify.notified() => {}
                _ = tokio::time::sleep(wait) => {}
            }
        }

        self.close();
    }

    /// Actively probe connectivity and establish a transport connection if not already connected
    /// (matching `TarsGo/tars/transport/tarsclient.go:74-76,125-152`).
    ///
    /// Returns `Ok(())` only if already connected or a real dial (and TLS handshake for SSL) succeeds.
    pub async fn reconnect(&self) -> Result<()> {
        if self.closed.load(Ordering::Acquire) || self.draining.load(Ordering::Acquire) {
            return Err(TarsError::ConnectionClosed);
        }
        if self.connected.load(Ordering::Acquire) {
            return Ok(());
        }

        let established = if self.config.is_udp() {
            let sock = self.dial_udp().await?;
            Preconnected::Udp(sock)
        } else {
            let tcp = self.dial_tcp().await?;
            if self.config.is_ssl() || self.config.tls_config.is_some() {
                let tls = self.handshake_tls(tcp).await?;
                Preconnected::Tls(Box::new(tls))
            } else {
                Preconnected::Tcp(tcp)
            }
        };

        *self.preconnected.lock() = Some(established);
        self.wake_notify.notify_one();
        Ok(())
    }

    /// Resolve address and dial a TCP stream with `TCP_NODELAY` and `SO_KEEPALIVE` enabled.
    async fn dial_tcp(&self) -> Result<TcpStream> {
        let dial_fut = async {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host(&self.address)
                .await
                .map_err(TarsError::Transport)?
                .collect();
            if addrs.is_empty() {
                return Err(TarsError::Config(format!(
                    "Unable to resolve address '{}'",
                    self.address
                )));
            }

            let mut last_err = None;
            for addr in addrs {
                let socket = match addr {
                    SocketAddr::V4(_) => TcpSocket::new_v4(),
                    SocketAddr::V6(_) => TcpSocket::new_v6(),
                }
                .map_err(TarsError::Transport)?;

                let _ = socket.set_keepalive(true);
                let _ = socket.set_nodelay(true);

                match socket.connect(addr).await {
                    Ok(stream) => {
                        apply_tcp_socket_options(&stream, 0, 0, true, true);
                        return Ok(stream);
                    }
                    Err(e) => {
                        last_err = Some(e);
                    }
                }
            }

            Err(TarsError::Transport(last_err.unwrap_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::NotConnected, "TCP dial failed")
            })))
        };

        optional_timeout(self.config.dial_timeout, dial_fut)
            .await
            .map_err(|_| TarsError::Timeout(self.config.dial_timeout.as_millis() as u64))?
    }

    /// Perform TLS handshake over a dialed `TcpStream`.
    async fn handshake_tls(&self, tcp_stream: TcpStream) -> Result<TlsStream<TcpStream>> {
        let tls_config = self
            .config
            .tls_config
            .as_ref()
            .ok_or_else(|| TarsError::Config("TLS config not set for SSL connection".into()))?;

        let server_name = parse_server_name(&self.address)?;
        let connector = TlsConnector::from(tls_config.clone());

        info!("Establishing TLS connection to {}", self.address);
        let tls_stream = optional_timeout(
            self.config.dial_timeout,
            connector.connect(server_name, tcp_stream),
        )
        .await
        .map_err(|_| TarsError::Timeout(self.config.dial_timeout.as_millis() as u64))?
        .map_err(|e| TarsError::Config(format!("TLS handshake failed: {}", e)))?;

        info!("TLS connection established to {}", self.address);
        Ok(tls_stream)
    }

    /// Resolve address, bind an ephemeral local UDP socket, and connect it to the remote endpoint.
    async fn dial_udp(&self) -> Result<UdpSocket> {
        let dial_fut = async {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host(&self.address)
                .await
                .map_err(TarsError::Transport)?
                .collect();
            let remote_addr = addrs.into_iter().next().ok_or_else(|| {
                TarsError::Config(format!("Unable to resolve UDP address '{}'", self.address))
            })?;

            let bind_addr = match remote_addr {
                SocketAddr::V4(_) => "0.0.0.0:0",
                SocketAddr::V6(_) => "[::]:0",
            };
            let socket = UdpSocket::bind(bind_addr).await.map_err(TarsError::Transport)?;
            socket
                .connect(remote_addr)
                .await
                .map_err(TarsError::Transport)?;
            Ok(socket)
        };

        optional_timeout(self.config.dial_timeout, dial_fut)
            .await
            .map_err(|_| TarsError::Timeout(self.config.dial_timeout.as_millis() as u64))?
    }

    /// Main connection loop with unbounded self-healing reconnect & exponential backoff (A1)
    async fn connection_loop(weak: Weak<Self>, mut send_rx: mpsc::Receiver<SendMessage>) {
        let mut backoff_ms = INITIAL_RECONNECT_BACKOFF_MS;
        let mut pending_msg: Option<SendMessage> = None;

        loop {
            let Some(client) = weak.upgrade() else {
                break;
            };
            if client.closed.load(Ordering::Acquire) {
                break;
            }

            let close_notify = Arc::clone(&client.close_notify);
            let wake_notify = Arc::clone(&client.wake_notify);

            let (was_connected, had_conn_sent, connect_res) = client
                .connect_and_handle(&mut send_rx, &mut pending_msg)
                .await;

            client.connected.store(false, Ordering::Release);

            match connect_res {
                Ok(DisconnectReason::Closed) => {
                    break;
                }
                Ok(DisconnectReason::Idle) => {
                    // Connection was intentionally closed due to idleness; wait until a new
                    // message or reconnect probe arrives before dialing again (A3).
                    backoff_ms = INITIAL_RECONNECT_BACKOFF_MS;
                    drop(client);

                    #[allow(clippy::large_enum_variant)]
                    enum IdleWake {
                        Close,
                        Msg(Option<SendMessage>),
                        Reconnect,
                    }

                    let wake = tokio::select! {
                        _ = close_notify.notified() => IdleWake::Close,
                        msg = send_rx.recv() => IdleWake::Msg(msg),
                        _ = wake_notify.notified() => IdleWake::Reconnect,
                    };
                    match wake {
                        IdleWake::Close => break,
                        IdleWake::Msg(Some(m)) => {
                            pending_msg = Some(m);
                        }
                        IdleWake::Msg(None) => break,
                        IdleWake::Reconnect => {}
                    }
                }
                Err(e) => {
                    warn!("Connection error to {}: {}, will reconnect", client.address, e);

                    // If we had a live connection that broke on write and there is a retry message
                    // queued in `send_fail_queue`, attempt immediate reconnect once (matching
                    // tarsclient.go:200). Skip `on_disconnect()` when no previously-written RPCs
                    // were lost so the retried request's response waiter stays intact.
                    let has_fail_retry = client.send_fail_queue.lock().is_some();
                    if was_connected && has_fail_retry && !client.closed.load(Ordering::Acquire) {
                        if had_conn_sent > 0 {
                            client.protocol.on_disconnect();
                        }
                        backoff_ms = INITIAL_RECONNECT_BACKOFF_MS;
                        continue;
                    }

                    client.protocol.on_disconnect();

                    if was_connected {
                        backoff_ms = INITIAL_RECONNECT_BACKOFF_MS;
                    }
                    let delay = Duration::from_millis(backoff_ms);
                    backoff_ms = (backoff_ms * 2).min(MAX_RECONNECT_BACKOFF_MS);
                    let min_guard = Instant::now();
                    drop(client);

                    tokio::select! {
                        _ = close_notify.notified() => break,
                        _ = tokio::time::sleep(delay) => {}
                        _ = wake_notify.notified() => {
                            // Avoid busy-spinning if send() fires continuously while server is down
                            let elapsed = min_guard.elapsed();
                            let min_wait = Duration::from_millis(INITIAL_RECONNECT_BACKOFF_MS);
                            if elapsed < min_wait {
                                tokio::time::sleep(min_wait - elapsed).await;
                            }
                        }
                    }
                }
            }
        }

        if let Some(client) = weak.upgrade() {
            client.closed.store(true, Ordering::Release);
            client.connected.store(false, Ordering::Release);
            if let Some(evicted) = client.send_fail_queue.lock().take() {
                if evicted.counted {
                    client.dec_invoke_num();
                }
            }
            if let Some(evicted) = pending_msg.take() {
                if evicted.counted {
                    client.dec_invoke_num();
                }
            }
            client.protocol.on_disconnect();
        }
    }

    /// Connect and handle communication; returns `(was_connected, lost_in_flight_count, result)`.
    async fn connect_and_handle(
        self: &Arc<Self>,
        send_rx: &mut mpsc::Receiver<SendMessage>,
        pending_msg: &mut Option<SendMessage>,
    ) -> (bool, i32, Result<DisconnectReason>) {
        let pre = self.preconnected.lock().take();

        if self.config.is_udp() {
            let socket = match pre {
                Some(Preconnected::Udp(s)) => s,
                _ => {
                    let dial_res = tokio::select! {
                        _ = self.close_notify.notified() => return (false, 0, Ok(DisconnectReason::Closed)),
                        res = self.dial_udp() => res,
                    };
                    match dial_res {
                        Ok(s) => s,
                        Err(e) => return (false, 0, Err(e)),
                    }
                }
            };
            self.connected.store(true, Ordering::Release);
            self.touch_activity();
            let (lost, res) = self
                .handle_udp_connection(socket, send_rx, pending_msg)
                .await;
            return (true, lost, res);
        }

        if self.config.is_ssl() || self.config.tls_config.is_some() {
            let tls_stream = match pre {
                Some(Preconnected::Tls(s)) => *s,
                _ => {
                    let tcp_stream = match pre {
                        Some(Preconnected::Tcp(s)) => s,
                        _ => {
                            let dial_res = tokio::select! {
                                _ = self.close_notify.notified() => return (false, 0, Ok(DisconnectReason::Closed)),
                                res = self.dial_tcp() => res,
                            };
                            match dial_res {
                                Ok(s) => s,
                                Err(e) => return (false, 0, Err(e)),
                            }
                        }
                    };
                    let tls_res = tokio::select! {
                        _ = self.close_notify.notified() => return (false, 0, Ok(DisconnectReason::Closed)),
                        res = self.handshake_tls(tcp_stream) => res,
                    };
                    match tls_res {
                        Ok(s) => s,
                        Err(e) => return (false, 0, Err(e)),
                    }
                }
            };
            self.connected.store(true, Ordering::Release);
            self.touch_activity();
            let (read_half, write_half) = tokio::io::split(tls_stream);
            let (lost, res) = self
                .handle_stream_connection(read_half, write_half, send_rx, pending_msg)
                .await;
            return (true, lost, res);
        }

        let tcp_stream = match pre {
            Some(Preconnected::Tcp(s)) => s,
            _ => {
                let dial_res = tokio::select! {
                    _ = self.close_notify.notified() => return (false, 0, Ok(DisconnectReason::Closed)),
                    res = self.dial_tcp() => res,
                };
                match dial_res {
                    Ok(s) => s,
                    Err(e) => return (false, 0, Err(e)),
                }
            }
        };

        self.connected.store(true, Ordering::Release);
        self.touch_activity();
        let (read_half, write_half) = tcp_stream.into_split();
        let (lost, res) = self
            .handle_stream_connection(read_half, write_half, send_rx, pending_msg)
            .await;
        (true, lost, res)
    }

    /// Re-queue a failed message into the 1-slot `send_fail_queue` if retries remain,
    /// otherwise drop it and decrement `invoke_num` (if counted by `TarsClient`).
    fn requeue_failed_message(&self, mut msg: SendMessage) {
        if msg.retry < MAX_SEND_RETRY && !self.closed.load(Ordering::Acquire) {
            msg.retry += 1;
            let mut slot = self.send_fail_queue.lock();
            if let Some(evicted) = slot.replace(msg) {
                if evicted.counted {
                    self.dec_invoke_num();
                }
            }
        } else if msg.counted {
            self.dec_invoke_num();
        }
    }

    /// Write a single message on a stream transport (TCP/TLS) using scatter-gather `writev`.
    ///
    /// Does NOT decrement `invoke_num` for normal requests (decrement happens when
    /// `PackageStatus::Full` response arrives, or in the protocol layer when
    /// `manages_invoke_accounting()` is true). Decrements `invoke_num` on write success
    /// ONLY for `oneway` requests.
    async fn write_stream_message<W: AsyncWrite + Unpin>(
        &self,
        write_half: &mut W,
        msg: SendMessage,
        conn_sent: &AtomicI32,
    ) -> Result<()> {
        let write_timeout = self.config.write_timeout;
        self.touch_activity();

        let backup = if msg.retry < MAX_SEND_RETRY {
            Some(msg.data.clone())
        } else {
            None
        };
        let mut single = [msg.data];
        match optional_timeout(write_timeout, write_packet_batch(write_half, &mut single)).await {
            Ok(Ok(())) => {
                if msg.oneway {
                    if msg.counted {
                        self.dec_invoke_num();
                    }
                } else {
                    conn_sent.fetch_add(1, Ordering::AcqRel);
                }
                Ok(())
            }
            Ok(Err(e)) => {
                error!("Write error to {}: {}", self.address, e);
                if let Some(data) = backup {
                    self.requeue_failed_message(SendMessage {
                        data,
                        retry: msg.retry,
                        oneway: msg.oneway,
                        counted: msg.counted,
                    });
                } else if msg.counted {
                    self.dec_invoke_num();
                }
                Err(TarsError::Transport(e))
            }
            Err(_) => {
                error!("Write timeout to {}", self.address);
                if let Some(data) = backup {
                    self.requeue_failed_message(SendMessage {
                        data,
                        retry: msg.retry,
                        oneway: msg.oneway,
                        counted: msg.counted,
                    });
                } else if msg.counted {
                    self.dec_invoke_num();
                }
                Err(TarsError::Timeout(write_timeout.as_millis() as u64))
            }
        }
    }

    /// Write a batch of ready messages on a stream transport in one `write_vectored` (`writev`)
    /// call. Reuses caller-owned scratch vectors to avoid per-batch heap allocations and clones
    /// only the first message when retry is eligible.
    async fn write_stream_batch<W: AsyncWrite + Unpin>(
        &self,
        write_half: &mut W,
        msgs: &mut Vec<SendMessage>,
        bufs: &mut Vec<PacketBuf>,
        conn_sent: &AtomicI32,
    ) -> Result<()> {
        if msgs.len() == 1 {
            let msg = msgs.pop().unwrap();
            return self.write_stream_message(write_half, msg, conn_sent).await;
        }

        let write_timeout = self.config.write_timeout;
        self.touch_activity();

        let first_meta = (msgs[0].retry, msgs[0].oneway, msgs[0].counted);
        let first_backup = if msgs[0].retry < MAX_SEND_RETRY {
            Some(msgs[0].data.clone())
        } else {
            None
        };

        let mut all_normal_sent = 0i32;
        let mut counted_normal_sent = 0i32;
        let mut counted_oneway_sent = 0i32;
        bufs.clear();
        for m in msgs.drain(..) {
            if !m.oneway {
                all_normal_sent += 1;
            }
            if m.counted {
                if m.oneway {
                    counted_oneway_sent += 1;
                } else {
                    counted_normal_sent += 1;
                }
            }
            bufs.push(m.data);
        }
        let counted_total = counted_normal_sent + counted_oneway_sent;
        let first_counted = if first_meta.2 { 1 } else { 0 };

        match optional_timeout(write_timeout, write_packet_batch(write_half, bufs)).await {
            Ok(Ok(())) => {
                bufs.clear();
                if counted_oneway_sent > 0 {
                    self.dec_invoke_num_by(counted_oneway_sent);
                }
                if all_normal_sent > 0 {
                    conn_sent.fetch_add(all_normal_sent, Ordering::AcqRel);
                }
                Ok(())
            }
            Ok(Err(e)) => {
                bufs.clear();
                error!("Batched write error to {}: {}", self.address, e);
                if let Some(data) = first_backup {
                    self.requeue_failed_message(SendMessage {
                        data,
                        retry: first_meta.0,
                        oneway: first_meta.1,
                        counted: first_meta.2,
                    });
                    if counted_total > first_counted {
                        self.dec_invoke_num_by(counted_total - first_counted);
                    }
                } else if counted_total > 0 {
                    self.dec_invoke_num_by(counted_total);
                }
                Err(TarsError::Transport(e))
            }
            Err(_) => {
                bufs.clear();
                error!("Batched write timeout to {}", self.address);
                if let Some(data) = first_backup {
                    self.requeue_failed_message(SendMessage {
                        data,
                        retry: first_meta.0,
                        oneway: first_meta.1,
                        counted: first_meta.2,
                    });
                    if counted_total > first_counted {
                        self.dec_invoke_num_by(counted_total - first_counted);
                    }
                } else if counted_total > 0 {
                    self.dec_invoke_num_by(counted_total);
                }
                Err(TarsError::Timeout(write_timeout.as_millis() as u64))
            }
        }
    }

    /// Compute the next idle sleep duration, or `None` when `idle_timeout` is zero (disabled).
    fn next_idle_wait(&self) -> Option<Duration> {
        if self.config.idle_timeout.is_zero() {
            return None;
        }
        let elapsed = self.idle_elapsed();
        if elapsed >= self.config.idle_timeout {
            // Avoid busy-looping while an in-flight RPC keeps the connection alive
            Some(
                self.config
                    .idle_timeout
                    .min(Duration::from_millis(100))
                    .max(Duration::from_millis(10)),
            )
        } else {
            Some(self.config.idle_timeout - elapsed)
        }
    }

    /// Handle read/write on an established TCP or TLS connection.
    async fn handle_stream_connection<R, W>(
        self: &Arc<Self>,
        mut read_half: R,
        mut write_half: W,
        send_rx: &mut mpsc::Receiver<SendMessage>,
        pending_msg: &mut Option<SendMessage>,
    ) -> (i32, Result<DisconnectReason>)
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send,
    {
        let client_for_read = Arc::clone(self);
        let conn_sent = Arc::new(AtomicI32::new(0));
        let conn_sent_for_read = Arc::clone(&conn_sent);
        let read_timeout = self.config.read_timeout;

        let mut read_handle = tokio::spawn(async move {
            let mut accumulated = BytesMut::with_capacity(65536);

            loop {
                if accumulated.capacity() - accumulated.len() < 16384 {
                    accumulated.reserve(65536);
                }
                match optional_timeout(read_timeout, read_half.read_buf(&mut accumulated)).await {
                    Ok(Ok(0)) => {
                        debug!("Connection closed by peer");
                        return Err(TarsError::ConnectionClosed);
                    }
                    Ok(Ok(_n)) => {
                        client_for_read.touch_activity();
                        loop {
                            let (pkg_len, status) =
                                client_for_read.protocol.parse_package(&accumulated);
                            match status {
                                PackageStatus::Full => {
                                    let pkg = accumulated.split_to(pkg_len).freeze();
                                    if !client_for_read.protocol.manages_invoke_accounting() {
                                        // Decrement invoke_num on PackageFull (matching tarsclient.go:248)
                                        saturating_dec(&conn_sent_for_read, 1);
                                        client_for_read.dec_invoke_num();
                                    }
                                    client_for_read.protocol.recv_bytes(pkg);
                                }
                                PackageStatus::Less => break,
                                PackageStatus::Error => {
                                    error!("Package parse error");
                                    return Err(TarsError::Protocol("package parse error".into()));
                                }
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        error!("Read error: {}", e);
                        return Err(TarsError::Transport(e));
                    }
                    Err(_) => {
                        // Read poll timeout - keep waiting
                        continue;
                    }
                }
            }
        });

        // 1. Flush send_fail_queue first (matching tarsclient.go:166)
        let fail_msg = self.send_fail_queue.lock().take();
        if let Some(msg) = fail_msg {
            if let Err(e) = self
                .write_stream_message(&mut write_half, msg, &conn_sent)
                .await
            {
                read_handle.abort();
                let lost = self.release_conn_sent(&conn_sent);
                return (lost, Err(e));
            }
        }

        // 2. Flush any message that woke us from idle
        if let Some(msg) = pending_msg.take() {
            if let Err(e) = self
                .write_stream_message(&mut write_half, msg, &conn_sent)
                .await
            {
                read_handle.abort();
                let lost = self.release_conn_sent(&conn_sent);
                return (lost, Err(e));
            }
        }

        // 3. Main write & lifecycle loop (reuses batch Vecs and idle Sleep across iterations)
        let mut batch: Vec<SendMessage> = Vec::with_capacity(MAX_PACKET_BATCH);
        let mut bufs: Vec<PacketBuf> = Vec::with_capacity(MAX_PACKET_BATCH);
        let mut idle_sleep: Option<Pin<Box<tokio::time::Sleep>>> = self
            .next_idle_wait()
            .map(|d| Box::pin(tokio::time::sleep(d)));

        let result = loop {
            if self.closed.load(Ordering::Acquire) {
                break Ok(DisconnectReason::Closed);
            }

            tokio::select! {
                _ = self.close_notify.notified() => {
                    break Ok(DisconnectReason::Closed);
                }
                read_res = &mut read_handle => {
                    match read_res {
                        Ok(Err(e)) => break Err(e),
                        Ok(Ok(())) => break Err(TarsError::ConnectionClosed),
                        Err(e) => break Err(TarsError::Transport(std::io::Error::other(format!("read task panicked: {}", e)))),
                    }
                }
                maybe_msg = send_rx.recv() => {
                    match maybe_msg {
                        Some(first) => {
                            batch.clear();
                            let mut batch_bytes = first.data.len();
                            batch.push(first);
                            while batch.len() < MAX_PACKET_BATCH
                                && batch_bytes < MAX_CLIENT_WRITE_BATCH_BYTES
                            {
                                match send_rx.try_recv() {
                                    Ok(next) => {
                                        batch_bytes += next.data.len();
                                        batch.push(next);
                                    }
                                    Err(_) => break,
                                }
                            }
                            if let Err(e) = self.write_stream_batch(&mut write_half, &mut batch, &mut bufs, &conn_sent).await {
                                break Err(e);
                            }
                        }
                        None => break Ok(DisconnectReason::Closed),
                    }
                }
                _ = async {
                    match idle_sleep.as_mut() {
                        Some(s) => s.as_mut().await,
                        None => std::future::pending::<()>().await,
                    }
                } => {
                    if self.invoke_num.load(Ordering::Acquire) <= 0
                        && self.idle_elapsed() >= self.config.idle_timeout
                    {
                        debug!("Connection to {} idle, closing until next request", self.address);
                        break Ok(DisconnectReason::Idle);
                    }
                    if let (Some(ref mut s), Some(d)) = (idle_sleep.as_mut(), self.next_idle_wait()) {
                        s.as_mut().reset(tokio::time::Instant::now() + d);
                    }
                }
            }
        };

        read_handle.abort();
        let lost = if result.is_err() || matches!(result, Ok(DisconnectReason::Closed)) {
            self.release_conn_sent(&conn_sent)
        } else {
            0
        };
        (lost, result)
    }

    /// Write a single message on a connected UDP socket.
    async fn write_udp_message(
        &self,
        sock: &UdpSocket,
        msg: SendMessage,
        conn_sent: &AtomicI32,
    ) -> Result<()> {
        let write_timeout = self.config.write_timeout;
        self.touch_activity();
        let bytes = msg.data.to_bytes();
        match optional_timeout(write_timeout, sock.send(&bytes)).await {
            Ok(Ok(_)) => {
                if msg.counted {
                    if msg.oneway {
                        self.dec_invoke_num();
                    } else {
                        conn_sent.fetch_add(1, Ordering::AcqRel);
                    }
                }
                Ok(())
            }
            Ok(Err(e)) => {
                error!("UDP write error to {}: {}", self.address, e);
                self.requeue_failed_message(msg);
                Err(TarsError::Transport(e))
            }
            Err(_) => {
                error!("UDP write timeout to {}", self.address);
                self.requeue_failed_message(msg);
                Err(TarsError::Timeout(write_timeout.as_millis() as u64))
            }
        }
    }

    /// Handle read/write on a connected UDP socket.
    async fn handle_udp_connection(
        self: &Arc<Self>,
        socket: UdpSocket,
        send_rx: &mut mpsc::Receiver<SendMessage>,
        pending_msg: &mut Option<SendMessage>,
    ) -> (i32, Result<DisconnectReason>) {
        let socket = Arc::new(socket);
        let read_socket = Arc::clone(&socket);
        let client_for_read = Arc::clone(self);
        let conn_sent = Arc::new(AtomicI32::new(0));
        let conn_sent_for_read = Arc::clone(&conn_sent);
        let read_timeout = self.config.read_timeout;

        let mut read_handle = tokio::spawn(async move {
            let mut buf = vec![0u8; UDP_BUF_SIZE];
            loop {
                match optional_timeout(read_timeout, read_socket.recv(&mut buf)).await {
                    Ok(Ok(n)) => {
                        if n == 0 {
                            continue;
                        }
                        client_for_read.touch_activity();
                        let datagram = &buf[..n];
                        let (pkg_len, status) = client_for_read.protocol.parse_package(datagram);
                        match status {
                            PackageStatus::Full => {
                                let pkg = datagram[..pkg_len].to_vec();
                                if !client_for_read.protocol.manages_invoke_accounting() {
                                    saturating_dec(&conn_sent_for_read, 1);
                                    client_for_read.dec_invoke_num();
                                }
                                client_for_read.protocol.recv(pkg);
                            }
                            PackageStatus::Less => {
                                debug!("Incomplete UDP datagram ({} bytes), ignoring", n);
                            }
                            PackageStatus::Error => {
                                error!("UDP package parse error");
                                return Err(TarsError::Protocol("package parse error".into()));
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        error!("UDP read error: {}", e);
                        return Err(TarsError::Transport(e));
                    }
                    Err(_) => {
                        // Read poll timeout - keep waiting
                        continue;
                    }
                }
            }
        });

        // 1. Flush send_fail_queue first
        let fail_msg = self.send_fail_queue.lock().take();
        if let Some(msg) = fail_msg {
            if let Err(e) = self.write_udp_message(&socket, msg, &conn_sent).await {
                read_handle.abort();
                let lost = self.release_conn_sent(&conn_sent);
                return (lost, Err(e));
            }
        }

        // 2. Flush any message that woke us from idle
        if let Some(msg) = pending_msg.take() {
            if let Err(e) = self.write_udp_message(&socket, msg, &conn_sent).await {
                read_handle.abort();
                let lost = self.release_conn_sent(&conn_sent);
                return (lost, Err(e));
            }
        }

        // 3. Main UDP write & lifecycle loop
        let result = loop {
            if self.closed.load(Ordering::Acquire) {
                break Ok(DisconnectReason::Closed);
            }

            let idle_fut = async {
                match self.next_idle_wait() {
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending::<()>().await,
                }
            };

            tokio::select! {
                _ = self.close_notify.notified() => {
                    break Ok(DisconnectReason::Closed);
                }
                read_res = &mut read_handle => {
                    match read_res {
                        Ok(Err(e)) => break Err(e),
                        Ok(Ok(())) => break Err(TarsError::ConnectionClosed),
                        Err(e) => break Err(TarsError::Transport(std::io::Error::other(format!("UDP read task panicked: {}", e)))),
                    }
                }
                maybe_msg = send_rx.recv() => {
                    match maybe_msg {
                        Some(msg) => {
                            if let Err(e) = self.write_udp_message(&socket, msg, &conn_sent).await {
                                break Err(e);
                            }
                        }
                        None => break Ok(DisconnectReason::Closed),
                    }
                }
                _ = idle_fut => {
                    if self.invoke_num.load(Ordering::Acquire) <= 0
                        && self.idle_elapsed() >= self.config.idle_timeout
                    {
                        debug!("UDP client to {} idle, closing until next request", self.address);
                        break Ok(DisconnectReason::Idle);
                    }
                }
            }
        };

        read_handle.abort();
        let lost = if result.is_err() || matches!(result, Ok(DisconnectReason::Closed)) {
            self.release_conn_sent(&conn_sent)
        } else {
            0
        };
        (lost, result)
    }

    fn release_conn_sent(&self, conn_sent: &AtomicI32) -> i32 {
        let remaining = conn_sent.swap(0, Ordering::AcqRel);
        if remaining > 0 && !self.protocol.manages_invoke_accounting() {
            self.dec_invoke_num_by(remaining);
        }
        remaining
    }
}

impl Drop for TarsClient {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockProtocol;

    impl ClientProtocol for MockProtocol {
        fn parse_package(&self, buff: &[u8]) -> (usize, PackageStatus) {
            if buff.len() < 4 {
                return (0, PackageStatus::Less);
            }
            let len = u32::from_be_bytes([buff[0], buff[1], buff[2], buff[3]]) as usize;
            if buff.len() >= len {
                (len, PackageStatus::Full)
            } else {
                (0, PackageStatus::Less)
            }
        }

        fn recv(&self, _pkg: Vec<u8>) {}
    }

    #[tokio::test]
    async fn test_client_creation() {
        let protocol = Arc::new(MockProtocol);
        let config = TarsClientConfig::tcp();
        let client = TarsClient::new("127.0.0.1:9999", protocol, config);

        assert!(!client.is_closed());
        client.close();
        assert!(client.is_closed());
    }
}
