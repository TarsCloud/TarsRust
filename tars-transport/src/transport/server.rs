//! Tars server transport implementation (TCP, TLS, and UDP)
//!
//! Aligns with `TarsGo/tars/transport/tarsserver.go`, `tcphandler.go`, and `udphandler.go`.
//!
//! ## High-Performance Single-Task Optimistic Inline Poll Architecture
//! Each TCP/TLS connection runs a single driver task that owns both `read_half` and `write_half`:
//! - Incoming frames are parsed in batches (up to `MAX_PACKET_BATCH` / 128 KiB).
//! - Each frame's owned `'static` invocation future is polled **once synchronously** inline:
//!   - Fast requests returning `Poll::Ready` bypass `tokio::spawn`, `mpsc`, timer wheel
//!     registration, and `Context` reallocation completely, coalescing directly into a single
//!     `write_vectored` (`writev`) batch.
//!   - Slow / async requests returning `Poll::Pending` are immediately promoted to `tokio::spawn`
//!     with `handle_timeout` and deliver their response back through the connection's `mpsc`
//!     channel so slow requests never block subsequent frames on the same connection.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Poll, Wake, Waker};
use std::time::{Duration, Instant};

use bytes::BytesMut;
use parking_lot::Mutex;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Notify};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, error, info, warn};

use tars_core::codec::{PackageStatus, PacketBuf};
use tars_core::{consts, Context, Result, TarsError};

use super::grace::{
    apply_tcp_socket_options, create_tcp_listener, create_udp_socket, unregister_listen_fd,
};
use super::{write_packet_batch, ServerProtocolHandler, TarsServerConfig, MAX_PACKET_BATCH};
use crate::filter::now_unix_ms;

/// Maximum UDP datagram payload size
const UDP_BUF_SIZE: usize = 65535;
/// Maximum buffered inline response bytes before flushing `write_vectored`
const MAX_INLINE_BATCH_BYTES: usize = 128 * 1024;

/// Safe zero-cost no-op `Waker` used for optimistic single synchronous inline polling.
/// If a future returns `Poll::Pending`, it is immediately promoted to `tokio::spawn` whose
/// first poll registers the spawned task's real `Waker` per Rust's `Future::poll` contract.
struct NoopWake;

impl Wake for NoopWake {
    fn wake(self: Arc<Self>) {}
    fn wake_by_ref(self: &Arc<Self>) {}
}

fn noop_waker() -> &'static Waker {
    static WAKER: OnceLock<Waker> = OnceLock::new();
    WAKER.get_or_init(|| Waker::from(Arc::new(NoopWake)))
}

/// Apply an optional timeout: `Duration::ZERO` means no deadline (matching TarsGo).
async fn optional_timeout<F: Future>(
    dur: Duration,
    fut: F,
) -> std::result::Result<F::Output, tokio::time::error::Elapsed> {
    if dur.is_zero() {
        Ok(fut.await)
    } else {
        tokio::time::timeout(dur, fut).await
    }
}

/// Update a monotonic millisecond timestamp atomic only when the millisecond value advances,
/// avoiding cross-core cache-line bouncing on hot paths while keeping 1ms resolution.
#[inline]
fn touch_atomic_ms(slot: &AtomicU64, epoch: Instant, now: Instant) {
    let ms = now.saturating_duration_since(epoch).as_millis() as u64;
    if slot.load(Ordering::Relaxed) != ms {
        slot.store(ms, Ordering::Relaxed);
    }
}

/// Compute elapsed time since the timestamp stored in `slot` relative to `epoch`.
#[inline]
fn elapsed_since_atomic_ms(slot: &AtomicU64, epoch: Instant) -> Duration {
    let last_ms = slot.load(Ordering::Relaxed);
    let now_ms = epoch.elapsed().as_millis() as u64;
    Duration::from_millis(now_ms.saturating_sub(last_ms))
}

/// RAII guard to ensure `num_conn` is decremented even on panic or early return
struct ConnGuard(Arc<TarsServer>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.num_conn.fetch_sub(1, Ordering::AcqRel);
    }
}

/// RAII guard to ensure `num_invoke` (and optional per-connection `conn_in_flight`)
/// is decremented even on panic or cancellation
struct InvokeGuard {
    server: Arc<TarsServer>,
    conn_in_flight: Option<Arc<AtomicI32>>,
}

impl Drop for InvokeGuard {
    fn drop(&mut self) {
        if let Some(ref c) = self.conn_in_flight {
            c.fetch_sub(1, Ordering::AcqRel);
        }
        self.server.num_invoke.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Stack guard for `max_invoke` accounting during synchronous inline polling (disarmed if
/// transferred to `InvokeGuard` upon `Poll::Pending`).
struct InlineInvokeGuard<'a>(&'a AtomicI32);

impl Drop for InlineInvokeGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// RAII guard to unregister a listen FD from `grace` when the server stops listening
struct ListenFdGuard {
    proto: &'static str,
    addr: String,
}

impl Drop for ListenFdGuard {
    fn drop(&mut self) {
        unregister_listen_fd(self.proto, &self.addr);
    }
}

/// Tracked active TCP connection for graceful shutdown `_reconnect_` broadcast
struct ActiveConn {
    tx: mpsc::Sender<PacketBuf>,
    close_sent: Arc<AtomicBool>,
}

/// Tars server for handling incoming TCP, TLS, or UDP connections
pub struct TarsServer {
    /// Server configuration
    config: TarsServerConfig,
    /// Protocol handler
    protocol: Arc<dyn ServerProtocolHandler>,
    /// Close flag
    closed: AtomicBool,
    /// Number of active connections
    num_conn: AtomicI32,
    /// Number of active invokes
    num_invoke: AtomicI32,
    /// Monotonic epoch base for lock-free millisecond timestamps
    epoch: Instant,
    /// Last invoke timestamp in milliseconds since `epoch` (used by `is_zombie`)
    last_invoke_ms: AtomicU64,
    /// Monotonic connection ID generator
    next_conn_id: AtomicU64,
    /// Active TCP/TLS connections for broadcasting `get_close_msg()` on shutdown
    active_conns: Mutex<HashMap<u64, ActiveConn>>,
    /// Shutdown notifier to wake accept/recv loops and connections immediately
    shutdown_notify: Notify,
}

impl TarsServer {
    /// Create a new TarsServer
    pub fn new(protocol: Arc<dyn ServerProtocolHandler>, config: TarsServerConfig) -> Arc<Self> {
        Arc::new(Self {
            config,
            protocol,
            closed: AtomicBool::new(false),
            num_conn: AtomicI32::new(0),
            num_invoke: AtomicI32::new(0),
            epoch: Instant::now(),
            last_invoke_ms: AtomicU64::new(0),
            next_conn_id: AtomicU64::new(1),
            active_conns: Mutex::new(HashMap::new()),
            shutdown_notify: Notify::new(),
        })
    }

    #[inline]
    fn touch_last_invoke(&self, now: Instant) {
        touch_atomic_ms(&self.last_invoke_ms, self.epoch, now);
    }

    /// Return server configuration (matching TarsGo `GetConfig`)
    pub fn config(&self) -> &TarsServerConfig {
        &self.config
    }

    /// Start listening and serving according to `config.proto` (`"tcp"`, `"ssl"`, or `"udp"`).
    ///
    /// Integrates with `grace::create_tcp_listener` / `grace::create_udp_socket` for
    /// seamless Unix FD inheritance on graceful restart.
    pub async fn serve(self: Arc<Self>) -> Result<()> {
        if self.config.is_udp() {
            let socket = create_udp_socket(&self.config.address).await?;
            let _fd_guard = ListenFdGuard {
                proto: "udp",
                addr: self.config.address.clone(),
            };
            self.serve_udp_socket(socket).await
        } else {
            let listener = create_tcp_listener(&self.config.address).await?;
            let _fd_guard = ListenFdGuard {
                proto: "tcp",
                addr: self.config.address.clone(),
            };
            self.serve_listener(listener).await
        }
    }

    /// Serve UDP datagrams using an already-bound `UdpSocket` (matching `TarsGo/tars/transport/udphandler.go`).
    pub async fn serve_udp_socket(self: Arc<Self>, socket: UdpSocket) -> Result<()> {
        let local_addr = socket.local_addr()?;
        info!("UDP server listening on {}", local_addr);

        self.num_conn.fetch_add(1, Ordering::AcqRel);
        let _conn_guard = ConnGuard(Arc::clone(&self));

        let socket = Arc::new(socket);
        let mut buf = vec![0u8; UDP_BUF_SIZE];

        loop {
            if self.closed.load(Ordering::Acquire) {
                break;
            }

            let recv_res = tokio::select! {
                _ = self.shutdown_notify.notified() => break,
                res = socket.recv_from(&mut buf) => res,
            };

            match recv_res {
                Ok((n, peer_addr)) => {
                    if n == 0 {
                        continue;
                    }
                    let pkg = bytes::Bytes::copy_from_slice(&buf[..n]);
                    let recv_pkg_ts = now_unix_ms();
                    let now_inst = Instant::now();

                    // Enforce max_invoke only when > 0 (0 = unlimited, matching TarsGo)
                    let prev = self.num_invoke.fetch_add(1, Ordering::AcqRel);
                    if self.config.max_invoke > 0 && prev >= self.config.max_invoke {
                        self.num_invoke.fetch_sub(1, Ordering::AcqRel);
                        warn!(
                            "UDP max invoke limit ({}) reached, sending OVERLOAD to {}",
                            self.config.max_invoke, peer_addr
                        );
                        let overload = self.protocol.invoke_overload(&pkg);
                        if !overload.is_empty() {
                            let _ = optional_timeout(
                                self.config.write_timeout,
                                socket.send_to(&overload, peer_addr),
                            )
                            .await;
                        }
                        continue;
                    }

                    self.touch_last_invoke(now_inst);

                    let server = Arc::clone(&self);
                    let sock = Arc::clone(&socket);
                    tokio::spawn(async move {
                        let _guard = InvokeGuard {
                            server: Arc::clone(&server),
                            conn_in_flight: None,
                        };

                        let client_ip: Arc<str> = Arc::from(peer_addr.ip().to_string());
                        let mut ctx = Context::new_server(
                            client_ip,
                            peer_addr.port(),
                            recv_pkg_ts,
                            now_inst,
                        );

                        let response = optional_timeout(
                            server.config.handle_timeout,
                            server.protocol.invoke_packet_bytes(&mut ctx, pkg.clone()),
                        )
                        .await
                        .unwrap_or_else(|_| PacketBuf::from(server.protocol.invoke_timeout(&pkg)));

                        if ctx.packet_type_mut() == consts::TARS_ONEWAY || response.is_empty() {
                            return;
                        }

                        let bytes = response.to_bytes();
                        if let Err(e) = optional_timeout(
                            server.config.write_timeout,
                            sock.send_to(&bytes, peer_addr),
                        )
                        .await
                        {
                            warn!("UDP write timeout to {}: {:?}", peer_addr, e);
                        }
                    });
                }
                Err(e) => {
                    if self.closed.load(Ordering::Acquire) {
                        break;
                    }
                    warn!("UDP recv_from error on {}: {}", local_addr, e);
                }
            }
        }

        // Wait for in-flight UDP invokes to finish up to gracedown_timeout
        let deadline = Instant::now() + self.config.gracedown_timeout;
        while self.num_invoke.load(Ordering::Acquire) > 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        Ok(())
    }

    /// Serve TCP/TLS using an already-bound `TcpListener` (useful for binding ephemeral ports `:0`)
    pub async fn serve_listener(self: Arc<Self>, listener: TcpListener) -> Result<()> {
        let local_addr = listener.local_addr()?;

        // Create TLS acceptor if SSL proto is configured OR tls_config is explicitly provided
        let tls_acceptor = if self.config.is_ssl() || self.config.tls_config.is_some() {
            let tls_config = self
                .config
                .tls_config
                .as_ref()
                .ok_or_else(|| TarsError::Config("TLS config not set for SSL server".into()))?;
            info!("Server listening on {} (TLS enabled)", local_addr);
            Some(TlsAcceptor::from(tls_config.clone()))
        } else {
            info!("Server listening on {}", local_addr);
            None
        };

        loop {
            if self.closed.load(Ordering::Acquire) {
                break;
            }

            let accept_res = tokio::select! {
                _ = self.shutdown_notify.notified() => break,
                res = optional_timeout(self.config.accept_timeout, listener.accept()) => res,
            };

            match accept_res {
                Ok(Ok((stream, addr))) => {
                    // Enforce max connection limit (S6)
                    let prev_conn = self.num_conn.fetch_add(1, Ordering::AcqRel);
                    if self.config.max_conn > 0 && prev_conn >= self.config.max_conn {
                        self.num_conn.fetch_sub(1, Ordering::AcqRel);
                        warn!(
                            "Max connection limit ({}) reached, rejecting {}",
                            self.config.max_conn, addr
                        );
                        drop(stream);
                        continue;
                    }

                    let server = Arc::clone(&self);
                    let tls_acceptor = tls_acceptor.clone();

                    tokio::spawn(async move {
                        let _conn_guard = ConnGuard(Arc::clone(&server));

                        // Apply TCP socket options (buffer sizes, nodelay, keepalive)
                        apply_tcp_socket_options(
                            &stream,
                            server.config.tcp_read_buffer,
                            server.config.tcp_write_buffer,
                            server.config.tcp_no_delay,
                            true,
                        );

                        let result = if let Some(acceptor) = tls_acceptor {
                            // TLS handshake timeout: use accept_timeout if > 0, else 10s fallback
                            let handshake_timeout = if server.config.accept_timeout.is_zero() {
                                Duration::from_secs(10)
                            } else {
                                server.config.accept_timeout.max(Duration::from_secs(5))
                            };
                            match tokio::time::timeout(handshake_timeout, acceptor.accept(stream))
                                .await
                            {
                                Ok(Ok(tls_stream)) => {
                                    debug!("TLS connection established from {}", addr);
                                    let (read_half, write_half) = tokio::io::split(tls_stream);
                                    Arc::clone(&server)
                                        .handle_connection_generic(read_half, write_half, addr)
                                        .await
                                }
                                Ok(Err(e)) => {
                                    warn!("TLS handshake failed from {}: {}", addr, e);
                                    Err(TarsError::Config(format!("TLS handshake failed: {}", e)))
                                }
                                Err(_) => {
                                    warn!("TLS handshake timed out from {}", addr);
                                    Err(TarsError::Timeout(handshake_timeout.as_millis() as u64))
                                }
                            }
                        } else {
                            Arc::clone(&server).handle_connection(stream, addr).await
                        };

                        if let Err(e) = result {
                            debug!("Connection error from {}: {}", addr, e);
                        }
                    });
                }
                Ok(Err(e)) => {
                    warn!("Accept error: {}", e);
                }
                Err(_) => {
                    // Accept poll timeout, loop to re-check closed flag
                    continue;
                }
            }
        }

        Ok(())
    }

    /// Handle a single TCP connection
    async fn handle_connection(self: Arc<Self>, stream: TcpStream, addr: SocketAddr) -> Result<()> {
        debug!("New connection from {}", addr);
        let (read_half, write_half) = stream.into_split();
        self.handle_connection_generic(read_half, write_half, addr)
            .await
    }

    /// Single-task connection driver with optimistic inline polling, batched scatter-gather
    /// `write_vectored` (`writev`), automatic promotion of `Poll::Pending` futures to
    /// `tokio::spawn`, lock-free activity tracking, and graceful `_reconnect_` drain.
    async fn handle_connection_generic<R, W>(
        self: Arc<Self>,
        mut read_half: R,
        mut write_half: W,
        addr: SocketAddr,
    ) -> Result<()>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let queue_cap = self.config.queue_cap.clamp(64, 10_000_000);
        let (resp_tx, mut resp_rx) = mpsc::channel::<PacketBuf>(queue_cap);
        let write_timeout = self.config.write_timeout;
        let handle_timeout = self.config.handle_timeout;
        let read_timeout = self.config.read_timeout;
        let idle_timeout = self.config.idle_timeout;
        let max_invoke = self.config.max_invoke;

        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let close_sent = Arc::new(AtomicBool::new(false));
        self.active_conns.lock().insert(
            conn_id,
            ActiveConn {
                tx: resp_tx.clone(),
                close_sent: Arc::clone(&close_sent),
            },
        );

        let client_ip: Arc<str> = Arc::from(addr.ip().to_string());
        let client_port = addr.port();
        let mut accumulated = BytesMut::with_capacity(65536);
        let mut inline_batch: Vec<PacketBuf> = Vec::with_capacity(MAX_PACKET_BATCH);
        let mut reusable_ctx: Option<Context> = None;

        let last_activity_ms = Arc::new(AtomicU64::new(
            self.epoch.elapsed().as_millis() as u64,
        ));
        let conn_in_flight = Arc::new(AtomicI32::new(0));

        // Reuse ONE Sleep allocation for idle timeout checks across the entire connection lifetime
        // instead of allocating and registering a fresh timer on every read iteration.
        let mut idle_sleep: Option<Pin<Box<tokio::time::Sleep>>> = if idle_timeout.is_zero() {
            None
        } else {
            Some(Box::pin(tokio::time::sleep(idle_timeout)))
        };

        let mut read_sleep: Option<Pin<Box<tokio::time::Sleep>>> = if read_timeout.is_zero() {
            None
        } else {
            Some(Box::pin(tokio::time::sleep(read_timeout)))
        };

        let send_close_once = |tx: &mpsc::Sender<PacketBuf>, batch: &mut Vec<PacketBuf>| {
            if !close_sent.swap(true, Ordering::AcqRel) {
                let close_msg = self.protocol.get_close_msg();
                if !close_msg.is_empty() {
                    let pkt = PacketBuf::from(close_msg);
                    batch.push(pkt);
                }
            }
            let _ = tx;
        };

        let read_result: Result<()> = 'conn_loop: loop {
            if self.closed.load(Ordering::Acquire) {
                send_close_once(&resp_tx, &mut inline_batch);
                break 'conn_loop Ok(());
            }

            if accumulated.capacity() - accumulated.len() < 16384 {
                accumulated.reserve(65536);
            }

            if let Some(ref mut rs) = read_sleep {
                rs.as_mut().reset(tokio::time::Instant::now() + read_timeout);
            }

            enum ConnEvent {
                Shutdown,
                Read(std::io::Result<usize>),
                ReadTimeout,
                SlowResponseReady,
                SlowResponseClosed,
                IdleTick,
            }

            let event = tokio::select! {
                biased;
                _ = self.shutdown_notify.notified() => ConnEvent::Shutdown,
                res = read_half.read_buf(&mut accumulated) => ConnEvent::Read(res),
                maybe_rsp = resp_rx.recv() => match maybe_rsp {
                    Some(first) => {
                        inline_batch.clear();
                        inline_batch.push(first);
                        ConnEvent::SlowResponseReady
                    }
                    None => ConnEvent::SlowResponseClosed,
                },
                _ = async {
                    match read_sleep.as_mut() {
                        Some(s) => s.as_mut().await,
                        None => std::future::pending::<()>().await,
                    }
                } => ConnEvent::ReadTimeout,
                _ = async {
                    match idle_sleep.as_mut() {
                        Some(s) => s.as_mut().await,
                        None => std::future::pending::<()>().await,
                    }
                } => ConnEvent::IdleTick,
            };

            match event {
                ConnEvent::Shutdown => {
                    send_close_once(&resp_tx, &mut inline_batch);
                    break 'conn_loop Ok(());
                }
                ConnEvent::SlowResponseReady => {
                    while inline_batch.len() < MAX_PACKET_BATCH {
                        match resp_rx.try_recv() {
                            Ok(next) => inline_batch.push(next),
                            Err(_) => break,
                        }
                    }
                    match optional_timeout(
                        write_timeout,
                        write_packet_batch(&mut write_half, &mut inline_batch),
                    )
                    .await
                    {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            debug!("Write I/O error to {}: {}", addr, e);
                            break 'conn_loop Ok(());
                        }
                        Err(_) => {
                            warn!("Write timeout to {}, closing connection", addr);
                            break 'conn_loop Ok(());
                        }
                    }
                    inline_batch.clear();
                }
                ConnEvent::SlowResponseClosed => {
                    break 'conn_loop Ok(());
                }
                ConnEvent::IdleTick => {
                    let elapsed = elapsed_since_atomic_ms(&last_activity_ms, self.epoch);
                    if accumulated.is_empty()
                        && conn_in_flight.load(Ordering::Acquire) == 0
                        && elapsed >= idle_timeout
                    {
                        debug!("Connection idle from {}, closing", addr);
                        break 'conn_loop Ok(());
                    }
                    if let Some(ref mut s) = idle_sleep {
                        let next_wait = if elapsed >= idle_timeout {
                            idle_timeout
                                .min(Duration::from_millis(100))
                                .max(Duration::from_millis(10))
                        } else {
                            idle_timeout - elapsed
                        };
                        s.as_mut().reset(tokio::time::Instant::now() + next_wait);
                    }
                }
                ConnEvent::ReadTimeout => {
                    if !idle_timeout.is_zero()
                        && accumulated.is_empty()
                        && conn_in_flight.load(Ordering::Acquire) == 0
                        && elapsed_since_atomic_ms(&last_activity_ms, self.epoch) >= idle_timeout
                    {
                        debug!("Connection idle from {}, closing", addr);
                        break 'conn_loop Ok(());
                    }
                }
                ConnEvent::Read(Ok(0)) => {
                    debug!("Connection closed by {}", addr);
                    break 'conn_loop Ok(());
                }
                ConnEvent::Read(Ok(_n)) => {
                    let batch_now = Instant::now();
                    let batch_unix_ms = now_unix_ms();
                    touch_atomic_ms(&last_activity_ms, self.epoch, batch_now);
                    let mut touched_invoke = false;

                    // Parse complete frames in bounded batches so large pipelined bursts flush
                    // regularly via `write_vectored` without inflating tail latency.
                    'parse_batches: loop {
                        inline_batch.clear();
                        let mut inline_batch_bytes = 0usize;
                        let mut hit_batch_limit = false;

                        loop {
                            let (pkg_len, status) = self.protocol.parse_package(&accumulated);
                            match status {
                                PackageStatus::Full => {
                                    let pkg = accumulated.split_to(pkg_len).freeze();

                                    // Enforce max_invoke only when > 0 (0 = unlimited)
                                    let inline_guard = if max_invoke > 0 {
                                        let prev = self.num_invoke.fetch_add(1, Ordering::AcqRel);
                                        if prev >= max_invoke {
                                            self.num_invoke.fetch_sub(1, Ordering::AcqRel);
                                            warn!(
                                                "Max invoke limit ({}) reached, sending OVERLOAD to {}",
                                                max_invoke, addr
                                            );
                                            let overload = self.protocol.invoke_overload(&pkg);
                                            if !overload.is_empty() {
                                                inline_batch_bytes += overload.len();
                                                inline_batch.push(PacketBuf::from(overload));
                                            }
                                            if inline_batch.len() >= MAX_PACKET_BATCH
                                                || inline_batch_bytes >= MAX_INLINE_BATCH_BYTES
                                            {
                                                hit_batch_limit = true;
                                                break;
                                            }
                                            continue;
                                        }
                                        Some(InlineInvokeGuard(&self.num_invoke))
                                    } else {
                                        None
                                    };

                                    if !touched_invoke {
                                        self.touch_last_invoke(batch_now);
                                        touched_invoke = true;
                                    }

                                    let ctx = match reusable_ctx.take() {
                                        Some(mut c) => {
                                            c.reset_for_server(
                                                &client_ip,
                                                client_port,
                                                batch_unix_ms,
                                                batch_now,
                                            );
                                            c
                                        }
                                        None => Context::new_server(
                                            Arc::clone(&client_ip),
                                            client_port,
                                            batch_unix_ms,
                                            batch_now,
                                        ),
                                    };

                                    // Keep an O(1) Bytes refcount clone only if handle_timeout > 0
                                    // needs `pkg` to synthesize a timeout response on Pending timeout.
                                    let pkg_for_timeout = if handle_timeout.is_zero() {
                                        None
                                    } else {
                                        Some(pkg.clone())
                                    };

                                    let mut fut =
                                        Arc::clone(&self.protocol).invoke_packet_owned(ctx, pkg);
                                    let mut poll_cx = std::task::Context::from_waker(noop_waker());

                                    match fut.as_mut().poll(&mut poll_cx) {
                                        Poll::Ready((mut done_ctx, response)) => {
                                            // Fast path: 0 tokio::spawn, 0 mpsc, 0 timer wheel!
                                            drop(inline_guard);
                                            if done_ctx.packet_type_mut() != consts::TARS_ONEWAY
                                                && !response.is_empty()
                                            {
                                                inline_batch_bytes += response.len();
                                                inline_batch.push(response);
                                            }
                                            reusable_ctx = Some(done_ctx);
                                        }
                                        Poll::Pending => {
                                            // Slow / async path: seamlessly promote to tokio::spawn
                                            if let Some(g) = inline_guard {
                                                // Transfer the already-incremented `num_invoke` into InvokeGuard
                                                std::mem::forget(g);
                                            } else {
                                                self.num_invoke.fetch_add(1, Ordering::AcqRel);
                                            }
                                            conn_in_flight.fetch_add(1, Ordering::AcqRel);

                                            let server = Arc::clone(&self);
                                            let tx = resp_tx.clone();
                                            let cif = Arc::clone(&conn_in_flight);
                                            let la = Arc::clone(&last_activity_ms);
                                            let epoch = self.epoch;
                                            tokio::spawn(async move {
                                                let _guard = InvokeGuard {
                                                    server: Arc::clone(&server),
                                                    conn_in_flight: Some(cif),
                                                };
                                                let (mut done_ctx, response) =
                                                    match optional_timeout(handle_timeout, fut)
                                                        .await
                                                    {
                                                        Ok((c, r)) => (c, r),
                                                        Err(_) => {
                                                            let c = Context::new();
                                                            let raw = pkg_for_timeout
                                                                .as_deref()
                                                                .unwrap_or(&[]);
                                                            let r = PacketBuf::from(
                                                                server
                                                                    .protocol
                                                                    .invoke_timeout(raw),
                                                            );
                                                            (c, r)
                                                        }
                                                    };
                                                touch_atomic_ms(&la, epoch, Instant::now());
                                                if done_ctx.packet_type_mut() != consts::TARS_ONEWAY
                                                    && !response.is_empty()
                                                {
                                                    let _ = tx.send(response).await;
                                                }
                                            });
                                        }
                                    }

                                    if inline_batch.len() >= MAX_PACKET_BATCH
                                        || inline_batch_bytes >= MAX_INLINE_BATCH_BYTES
                                    {
                                        hit_batch_limit = true;
                                        break;
                                    }
                                }
                                PackageStatus::Less => break,
                                PackageStatus::Error => {
                                    error!("Package parse error from {}", addr);
                                    break 'conn_loop Err(TarsError::Protocol(
                                        "package parse error".into(),
                                    ));
                                }
                            }
                        }

                        // Coalesce any ready slow-task responses into the same `writev` syscall
                        while inline_batch.len() < MAX_PACKET_BATCH {
                            match resp_rx.try_recv() {
                                Ok(next) => inline_batch.push(next),
                                Err(_) => break,
                            }
                        }

                        if !inline_batch.is_empty() {
                            match optional_timeout(
                                write_timeout,
                                write_packet_batch(&mut write_half, &mut inline_batch),
                            )
                            .await
                            {
                                Ok(Ok(())) => {}
                                Ok(Err(e)) => {
                                    debug!("Write I/O error to {}: {}", addr, e);
                                    break 'conn_loop Ok(());
                                }
                                Err(_) => {
                                    warn!("Write timeout to {}, closing connection", addr);
                                    break 'conn_loop Ok(());
                                }
                            }
                            inline_batch.clear();
                        }

                        if !hit_batch_limit {
                            break 'parse_batches;
                        }
                    }
                }
                ConnEvent::Read(Err(e)) => {
                    debug!("Read error from {}: {}", addr, e);
                    break 'conn_loop Ok(());
                }
            }
        };

        // Remove from active connection registry and drop our sender; drain any pending
        // `_reconnect_` frame and slow-task responses before shutting down `write_half`.
        self.active_conns.lock().remove(&conn_id);
        drop(resp_tx);

        let drain_timeout = self.config.gracedown_timeout;
        let _ = optional_timeout(drain_timeout, async {
            if !inline_batch.is_empty() {
                if write_packet_batch(&mut write_half, &mut inline_batch)
                    .await
                    .is_err()
                {
                    let _ = write_half.shutdown().await;
                    return;
                }
                inline_batch.clear();
            }
            while let Some(first) = resp_rx.recv().await {
                inline_batch.clear();
                inline_batch.push(first);
                while inline_batch.len() < MAX_PACKET_BATCH {
                    match resp_rx.try_recv() {
                        Ok(next) => inline_batch.push(next),
                        Err(_) => break,
                    }
                }
                if write_packet_batch(&mut write_half, &mut inline_batch)
                    .await
                    .is_err()
                {
                    break;
                }
            }
            let _ = write_half.shutdown().await;
        })
        .await;

        let ctx = Context::new_server(client_ip, client_port, now_unix_ms(), Instant::now());
        self.protocol.do_close(&ctx);

        read_result
    }

    /// Check if server is closed
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Get connection count
    pub fn connection_count(&self) -> i32 {
        self.num_conn.load(Ordering::Relaxed)
    }

    /// Get invoke count
    pub fn invoke_count(&self) -> i32 {
        self.num_invoke.load(Ordering::Relaxed)
    }

    /// Check whether the server is hung ("zombie") because `max_invoke` is saturated
    /// and no new invocation has been dispatched within `timeout`
    /// (matching `TarsGo/tars/transport/tarsserver.go:104-107`).
    pub fn is_zombie(&self, timeout: Duration) -> bool {
        self.config.max_invoke > 0
            && self.num_invoke.load(Ordering::Acquire) >= self.config.max_invoke
            && elapsed_since_atomic_ms(&self.last_invoke_ms, self.epoch) > timeout
    }

    /// Broadcast `protocol.get_close_msg()` (if non-empty) to all currently active TCP connections.
    fn broadcast_close_msg(&self) {
        let close_msg = self.protocol.get_close_msg();
        if close_msg.is_empty() {
            return;
        }
        let conns: Vec<(mpsc::Sender<PacketBuf>, Arc<AtomicBool>)> = self
            .active_conns
            .lock()
            .values()
            .map(|c| (c.tx.clone(), Arc::clone(&c.close_sent)))
            .collect();

        let close_pkt = PacketBuf::from(close_msg);
        for (tx, sent_flag) in conns {
            if !sent_flag.swap(true, Ordering::AcqRel) {
                let _ = tx.try_send(close_pkt.clone());
            }
        }
    }

    /// Shutdown the server gracefully using `config.gracedown_timeout` (default 60s).
    ///
    /// 1. Stops accepting new connections.
    /// 2. Broadcasts `protocol.get_close_msg()` (e.g. `_reconnect_`) to all active TCP connections.
    /// 3. Waits up to `gracedown_timeout` for both `num_invoke == 0` and all connection writers to drain.
    pub async fn shutdown(&self) {
        self.shutdown_with_timeout(self.config.gracedown_timeout)
            .await;
    }

    /// Shutdown the server gracefully with an explicit timeout override.
    pub async fn shutdown_with_timeout(&self, timeout: Duration) {
        info!("Shutting down server (timeout={:?})...", timeout);
        self.closed.store(true, Ordering::Release);

        // Broadcast `_reconnect_` / close message to all active TCP connections first
        self.broadcast_close_msg();
        self.shutdown_notify.notify_waiters();

        // Wait for both pending invokes AND per-connection writer drains (num_conn == 0)
        let start = Instant::now();
        while self.num_invoke.load(Ordering::Acquire) > 0
            || self.num_conn.load(Ordering::Acquire) > 0
        {
            if !timeout.is_zero() && start.elapsed() >= timeout {
                warn!(
                    "Shutdown timeout ({:?}) with num_invoke={}, num_conn={}, forcing close",
                    timeout,
                    self.num_invoke.load(Ordering::Acquire),
                    self.num_conn.load(Ordering::Acquire)
                );
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        info!("Server shutdown complete");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct MockHandler;

    #[async_trait::async_trait]
    impl ServerProtocolHandler for MockHandler {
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

        async fn invoke(&self, _ctx: &mut Context, _pkg: &[u8]) -> Vec<u8> {
            vec![0, 0, 0, 4]
        }

        fn invoke_timeout(&self, _pkg: &[u8]) -> Vec<u8> {
            vec![0, 0, 0, 4]
        }

        fn get_close_msg(&self) -> Vec<u8> {
            vec![]
        }

        fn do_close(&self, _ctx: &Context) {}
    }

    #[tokio::test]
    async fn test_server_creation() {
        let handler = Arc::new(MockHandler);
        let config = TarsServerConfig::tcp("127.0.0.1:0");
        let server = TarsServer::new(handler, config);

        assert!(!server.is_closed());
        assert_eq!(server.connection_count(), 0);
        assert_eq!(server.invoke_count(), 0);
        assert!(!server.is_zombie(Duration::from_secs(10)));
    }
}
