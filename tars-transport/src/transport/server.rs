//! Tars server transport implementation (TCP, TLS, and UDP)
//!
//! Aligns with `TarsGo/tars/transport/tarsserver.go`, `tcphandler.go`, and `udphandler.go`.

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::Arc;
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

use crate::filter::now_unix_ms;
use super::grace::{
    apply_tcp_socket_options, create_tcp_listener, create_udp_socket, unregister_listen_fd,
};
use super::{write_packet_batch, ServerProtocolHandler, TarsServerConfig, MAX_PACKET_BATCH};

/// Maximum UDP datagram payload size
const UDP_BUF_SIZE: usize = 65535;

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
    /// Last invoke time across server (used by `is_zombie`)
    last_invoke: Mutex<Instant>,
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
            last_invoke: Mutex::new(Instant::now()),
            next_conn_id: AtomicU64::new(1),
            active_conns: Mutex::new(HashMap::new()),
            shutdown_notify: Notify::new(),
        })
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
                    let pkg = buf[..n].to_vec();
                    let recv_pkg_ts = now_unix_ms();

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

                    *self.last_invoke.lock() = Instant::now();

                    let server = Arc::clone(&self);
                    let sock = Arc::clone(&socket);
                    tokio::spawn(async move {
                        let _guard = InvokeGuard {
                            server: Arc::clone(&server),
                            conn_in_flight: None,
                        };

                        let mut ctx = Context::new();
                        ctx.set_client_ip(peer_addr.ip().to_string());
                        ctx.set_client_port(peer_addr.port());
                        ctx.set_recv_pkg_ts(recv_pkg_ts);

                        let response = optional_timeout(
                            server.config.handle_timeout,
                            server.protocol.invoke(&mut ctx, &pkg),
                        )
                        .await
                        .unwrap_or_else(|_| server.protocol.invoke_timeout(&pkg));

                        if ctx.packet_type() == consts::TARS_ONEWAY || response.is_empty() {
                            return;
                        }

                        if let Err(e) = optional_timeout(
                            server.config.write_timeout,
                            sock.send_to(&response, peer_addr),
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

    /// Handle connection with concurrent request dispatch, dedicated writer task,
    /// per-connection invoke counter + idle timeout, graceful `_reconnect_` broadcast,
    /// and zero-copy BytesMut framing.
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

        let conn_id = self.next_conn_id.fetch_add(1, Ordering::Relaxed);
        let close_sent = Arc::new(AtomicBool::new(false));
        self.active_conns.lock().insert(
            conn_id,
            ActiveConn {
                tx: resp_tx.clone(),
                close_sent: Arc::clone(&close_sent),
            },
        );

        // Dedicated writer task using batched scatter-gather `write_vectored` (`writev`) so
        // multiple concurrent responses flush in one syscall and large `Composite` responses
        // avoid copying their payload buffer.
        let writer_handle = tokio::spawn(async move {
            let mut batch: Vec<PacketBuf> = Vec::with_capacity(MAX_PACKET_BATCH);
            while let Some(first) = resp_rx.recv().await {
                batch.clear();
                batch.push(first);
                while batch.len() < MAX_PACKET_BATCH {
                    match resp_rx.try_recv() {
                        Ok(next) => batch.push(next),
                        Err(_) => break,
                    }
                }
                match optional_timeout(write_timeout, write_packet_batch(&mut write_half, &mut batch))
                    .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(e)) => {
                        debug!("Write I/O error to {}: {}", addr, e);
                        break;
                    }
                    Err(_) => {
                        warn!("Write timeout to {}, closing connection", addr);
                        break;
                    }
                }
            }
            let _ = write_half.shutdown().await;
        });

        let mut accumulated = BytesMut::with_capacity(65536);
        let last_activity = Arc::new(Mutex::new(Instant::now()));
        let conn_in_flight = Arc::new(AtomicI32::new(0));

        let send_close_once = |tx: &mpsc::Sender<PacketBuf>| {
            if !close_sent.swap(true, Ordering::AcqRel) {
                let close_msg = self.protocol.get_close_msg();
                if !close_msg.is_empty() {
                    let _ = tx.try_send(PacketBuf::from(close_msg));
                }
            }
        };

        let read_result: Result<()> = 'read_loop: loop {
            if self.closed.load(Ordering::Acquire) {
                send_close_once(&resp_tx);
                break 'read_loop Ok(());
            }

            if resp_tx.is_closed() {
                debug!("Writer closed for {}, stopping reader", addr);
                break 'read_loop Ok(());
            }

            if accumulated.capacity() - accumulated.len() < 16384 {
                accumulated.reserve(65536);
            }

            // Compute independent idle deadline (decoupled from read_timeout; disabled if 0)
            let idle_sleep = async {
                if self.config.idle_timeout.is_zero() {
                    std::future::pending::<()>().await;
                } else {
                    let elapsed = last_activity.lock().elapsed();
                    let wait = if elapsed >= self.config.idle_timeout {
                        // In-flight request or partial buffer kept us alive; poll periodically
                        self.config
                            .idle_timeout
                            .min(Duration::from_millis(100))
                            .max(Duration::from_millis(10))
                    } else {
                        self.config.idle_timeout - elapsed
                    };
                    tokio::time::sleep(wait).await;
                }
            };

            enum SelectEvent {
                Shutdown,
                Read(
                    std::result::Result<
                        std::io::Result<usize>,
                        tokio::time::error::Elapsed,
                    >,
                ),
                IdleTick,
            }

            let event = tokio::select! {
                _ = self.shutdown_notify.notified() => SelectEvent::Shutdown,
                res = optional_timeout(self.config.read_timeout, read_half.read_buf(&mut accumulated)) => SelectEvent::Read(res),
                _ = idle_sleep => SelectEvent::IdleTick,
            };

            match event {
                SelectEvent::Shutdown => {
                    send_close_once(&resp_tx);
                    break 'read_loop Ok(());
                }
                SelectEvent::IdleTick => {
                    // Only close idle connection when buffer is empty AND no in-flight invokes on this conn
                    // (matching TarsGo tcphandler.go:246)
                    if accumulated.is_empty()
                        && conn_in_flight.load(Ordering::Acquire) == 0
                        && last_activity.lock().elapsed() >= self.config.idle_timeout
                    {
                        debug!("Connection idle from {}, closing", addr);
                        break 'read_loop Ok(());
                    }
                }
                SelectEvent::Read(Ok(Ok(0))) => {
                    debug!("Connection closed by {}", addr);
                    break 'read_loop Ok(());
                }
                SelectEvent::Read(Ok(Ok(_n))) => {
                    *last_activity.lock() = Instant::now();

                    // Parse and dispatch all complete frames in buffer
                    loop {
                        let (pkg_len, status) = self.protocol.parse_package(&accumulated);
                        match status {
                            PackageStatus::Full => {
                                let pkg = accumulated.split_to(pkg_len).freeze();
                                // Stamp recv_pkg_ts immediately upon receiving the package on the socket
                                let recv_pkg_ts = now_unix_ms();

                                // Atomic concurrency check (0 = unlimited, matching TarsGo)
                                let prev = self.num_invoke.fetch_add(1, Ordering::AcqRel);
                                if self.config.max_invoke > 0 && prev >= self.config.max_invoke {
                                    self.num_invoke.fetch_sub(1, Ordering::AcqRel);
                                    warn!(
                                        "Max invoke limit ({}) reached, sending OVERLOAD to {}",
                                        self.config.max_invoke, addr
                                    );
                                    let overload = self.protocol.invoke_overload(&pkg);
                                    if !overload.is_empty()
                                        && resp_tx.try_send(PacketBuf::from(overload)).is_err()
                                    {
                                        break;
                                    }
                                    continue;
                                }

                                conn_in_flight.fetch_add(1, Ordering::AcqRel);
                                *self.last_invoke.lock() = Instant::now();

                                // Spawn concurrent handler for pipelined/multiplexed requests (P1)
                                let server = Arc::clone(&self);
                                let tx = resp_tx.clone();
                                let cif = Arc::clone(&conn_in_flight);
                                let la = Arc::clone(&last_activity);
                                tokio::spawn(async move {
                                    let _guard = InvokeGuard {
                                        server: Arc::clone(&server),
                                        conn_in_flight: Some(cif),
                                    };

                                    let mut ctx = Context::new();
                                    ctx.set_client_ip(addr.ip().to_string());
                                    ctx.set_client_port(addr.port());
                                    ctx.set_recv_pkg_ts(recv_pkg_ts);

                                    let response = optional_timeout(
                                        server.config.handle_timeout,
                                        server.protocol.invoke_packet(&mut ctx, &pkg),
                                    )
                                    .await
                                    .unwrap_or_else(|_| {
                                        PacketBuf::from(server.protocol.invoke_timeout(&pkg))
                                    });

                                    *la.lock() = Instant::now();

                                    if ctx.packet_type() != consts::TARS_ONEWAY
                                        && !response.is_empty()
                                    {
                                        let _ = tx.send(response).await;
                                    }
                                });
                            }
                            PackageStatus::Less => break,
                            PackageStatus::Error => {
                                error!("Package parse error from {}", addr);
                                break 'read_loop Err(TarsError::Protocol(
                                    "package parse error".into(),
                                ));
                            }
                        }
                    }
                }
                SelectEvent::Read(Ok(Err(e))) => {
                    debug!("Read error from {}: {}", addr, e);
                    break 'read_loop Ok(());
                }
                SelectEvent::Read(Err(_)) => {
                    // Read timeout elapsed - check idle condition if idle_timeout is enabled
                    if !self.config.idle_timeout.is_zero()
                        && accumulated.is_empty()
                        && conn_in_flight.load(Ordering::Acquire) == 0
                        && last_activity.lock().elapsed() >= self.config.idle_timeout
                    {
                        debug!("Connection idle from {}, closing", addr);
                        break 'read_loop Ok(());
                    }
                }
            }
        };

        // Remove from active connection registry and drop reader's sender;
        // writer exits cleanly once all in-flight spawned handlers drop their clones and flush.
        self.active_conns.lock().remove(&conn_id);
        drop(resp_tx);

        let drain_timeout = self.config.gracedown_timeout;
        let _ = optional_timeout(drain_timeout, writer_handle).await;

        let ctx = Context::new();
        ctx.set_client_ip(addr.ip().to_string());
        ctx.set_client_port(addr.port());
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
            && self.last_invoke.lock().elapsed() > timeout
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
