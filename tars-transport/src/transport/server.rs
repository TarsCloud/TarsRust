//! Tars server transport implementation

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::Instant;
use std::net::SocketAddr;
use bytes::BytesMut;
use tokio::net::{TcpListener, TcpStream};
use tokio::io::{AsyncRead, AsyncWrite, AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Notify};
use parking_lot::Mutex;
use tracing::{debug, error, info, warn};
use tokio_rustls::TlsAcceptor;

use tars_core::codec::PackageStatus;
use tars_core::{Context, Result, TarsError};
use super::{TarsServerConfig, ServerProtocolHandler};

/// RAII guard to ensure `num_conn` is decremented even on panic or early return
struct ConnGuard(Arc<TarsServer>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.num_conn.fetch_sub(1, Ordering::AcqRel);
    }
}

/// RAII guard to ensure `num_invoke` is decremented even on panic or cancellation
struct InvokeGuard(Arc<TarsServer>);

impl Drop for InvokeGuard {
    fn drop(&mut self) {
        self.0.num_invoke.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Tars server for handling incoming connections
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
    /// Last invoke time across server (metrics only; idle timeout is tracked per-connection)
    last_invoke: Mutex<Instant>,
    /// Shutdown notifier to wake accept loop and connections immediately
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
            shutdown_notify: Notify::new(),
        })
    }

    /// Start listening and serving
    pub async fn serve(self: Arc<Self>) -> Result<()> {
        let listener = TcpListener::bind(&self.config.address).await?;
        self.serve_listener(listener).await
    }

    /// Serve using an already-bound `TcpListener` (useful for binding ephemeral ports `:0`)
    pub async fn serve_listener(self: Arc<Self>, listener: TcpListener) -> Result<()> {
        let local_addr = listener.local_addr()?;

        // Create TLS acceptor if SSL is enabled
        let tls_acceptor = if self.config.is_ssl() {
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
                res = tokio::time::timeout(self.config.accept_timeout, listener.accept()) => res,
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

                        let result = if let Some(acceptor) = tls_acceptor {
                            // TLS handshake with timeout (S6)
                            let _ = stream.set_nodelay(server.config.tcp_no_delay);
                            match tokio::time::timeout(
                                server.config.accept_timeout,
                                acceptor.accept(stream),
                            )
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
                                    Err(TarsError::Timeout(
                                        server.config.accept_timeout.as_millis() as u64,
                                    ))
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
        stream.set_nodelay(self.config.tcp_no_delay)?;
        let (read_half, write_half) = stream.into_split();
        self.handle_connection_generic(read_half, write_half, addr)
            .await
    }

    /// Handle connection with concurrent request dispatch, dedicated writer task,
    /// per-connection idle timeout, and zero-copy BytesMut framing (S7, P1, P2, P3, P4).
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
        let queue_cap = self.config.queue_cap.max(64);
        let (resp_tx, mut resp_rx) = mpsc::channel::<Vec<u8>>(queue_cap);
        let write_timeout = self.config.write_timeout;

        // Dedicated writer task so multiple in-flight requests on the same connection
        // can complete concurrently and write responses without head-of-line blocking (P1, P3).
        let writer_handle = tokio::spawn(async move {
            while let Some(resp) = resp_rx.recv().await {
                match tokio::time::timeout(write_timeout, write_half.write_all(&resp)).await {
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

        let mut accumulated = BytesMut::with_capacity(8192);
        // Track idle time per connection instead of using server-wide last_invoke (S7)
        let mut last_activity = Instant::now();

        let read_result: Result<()> = loop {
            if self.closed.load(Ordering::Acquire) {
                let close_msg = self.protocol.get_close_msg();
                if !close_msg.is_empty() {
                    let _ = resp_tx.try_send(close_msg);
                }
                break Ok(());
            }

            if resp_tx.is_closed() {
                debug!("Writer closed for {}, stopping reader", addr);
                break Ok(());
            }

            let read_res = tokio::select! {
                _ = self.shutdown_notify.notified() => {
                    let close_msg = self.protocol.get_close_msg();
                    if !close_msg.is_empty() {
                        let _ = resp_tx.try_send(close_msg);
                    }
                    break Ok(());
                }
                res = tokio::time::timeout(self.config.read_timeout, read_half.read_buf(&mut accumulated)) => res,
            };

            match read_res {
                Ok(Ok(0)) => {
                    debug!("Connection closed by {}", addr);
                    break Ok(());
                }
                Ok(Ok(_n)) => {
                    last_activity = Instant::now();

                    // Parse and dispatch all complete frames in buffer
                    loop {
                        let (pkg_len, status) = self.protocol.parse_package(&accumulated);
                        match status {
                            PackageStatus::Full => {
                                let pkg = accumulated.split_to(pkg_len).to_vec();

                                // Atomic concurrency check & immediate OVERLOAD (-9) reply (P2)
                                let prev = self.num_invoke.fetch_add(1, Ordering::AcqRel);
                                if prev >= self.config.max_invoke {
                                    self.num_invoke.fetch_sub(1, Ordering::AcqRel);
                                    warn!(
                                        "Max invoke limit ({}) reached, sending OVERLOAD to {}",
                                        self.config.max_invoke, addr
                                    );
                                    let overload = self.protocol.invoke_overload(&pkg);
                                    if !overload.is_empty() && resp_tx.try_send(overload).is_err() {
                                        break;
                                    }
                                    continue;
                                }

                                *self.last_invoke.lock() = Instant::now();

                                // Spawn concurrent handler for pipelined/multiplexed requests (P1)
                                let server = Arc::clone(&self);
                                let tx = resp_tx.clone();
                                tokio::spawn(async move {
                                    let _guard = InvokeGuard(Arc::clone(&server));

                                    let mut ctx = Context::new();
                                    ctx.set_client_ip(addr.ip().to_string());
                                    ctx.set_client_port(addr.port());

                                    let response = tokio::time::timeout(
                                        server.config.handle_timeout,
                                        server.protocol.invoke(&mut ctx, &pkg),
                                    )
                                    .await
                                    .unwrap_or_else(|_| server.protocol.invoke_timeout(&pkg));

                                    if !response.is_empty() {
                                        let _ = tx.send(response).await;
                                    }
                                });
                            }
                            PackageStatus::Less => break,
                            PackageStatus::Error => {
                                error!("Package parse error from {}", addr);
                                return Err(TarsError::Protocol("package parse error".into()));
                            }
                        }
                    }
                }
                Ok(Err(e)) => {
                    debug!("Read error from {}: {}", addr, e);
                    break Ok(());
                }
                Err(_) => {
                    // Read timeout - check per-connection idle time (S7)
                    if last_activity.elapsed() > self.config.idle_timeout {
                        debug!("Connection idle from {}, closing", addr);
                        break Ok(());
                    }
                }
            }
        };

        // Drop reader's sender; writer exits once all in-flight spawned handlers drop their clones
        drop(resp_tx);
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), writer_handle).await;

        let ctx = Context::new();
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

    /// Shutdown the server gracefully
    pub async fn shutdown(&self) {
        info!("Shutting down server...");
        self.closed.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();

        // Wait for pending invokes to complete
        let timeout = std::time::Duration::from_secs(30);
        let start = Instant::now();

        while self.num_invoke.load(Ordering::Acquire) > 0 {
            if start.elapsed() > timeout {
                warn!("Shutdown timeout, forcing close");
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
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
    }
}
