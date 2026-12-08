//! Tars client transport implementation

use std::sync::{Arc, Weak};
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::time::{Duration, Instant};
use bytes::BytesMut;
use tokio::net::TcpStream;
use tokio::io::{AsyncRead, AsyncWrite, AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, Notify};
use parking_lot::Mutex;
use tracing::{debug, error, warn, info};
use tokio_rustls::TlsConnector;

use tars_core::codec::PackageStatus;
use tars_core::{Result, TarsError};
use super::{TarsClientConfig, ClientProtocol};
use super::tls::parse_server_name;

/// Initial and maximum reconnect backoff durations
const INITIAL_RECONNECT_BACKOFF_MS: u64 = 50;
const MAX_RECONNECT_BACKOFF_MS: u64 = 2000;

/// Message to be sent
struct SendMessage {
    data: Vec<u8>,
}

/// Reason why an active connection loop ended
enum DisconnectReason {
    Closed,
    Idle,
}

/// Tars client for managing connection to a remote endpoint
pub struct TarsClient {
    /// Remote address
    address: String,
    /// Client configuration
    config: TarsClientConfig,
    /// Protocol handler
    protocol: Arc<dyn ClientProtocol>,
    /// Send channel
    send_tx: mpsc::Sender<SendMessage>,
    /// Close flag
    closed: AtomicBool,
    /// Number of queued/in-flight writes
    invoke_num: AtomicI32,
    /// Last activity time
    last_activity: Mutex<Instant>,
    /// Immediate shutdown notifier
    close_notify: Arc<Notify>,
    /// Reconnect wake-up notifier
    wake_notify: Arc<Notify>,
}

impl TarsClient {
    /// Create a new TarsClient
    pub fn new(
        address: &str,
        protocol: Arc<dyn ClientProtocol>,
        config: TarsClientConfig,
    ) -> Arc<Self> {
        let (send_tx, send_rx) = mpsc::channel(config.queue_len);

        let client = Arc::new(Self {
            address: address.to_string(),
            config,
            protocol,
            send_tx,
            closed: AtomicBool::new(false),
            invoke_num: AtomicI32::new(0),
            last_activity: Mutex::new(Instant::now()),
            close_notify: Arc::new(Notify::new()),
            wake_notify: Arc::new(Notify::new()),
        });

        // Hold a Weak reference in the background task so dropping all external Arc<TarsClient>
        // handles triggers Drop -> close() immediately without an Arc reference cycle (A5).
        let weak_client = Arc::downgrade(&client);
        tokio::spawn(async move {
            Self::connection_loop(weak_client, send_rx).await;
        });

        client
    }

    /// Send data to the remote endpoint
    pub async fn send(&self, data: Vec<u8>) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(TarsError::ConnectionClosed);
        }

        self.invoke_num.fetch_add(1, Ordering::AcqRel);
        *self.last_activity.lock() = Instant::now();

        if self.send_tx.send(SendMessage { data }).await.is_err() {
            self.invoke_num.fetch_sub(1, Ordering::AcqRel);
            return Err(TarsError::ConnectionClosed);
        }

        // Wake the loop if it is backing off so a newly recovered server responds promptly
        self.wake_notify.notify_one();
        Ok(())
    }

    /// Check if client is closed
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Get pending invoke count
    pub fn invoke_count(&self) -> i32 {
        self.invoke_num.load(Ordering::Relaxed)
    }

    /// Close the client immediately
    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            self.close_notify.notify_waiters();
            self.protocol.on_disconnect();
        }
    }

    /// Request immediate reconnection if currently backing off
    pub async fn reconnect(&self) -> Result<()> {
        if self.closed.load(Ordering::Acquire) {
            return Err(TarsError::ConnectionClosed);
        }
        self.wake_notify.notify_one();
        Ok(())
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

            let connect_res = client
                .connect_and_handle(&mut send_rx, &mut pending_msg)
                .await;

            match connect_res {
                Ok(DisconnectReason::Closed) => {
                    break;
                }
                Ok(DisconnectReason::Idle) => {
                    // Connection was intentionally closed due to idleness; wait until a new
                    // message arrives before dialing again (A3).
                    backoff_ms = INITIAL_RECONNECT_BACKOFF_MS;
                    drop(client);

                    let next_msg = tokio::select! {
                        _ = close_notify.notified() => None,
                        msg = send_rx.recv() => msg,
                    };
                    match next_msg {
                        Some(m) => {
                            pending_msg = Some(m);
                        }
                        None => break,
                    }
                }
                Err(e) => {
                    warn!("Connection error to {}: {}, will reconnect", client.address, e);
                    client.protocol.on_disconnect();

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
            client.protocol.on_disconnect();
        }
    }

    /// Connect and handle communication
    async fn connect_and_handle(
        &self,
        send_rx: &mut mpsc::Receiver<SendMessage>,
        pending_msg: &mut Option<SendMessage>,
    ) -> Result<DisconnectReason> {
        // Connect with timeout, abortable on close()
        let connect_fut = tokio::time::timeout(
            self.config.dial_timeout,
            TcpStream::connect(&self.address),
        );
        let tcp_stream = tokio::select! {
            _ = self.close_notify.notified() => return Ok(DisconnectReason::Closed),
            res = connect_fut => {
                res.map_err(|_| TarsError::Timeout(self.config.dial_timeout.as_millis() as u64))?
                    .map_err(TarsError::Transport)?
            }
        };

        // Set TCP options
        tcp_stream.set_nodelay(true)?;

        // Check if TLS is enabled
        if self.config.is_ssl() {
            let tls_config = self
                .config
                .tls_config
                .as_ref()
                .ok_or_else(|| TarsError::Config("TLS config not set for SSL connection".into()))?;

            let server_name = parse_server_name(&self.address)?;
            let connector = TlsConnector::from(tls_config.clone());

            info!("Establishing TLS connection to {}", self.address);

            let tls_fut = tokio::time::timeout(
                self.config.dial_timeout,
                connector.connect(server_name, tcp_stream),
            );
            let tls_stream = tokio::select! {
                _ = self.close_notify.notified() => return Ok(DisconnectReason::Closed),
                res = tls_fut => {
                    res.map_err(|_| TarsError::Timeout(self.config.dial_timeout.as_millis() as u64))?
                        .map_err(|e| TarsError::Config(format!("TLS handshake failed: {}", e)))?
                }
            };

            info!("TLS connection established to {}", self.address);

            let (read_half, write_half) = tokio::io::split(tls_stream);
            self.handle_connection(read_half, write_half, send_rx, pending_msg)
                .await
        } else {
            let (read_half, write_half) = tcp_stream.into_split();
            self.handle_connection(read_half, write_half, send_rx, pending_msg)
                .await
        }
    }

    /// Write a single message with timeout and always release `invoke_num`
    async fn write_message<W: AsyncWrite + Unpin>(
        &self,
        write_half: &mut W,
        msg: SendMessage,
    ) -> Result<()> {
        let write_timeout = self.config.write_timeout;
        let res = tokio::time::timeout(write_timeout, write_half.write_all(&msg.data)).await;
        // Always decrement queued write counter once the write attempt completes (A3)
        self.invoke_num.fetch_sub(1, Ordering::AcqRel);

        match res {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => {
                error!("Write error to {}: {}", self.address, e);
                Err(TarsError::Transport(e))
            }
            Err(_) => {
                error!("Write timeout to {}", self.address);
                Err(TarsError::Timeout(write_timeout.as_millis() as u64))
            }
        }
    }

    /// Handle read/write on established connection
    async fn handle_connection<R, W>(
        &self,
        mut read_half: R,
        mut write_half: W,
        send_rx: &mut mpsc::Receiver<SendMessage>,
        pending_msg: &mut Option<SendMessage>,
    ) -> Result<DisconnectReason>
    where
        R: AsyncRead + Unpin + Send + 'static,
        W: AsyncWrite + Unpin + Send,
    {
        // Spawn read task with zero-copy BytesMut framing (P4)
        let protocol = Arc::clone(&self.protocol);
        let read_timeout = self.config.read_timeout;

        let mut read_handle = tokio::spawn(async move {
            let mut accumulated = BytesMut::with_capacity(8192);

            loop {
                match tokio::time::timeout(read_timeout, read_half.read_buf(&mut accumulated)).await {
                    Ok(Ok(0)) => {
                        debug!("Connection closed by peer");
                        return Err(TarsError::ConnectionClosed);
                    }
                    Ok(Ok(_n)) => {
                        loop {
                            let (pkg_len, status) = protocol.parse_package(&accumulated);
                            match status {
                                PackageStatus::Full => {
                                    let pkg = accumulated.split_to(pkg_len).to_vec();
                                    protocol.recv(pkg);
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

        // Flush any message that woke us from idle
        if let Some(msg) = pending_msg.take() {
            if let Err(e) = self.write_message(&mut write_half, msg).await {
                read_handle.abort();
                return Err(e);
            }
        }

        // Write loop: monitors close_notify (A5), read_handle death (A4), send_rx, and idle timeout (A3)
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
                        Some(msg) => {
                            if let Err(e) = self.write_message(&mut write_half, msg).await {
                                break Err(e);
                            }
                        }
                        None => break Ok(DisconnectReason::Closed),
                    }
                }
                _ = tokio::time::sleep(self.config.idle_timeout) => {
                    if self.invoke_num.load(Ordering::Acquire) == 0 {
                        debug!("Connection to {} idle, closing until next request", self.address);
                        break Ok(DisconnectReason::Idle);
                    }
                }
            }
        };

        read_handle.abort();
        result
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

        fn recv(&self, _pkg: Vec<u8>) {
            // Mock implementation
        }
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
