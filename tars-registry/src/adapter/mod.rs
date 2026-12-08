//! # Adapter Module
//!
//! AdapterProxy manages a connection to a single service endpoint.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, Ordering};
use dashmap::DashMap;
use parking_lot::RwLock;
use tokio::sync::oneshot;
use tracing::debug;

use tars_core::codec::PackageStatus;
use tars_core::{consts, Result};
use tars_protocol::protocol::{Protocol, RequestPacket, ResponsePacket, TarsProtocol};
use tars_protocol::Endpoint;
use tars_transport::transport::{ClientProtocol, TarsClient, TarsClientConfig};

/// Push callback function type
pub type PushCallback = Arc<dyn Fn(Vec<u8>) + Send + Sync>;

/// AdapterProxy manages connection to a single endpoint
pub struct AdapterProxy {
    /// Endpoint information
    endpoint: Endpoint,
    /// Transport client
    client: Arc<TarsClient>,
    /// Protocol handler
    protocol: Arc<TarsProtocol>,
    /// Response channels: request_id -> response sender (shared with AdapterProtocolHandler)
    responses: Arc<DashMap<i32, oneshot::Sender<ResponsePacket>>>,
    /// Fail count
    fail_count: AtomicI32,
    /// Last fail count (consecutive)
    last_fail_count: AtomicI32,
    /// Send count
    send_count: AtomicI32,
    /// Success count
    success_count: AtomicI32,
    /// Last success time (unix seconds)
    last_success_time: AtomicI64,
    /// Last block time
    last_block_time: AtomicI64,
    /// Last check time
    last_check_time: AtomicI64,
    /// Status: true = active
    status: AtomicBool,
    /// Closed flag
    closed: AtomicBool,
    /// Shared push callback (accessible from both AdapterProxy and AdapterProtocolHandler)
    push_callback: Arc<RwLock<Option<PushCallback>>>,
}

impl AdapterProxy {
    /// Create a new AdapterProxy
    pub fn new(endpoint: Endpoint, config: TarsClientConfig) -> Arc<Self> {
        let protocol = Arc::new(TarsProtocol::new());
        let address = endpoint.address();
        let responses = Arc::new(DashMap::new());
        let push_callback: Arc<RwLock<Option<PushCallback>>> = Arc::new(RwLock::new(None));

        Arc::new(Self {
            endpoint,
            client: TarsClient::new(
                &address,
                Arc::new(AdapterProtocolHandler::new(
                    Arc::clone(&responses),
                    Arc::clone(&push_callback),
                )),
                config,
            ),
            protocol,
            responses,
            fail_count: AtomicI32::new(0),
            last_fail_count: AtomicI32::new(0),
            send_count: AtomicI32::new(0),
            success_count: AtomicI32::new(0),
            last_success_time: AtomicI64::new(now_secs()),
            last_block_time: AtomicI64::new(now_secs()),
            last_check_time: AtomicI64::new(now_secs()),
            status: AtomicBool::new(true),
            closed: AtomicBool::new(false),
            push_callback,
        })
    }

    /// Set server push callback
    pub fn set_push_callback(&self, callback: PushCallback) {
        *self.push_callback.write() = Some(callback);
    }

    /// Get endpoint
    pub fn endpoint(&self) -> &Endpoint {
        &self.endpoint
    }

    /// Check if adapter is active
    pub fn is_active(&self) -> bool {
        self.status.load(Ordering::Acquire)
    }

    /// Check if adapter is closed
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Get number of pending in-flight response waiters
    pub fn pending_responses(&self) -> usize {
        self.responses.len()
    }

    /// Send a request
    pub async fn send(&self, req: &RequestPacket) -> Result<()> {
        self.send_count.fetch_add(1, Ordering::Relaxed);

        let data = self.protocol.request_pack(req)?;
        self.client.send(data).await?;

        Ok(())
    }

    /// Register response channel
    pub fn register_response(&self, request_id: i32) -> oneshot::Receiver<ResponsePacket> {
        let (tx, rx) = oneshot::channel();
        self.responses.insert(request_id, tx);
        rx
    }

    /// Unregister response channel
    pub fn unregister_response(&self, request_id: i32) {
        self.responses.remove(&request_id);
    }

    /// Handle received response
    pub fn handle_response(&self, response: ResponsePacket) {
        dispatch_response(&self.responses, &self.push_callback, response);
    }

    /// Record success
    pub fn success_add(&self) {
        self.last_success_time.store(now_secs(), Ordering::Relaxed);
        self.success_count.fetch_add(1, Ordering::Relaxed);
        self.last_fail_count.store(0, Ordering::Relaxed);
        self.status.store(true, Ordering::Release);
    }

    /// Record failure
    pub fn fail_add(&self) {
        self.last_fail_count.fetch_add(1, Ordering::Relaxed);
        self.fail_count.fetch_add(1, Ordering::Relaxed);
    }

    /// Check and update active status
    /// Returns (first_time_inactive, need_check)
    pub fn check_active(&self) -> (bool, bool) {
        if self.closed.load(Ordering::Acquire) {
            return (false, false);
        }

        let now = now_secs();

        if self.status.load(Ordering::Acquire) {
            // Active status
            let last_success = self.last_success_time.load(Ordering::Relaxed);
            let last_fail_count = self.last_fail_count.load(Ordering::Relaxed);

            // Check consecutive failures within interval
            if (now - last_success) >= consts::FAIL_INTERVAL as i64
                && last_fail_count >= consts::FAIL_N
            {
                self.status.store(false, Ordering::Release);
                self.last_block_time.store(now, Ordering::Relaxed);
                return (true, false);
            }

            // Periodic check
            let last_check = self.last_check_time.load(Ordering::Relaxed);
            if (now - last_check) >= consts::CHECK_TIME as i64 {
                self.last_check_time.store(now, Ordering::Relaxed);

                let fail_count = self.fail_count.load(Ordering::Relaxed);
                let send_count = self.send_count.load(Ordering::Relaxed);

                // Check failure ratio
                if fail_count >= consts::OVER_N
                    && send_count > 0
                    && (fail_count as f32 / send_count as f32) >= consts::FAIL_RATIO
                {
                    self.status.store(false, Ordering::Release);
                    self.last_block_time.store(now, Ordering::Relaxed);
                    return (true, false);
                }
            }

            return (false, false);
        }

        // Inactive status - check if we should try to reactivate
        let last_block = self.last_block_time.load(Ordering::Relaxed);
        if (now - last_block) >= consts::TRY_TIME_INTERVAL as i64 {
            self.last_block_time.store(now, Ordering::Relaxed);
            return (false, true);
        }

        (false, false)
    }

    /// Reset statistics
    pub fn reset(&self) {
        let now = now_secs();
        self.send_count.store(0, Ordering::Relaxed);
        self.success_count.store(0, Ordering::Relaxed);
        self.fail_count.store(0, Ordering::Relaxed);
        self.last_fail_count.store(0, Ordering::Relaxed);
        self.last_block_time.store(now, Ordering::Relaxed);
        self.last_check_time.store(now, Ordering::Relaxed);
        self.status.store(true, Ordering::Release);
    }

    /// Close the adapter
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.client.close();
        self.responses.clear();
    }
}

fn dispatch_response(
    responses: &DashMap<i32, oneshot::Sender<ResponsePacket>>,
    push_callback: &RwLock<Option<PushCallback>>,
    response: ResponsePacket,
) {
    if response.i_request_id == 0 {
        if response.s_result_desc == consts::RECONNECT_MSG {
            debug!("Received server reconnect message");
            return;
        }
        if let Some(ref callback) = *push_callback.read() {
            callback(response.s_buffer);
        }
        return;
    }

    if let Some((_, tx)) = responses.remove(&response.i_request_id) {
        let _ = tx.send(response);
    } else {
        debug!("No handler for request {}", response.i_request_id);
    }
}

/// Get current time in seconds
fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

/// Protocol handler for adapter
struct AdapterProtocolHandler {
    responses: Arc<DashMap<i32, oneshot::Sender<ResponsePacket>>>,
    push_callback: Arc<RwLock<Option<PushCallback>>>,
}

impl AdapterProtocolHandler {
    fn new(
        responses: Arc<DashMap<i32, oneshot::Sender<ResponsePacket>>>,
        push_callback: Arc<RwLock<Option<PushCallback>>>,
    ) -> Self {
        Self {
            responses,
            push_callback,
        }
    }
}

impl ClientProtocol for AdapterProtocolHandler {
    fn parse_package(&self, buff: &[u8]) -> (usize, PackageStatus) {
        tars_core::codec::parse_package(buff)
    }

    fn recv(&self, pkg: Vec<u8>) {
        let resp = match ResponsePacket::decode(&pkg) {
            Ok(r) => r,
            Err(e) => {
                debug!("Failed to decode response: {}", e);
                return;
            }
        };

        dispatch_response(&self.responses, &self.push_callback, resp);
    }

    fn on_disconnect(&self) {
        // Drop all pending oneshot senders so waiting callers fail fast with ConnectionClosed (A4)
        self.responses.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_adapter_proxy_creation() {
        let endpoint = Endpoint::tcp("127.0.0.1", 10000);
        let config = TarsClientConfig::tcp();
        let adapter = AdapterProxy::new(endpoint, config);

        assert!(adapter.is_active());
        assert!(!adapter.is_closed());
    }

    #[tokio::test]
    async fn test_adapter_statistics() {
        let endpoint = Endpoint::tcp("127.0.0.1", 10000);
        let config = TarsClientConfig::tcp();
        let adapter = AdapterProxy::new(endpoint, config);

        adapter.success_add();
        adapter.success_add();
        adapter.fail_add();

        assert_eq!(adapter.success_count.load(Ordering::SeqCst), 2);
        assert_eq!(adapter.fail_count.load(Ordering::SeqCst), 1);
    }
}
