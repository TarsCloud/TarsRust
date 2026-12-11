//! # Adapter Module
//!
//! `AdapterProxy` manages a connection to a single service endpoint, aligned with
//! `TarsGo/tars/adapter.go` and `tars/endpointmanager.go:281-355`.

use std::sync::atomic::{AtomicBool, AtomicI16, AtomicI32, AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use dashmap::DashMap;
use parking_lot::RwLock;
use tokio::sync::oneshot;
use tracing::{debug, info};

use tars_core::codec::PackageStatus;
use tars_core::{consts, Result};
use tars_protocol::protocol::{Protocol, RequestPacket, ResponsePacket, TarsProtocol};
use tars_protocol::Endpoint;
use tars_transport::transport::{ClientProtocol, TarsClient, TarsClientConfig};

/// Push callback function type
pub type PushCallback = Arc<dyn Fn(Vec<u8>) + Send + Sync>;

/// Pending response slot tracking whether the request was actually enqueued onto a `TarsClient`
/// so timeout/cancellation cleanup decrements `invoke_num` on the exact client that sent it.
struct PendingResponse {
    tx: oneshot::Sender<ResponsePacket>,
    sent_client: Option<Arc<TarsClient>>,
    sent_client_id: Option<u64>,
}

/// Shared state between `AdapterProxy` and its active `AdapterProtocolHandler`.
struct AdapterShared {
    address: String,
    client_config: TarsClientConfig,
    /// `(client_id, client)` pair updated atomically on `_reconnect_` swap
    client: Arc<RwLock<(u64, Arc<TarsClient>)>>,
    active_client_id: Arc<AtomicU64>,
    protocol: Arc<RwLock<Arc<dyn Protocol>>>,
    responses: Arc<DashMap<i32, PendingResponse>>,
    push_callback: Arc<RwLock<Option<PushCallback>>>,
    closed: Arc<AtomicBool>,
}

impl AdapterShared {
    fn new_handler(self: &Arc<Self>, client_id: u64) -> Arc<AdapterProtocolHandler> {
        Arc::new(AdapterProtocolHandler {
            shared: Arc::downgrade(self),
            client_id,
            responses: Arc::clone(&self.responses),
            push_callback: Arc::clone(&self.push_callback),
            protocol: Arc::clone(&self.protocol),
        })
    }

    /// Count how many in-flight responses are currently waiting on `client_id`.
    fn pending_for_client(&self, client_id: u64) -> i32 {
        self.responses
            .iter()
            .filter(|entry| entry.value().sent_client_id == Some(client_id))
            .count() as i32
    }

    /// Atomically swap the underlying `TarsClient` with a fresh connection and spawn
    /// `old_client.grace_close(idle_timeout)` so in-flight RPCs drain cleanly
    /// (matching `TarsGo/tars/adapter.go:206-216`).
    fn handle_reconnect(self: &Arc<Self>, source_client_id: Option<u64>) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        info!("Received _reconnect_ for {}, swapping TarsClient", self.address);

        let next_id = self.active_client_id.fetch_add(1, Ordering::AcqRel) + 1;
        let new_handler = self.new_handler(next_id);
        let new_client = TarsClient::new(&self.address, new_handler, self.client_config.clone());

        let (old_id, old_client) = {
            let mut guard = self.client.write();
            std::mem::replace(&mut *guard, (next_id, new_client))
        };

        // Compensate for `TarsClient` decrementing `invoke_num` when receiving the
        // server-initiated `_reconnect_` frame, so `grace_close` drains all genuinely
        // in-flight RPCs on `old_client` before closing the socket.
        let expected_pending = self.pending_for_client(source_client_id.unwrap_or(old_id));
        if expected_pending > old_client.invoke_count() {
            old_client.inc_invoke_num();
        }

        let drain_timeout = if self.client_config.idle_timeout.is_zero() {
            Duration::from_millis(consts::DEFAULT_IDLE_TIMEOUT)
        } else {
            self.client_config.idle_timeout
        };

        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::spawn(async move {
                old_client.grace_close(drain_timeout).await;
            });
        } else {
            old_client.close();
        }
    }
}

/// AdapterProxy manages connection to a single endpoint
pub struct AdapterProxy {
    /// Endpoint information
    endpoint: Endpoint,
    /// Shared transport/protocol/reconnect state
    shared: Arc<AdapterShared>,
    /// Self weak reference for starting background tasks from `&self` methods
    self_weak: Weak<Self>,
    /// Optional servant name used in keep-alive `tars_ping` packets
    servant_name: RwLock<String>,
    /// Protocol version used in keep-alive `tars_ping` packets
    protocol_version: AtomicI16,
    /// Timeout (ms) used in keep-alive `tars_ping` packets
    keep_alive_timeout_ms: AtomicI32,
    /// Minimum keep-alive interval in milliseconds (0 = send whenever triggered)
    keep_alive_interval_ms: AtomicI64,
    /// Guard ensuring `auto_keep_alive` background task is started at most once
    auto_keep_alive_started: AtomicBool,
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
    /// Last block time (unix seconds)
    last_block_time: AtomicI64,
    /// Last check time (unix seconds)
    last_check_time: AtomicI64,
    /// Last keep-alive time (unix seconds)
    last_keep_alive_time: AtomicI64,
    /// Status: true = active
    status: AtomicBool,
}

impl AdapterProxy {
    /// Create a new AdapterProxy with default `TarsProtocol`
    pub fn new(endpoint: Endpoint, config: TarsClientConfig) -> Arc<Self> {
        Self::with_protocol(endpoint, config, Arc::new(TarsProtocol::new()))
    }

    /// Create a new AdapterProxy with a custom [`Protocol`] hook (pack/unpack/parse_package)
    pub fn with_protocol(
        endpoint: Endpoint,
        config: TarsClientConfig,
        protocol: Arc<dyn Protocol>,
    ) -> Arc<Self> {
        let address = endpoint.address();
        let responses = Arc::new(DashMap::new());
        let push_callback: Arc<RwLock<Option<PushCallback>>> = Arc::new(RwLock::new(None));
        let closed = Arc::new(AtomicBool::new(false));
        let active_client_id = Arc::new(AtomicU64::new(1));
        let protocol_lock: Arc<RwLock<Arc<dyn Protocol>>> = Arc::new(RwLock::new(protocol));

        let shared = Arc::new_cyclic(|weak_shared: &Weak<AdapterShared>| {
            let initial_handler = Arc::new(AdapterProtocolHandler {
                shared: weak_shared.clone(),
                client_id: 1,
                responses: Arc::clone(&responses),
                push_callback: Arc::clone(&push_callback),
                protocol: Arc::clone(&protocol_lock),
            });
            let initial_client = TarsClient::new(&address, initial_handler, config.clone());
            AdapterShared {
                address: address.clone(),
                client_config: config.clone(),
                client: Arc::new(RwLock::new((1, initial_client))),
                active_client_id: Arc::clone(&active_client_id),
                protocol: Arc::clone(&protocol_lock),
                responses: Arc::clone(&responses),
                push_callback: Arc::clone(&push_callback),
                closed: Arc::clone(&closed),
            }
        });

        let now = now_secs();
        Arc::new_cyclic(|weak_self| Self {
            endpoint,
            shared,
            self_weak: weak_self.clone(),
            servant_name: RwLock::new(String::new()),
            protocol_version: AtomicI16::new(consts::TARS_VERSION),
            keep_alive_timeout_ms: AtomicI32::new(consts::DEFAULT_ASYNC_TIMEOUT as i32),
            keep_alive_interval_ms: AtomicI64::new(0),
            auto_keep_alive_started: AtomicBool::new(false),
            fail_count: AtomicI32::new(0),
            last_fail_count: AtomicI32::new(0),
            send_count: AtomicI32::new(0),
            success_count: AtomicI32::new(0),
            last_success_time: AtomicI64::new(now),
            last_block_time: AtomicI64::new(now),
            last_check_time: AtomicI64::new(now),
            last_keep_alive_time: AtomicI64::new(0),
            status: AtomicBool::new(true),
        })
    }

    /// Replace the protocol hook used to pack requests and unpack responses.
    pub fn set_protocol(&self, protocol: Arc<dyn Protocol>) {
        *self.shared.protocol.write() = protocol;
    }

    /// Set servant name used in `tars_ping` keep-alive requests.
    pub fn set_servant_name(&self, name: impl Into<String>) {
        *self.servant_name.write() = name.into();
    }

    /// Set protocol version used in `tars_ping` keep-alive requests.
    pub fn set_protocol_version(&self, version: i16) {
        self.protocol_version.store(version, Ordering::Relaxed);
    }

    /// Configure keep-alive interval in milliseconds (`0` disables throttling inside `do_keep_alive`).
    pub fn set_keep_alive_interval(&self, interval_ms: u64) {
        self.keep_alive_interval_ms
            .store(interval_ms.min(i64::MAX as u64) as i64, Ordering::Relaxed);
    }

    /// Get configured keep-alive interval in milliseconds.
    pub fn keep_alive_interval_ms(&self) -> u64 {
        self.keep_alive_interval_ms.load(Ordering::Relaxed).max(0) as u64
    }

    /// Set server push callback and automatically start background `auto_keep_alive`
    /// (matching `TarsGo/tars/adapter.go:225-236`).
    pub fn set_push_callback(&self, callback: PushCallback) {
        *self.shared.push_callback.write() = Some(callback);
        self.auto_keep_alive();
    }

    /// Start the periodic background `tars_ping` keep-alive task (at most once).
    ///
    /// Runs every `idle_timeout / 2` (or 60s if `idle_timeout` is zero) until the adapter is closed
    /// or dropped.
    pub fn auto_keep_alive(&self) {
        if self.is_closed() {
            return;
        }
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        if self
            .auto_keep_alive_started
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }

        let interval = {
            let half = self.shared.client_config.idle_timeout / 2;
            if half.is_zero() {
                Duration::from_secs(60)
            } else {
                half
            }
        };
        let weak = self.self_weak.clone();

        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            // Skip immediate tick; wait one interval before first auto keep-alive ping
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let Some(adapter) = weak.upgrade() else {
                    break;
                };
                if adapter.is_closed() {
                    break;
                }
                let _ = adapter.do_keep_alive().await;
            }
        });
    }

    /// Send a one-way `tars_ping` keep-alive request if `keep_alive_interval_ms` has elapsed
    /// (or immediately when `keep_alive_interval_ms == 0`, matching `TarsGo/tars/adapter.go:238-275`).
    ///
    /// Returns `Ok(true)` if a ping was sent, `Ok(false)` if skipped due to throttle or closed state.
    pub async fn do_keep_alive(&self) -> Result<bool> {
        if self.is_closed() {
            return Ok(false);
        }

        let now = now_secs();
        let interval_ms = self.keep_alive_interval_ms.load(Ordering::Relaxed);
        if interval_ms > 0 {
            let interval_secs = (interval_ms / 1000).max(1);
            let last = self.last_keep_alive_time.load(Ordering::Relaxed);
            if last > 0 && now - last < interval_secs {
                return Ok(false);
            }
        }
        self.last_keep_alive_time.store(now, Ordering::Relaxed);

        let mut req = RequestPacket::new();
        req.i_version = self.protocol_version.load(Ordering::Relaxed);
        req.c_packet_type = consts::TARS_ONEWAY;
        req.i_request_id = tars_util::gen_request_id();
        req.s_servant_name = self.servant_name.read().clone();
        req.s_func_name = "tars_ping".to_string();
        req.i_timeout = self.keep_alive_timeout_ms.load(Ordering::Relaxed);

        match self.send_oneway(&req).await {
            Ok(()) => {
                self.success_add();
                Ok(true)
            }
            Err(e) => {
                self.fail_add();
                Err(e)
            }
        }
    }

    /// Return the current active `TarsClient`.
    pub fn client(&self) -> Arc<TarsClient> {
        Arc::clone(&self.shared.client.read().1)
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
        self.shared.closed.load(Ordering::Acquire)
    }

    /// Get number of pending in-flight response waiters
    pub fn pending_responses(&self) -> usize {
        self.shared.responses.len()
    }

    /// Decrement in-flight invoke count on the active `TarsClient` (for timeout/cancellation cleanup).
    pub fn dec_invoke_num(&self) {
        self.client().dec_invoke_num();
    }

    /// Send a request (dispatches one-way requests via `TarsClient::send_oneway`).
    pub async fn send(&self, req: &RequestPacket) -> Result<()> {
        self.send_count.fetch_add(1, Ordering::Relaxed);

        let data = {
            let proto = self.shared.protocol.read();
            proto.request_pack_packet(req)?
        };

        let (client_id, client) = {
            let guard = self.shared.client.read();
            (guard.0, Arc::clone(&guard.1))
        };
        if req.c_packet_type == consts::TARS_ONEWAY {
            client.send_oneway_packet(data).await?;
            return Ok(());
        }

        client.send_packet(data).await?;

        // Mark pending response as sent on this exact client so timeout/cancellation
        // cleanup in `unregister_response` and `on_disconnect` act on the exact owning client.
        if let Some(mut entry) = self.shared.responses.get_mut(&req.i_request_id) {
            entry.sent_client = Some(client);
            entry.sent_client_id = Some(client_id);
        }

        Ok(())
    }

    /// Send a request, taking ownership of `req.s_buffer` to avoid copying large payloads
    /// (`>= 4 KiB`) into the outgoing `PacketBuf::Composite`.
    pub async fn send_take_body(&self, req: &mut RequestPacket) -> Result<()> {
        self.send_count.fetch_add(1, Ordering::Relaxed);

        let data = {
            let proto = self.shared.protocol.read();
            proto.request_pack_take_body(req)?
        };

        let (client_id, client) = {
            let guard = self.shared.client.read();
            (guard.0, Arc::clone(&guard.1))
        };
        if req.c_packet_type == consts::TARS_ONEWAY {
            client.send_oneway_packet(data).await?;
            return Ok(());
        }

        client.send_packet(data).await?;

        if let Some(mut entry) = self.shared.responses.get_mut(&req.i_request_id) {
            entry.sent_client = Some(client);
            entry.sent_client_id = Some(client_id);
        }

        Ok(())
    }

    /// Send a one-way request explicitly (no response expected).
    pub async fn send_oneway(&self, req: &RequestPacket) -> Result<()> {
        self.send_count.fetch_add(1, Ordering::Relaxed);
        let data = {
            let proto = self.shared.protocol.read();
            proto.request_pack_packet(req)?
        };
        let client = self.client();
        client.send_oneway_packet(data).await
    }

    /// Register response channel
    pub fn register_response(&self, request_id: i32) -> oneshot::Receiver<ResponsePacket> {
        let (tx, rx) = oneshot::channel();
        self.shared.responses.insert(
            request_id,
            PendingResponse {
                tx,
                sent_client: None,
                sent_client_id: None,
            },
        );
        rx
    }

    /// Unregister response channel.
    ///
    /// If the response had not yet arrived after a successful `send()` (e.g., timeout or future
    /// cancellation), automatically calls `dec_invoke_num()` on the client that sent the request.
    pub fn unregister_response(&self, request_id: i32) {
        if let Some((_, pending)) = self.shared.responses.remove(&request_id) {
            if let Some(sent_client) = pending.sent_client {
                sent_client.dec_invoke_num();
            }
        }
    }

    /// Handle received response (also processes `_reconnect_` swaps and non-blocking push callbacks)
    pub fn handle_response(&self, response: ResponsePacket) {
        dispatch_response(&self.shared, response, None);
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

    /// Evaluate active-state circuit-breaker checks.
    /// Returns `Some((first_time_inactive, need_check))` if currently active,
    /// or `None` if currently inactive (caller should proceed to recovery probe).
    fn check_when_active(&self, now: i64) -> Option<(bool, bool)> {
        if !self.status.load(Ordering::Acquire) {
            return None;
        }

        // Check consecutive failures within interval
        let last_success = self.last_success_time.load(Ordering::Relaxed);
        let last_fail_count = self.last_fail_count.load(Ordering::Relaxed);
        if (now - last_success) >= consts::FAIL_INTERVAL as i64
            && last_fail_count >= consts::FAIL_N
        {
            self.status.store(false, Ordering::Release);
            self.last_block_time.store(now, Ordering::Relaxed);
            return Some((true, false));
        }

        // Periodic failure-ratio check
        let last_check = self.last_check_time.load(Ordering::Relaxed);
        if (now - last_check) >= consts::CHECK_TIME as i64 {
            self.last_check_time.store(now, Ordering::Relaxed);

            let fail_count = self.fail_count.load(Ordering::Relaxed);
            let send_count = self.send_count.load(Ordering::Relaxed);

            if fail_count >= consts::OVER_N
                && send_count > 0
                && (fail_count as f32 / send_count as f32) >= consts::FAIL_RATIO
            {
                self.status.store(false, Ordering::Release);
                self.last_block_time.store(now, Ordering::Relaxed);
                return Some((true, false));
            }
        }

        Some((false, false))
    }

    /// Check and update active status (synchronous variant for non-async callers).
    /// Returns `(first_time_inactive, need_check)`.
    pub fn check_active(&self) -> (bool, bool) {
        if self.is_closed() {
            return (false, false);
        }

        let now = now_secs();
        if let Some(res) = self.check_when_active(now) {
            return res;
        }

        // Inactive status - check if we should try to reactivate
        let last_block = self.last_block_time.load(Ordering::Relaxed);
        if (now - last_block) >= consts::TRY_TIME_INTERVAL as i64 {
            self.last_block_time.store(now, Ordering::Relaxed);
            return (false, true);
        }

        (false, false)
    }

    /// Check and update active status with real connectivity probing when inactive
    /// (matching `TarsGo/tars/adapter.go:167-204`).
    ///
    /// When inactive and `TRY_TIME_INTERVAL` (30s) has elapsed, invokes `client.reconnect().await`
    /// and only returns `(false, true)` if the reconnect succeeds.
    pub async fn check_active_async(&self) -> (bool, bool) {
        if self.is_closed() {
            return (false, false);
        }

        let now = now_secs();
        if let Some(res) = self.check_when_active(now) {
            return res;
        }

        let last_block = self.last_block_time.load(Ordering::Relaxed);
        if (now - last_block) >= consts::TRY_TIME_INTERVAL as i64 {
            self.last_block_time.store(now, Ordering::Relaxed);
            let client = self.client();
            if client.reconnect().await.is_err() {
                return (false, false);
            }
            return (false, true);
        }

        (false, false)
    }

    /// Reset statistics and restore active status (matching `TarsGo/tars/adapter.go:155-165`).
    pub fn reset(&self) {
        let now = now_secs();
        self.send_count.store(0, Ordering::Relaxed);
        self.success_count.store(0, Ordering::Relaxed);
        self.fail_count.store(0, Ordering::Relaxed);
        self.last_fail_count.store(0, Ordering::Relaxed);
        self.last_success_time.store(now, Ordering::Relaxed);
        self.last_block_time.store(now, Ordering::Relaxed);
        self.last_check_time.store(now, Ordering::Relaxed);
        self.last_keep_alive_time.store(now, Ordering::Relaxed);
        self.status.store(true, Ordering::Release);
    }

    /// Close the adapter
    pub fn close(&self) {
        self.shared.closed.store(true, Ordering::Release);
        self.client().close();
        self.shared.responses.clear();
    }
}

fn dispatch_response(
    shared: &Arc<AdapterShared>,
    response: ResponsePacket,
    source_client_id: Option<u64>,
) {
    if response.i_request_id == 0 {
        if response.s_result_desc == consts::RECONNECT_MSG {
            shared.handle_reconnect(source_client_id);
            return;
        }
        // Restore `invoke_num` if a server-initiated push frame caused a spurious decrement
        if let Some(cid) = source_client_id {
            let expected = shared.pending_for_client(cid);
            let (cur_id, cur_client) = {
                let guard = shared.client.read();
                (guard.0, Arc::clone(&guard.1))
            };
            if cur_id == cid && expected > cur_client.invoke_count() {
                cur_client.inc_invoke_num();
            }
        }
        let callback = shared.push_callback.read().clone();
        if let Some(cb) = callback {
            let buf = response.s_buffer.to_vec();
            if tokio::runtime::Handle::try_current().is_ok() {
                // Run push callback on a spawned task so slow handlers never stall the recv loop
                tokio::spawn(async move {
                    cb(buf);
                });
            } else {
                cb(buf);
            }
        }
        return;
    }

    if response.c_packet_type == consts::TARS_ONEWAY {
        return;
    }

    if let Some((_, pending)) = shared.responses.remove(&response.i_request_id) {
        let _ = pending.tx.send(response);
    } else {
        debug!("No handler for request {}", response.i_request_id);
    }
}

/// Get current time in seconds
fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Protocol handler for `AdapterProxy`'s `TarsClient` instances.
///
/// Holds `Weak<AdapterShared>` (never a strong `Arc`) so `AdapterShared -> TarsClient ->
/// AdapterProtocolHandler` never forms a reference cycle on initial creation or `_reconnect_` swap.
struct AdapterProtocolHandler {
    shared: Weak<AdapterShared>,
    client_id: u64,
    responses: Arc<DashMap<i32, PendingResponse>>,
    push_callback: Arc<RwLock<Option<PushCallback>>>,
    protocol: Arc<RwLock<Arc<dyn Protocol>>>,
}

impl AdapterProtocolHandler {
    fn dispatch_decoded(&self, resp: ResponsePacket) {
        if let Some(shared) = self.shared.upgrade() {
            dispatch_response(&shared, resp, Some(self.client_id));
        } else if resp.i_request_id == 0 && resp.s_result_desc != consts::RECONNECT_MSG {
            if let Some(cb) = self.push_callback.read().clone() {
                let buf = resp.s_buffer.to_vec();
                if tokio::runtime::Handle::try_current().is_ok() {
                    tokio::spawn(async move { cb(buf) });
                } else {
                    cb(buf);
                }
            }
        } else if resp.c_packet_type != consts::TARS_ONEWAY {
            if let Some((_, pending)) = self.responses.remove(&resp.i_request_id) {
                let _ = pending.tx.send(resp);
            }
        }
    }
}

impl ClientProtocol for AdapterProtocolHandler {
    fn parse_package(&self, buff: &[u8]) -> (usize, PackageStatus) {
        self.protocol.read().parse_package(buff)
    }

    fn recv(&self, pkg: Vec<u8>) {
        let resp = match self.protocol.read().response_unpack(&pkg) {
            Ok(r) => r,
            Err(e) => {
                debug!("Failed to decode response: {}", e);
                return;
            }
        };
        self.dispatch_decoded(resp);
    }

    fn recv_bytes(&self, pkg: bytes::Bytes) {
        let resp = match self.protocol.read().response_unpack_bytes(pkg) {
            Ok(r) => r,
            Err(e) => {
                debug!("Failed to decode response: {}", e);
                return;
            }
        };
        self.dispatch_decoded(resp);
    }

    fn on_disconnect(&self) {
        // Only clear pending responses that were actually sent on this disconnecting client,
        // so a new client failing to dial during `_reconnect_` never cancels requests still
        // draining on the old client (and an old client closing never cancels new requests).
        self.responses.retain(|_, pending| match pending.sent_client_id {
            Some(cid) => cid != self.client_id,
            None => true,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_adapter_proxy_creation() {
        let endpoint = Endpoint::tcp("127.0.0.1", 10000);
        let config = TarsClientConfig::tcp();
        let adapter = AdapterProxy::new(endpoint, config);

        assert!(adapter.is_active());
        assert!(!adapter.is_closed());
    }

    #[tokio::test]
    async fn test_adapter_statistics_and_reset_recovery() {
        let endpoint = Endpoint::tcp("127.0.0.1", 10000);
        let config = TarsClientConfig::tcp();
        let adapter = AdapterProxy::new(endpoint, config);

        // Simulate enough failures to trip the circuit breaker
        for _ in 0..consts::FAIL_N {
            adapter.send_count.fetch_add(1, Ordering::Relaxed);
            adapter.fail_add();
        }
        adapter
            .last_success_time
            .store(now_secs() - consts::FAIL_INTERVAL as i64 - 1, Ordering::Relaxed);

        let (first_inactive, need_check) = adapter.check_active();
        assert!(first_inactive);
        assert!(!need_check);
        assert!(!adapter.is_active());

        // Calling reset() clears all counters and restores active status so future
        // periodic ratio checks do not immediately re-trip the adapter.
        adapter.reset();
        assert!(adapter.is_active());
        assert_eq!(adapter.send_count.load(Ordering::SeqCst), 0);
        assert_eq!(adapter.success_count.load(Ordering::SeqCst), 0);
        assert_eq!(adapter.fail_count.load(Ordering::SeqCst), 0);
        assert_eq!(adapter.last_fail_count.load(Ordering::SeqCst), 0);

        // Even after CHECK_TIME elapses, zero fail_count must remain active
        adapter
            .last_check_time
            .store(now_secs() - consts::CHECK_TIME as i64 - 1, Ordering::Relaxed);
        let (first_inactive_after, _) = adapter.check_active();
        assert!(!first_inactive_after);
        assert!(adapter.is_active());
    }

    #[tokio::test]
    async fn test_check_active_async_probes_real_connectivity() {
        // 1. Unreachable port -> reconnect probe fails -> need_check == false
        let dead_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = dead_listener.local_addr().unwrap().port();
        drop(dead_listener);

        let dead_ep = Endpoint::tcp("127.0.0.1", dead_port);
        let cfg = TarsClientConfig::tcp().with_dial_timeout(Duration::from_millis(300));
        let dead_adapter = AdapterProxy::new(dead_ep, cfg);
        dead_adapter.status.store(false, Ordering::Release);
        dead_adapter
            .last_block_time
            .store(now_secs() - consts::TRY_TIME_INTERVAL as i64 - 1, Ordering::Relaxed);

        let (first_inactive, need_check) = dead_adapter.check_active_async().await;
        assert!(!first_inactive);
        assert!(!need_check);
        dead_adapter.close();

        // 2. Live listening port -> reconnect probe succeeds -> need_check == true
        let live_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_port = live_listener.local_addr().unwrap().port();
        let accept_task = tokio::spawn(async move {
            let _ = live_listener.accept().await;
        });

        let live_ep = Endpoint::tcp("127.0.0.1", live_port);
        let cfg = TarsClientConfig::tcp().with_dial_timeout(Duration::from_secs(2));
        let live_adapter = AdapterProxy::new(live_ep, cfg);
        live_adapter.status.store(false, Ordering::Release);
        live_adapter
            .last_block_time
            .store(now_secs() - consts::TRY_TIME_INTERVAL as i64 - 1, Ordering::Relaxed);

        let (first_inactive, need_check) = live_adapter.check_active_async().await;
        assert!(!first_inactive);
        assert!(need_check);

        live_adapter.close();
        let _ = accept_task.await;
    }

    #[tokio::test]
    async fn test_reconnect_push_swaps_client_and_grace_closes_old() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let ep = Endpoint::tcp("127.0.0.1", port);
        let cfg = TarsClientConfig::tcp().with_idle_timeout(Duration::from_millis(100));
        let adapter = AdapterProxy::new(ep, cfg);

        let old_client = adapter.client();
        let old_ptr = Arc::as_ptr(&old_client);

        // Register a waiter for a new request to make sure old client close doesn't clear it
        let _rx = adapter.register_response(777);

        // Deliver `_reconnect_` push packet (i_request_id == 0, s_result_desc == "_reconnect_")
        adapter.handle_response(ResponsePacket::close_msg());

        let new_client = adapter.client();
        assert_ne!(Arc::as_ptr(&new_client), old_ptr);
        let weak_shared = Arc::downgrade(&adapter.shared);
        let weak_new_client = Arc::downgrade(&new_client);
        drop(new_client);

        // Wait for grace_close on old client to complete
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(old_client.is_closed());
        assert!(!adapter.client().is_closed());
        // Pending response registered for the adapter must NOT have been wiped by old_client closing
        assert_eq!(adapter.pending_responses(), 1);

        drop(old_client);
        adapter.close();
        drop(adapter);

        // Verify no Arc reference cycle keeps AdapterShared or the swapped TarsClient alive
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            weak_shared.upgrade().is_none(),
            "AdapterShared leaked via Arc cycle after _reconnect_"
        );
        assert!(
            weak_new_client.upgrade().is_none(),
            "swapped TarsClient leaked via Arc cycle after _reconnect_"
        );

        drop(listener);
    }

    #[tokio::test]
    async fn test_push_callback_runs_asynchronously_without_blocking() {
        let ep = Endpoint::tcp("127.0.0.1", 10000);
        let cfg = TarsClientConfig::tcp();
        let adapter = AdapterProxy::new(ep, cfg);

        let (tx, rx) = oneshot::channel();
        let tx_cell = Arc::new(parking_lot::Mutex::new(Some(tx)));
        adapter.set_push_callback(Arc::new(move |data: Vec<u8>| {
            if let Some(sender) = tx_cell.lock().take() {
                let _ = sender.send(data);
            }
        }));

        let mut push_resp = ResponsePacket::new();
        push_resp.i_request_id = 0;
        push_resp.s_buffer = bytes::Bytes::from_static(b"hello-push");
        adapter.handle_response(push_resp);

        let received = tokio::time::timeout(Duration::from_secs(2), rx)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received, b"hello-push");
        adapter.close();
    }

    #[tokio::test]
    async fn test_do_keep_alive_sends_oneway_tars_ping() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server_task = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = socket.read(&mut buf).await.unwrap();
            let req = RequestPacket::decode_framed(&buf[..n]).unwrap();
            let _ = socket.shutdown().await;
            req
        });

        let ep = Endpoint::tcp("127.0.0.1", port);
        let adapter = AdapterProxy::new(ep, TarsClientConfig::tcp());
        adapter.set_servant_name("Test.PingServer.PingObj");

        let sent = adapter.do_keep_alive().await.unwrap();
        assert!(sent);

        let received_req = tokio::time::timeout(Duration::from_secs(2), server_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(received_req.s_func_name, "tars_ping");
        assert_eq!(received_req.c_packet_type, consts::TARS_ONEWAY);
        assert_eq!(received_req.s_servant_name, "Test.PingServer.PingObj");

        adapter.close();
    }

    #[tokio::test]
    async fn test_unregister_response_decrements_invoke_num_on_timeout() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        // Server accepts connection and never replies (simulating timeout)
        let _server = tokio::spawn(async move {
            if let Ok((mut s, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf).await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });

        let ep = Endpoint::tcp("127.0.0.1", port);
        let adapter = AdapterProxy::new(ep, TarsClientConfig::tcp());

        let mut req = RequestPacket::new();
        req.i_request_id = 42;
        req.s_servant_name = "Test.Svc.Obj".to_string();
        req.s_func_name = "slow".to_string();

        let _rx = adapter.register_response(42);
        adapter.send(&req).await.unwrap();
        assert_eq!(adapter.client().invoke_count(), 1);

        // Simulate timeout cleanup
        adapter.unregister_response(42);
        assert_eq!(adapter.client().invoke_count(), 0);
        assert_eq!(adapter.pending_responses(), 0);

        adapter.close();
    }

    #[tokio::test]
    async fn test_custom_protocol_hook_and_wire_reconnect() {
        struct CountingProtocol {
            inner: TarsProtocol,
            pack_calls: AtomicI32,
            unpack_calls: AtomicI32,
        }
        impl Protocol for CountingProtocol {
            fn parse_package(&self, buff: &[u8]) -> (usize, PackageStatus) {
                self.inner.parse_package(buff)
            }
            fn request_pack(&self, req: &RequestPacket) -> Result<Vec<u8>> {
                self.pack_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.request_pack(req)
            }
            fn response_unpack(&self, pkg: &[u8]) -> Result<ResponsePacket> {
                self.unpack_calls.fetch_add(1, Ordering::SeqCst);
                self.inner.response_unpack(pkg)
            }
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let _ = sock.read(&mut buf).await.unwrap();
            // Send a real `_reconnect_` push frame over TCP
            let close_bytes = ResponsePacket::close_msg().encode().unwrap();
            sock.write_all(&close_bytes).await.unwrap();
            tokio::time::sleep(Duration::from_millis(100)).await;
        });

        let proto = Arc::new(CountingProtocol {
            inner: TarsProtocol::new(),
            pack_calls: AtomicI32::new(0),
            unpack_calls: AtomicI32::new(0),
        });
        let ep = Endpoint::tcp("127.0.0.1", port);
        let cfg = TarsClientConfig::tcp().with_idle_timeout(Duration::from_millis(80));
        let adapter = AdapterProxy::with_protocol(ep, cfg, proto.clone());
        let old_ptr = Arc::as_ptr(&adapter.client());

        // Trigger connection & custom pack
        let mut req = RequestPacket::new();
        req.c_packet_type = consts::TARS_ONEWAY;
        req.i_request_id = 1;
        req.s_func_name = "tars_ping".to_string();
        adapter.send(&req).await.unwrap();

        // Wait until `_reconnect_` swaps the underlying TarsClient
        let mut swapped = false;
        for _ in 0..40 {
            if Arc::as_ptr(&adapter.client()) != old_ptr {
                swapped = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        assert!(swapped, "expected _reconnect_ push over TCP to swap TarsClient");
        assert!(proto.pack_calls.load(Ordering::SeqCst) >= 1);
        assert!(proto.unpack_calls.load(Ordering::SeqCst) >= 1);

        adapter.close();
        let _ = server.await;
    }
}
