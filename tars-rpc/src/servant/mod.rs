//! # Servant Module
//!
//! `ServantProxy` and `SharedEndpointPool` provide client-side RPC invocation,
//! endpoint management, health-checking, circuit-breaker recovery, keep-alive,
//! client filter execution, tracing/dyeing propagation, and statistics reporting,
//! aligned with `TarsGo/tars/servant.go`, `tars/endpointmanager.go`, and `tars/adapter.go`.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI16, AtomicI32, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::task::{Context as TaskContext, Poll};
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use tracing::{debug, error, warn};

use tars_core::{consts, Context, Result, TarsError};
use tars_protocol::protocol::{EndpointF, Protocol, RequestPacket, ResponsePacket};
use tars_protocol::Endpoint;
use tars_registry::adapter::{AdapterProxy, PushCallback};
use tars_registry::registry::{sort_endpoints_by_crc32, EndpointManager};
use tars_registry::stat::StatReporter;
use tars_transport::filter::{ClientFilter, Filters, InvokeFn, Message};
use tars_transport::transport::{create_client_config_with_native_roots, TarsClientConfig};
use tars_util::selector::{ConsistentHash, HashType, ModHash, Random, RoundRobin, Selector};
use tars_util::util::defaults;
use tars_util::util::trace::{SpanContext, SpanType};

/// Global request ID counter
static REQUEST_ID: AtomicI32 = AtomicI32::new(0);

/// Generate unique non-zero request ID
fn gen_request_id() -> i32 {
    loop {
        let current = REQUEST_ID.load(Ordering::Relaxed);
        let next = if current >= i32::MAX - 1 { 1 } else { current + 1 };
        if REQUEST_ID
            .compare_exchange(current, next, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
            && next != 0
        {
            return next;
        }
    }
}

/// Canonical endpoint key matching TarsGo `ep.Key` (borrows `ep.key` with 0 alloc when set).
#[inline]
fn ep_key_cow(ep: &Endpoint) -> Cow<'_, str> {
    if !ep.key.is_empty() {
        Cow::Borrowed(ep.key.as_str())
    } else {
        Cow::Owned(ep.to_endpoint_string())
    }
}

/// Canonical endpoint key matching TarsGo `ep.Key`.
fn ep_key(ep: &Endpoint) -> String {
    ep_key_cow(ep).into_owned()
}

/// Lightweight stack-allocated hash routing hint passed to selectors on the no-filter fast path,
/// avoiding `Message::new()`'s `Instant::now()` + `SystemTime::now()` overhead.
#[derive(Clone, Copy)]
struct RouteHint {
    is_hash: bool,
    hash_code: u32,
    hash_type: HashType,
}

impl Default for RouteHint {
    fn default() -> Self {
        Self {
            is_hash: false,
            hash_code: 0,
            hash_type: HashType::ModHash,
        }
    }
}

impl tars_util::selector::Message for RouteHint {
    #[inline]
    fn hash_code(&self) -> u32 {
        self.hash_code
    }

    #[inline]
    fn hash_type(&self) -> HashType {
        self.hash_type
    }

    #[inline]
    fn is_hash(&self) -> bool {
        self.is_hash
    }
}

/// Canonical sorted `EndpointF` slice for change detection.
fn canonical_endpoint_fs(endpoints: &[Endpoint]) -> Vec<EndpointF> {
    let mut epfs: Vec<EndpointF> = endpoints.iter().map(Endpoint::to_endpoint_f).collect();
    epfs.sort_by(|a, b| {
        a.host
            .cmp(&b.host)
            .then_with(|| a.port.cmp(&b.port))
            .then_with(|| a.istcp.cmp(&b.istcp))
            .then_with(|| a.set_id.cmp(&b.set_id))
            .then_with(|| a.weight.cmp(&b.weight))
            .then_with(|| a.weight_type.cmp(&b.weight_type))
    });
    epfs
}

/// Build transport config for a specific endpoint:
/// - UDP -> `"udp"` (no TLS)
/// - SSL -> `"ssl"` (uses configured per-object/global `tls_config`, falling back to native roots)
/// - TCP -> `"tcp"` (no TLS)
pub(crate) fn config_for_endpoint(
    base_config: &TarsClientConfig,
    endpoint: &Endpoint,
) -> TarsClientConfig {
    let mut cfg = base_config.clone();
    if endpoint.is_udp() {
        cfg.proto = "udp".to_string();
        cfg.tls_config = None;
    } else if endpoint.is_ssl() {
        cfg.proto = "ssl".to_string();
        if cfg.tls_config.is_none() {
            if let Ok(tls_cfg) = create_client_config_with_native_roots() {
                cfg.tls_config = Some(Arc::new(tls_cfg));
            }
        }
    } else {
        cfg.proto = "tcp".to_string();
        cfg.tls_config = None;
    }
    cfg
}

/// Source of client filters: either a standalone snapshot (`Arc<Filters>`) or a live shared
/// handle (`Arc<RwLock<Filters>>`) wired from `Application` / `Communicator`.
#[derive(Clone)]
pub(crate) enum FilterSource {
    Snapshot(Arc<Filters>),
    Shared(Arc<RwLock<Filters>>),
}

impl FilterSource {
    fn has_client_filters(&self) -> bool {
        match self {
            FilterSource::Snapshot(f) => f.has_client_filters(),
            FilterSource::Shared(lock) => lock.read().has_client_filters(),
        }
    }

    fn cached_client_chain(&self) -> Option<ClientFilter> {
        match self {
            FilterSource::Snapshot(f) => f.cached_client_filter(),
            FilterSource::Shared(lock) => lock.read().cached_client_filter(),
        }
    }
}

/// Optimistically polls `fut` once before allocating a `tokio::time::Sleep` timer.
///
/// On the 99.99% fast path where `TarsClient::send_packet_uncounted` succeeds synchronously via
/// `try_send`, this incurs zero timer wheel overhead. When the send queue is full/backpressured,
/// it enforces the exact same `deadline` as the response waiter so total RPC latency never
/// exceeds the caller's timeout budget.
struct OptimisticDeadline<F> {
    fut: F,
    deadline: tokio::time::Instant,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    timeout_ms: u64,
}

impl<F: Future<Output = Result<()>>> Future for OptimisticDeadline<F> {
    type Output = Result<()>;

    fn poll(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Self::Output> {
        // SAFETY: `fut` is structurally pinned, and `sleep` is already `Pin<Box<Sleep>>`.
        let this = unsafe { self.get_unchecked_mut() };
        let fut = unsafe { Pin::new_unchecked(&mut this.fut) };
        if let Poll::Ready(res) = fut.poll(cx) {
            return Poll::Ready(res);
        }
        let sleep = this
            .sleep
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(this.deadline)));
        if sleep.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(TarsError::Timeout(this.timeout_ms)));
        }
        Poll::Pending
    }
}

#[inline]
fn await_with_deadline<F: Future<Output = Result<()>>>(
    fut: F,
    deadline: tokio::time::Instant,
    timeout_ms: u64,
) -> OptimisticDeadline<F> {
    OptimisticDeadline {
        fut,
        deadline,
        sleep: None,
        timeout_ms,
    }
}

/// Stack RAII guard ensuring `queue_len` is ALWAYS decremented on exit, cancel, or panic.
/// Response slot cleanup & `dec_invoke_num()` are handled by `ResponseWaiter::drop`.
struct QueueGuard<'a>(&'a AtomicI32);

impl Drop for QueueGuard<'_> {
    #[inline]
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Shared deduplicated endpoint & adapter pool shared across multiple `ServantProxy` stubs
/// targeting the same `(objName, communicator_hash_key, set_division)`, aligned with
/// `TarsGo/tars/endpointmanager.go`.
pub struct SharedEndpointPool {
    /// Clean servant name (no `@endpoints` or `scheme://`)
    obj_name: String,
    /// Optional registry `EndpointManager` (for tripped/alive sync & `.tarsdat` cache)
    registry_manager: Option<Arc<EndpointManager>>,
    /// Base client transport config (including per-object/global TLS config if set)
    client_config: TarsClientConfig,
    /// Optional custom protocol hook applied to adapters (`None` = default `TarsProtocol` fast path)
    protocol: RwLock<Option<Arc<dyn Protocol>>>,
    /// Protocol version applied to adapter keep-alive pings
    protocol_version: AtomicI16,
    /// Keep-alive interval in ms (0 = disabled)
    keep_alive_interval_ms: AtomicU64,
    /// Status check interval in ms (default 1000ms)
    check_status_interval_ms: u64,
    /// RoundRobin selector
    round_robin: RoundRobin,
    /// ModHash selector (maintained in `crc32_ieee(ep.key)` order)
    mod_hash: ModHash,
    /// ConsistentHash selector
    consistent_hash: ConsistentHash,
    /// Random selector
    random: Random,
    /// Adapters keyed by canonical endpoint key
    adapters: RwLock<HashMap<String, Arc<AdapterProxy>>>,
    /// Fast-path cached adapter when `active_endpoints.len() == 1` (skips selector clone + map hash)
    fast_single_adapter: RwLock<Option<Arc<AdapterProxy>>>,
    /// All active endpoints reported by registry/direct (sorted by `crc32_ieee(ep.key)`)
    all_active_endpoints: RwLock<Vec<Endpoint>>,
    /// Healthy active endpoints currently in selectors (sorted by `crc32_ieee(ep.key)`)
    active_endpoints: RwLock<Vec<Endpoint>>,
    /// Registry-reported inactive endpoints (kept alive in `adapters` without closing)
    inactive_endpoints: RwLock<Vec<Endpoint>>,
    /// Canonical `EndpointF` snapshot of `all_active_endpoints` for change detection
    active_epf_snapshot: RwLock<Vec<EndpointF>>,
    /// Canonical `EndpointF` snapshot of `inactive_endpoints` for change detection
    inactive_epf_snapshot: RwLock<Vec<EndpointF>>,
    /// Deduplication set for endpoints currently queued in `check_adapter_queue`
    check_adapter_keys: Mutex<HashSet<String>>,
    /// Recovered adapters waiting to be probed by the next RPC
    check_adapter_queue: Mutex<VecDeque<Arc<AdapterProxy>>>,
    /// Fast-path atomic guard so `check_adapter_queue.lock()` is skipped when empty
    has_check_adapters: AtomicBool,
    /// Optional push callback propagated to existing and future adapters
    push_callback: RwLock<Option<PushCallback>>,
    /// Fallback round-robin counter when all endpoints are tripped
    fallback_idx: AtomicUsize,
    /// Closed flag
    closed: AtomicBool,
}

impl SharedEndpointPool {
    /// Create a new `SharedEndpointPool` and spawn its background health-check task
    /// if a Tokio runtime is active.
    pub fn new(
        obj_name: &str,
        endpoints: Vec<Endpoint>,
        inactive_endpoints: Vec<Endpoint>,
        client_config: TarsClientConfig,
        registry_manager: Option<Arc<EndpointManager>>,
        check_status_interval_ms: u64,
        keep_alive_interval_ms: u64,
    ) -> Arc<Self> {
        let mut sorted_active = endpoints;
        sort_endpoints_by_crc32(&mut sorted_active);

        let active_snapshot = canonical_endpoint_fs(&sorted_active);
        let inactive_snapshot = canonical_endpoint_fs(&inactive_endpoints);

        let round_robin = RoundRobin::with_nodes(sorted_active.clone());
        let mod_hash = ModHash::with_nodes(sorted_active.clone());
        let consistent_hash = ConsistentHash::with_nodes(sorted_active.clone());
        let random = Random::with_nodes(sorted_active.clone());

        let pool = Arc::new(Self {
            obj_name: obj_name.to_string(),
            registry_manager,
            client_config,
            protocol: RwLock::new(None),
            protocol_version: AtomicI16::new(consts::TARS_VERSION),
            keep_alive_interval_ms: AtomicU64::new(keep_alive_interval_ms),
            check_status_interval_ms: if check_status_interval_ms == 0 {
                defaults::CHECK_STATUS_INTERVAL_MS
            } else {
                check_status_interval_ms
            },
            round_robin,
            mod_hash,
            consistent_hash,
            random,
            adapters: RwLock::new(HashMap::new()),
            fast_single_adapter: RwLock::new(None),
            all_active_endpoints: RwLock::new(sorted_active.clone()),
            active_endpoints: RwLock::new(sorted_active.clone()),
            inactive_endpoints: RwLock::new(inactive_endpoints),
            active_epf_snapshot: RwLock::new(active_snapshot),
            inactive_epf_snapshot: RwLock::new(inactive_snapshot),
            check_adapter_keys: Mutex::new(HashSet::new()),
            check_adapter_queue: Mutex::new(VecDeque::new()),
            has_check_adapters: AtomicBool::new(false),
            push_callback: RwLock::new(None),
            fallback_idx: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
        });

        for ep in &sorted_active {
            pool.get_or_create_adapter(ep);
        }
        pool.update_fast_single_adapter();

        pool.start_check_status_task();
        pool
    }

    /// Spawn the background 1s `check_status` loop using a `Weak` reference so it terminates
    /// cleanly when the pool is dropped or closed.
    fn start_check_status_task(self: &Arc<Self>) {
        if tokio::runtime::Handle::try_current().is_err() {
            return;
        }
        let weak: Weak<Self> = Arc::downgrade(self);
        let interval = Duration::from_millis(self.check_status_interval_ms.max(50));
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            // Skip immediate first tick
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let Some(pool) = weak.upgrade() else {
                    break;
                };
                if pool.closed.load(Ordering::Acquire) {
                    break;
                }
                pool.check_status_once().await;
            }
        });
    }

    /// Return the clean servant name.
    pub fn obj_name(&self) -> &str {
        &self.obj_name
    }

    /// Return all currently healthy active endpoints.
    pub fn endpoints(&self) -> Vec<Endpoint> {
        self.active_endpoints.read().clone()
    }

    /// Return all registry/direct active endpoints (including any currently tripped ones).
    pub fn all_active_endpoints(&self) -> Vec<Endpoint> {
        self.all_active_endpoints.read().clone()
    }

    /// Return inactive endpoints retained from registry.
    pub fn inactive_endpoints(&self) -> Vec<Endpoint> {
        self.inactive_endpoints.read().clone()
    }

    /// Lookup an existing `AdapterProxy` by endpoint (useful for health inspection / tests).
    pub fn get_adapter(&self, endpoint: &Endpoint) -> Option<Arc<AdapterProxy>> {
        let key = ep_key_cow(endpoint);
        self.adapters.read().get(key.as_ref()).cloned()
    }

    /// Update protocol hook on the pool and all existing adapters.
    pub fn set_protocol(&self, protocol: Arc<dyn Protocol>) {
        *self.protocol.write() = Some(Arc::clone(&protocol));
        for adapter in self.adapters.read().values() {
            adapter.set_protocol(Arc::clone(&protocol));
        }
    }

    /// Update protocol version used in adapter keep-alive `tars_ping` packets.
    pub fn set_protocol_version(&self, version: i16) {
        self.protocol_version.store(version, Ordering::Relaxed);
        for adapter in self.adapters.read().values() {
            adapter.set_protocol_version(version);
        }
    }

    /// Set keep-alive interval in ms (`0` disables periodic keep-alive).
    pub fn set_keep_alive_interval(&self, interval_ms: u64) {
        self.keep_alive_interval_ms
            .store(interval_ms, Ordering::Relaxed);
        for adapter in self.adapters.read().values() {
            adapter.set_keep_alive_interval(interval_ms);
        }
    }

    /// Register a push callback on the pool, forward it to all adapters, and start `auto_keep_alive`.
    pub fn set_push_callback(&self, callback: PushCallback) {
        *self.push_callback.write() = Some(Arc::clone(&callback));
        let adapters: Vec<Arc<AdapterProxy>> = self.adapters.read().values().cloned().collect();
        for adapter in adapters {
            adapter.set_push_callback(Arc::clone(&callback));
        }
    }

    /// Refresh the cached single-endpoint fast-path adapter whenever `active_endpoints` changes.
    fn update_fast_single_adapter(&self) {
        let sole_ep = {
            let active = self.active_endpoints.read();
            if active.len() == 1 {
                Some(active[0].clone())
            } else {
                None
            }
        };
        let cached = sole_ep.map(|ep| self.get_or_create_adapter(&ep));
        *self.fast_single_adapter.write() = cached;
    }

    /// Get or create an `AdapterProxy` for `endpoint`, configuring transport proto/TLS,
    /// servant name, protocol, keep-alive interval, and push callback.
    pub fn get_or_create_adapter(&self, endpoint: &Endpoint) -> Arc<AdapterProxy> {
        let key = ep_key_cow(endpoint);
        if let Some(adapter) = self.adapters.read().get(key.as_ref()) {
            return Arc::clone(adapter);
        }

        let key_owned = key.into_owned();
        let mut adapters = self.adapters.write();
        if let Some(adapter) = adapters.get(&key_owned) {
            return Arc::clone(adapter);
        }

        let cfg = config_for_endpoint(&self.client_config, endpoint);
        let custom_proto = self.protocol.read().clone();
        let adapter = match custom_proto {
            Some(proto) => AdapterProxy::with_protocol(endpoint.clone(), cfg, proto),
            None => AdapterProxy::new(endpoint.clone(), cfg),
        };
        adapter.set_servant_name(self.obj_name.clone());
        adapter.set_protocol_version(self.protocol_version.load(Ordering::Relaxed));
        adapter.set_keep_alive_interval(self.keep_alive_interval_ms.load(Ordering::Relaxed));
        if let Some(ref cb) = *self.push_callback.read() {
            adapter.set_push_callback(Arc::clone(cb));
        }

        adapters.insert(key_owned, Arc::clone(&adapter));
        adapter
    }

    /// Run a single health-check and keep-alive sweep across all active endpoints
    /// (aligned with `TarsGo/tars/endpointmanager.go:281-321`).
    pub async fn check_status_once(&self) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }

        let candidates: Vec<Endpoint> = self.all_active_endpoints.read().clone();
        let keep_alive_ms = self.keep_alive_interval_ms.load(Ordering::Relaxed);

        for ep in candidates {
            let key = ep_key(&ep);
            let adapter = match self.adapters.read().get(&key).cloned() {
                Some(a) => a,
                None => continue,
            };

            if keep_alive_ms > 0 {
                let _ = adapter.do_keep_alive().await;
            }

            let (first_time_inactive, need_check) = adapter.check_active_async().await;
            if !first_time_inactive && !need_check {
                continue;
            }

            if first_time_inactive {
                warn!(
                    obj = %self.obj_name,
                    ep = %key,
                    "Endpoint tripped circuit breaker, removing from selectors"
                );
                self.remove_unhealthy_ep(&ep);
                if let Some(ref rm) = self.registry_manager {
                    rm.mark_tripped_async(&ep).await;
                }
            }

            if need_check {
                let mut keys = self.check_adapter_keys.lock();
                if keys.insert(key.clone()) {
                    self.check_adapter_queue.lock().push_back(adapter);
                    self.has_check_adapters.store(true, Ordering::Release);
                    debug!(
                        obj = %self.obj_name,
                        ep = %key,
                        "Enqueued recovered adapter for probe"
                    );
                }
            }
        }
    }

    /// Remove a tripped endpoint from `active_endpoints` and all 4 selectors.
    fn remove_unhealthy_ep(&self, ep: &Endpoint) {
        let key = ep_key(ep);
        {
            let mut active = self.active_endpoints.write();
            active.retain(|e| ep_key(e) != key);
        }
        let _ = self.round_robin.remove(ep);
        let _ = self.mod_hash.remove(ep);
        let _ = self.consistent_hash.remove(ep);
        let _ = self.random.remove(ep);
        self.update_fast_single_adapter();
    }

    /// Re-add a recovered endpoint to `active_endpoints` (CRC32-sorted) and all 4 selectors
    /// (aligned with `TarsGo/tars/endpointmanager.go:323-335`).
    pub async fn add_alive_ep(&self, ep: Endpoint) {
        let key = ep_key(&ep);
        // Only re-add if still present in `all_active_endpoints`
        let is_known_active = self
            .all_active_endpoints
            .read()
            .iter()
            .any(|e| ep_key(e) == key);
        if !is_known_active {
            return;
        }

        let sorted_active = {
            let mut active = self.active_endpoints.write();
            if !active.iter().any(|e| ep_key(e) == key) {
                active.push(ep.clone());
                sort_endpoints_by_crc32(&mut active);
            }
            active.clone()
        };

        let _ = self.round_robin.add(ep.clone());
        let _ = self.consistent_hash.add(ep.clone());
        let _ = self.random.add(ep.clone());
        // Refresh ModHash with the full CRC32-sorted list to guarantee deterministic index order
        self.mod_hash.refresh(sorted_active);
        self.update_fast_single_adapter();

        if let Some(ref rm) = self.registry_manager {
            rm.mark_alive(&ep).await;
        }
    }

    /// Refresh active endpoints (leaving inactive list empty).
    pub fn refresh_endpoints(&self, endpoints: Vec<Endpoint>) {
        self.refresh_endpoints_with_inactive(endpoints, Vec::new());
    }

    /// Refresh active and inactive endpoints aligned with `TarsGo/tars/endpointmanager.go:435-535`:
    /// - Ignores empty `active` list (preserves existing endpoints).
    /// - Skips rebuild when active + inactive snapshots are unchanged.
    /// - Keeps `inactive` adapters alive; only closes adapters in neither `active` nor `inactive`.
    /// - Filters out locally tripped adapters (`!adapter.is_active()`) so refresh never re-enables them.
    /// - Sorts healthy active endpoints by `crc32_ieee(ep.key)` before updating selectors.
    pub fn refresh_endpoints_with_inactive(
        &self,
        mut active: Vec<Endpoint>,
        inactive: Vec<Endpoint>,
    ) {
        if active.is_empty() {
            error!(
                obj = %self.obj_name,
                "refreshEndpoints: empty active endpoint list, keeping existing endpoints"
            );
            return;
        }

        let new_active_snap = canonical_endpoint_fs(&active);
        let new_inactive_snap = canonical_endpoint_fs(&inactive);
        {
            let cur_active = self.active_epf_snapshot.read();
            let cur_inactive = self.inactive_epf_snapshot.read();
            if Endpoint::is_equal(&new_active_snap, &cur_active)
                && Endpoint::is_equal(&new_inactive_snap, &cur_inactive)
            {
                debug!(obj = %self.obj_name, "Endpoints unchanged, skipping rebuild");
                return;
            }
        }

        sort_endpoints_by_crc32(&mut active);

        // Compute set of keys to keep alive (union of active + inactive)
        let keep_keys: HashSet<String> = active
            .iter()
            .chain(inactive.iter())
            .map(ep_key)
            .collect();

        // Close and remove adapters that are in neither active nor inactive
        {
            let mut adapters = self.adapters.write();
            adapters.retain(|key, adapter| {
                if keep_keys.contains(key) {
                    true
                } else {
                    adapter.close();
                    false
                }
            });
        }

        // Clean probe queue of any endpoints that are no longer active
        let active_keys: HashSet<String> = active.iter().map(ep_key).collect();
        {
            let mut keys = self.check_adapter_keys.lock();
            keys.retain(|k| active_keys.contains(k));
            let mut queue = self.check_adapter_queue.lock();
            queue.retain(|adp| active_keys.contains(&ep_key(adp.endpoint())));
            self.has_check_adapters
                .store(!queue.is_empty(), Ordering::Release);
        }

        // Build healthy active list: filter out locally tripped adapters so refresh does not re-enable them
        let mut healthy_active = Vec::with_capacity(active.len());
        for ep in &active {
            let key = ep_key(ep);
            let is_healthy = {
                let adapters = self.adapters.read();
                adapters
                    .get(&key)
                    .map(|adp| adp.is_active())
                    .unwrap_or(true)
            };
            if is_healthy {
                healthy_active.push(ep.clone());
            }
        }
        sort_endpoints_by_crc32(&mut healthy_active);

        // Update selectors in CRC32-sorted order
        self.round_robin.refresh(healthy_active.clone());
        self.mod_hash.refresh(healthy_active.clone());
        self.consistent_hash.refresh(healthy_active.clone());
        self.random.refresh(healthy_active.clone());

        *self.all_active_endpoints.write() = active.clone();
        *self.active_endpoints.write() = healthy_active;
        *self.inactive_endpoints.write() = inactive;
        *self.active_epf_snapshot.write() = new_active_snap;
        *self.inactive_epf_snapshot.write() = new_inactive_snap;

        // Ensure adapters exist for new active endpoints
        for ep in &active {
            self.get_or_create_adapter(ep);
        }
        self.update_fast_single_adapter();
    }

    /// Select an adapter for `msg`. Returns `(adapter, need_check)`:
    /// - Pops a recovered adapter from `check_adapter_queue` first (`need_check = true`).
    /// - Uses lock-minimal single-endpoint fast path when exactly 1 healthy endpoint exists.
    /// - Routes by `ConsistentHash`, `ModHash`, or `RoundRobin` across healthy endpoints.
    /// - If all endpoints are currently tripped (selectors empty), falls back to probing one
    ///   endpoint from `all_active_endpoints` with `need_check = true`.
    pub fn select_adapter(&self, msg: &Message) -> Result<(Arc<AdapterProxy>, bool)> {
        self.select_adapter_hint(msg)
    }

    fn select_adapter_hint(
        &self,
        msg: &dyn tars_util::selector::Message,
    ) -> Result<(Arc<AdapterProxy>, bool)> {
        // 1. Check probe queue first (recovered adapters waiting for a live probe)
        if self.has_check_adapters.load(Ordering::Acquire) {
            let popped = {
                let mut queue = self.check_adapter_queue.lock();
                let adp = queue.pop_front();
                if queue.is_empty() {
                    self.has_check_adapters.store(false, Ordering::Release);
                }
                adp
            };
            if let Some(adp) = popped {
                let key = ep_key(adp.endpoint());
                self.check_adapter_keys.lock().remove(&key);
                if !adp.is_closed() {
                    return Ok((adp, true));
                }
            }
        }

        // 2. Single-healthy-endpoint fast path (zero Endpoint clone, zero map lookup)
        if let Some(ref adp) = *self.fast_single_adapter.read() {
            return Ok((Arc::clone(adp), false));
        }

        // 3. Try configured selector over healthy active endpoints
        let selected_ep = if msg.is_hash() && msg.hash_type() == HashType::ConsistentHash {
            self.consistent_hash.select(msg)
        } else if msg.is_hash() && msg.hash_type() == HashType::ModHash {
            self.mod_hash.select(msg)
        } else {
            self.round_robin.select(msg)
        };

        if let Ok(ep) = selected_ep {
            let adapter = self.get_or_create_adapter(&ep);
            return Ok((adapter, false));
        }

        // 4. Fallback when every active endpoint is locally tripped: probe one from all_active_endpoints
        let all = self.all_active_endpoints.read();
        if all.is_empty() {
            return Err(TarsError::NoEndpoint);
        }
        let idx = self.fallback_idx.fetch_add(1, Ordering::Relaxed) % all.len();
        let ep = all[idx].clone();
        drop(all);

        let adapter = self.get_or_create_adapter(&ep);
        Ok((adapter, true))
    }

    /// Close all adapters and stop background tasks.
    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        for adapter in self.adapters.read().values() {
            adapter.close();
        }
    }
}

/// ServantProxy for client-side RPC calls.
///
/// Multiple `ServantProxy` stubs may share a single deduplicated [`SharedEndpointPool`]
/// while maintaining independent per-stub `timeout`, `version`, and `queue_len`.
pub struct ServantProxy {
    /// Service name (e.g., "Test.HelloServer.HelloObj")
    name: String,
    /// Shared deduplicated endpoint/adapter pool
    pool: Arc<SharedEndpointPool>,
    /// Timeout in milliseconds
    timeout: AtomicI64,
    /// Protocol version
    version: AtomicI16,
    /// In-flight queue length (wrapped in `Arc` so `InvokeGuard` is `'static`)
    queue_len: Arc<AtomicI32>,
    /// Max in-flight queue size per object (from `ClientConfig.obj_queue_max`)
    obj_queue_max: AtomicI32,
    /// Optional stat reporter wired into invoke lifecycle
    stat_reporter: RwLock<Option<Arc<StatReporter>>>,
    /// Fast atomic flag mirroring `stat_reporter.is_some()` (avoids RwLock on hot path)
    has_stat_reporter: AtomicBool,
    /// Optional client filters/middlewares wired into invoke lifecycle
    filters: RwLock<Option<FilterSource>>,
    /// Fast atomic flag mirroring `filters.is_some()` (avoids RwLock when no filter source attached)
    has_filter_source: AtomicBool,
}

impl ServantProxy {
    /// Create a new standalone `ServantProxy` with its own [`SharedEndpointPool`].
    pub fn new(name: &str, endpoints: Vec<Endpoint>, config: TarsClientConfig) -> Self {
        let pool = SharedEndpointPool::new(
            name,
            endpoints,
            Vec::new(),
            config,
            None,
            defaults::CHECK_STATUS_INTERVAL_MS,
            defaults::KEEP_ALIVE_INTERVAL_MS,
        );
        Self::with_pool(name, pool, defaults::OBJ_QUEUE_MAX)
    }

    /// Create a `ServantProxy` stub backed by a shared deduplicated [`SharedEndpointPool`].
    pub fn with_pool(name: &str, pool: Arc<SharedEndpointPool>, obj_queue_max: i32) -> Self {
        Self {
            name: name.to_string(),
            pool,
            timeout: AtomicI64::new(consts::DEFAULT_ASYNC_TIMEOUT as i64),
            version: AtomicI16::new(consts::TARS_VERSION),
            queue_len: Arc::new(AtomicI32::new(0)),
            obj_queue_max: AtomicI32::new(obj_queue_max),
            stat_reporter: RwLock::new(None),
            has_stat_reporter: AtomicBool::new(false),
            filters: RwLock::new(None),
            has_filter_source: AtomicBool::new(false),
        }
    }

    /// Access the underlying [`SharedEndpointPool`].
    pub fn pool(&self) -> &Arc<SharedEndpointPool> {
        &self.pool
    }

    /// Attach a `StatReporter` for automatic client-side metrics reporting.
    pub fn set_stat_reporter(&self, reporter: Arc<StatReporter>) {
        *self.stat_reporter.write() = Some(reporter);
        self.has_stat_reporter.store(true, Ordering::Release);
    }

    /// Detach any `StatReporter` (used by internal `StatObj` proxy to prevent recursive reporting).
    pub fn clear_stat_reporter(&self) {
        *self.stat_reporter.write() = None;
        self.has_stat_reporter.store(false, Ordering::Release);
    }

    /// Attach a standalone client `Filters` snapshot.
    pub fn set_filters(&self, filters: Arc<Filters>) {
        let active = filters.has_client_filters();
        *self.filters.write() = Some(FilterSource::Snapshot(filters));
        self.has_filter_source.store(active, Ordering::Release);
    }

    /// Attach a live shared `Arc<RwLock<Filters>>` (wired from `Application` / `Communicator`).
    pub fn set_shared_filters(&self, filters: Arc<RwLock<Filters>>) {
        *self.filters.write() = Some(FilterSource::Shared(filters));
        self.has_filter_source.store(true, Ordering::Release);
    }

    /// Get service name
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Get current in-flight queue length
    pub fn queue_len(&self) -> i32 {
        self.queue_len.load(Ordering::Relaxed)
    }

    /// Set max in-flight queue size per object (`<= 0` disables limit).
    pub fn set_obj_queue_max(&self, max: i32) {
        self.obj_queue_max.store(max, Ordering::Relaxed);
    }

    /// Get max in-flight queue size per object.
    pub fn obj_queue_max(&self) -> i32 {
        self.obj_queue_max.load(Ordering::Relaxed)
    }

    /// Set timeout in milliseconds
    pub fn set_timeout(&self, timeout_ms: u64) {
        self.timeout.store(timeout_ms as i64, Ordering::Release);
    }

    /// Get timeout
    pub fn timeout(&self) -> Duration {
        Duration::from_millis(self.timeout.load(Ordering::Acquire).max(1) as u64)
    }

    /// Set Tars protocol version (matching TarsGo `TarsSetVersion`)
    pub fn set_version(&self, version: i16) {
        self.version.store(version, Ordering::Release);
        self.pool.set_protocol_version(version);
    }

    /// Get Tars protocol version
    pub fn version(&self) -> i16 {
        self.version.load(Ordering::Acquire)
    }

    /// Set custom wire protocol hook (matching TarsGo `TarsSetProtocol`)
    pub fn set_protocol(&self, protocol: Arc<dyn Protocol>) {
        self.pool.set_protocol(protocol);
    }

    /// Return all currently active endpoints (matching TarsGo `Endpoints`)
    pub fn endpoints(&self) -> Vec<Endpoint> {
        self.pool.endpoints()
    }

    /// Register a server-push callback on all adapters and start `auto_keep_alive`
    /// (matching TarsGo `SetPushCallback`).
    pub fn set_push_callback(&self, callback: PushCallback) {
        self.pool.set_push_callback(callback);
    }

    /// Lookup an existing `AdapterProxy` for `endpoint`.
    pub fn get_adapter(&self, endpoint: &Endpoint) -> Option<Arc<AdapterProxy>> {
        self.pool.get_adapter(endpoint)
    }

    /// Trigger a single health-check / keep-alive sweep immediately (useful for deterministic tests).
    pub async fn check_status_once(&self) {
        self.pool.check_status_once().await;
    }

    /// Refresh active endpoints
    pub fn refresh_endpoints(&self, endpoints: Vec<Endpoint>) {
        self.pool.refresh_endpoints(endpoints);
    }

    /// Refresh active and inactive endpoints
    pub fn refresh_endpoints_with_inactive(
        &self,
        active: Vec<Endpoint>,
        inactive: Vec<Endpoint>,
    ) {
        self.pool
            .refresh_endpoints_with_inactive(active, inactive);
    }

    /// Single-lock consolidation of `effective_timeout` + `apply_context_to_request` +
    /// `apply_client_hash` (1 `Context` read lock instead of 7 separate acquisitions).
    ///
    /// Returns `(timeout, has_trace)`.
    fn prepare_from_context(
        &self,
        ctx: &Context,
        req: &mut RequestPacket,
        route: &mut RouteHint,
    ) -> Result<(Duration, bool)> {
        let default_timeout = self.timeout();
        let deadline = ctx.deadline();

        let (mut timeout, has_trace) = ctx.with_state_ref(|st| -> Result<(Duration, bool)> {
            let mut timeout = default_timeout;
            if let Some(ct) = st.client_timeout {
                if ct.is_zero() {
                    return Err(TarsError::Timeout(0));
                }
                timeout = ct;
            }

            if let Some(ref req_ctx) = st.req_context {
                for (k, v) in req_ctx.iter() {
                    req.context.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }

            if let Some(ref req_st) = st.req_status {
                for (k, v) in req_st.iter() {
                    req.status.entry(k.clone()).or_insert_with(|| v.clone());
                }
            }

            let dye_key = st.dyeing_key.as_deref().or_else(|| {
                st.req_status
                    .as_deref()
                    .and_then(|m| m.get(consts::STATUS_DYED_KEY).map(String::as_str))
            });
            if let Some(dk) = dye_key {
                if !dk.is_empty() {
                    req.status
                        .insert(consts::STATUS_DYED_KEY.to_string(), dk.to_owned());
                    req.add_message_type(consts::TARS_MESSAGE_TYPE_DYED);
                }
            }

            let trace_key = st.trace_key.as_deref().or_else(|| {
                st.req_status
                    .as_deref()
                    .and_then(|m| m.get(consts::STATUS_TRACE_KEY).map(String::as_str))
            });
            let mut has_trace = false;
            if let Some(tk) = trace_key {
                if !tk.is_empty() {
                    has_trace = true;
                    let mut sc = SpanContext::new();
                    let outgoing_key = if sc.init(tk) {
                        if sc.span_id().is_empty() {
                            sc.new_span();
                        }
                        let cs_key = sc.key(SpanType::Cs);
                        debug!(
                            trace_cs = %cs_key,
                            servant = %req.s_servant_name,
                            func = %req.s_func_name,
                            "TarsTrace CS"
                        );
                        sc.full_key(false)
                    } else {
                        tk.to_owned()
                    };
                    req.status
                        .insert(consts::STATUS_TRACE_KEY.to_string(), outgoing_key);
                    req.add_message_type(consts::TARS_MESSAGE_TYPE_TRACE);
                }
            }

            if !route.is_hash && st.client_hash.is_hash {
                route.is_hash = true;
                route.hash_code = st.client_hash.hash_code;
                route.hash_type = if st.client_hash.hash_type == 1 {
                    HashType::ConsistentHash
                } else {
                    HashType::ModHash
                };
                req.add_message_type(consts::TARS_MESSAGE_TYPE_HASH);
            }

            Ok((timeout, has_trace))
        })?;

        if let Some(dl) = deadline {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                return Err(TarsError::Timeout(0));
            }
            timeout = rem;
        }

        req.i_timeout = timeout.as_millis().min(i32::MAX as u128) as i32;
        Ok((timeout, has_trace))
    }

    #[cfg(test)]
    fn effective_timeout(&self, ctx: &Context) -> Result<Duration> {
        let mut req = RequestPacket::new();
        let mut route = RouteHint::default();
        self.prepare_from_context(ctx, &mut req, &mut route)
            .map(|(t, _)| t)
    }

    #[inline]
    fn has_active_filters(&self) -> bool {
        if !self.has_filter_source.load(Ordering::Acquire) {
            return false;
        }
        self.filters
            .read()
            .as_ref()
            .map(|src| src.has_client_filters())
            .unwrap_or(false)
    }

    /// Invoke a remote method
    pub async fn invoke(
        &self,
        ctx: Context,
        func_name: &str,
        buffer: impl Into<bytes::Bytes>,
        status: HashMap<String, String>,
        context: HashMap<String, String>,
    ) -> Result<ResponsePacket> {
        let mut req = RequestPacket::new();
        req.i_version = self.version();
        req.c_packet_type = consts::TARS_NORMAL;
        req.s_servant_name = self.name.clone();
        req.s_func_name = func_name.to_string();
        req.s_buffer = buffer.into();
        req.status = status;
        req.context = context;

        let mut route = RouteHint::default();
        let (timeout, has_trace) = self.prepare_from_context(&ctx, &mut req, &mut route)?;

        if !self.has_active_filters() {
            return self
                .invoke_fast_twoway(ctx, req, route, timeout, has_trace)
                .await;
        }

        let finished = self.invoke_with_filters(ctx, req, route, timeout).await?;
        finished
            .resp
            .ok_or_else(|| TarsError::Protocol("invoke returned without response".into()))
    }

    /// Invoke with oneway (no response), unified through the same filter chain,
    /// `queue_len` enforcement, `StatReporter` (`report_oneway`), and `adapter.fail_add()`.
    pub async fn invoke_oneway(
        &self,
        ctx: Context,
        func_name: &str,
        buffer: impl Into<bytes::Bytes>,
        status: HashMap<String, String>,
        context: HashMap<String, String>,
    ) -> Result<()> {
        let mut req = RequestPacket::new();
        req.i_version = self.version();
        req.c_packet_type = consts::TARS_ONEWAY;
        req.i_request_id = gen_request_id();
        req.s_servant_name = self.name.clone();
        req.s_func_name = func_name.to_string();
        req.s_buffer = buffer.into();
        req.status = status;
        req.context = context;

        let mut route = RouteHint::default();
        let (timeout, _) = self.prepare_from_context(&ctx, &mut req, &mut route)?;

        if !self.has_active_filters() {
            return self.invoke_fast_oneway(ctx, req, route, timeout).await;
        }

        let _ = self.invoke_with_filters(ctx, req, route, timeout).await?;
        Ok(())
    }

    /// Invoke with hash routing
    pub async fn invoke_hash(
        &self,
        ctx: Context,
        func_name: &str,
        buffer: impl Into<bytes::Bytes>,
        hash_code: u32,
        hash_type: HashType,
    ) -> Result<ResponsePacket> {
        let mut req = RequestPacket::new();
        req.i_version = self.version();
        req.c_packet_type = consts::TARS_NORMAL;
        req.s_servant_name = self.name.clone();
        req.s_func_name = func_name.to_string();
        req.s_buffer = buffer.into();
        req.add_message_type(consts::TARS_MESSAGE_TYPE_HASH);

        let mut route = RouteHint {
            is_hash: true,
            hash_code,
            hash_type,
        };
        let (timeout, has_trace) = self.prepare_from_context(&ctx, &mut req, &mut route)?;

        if !self.has_active_filters() {
            return self
                .invoke_fast_twoway(ctx, req, route, timeout, has_trace)
                .await;
        }

        let finished = self.invoke_with_filters(ctx, req, route, timeout).await?;
        finished
            .resp
            .ok_or_else(|| TarsError::Protocol("invoke_hash returned without response".into()))
    }

    /// Report client-side statistics when a `StatReporter` is attached.
    #[cold]
    fn report_client_stat<T>(
        &self,
        stat: &StatReporter,
        func_name: &str,
        is_oneway: bool,
        ep: Option<&Endpoint>,
        result: &Result<T>,
        start: Instant,
    ) {
        let cost_ms = start.elapsed().as_millis() as i64;
        let (slave_ip, slave_port, slave_set_id) = match ep {
            Some(e) => (e.host.as_str(), e.port as i32, e.set_id.as_str()),
            None => ("", 0, ""),
        };

        if is_oneway {
            let ret = match result {
                Ok(_) => 0,
                Err(e) => e.error_code(),
            };
            stat.report_oneway(
                &self.name,
                func_name,
                slave_ip,
                slave_port,
                slave_set_id,
                ret,
                cost_ms,
            );
        } else {
            match result {
                Ok(_) => {
                    stat.report_client(
                        &self.name,
                        func_name,
                        slave_ip,
                        slave_port,
                        slave_set_id,
                        0,
                        1,
                        0,
                        0,
                        cost_ms,
                    );
                }
                Err(TarsError::Timeout(_)) => {
                    stat.report_client(
                        &self.name,
                        func_name,
                        slave_ip,
                        slave_port,
                        slave_set_id,
                        consts::TARS_INVOKE_TIMEOUT,
                        0,
                        1,
                        0,
                        cost_ms,
                    );
                }
                Err(e) => {
                    stat.report_client(
                        &self.name,
                        func_name,
                        slave_ip,
                        slave_port,
                        slave_set_id,
                        e.error_code(),
                        0,
                        0,
                        1,
                        cost_ms,
                    );
                }
            }
        }
    }

    /// Zero-overhead no-filter two-way fast path:
    /// - Uses generational `ResponseWaiter` slot (0 `DashMap`, 0 `oneshot` heap alloc)
    /// - Skips `Message::new()` / `Message::finish()` clock calls, `Arc<RwLock<Option<Endpoint>>>`,
    ///   and redundant `Context` writebacks when caller does not hold another `Context` clone.
    async fn invoke_fast_twoway(
        &self,
        ctx: Context,
        mut req: RequestPacket,
        route: RouteHint,
        timeout: Duration,
        has_trace: bool,
    ) -> Result<ResponsePacket> {
        let stat = if self.has_stat_reporter.load(Ordering::Acquire) {
            self.stat_reporter.read().clone()
        } else {
            None
        };
        let stat_start = stat.as_ref().map(|_| Instant::now());
        let mut selected_adapter: Option<Arc<AdapterProxy>> = None;
        let obj_queue_max = self.obj_queue_max.load(Ordering::Relaxed);

        let result: Result<ResponsePacket> = async {
            let (adapter, need_check) = self.pool.select_adapter_hint(&route)?;
            if stat.is_some() {
                selected_adapter = Some(Arc::clone(&adapter));
            }

            let prev_queue = self.queue_len.fetch_add(1, Ordering::AcqRel);
            if obj_queue_max > 0 && prev_queue >= obj_queue_max {
                self.queue_len.fetch_sub(1, Ordering::AcqRel);
                return Err(TarsError::QueueFull);
            }
            let _queue_guard = QueueGuard(&self.queue_len);

            let ctx_shared = ctx.is_shared();
            if ctx_shared {
                let ep = adapter.endpoint();
                ctx.set_server_addr(&ep.host, ep.port);
            }

            let waiter = adapter.acquire_response_waiter();
            req.i_request_id = waiter.request_id();
            let timeout_ms = timeout.as_millis() as u64;
            let deadline = tokio::time::Instant::now() + timeout;

            if let Err(e) = await_with_deadline(
                adapter.send_take_body_for_waiter(&mut req, &waiter),
                deadline,
                timeout_ms,
            )
            .await
            {
                adapter.fail_add();
                return Err(e);
            }

            match tokio::time::timeout_at(deadline, waiter).await {
                Ok(Ok(resp)) => {
                    if need_check {
                        let ep = adapter.endpoint().clone();
                        adapter.reset();
                        self.pool.add_alive_ep(ep).await;
                    }
                    adapter.success_add();

                    if ctx_shared {
                        if !resp.status.is_empty() {
                            ctx.set_res_status(resp.status.clone());
                        }
                        if !resp.context.is_empty() {
                            ctx.set_res_context(resp.context.clone());
                        }
                    }

                    if has_trace {
                        if let Some(trace_key) = ctx.get_trace_key() {
                            let mut sc = SpanContext::new();
                            if sc.init(&trace_key) {
                                debug!(
                                    trace_cr = %sc.key(SpanType::Cr),
                                    ret = resp.i_ret,
                                    "TarsTrace CR"
                                );
                            }
                        }
                    }

                    if resp.is_success() {
                        Ok(resp)
                    } else {
                        Err(TarsError::ServerError {
                            code: resp.i_ret,
                            message: resp.s_result_desc,
                        })
                    }
                }
                Ok(Err(())) => {
                    adapter.fail_add();
                    Err(TarsError::ConnectionClosed)
                }
                Err(_) => {
                    adapter.fail_add();
                    Err(TarsError::Timeout(timeout.as_millis() as u64))
                }
            }
        }
        .await;

        if let (Some(stat), Some(start)) = (stat, stat_start) {
            let ep = selected_adapter.as_deref().map(AdapterProxy::endpoint);
            self.report_client_stat(&stat, &req.s_func_name, false, ep, &result, start);
        }

        result
    }

    /// Zero-overhead no-filter one-way fast path.
    async fn invoke_fast_oneway(
        &self,
        ctx: Context,
        mut req: RequestPacket,
        route: RouteHint,
        timeout: Duration,
    ) -> Result<()> {
        let stat = if self.has_stat_reporter.load(Ordering::Acquire) {
            self.stat_reporter.read().clone()
        } else {
            None
        };
        let stat_start = stat.as_ref().map(|_| Instant::now());
        let mut selected_adapter: Option<Arc<AdapterProxy>> = None;
        let obj_queue_max = self.obj_queue_max.load(Ordering::Relaxed);

        let result: Result<()> = async {
            let (adapter, _need_check) = self.pool.select_adapter_hint(&route)?;
            if stat.is_some() {
                selected_adapter = Some(Arc::clone(&adapter));
            }

            let prev_queue = self.queue_len.fetch_add(1, Ordering::AcqRel);
            if obj_queue_max > 0 && prev_queue >= obj_queue_max {
                self.queue_len.fetch_sub(1, Ordering::AcqRel);
                return Err(TarsError::QueueFull);
            }
            let _queue_guard = QueueGuard(&self.queue_len);

            if ctx.is_shared() {
                let ep = adapter.endpoint();
                ctx.set_server_addr(&ep.host, ep.port);
            }

            let deadline = tokio::time::Instant::now() + timeout;
            if let Err(e) = await_with_deadline(
                adapter.send_take_body(&mut req),
                deadline,
                timeout.as_millis() as u64,
            )
            .await
            {
                adapter.fail_add();
                return Err(e);
            }
            adapter.success_add();
            Ok(())
        }
        .await;

        if let (Some(stat), Some(start)) = (stat, stat_start) {
            let ep = selected_adapter.as_deref().map(AdapterProxy::endpoint);
            self.report_client_stat(&stat, &req.s_func_name, true, ep, &result, start);
        }

        result
    }

    /// Filter-chain invoke entry point: executes client filters (with `select_adapter` INSIDE
    /// the filter chain) and reports client-side `StatReporter` metrics once around the call.
    async fn invoke_with_filters(
        &self,
        ctx: Context,
        mut req: RequestPacket,
        route: RouteHint,
        timeout: Duration,
    ) -> Result<Message> {
        let stat = if self.has_stat_reporter.load(Ordering::Acquire) {
            self.stat_reporter.read().clone()
        } else {
            None
        };
        let stat_start = stat.as_ref().map(|_| Instant::now());
        let func_name = if stat.is_some() {
            Some(req.s_func_name.clone())
        } else {
            None
        };
        let is_oneway = req.c_packet_type == consts::TARS_ONEWAY;
        if req.i_request_id == 0 {
            req.i_request_id = gen_request_id();
        }
        let mut msg = Message::with_request(req);
        msg.is_hash = route.is_hash;
        msg.hash_code = route.hash_code;
        msg.hash_type = route.hash_type;

        let selected_ep: Option<Arc<RwLock<Option<Endpoint>>>> =
            stat.as_ref().map(|_| Arc::new(RwLock::new(None)));
        let obj_queue_max = self.obj_queue_max.load(Ordering::Relaxed);

        let pool = Arc::clone(&self.pool);
        let queue_len = Arc::clone(&self.queue_len);
        let ep_slot = selected_ep.clone();
        let invoke_fn: InvokeFn = Arc::new(move |c, m, t| {
            let pool = Arc::clone(&pool);
            let queue_len = Arc::clone(&queue_len);
            let ep_slot = ep_slot.clone();
            Box::pin(async move {
                Self::do_invoke_core(pool, queue_len, obj_queue_max, ep_slot, c, m, t).await
            })
        });
        let filter_chain = self
            .filters
            .read()
            .as_ref()
            .and_then(|src| src.cached_client_chain());

        let result = if let Some(chain) = filter_chain {
            chain(ctx, msg, invoke_fn, timeout).await
        } else {
            invoke_fn(ctx, msg, timeout).await
        };

        if let (Some(stat), Some(start), Some(func_name)) = (stat, stat_start, func_name) {
            let ep = selected_ep.and_then(|s| s.read().clone());
            self.report_client_stat(&stat, &func_name, is_oneway, ep.as_ref(), &result, start);
        }

        result
    }

    /// Core transport invocation executed inside the filter chain (aligned with `TarsGo/tars/servant.go:227-295`).
    async fn do_invoke_core(
        pool: Arc<SharedEndpointPool>,
        queue_len: Arc<AtomicI32>,
        obj_queue_max: i32,
        selected_ep: Option<Arc<RwLock<Option<Endpoint>>>>,
        ctx: Context,
        mut msg: Message,
        timeout: Duration,
    ) -> Result<Message> {
        // Select adapter INSIDE the filter chain so pre-filters/middlewares can modify
        // `msg.is_hash`, `msg.hash_code`, `msg.hash_type`, or `ctx` before endpoint selection.
        let (adapter, need_check) = pool.select_adapter(&msg)?;

        // Enforce configurable `obj_queue_max`
        let prev_queue = queue_len.fetch_add(1, Ordering::AcqRel);
        if obj_queue_max > 0 && prev_queue >= obj_queue_max {
            queue_len.fetch_sub(1, Ordering::AcqRel);
            return Err(TarsError::QueueFull);
        }
        let _queue_guard = QueueGuard(&queue_len);

        let is_oneway = msg.req.c_packet_type == consts::TARS_ONEWAY;

        let ep = adapter.endpoint();
        ctx.set_server_addr(&ep.host, ep.port);
        if let Some(ref slot) = selected_ep {
            *slot.write() = Some(ep.clone());
        }

        let timeout_ms = timeout.as_millis() as u64;
        let deadline = tokio::time::Instant::now() + timeout;

        if is_oneway {
            if let Err(e) =
                await_with_deadline(adapter.send(&msg.req), deadline, timeout_ms).await
            {
                adapter.fail_add();
                return Err(e);
            }
            adapter.success_add();
            msg.status = 0;
            msg.finish();
            return Ok(msg);
        }

        let waiter = adapter.acquire_response_waiter();
        msg.req.i_request_id = waiter.request_id();
        if let Err(e) = await_with_deadline(
            adapter.send_for_waiter(&msg.req, &waiter),
            deadline,
            timeout_ms,
        )
        .await
        {
            adapter.fail_add();
            return Err(e);
        }

        match tokio::time::timeout_at(deadline, waiter).await {
            Ok(Ok(resp)) => {
                // On successful probe of a recovered adapter, call `reset()` to clear historical
                // failure counters and re-add the endpoint to all selectors!
                if need_check {
                    let ep_owned = adapter.endpoint().clone();
                    adapter.reset();
                    pool.add_alive_ep(ep_owned).await;
                }
                adapter.success_add();

                if !resp.status.is_empty() {
                    ctx.set_res_status(resp.status.clone());
                }
                if !resp.context.is_empty() {
                    ctx.set_res_context(resp.context.clone());
                }

                if msg.req.has_message_type(consts::TARS_MESSAGE_TYPE_TRACE) {
                    if let Some(trace_key) = ctx.get_trace_key() {
                        let mut sc = SpanContext::new();
                        if sc.init(&trace_key) {
                            debug!(
                                trace_cr = %sc.key(SpanType::Cr),
                                ret = resp.i_ret,
                                "TarsTrace CR"
                            );
                        }
                    }
                }

                msg.status = resp.i_ret;
                msg.finish();

                if resp.is_success() {
                    msg.resp = Some(resp);
                    Ok(msg)
                } else {
                    let code = resp.i_ret;
                    let message = resp.s_result_desc.clone();
                    msg.resp = Some(resp);
                    Err(TarsError::ServerError { code, message })
                }
            }
            Ok(Err(())) => {
                adapter.fail_add();
                msg.status = consts::TARS_PROXY_CONNECT_ERR;
                msg.finish();
                Err(TarsError::ConnectionClosed)
            }
            Err(_) => {
                adapter.fail_add();
                msg.status = consts::TARS_INVOKE_TIMEOUT;
                msg.finish();
                Err(TarsError::Timeout(timeout.as_millis() as u64))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gen_request_id() {
        let id1 = gen_request_id();
        let id2 = gen_request_id();
        assert_ne!(id1, id2);
        assert_ne!(id1, 0);
        assert_ne!(id2, 0);
    }

    #[test]
    fn test_config_for_endpoint_maps_tcp_udp_ssl() {
        let base = TarsClientConfig::tcp();

        let tcp_cfg = config_for_endpoint(&base, &Endpoint::tcp("127.0.0.1", 10000));
        assert!(tcp_cfg.is_tcp());
        assert!(tcp_cfg.tls_config.is_none());

        let udp_cfg = config_for_endpoint(&base, &Endpoint::udp("127.0.0.1", 10001));
        assert!(udp_cfg.is_udp());
        assert!(udp_cfg.tls_config.is_none());

        let ssl_cfg = config_for_endpoint(&base, &Endpoint::ssl("127.0.0.1", 10002));
        assert!(ssl_cfg.is_ssl());
        assert!(ssl_cfg.tls_config.is_some());
    }

    #[tokio::test]
    async fn test_servant_proxy_creation_and_accessors() {
        let endpoints = vec![Endpoint::tcp("127.0.0.1", 10000)];
        let config = TarsClientConfig::tcp();
        let proxy = ServantProxy::new("Test.HelloServer.HelloObj", endpoints, config);

        assert_eq!(proxy.name(), "Test.HelloServer.HelloObj");
        assert_eq!(proxy.endpoints().len(), 1);
        assert_eq!(proxy.obj_queue_max(), defaults::OBJ_QUEUE_MAX);

        proxy.set_timeout(5000);
        assert_eq!(proxy.timeout(), Duration::from_millis(5000));

        proxy.set_version(3);
        assert_eq!(proxy.version(), 3);
    }

    #[tokio::test]
    async fn test_effective_timeout_allows_longer_explicit_context_timeout() {
        let proxy = ServantProxy::new(
            "Test.HelloServer.HelloObj",
            vec![Endpoint::tcp("127.0.0.1", 10000)],
            TarsClientConfig::tcp(),
        );
        proxy.set_timeout(1000); // default 1s

        // Explicit longer Context timeout (5s) must NOT be clamped down to 1s
        let ctx_long = Context::with_timeout(Duration::from_secs(5));
        let eff = proxy.effective_timeout(&ctx_long).unwrap();
        assert!(eff > Duration::from_secs(4), "got {:?}", eff);

        // Explicit shorter Context timeout (100ms) must also be respected
        let ctx_short = Context::with_timeout(Duration::from_millis(100));
        let eff_short = proxy.effective_timeout(&ctx_short).unwrap();
        assert!(eff_short <= Duration::from_millis(100), "got {:?}", eff_short);

        // Explicit client_timeout without deadline
        let ctx_client_to = Context::new();
        ctx_client_to.set_client_timeout(Duration::from_secs(8));
        assert_eq!(
            proxy.effective_timeout(&ctx_client_to).unwrap(),
            Duration::from_secs(8)
        );
    }

    #[tokio::test]
    async fn test_refresh_keeps_inactive_and_filters_tripped() {
        let ep1 = Endpoint::tcp("127.0.0.1", 10001);
        let ep2 = Endpoint::tcp("127.0.0.1", 10002);
        let ep3 = Endpoint::tcp("127.0.0.1", 10003);

        let proxy = ServantProxy::new(
            "Test.HelloServer.HelloObj",
            vec![ep1.clone(), ep2.clone()],
            TarsClientConfig::tcp(),
        );

        let adp1 = proxy.get_adapter(&ep1).unwrap();
        let adp2 = proxy.get_adapter(&ep2).unwrap();

        // Empty active refresh must be ignored
        proxy.refresh_endpoints(vec![]);
        assert_eq!(proxy.endpoints().len(), 2);

        // Move ep2 to inactive, add ep3 to active -> ep2 adapter must NOT be closed
        proxy.refresh_endpoints_with_inactive(vec![ep1.clone(), ep3.clone()], vec![ep2.clone()]);
        assert!(!adp1.is_closed());
        assert!(!adp2.is_closed(), "inactive adapter must be kept alive");
        assert_eq!(proxy.endpoints().len(), 2);

        // Remove ep2 from both active and inactive -> ep2 adapter must be closed
        proxy.refresh_endpoints_with_inactive(vec![ep1.clone(), ep3.clone()], vec![]);
        assert!(adp2.is_closed(), "dropped adapter must be closed");
    }

    #[tokio::test]
    async fn test_invoke_timeout_bounds_send_queue_wait() {
        // Bind a listener that accepts TCP connections but NEVER reads, filling the send path,
        // with queue_len = 1 and write_timeout = 3s. A 25ms RPC must time out around 25ms,
        // NOT wait for the 3s write_timeout.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let _blackhole = tokio::spawn(async move {
            if let Ok((_sock, _)) = listener.accept().await {
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });

        let cfg = TarsClientConfig::tcp()
            .with_queue_len(1)
            .with_write_timeout(Duration::from_secs(3))
            .with_dial_timeout(Duration::from_secs(2));
        let proxy = ServantProxy::new(
            "Test.SlowServer.SlowObj",
            vec![Endpoint::tcp("127.0.0.1", port)],
            cfg,
        );
        proxy.set_timeout(25);

        // Fill the 1-slot send channel + socket buffer with large oneway payloads
        let big = vec![0x42u8; 256 * 1024];
        let mut timed_out_fast = false;
        for _ in 0..32 {
            let start = Instant::now();
            let res = proxy
                .invoke(
                    Context::with_timeout(Duration::from_millis(25)),
                    "echo",
                    big.clone(),
                    HashMap::new(),
                    HashMap::new(),
                )
                .await;
            let elapsed = start.elapsed();
            if matches!(res, Err(TarsError::Timeout(_))) {
                assert!(
                    elapsed < Duration::from_millis(250),
                    "25ms RPC waited {:?} (exceeded unified timeout budget!)",
                    elapsed
                );
                timed_out_fast = true;
                break;
            }
        }
        assert!(timed_out_fast, "expected timeout within unified 25ms budget");
        proxy.pool.close();
    }
}
