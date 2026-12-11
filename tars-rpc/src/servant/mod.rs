//! # Servant Module
//!
//! `ServantProxy` and `SharedEndpointPool` provide client-side RPC invocation,
//! endpoint management, health-checking, circuit-breaker recovery, keep-alive,
//! client filter execution, tracing/dyeing propagation, and statistics reporting,
//! aligned with `TarsGo/tars/servant.go`, `tars/endpointmanager.go`, and `tars/adapter.go`.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicI16, AtomicI32, AtomicI64, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use tracing::{debug, error, warn};

use tars_core::{consts, Context, Result, TarsError};
use tars_protocol::protocol::{EndpointF, Protocol, RequestPacket, ResponsePacket, TarsProtocol};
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

/// Canonical endpoint key matching TarsGo `ep.Key`.
fn ep_key(ep: &Endpoint) -> String {
    if !ep.key.is_empty() {
        ep.key.clone()
    } else {
        ep.to_endpoint_string()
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

    fn build_client_chain(&self, invoke_fn: InvokeFn) -> Option<ClientFilter> {
        match self {
            FilterSource::Snapshot(f) => {
                if f.has_client_filters() {
                    Some(f.build_client_filter(invoke_fn))
                } else {
                    None
                }
            }
            FilterSource::Shared(lock) => {
                let f = lock.read();
                if f.has_client_filters() {
                    Some(f.build_client_filter(invoke_fn))
                } else {
                    None
                }
            }
        }
    }
}

/// RAII guard ensuring `queue_len` and registered `DashMap` response entry are ALWAYS released,
/// even when the enclosing invoke future is cancelled or dropped mid-await.
struct InvokeGuard {
    queue_len: Arc<AtomicI32>,
    adapter: Option<Arc<AdapterProxy>>,
    request_id: i32,
}

impl InvokeGuard {
    fn new(queue_len: Arc<AtomicI32>, request_id: i32) -> Self {
        Self {
            queue_len,
            adapter: None,
            request_id,
        }
    }

    fn bind_adapter(&mut self, adapter: Arc<AdapterProxy>) {
        self.adapter = Some(adapter);
    }
}

impl Drop for InvokeGuard {
    fn drop(&mut self) {
        if let Some(ref adapter) = self.adapter {
            adapter.unregister_response(self.request_id);
        }
        self.queue_len.fetch_sub(1, Ordering::AcqRel);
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
    /// Protocol hook applied to adapters
    protocol: RwLock<Arc<dyn Protocol>>,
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
            protocol: RwLock::new(Arc::new(TarsProtocol::new())),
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
            all_active_endpoints: RwLock::new(sorted_active.clone()),
            active_endpoints: RwLock::new(sorted_active.clone()),
            inactive_endpoints: RwLock::new(inactive_endpoints),
            active_epf_snapshot: RwLock::new(active_snapshot),
            inactive_epf_snapshot: RwLock::new(inactive_snapshot),
            check_adapter_keys: Mutex::new(HashSet::new()),
            check_adapter_queue: Mutex::new(VecDeque::new()),
            push_callback: RwLock::new(None),
            fallback_idx: AtomicUsize::new(0),
            closed: AtomicBool::new(false),
        });

        for ep in &sorted_active {
            pool.get_or_create_adapter(ep);
        }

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
        self.adapters.read().get(&ep_key(endpoint)).cloned()
    }

    /// Update protocol hook on the pool and all existing adapters.
    pub fn set_protocol(&self, protocol: Arc<dyn Protocol>) {
        *self.protocol.write() = Arc::clone(&protocol);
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

    /// Get or create an `AdapterProxy` for `endpoint`, configuring transport proto/TLS,
    /// servant name, protocol, keep-alive interval, and push callback.
    pub fn get_or_create_adapter(&self, endpoint: &Endpoint) -> Arc<AdapterProxy> {
        let key = ep_key(endpoint);
        if let Some(adapter) = self.adapters.read().get(&key) {
            return Arc::clone(adapter);
        }

        let mut adapters = self.adapters.write();
        if let Some(adapter) = adapters.get(&key) {
            return Arc::clone(adapter);
        }

        let cfg = config_for_endpoint(&self.client_config, endpoint);
        let proto = Arc::clone(&self.protocol.read());
        let adapter = AdapterProxy::with_protocol(endpoint.clone(), cfg, proto);
        adapter.set_servant_name(self.obj_name.clone());
        adapter.set_protocol_version(self.protocol_version.load(Ordering::Relaxed));
        adapter.set_keep_alive_interval(self.keep_alive_interval_ms.load(Ordering::Relaxed));
        if let Some(ref cb) = *self.push_callback.read() {
            adapter.set_push_callback(Arc::clone(cb));
        }

        adapters.insert(key, Arc::clone(&adapter));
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
    }

    /// Select an adapter for `msg`. Returns `(adapter, need_check)`:
    /// - Pops a recovered adapter from `check_adapter_queue` first (`need_check = true`).
    /// - Routes by `ConsistentHash`, `ModHash`, or `RoundRobin` across healthy endpoints.
    /// - If all endpoints are currently tripped (selectors empty), falls back to probing one
    ///   endpoint from `all_active_endpoints` with `need_check = true`.
    pub fn select_adapter(&self, msg: &Message) -> Result<(Arc<AdapterProxy>, bool)> {
        // 1. Check probe queue first (recovered adapters waiting for a live probe)
        if let Some(adp) = self.check_adapter_queue.lock().pop_front() {
            let key = ep_key(adp.endpoint());
            self.check_adapter_keys.lock().remove(&key);
            if !adp.is_closed() {
                return Ok((adp, true));
            }
        }

        // 2. Try configured selector over healthy active endpoints
        let selected_ep = if msg.is_hash && msg.hash_type == HashType::ConsistentHash {
            self.consistent_hash.select(msg)
        } else if msg.is_hash && msg.hash_type == HashType::ModHash {
            self.mod_hash.select(msg)
        } else {
            self.round_robin.select(msg)
        };

        if let Ok(ep) = selected_ep {
            let adapter = self.get_or_create_adapter(&ep);
            return Ok((adapter, false));
        }

        // 3. Fallback when every active endpoint is locally tripped: probe one from all_active_endpoints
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
    /// Optional client filters/middlewares wired into invoke lifecycle
    filters: RwLock<Option<FilterSource>>,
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
            filters: RwLock::new(None),
        }
    }

    /// Access the underlying [`SharedEndpointPool`].
    pub fn pool(&self) -> &Arc<SharedEndpointPool> {
        &self.pool
    }

    /// Attach a `StatReporter` for automatic client-side metrics reporting.
    pub fn set_stat_reporter(&self, reporter: Arc<StatReporter>) {
        *self.stat_reporter.write() = Some(reporter);
    }

    /// Detach any `StatReporter` (used by internal `StatObj` proxy to prevent recursive reporting).
    pub fn clear_stat_reporter(&self) {
        *self.stat_reporter.write() = None;
    }

    /// Attach a standalone client `Filters` snapshot.
    pub fn set_filters(&self, filters: Arc<Filters>) {
        *self.filters.write() = Some(FilterSource::Snapshot(filters));
    }

    /// Attach a live shared `Arc<RwLock<Filters>>` (wired from `Application` / `Communicator`).
    pub fn set_shared_filters(&self, filters: Arc<RwLock<Filters>>) {
        *self.filters.write() = Some(FilterSource::Shared(filters));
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

    /// Merge context key-values, request status, dyeing, and `TarsTrace` span propagation
    /// into the outgoing `RequestPacket`.
    fn apply_context_to_request(ctx: &Context, req: &mut RequestPacket) {
        for (k, v) in ctx.req_context() {
            req.context.entry(k).or_insert(v);
        }

        for (k, v) in ctx.req_status() {
            req.status.entry(k).or_insert(v);
        }

        if let Some(dye_key) = ctx.get_dyeing_key() {
            if !dye_key.is_empty() {
                req.status
                    .insert(consts::STATUS_DYED_KEY.to_string(), dye_key);
                req.add_message_type(consts::TARS_MESSAGE_TYPE_DYED);
            }
        }

        if let Some(trace_key) = ctx.get_trace_key() {
            if !trace_key.is_empty() {
                // If structured TarsTrace key (`traceID|parentSpanID[|spanID]`), ensure span_id
                // is generated and propagate compact `<traceID>|<spanID>` per TarsGo `servant.go:136-144`.
                // Opaque trace keys (e.g., `"trace-key-1"`) are preserved verbatim.
                let mut sc = SpanContext::new();
                let outgoing_key = if sc.init(&trace_key) {
                    if sc.span_id().is_empty() {
                        sc.new_span();
                    }
                    let cs_key = sc.key(SpanType::Cs);
                    debug!(trace_cs = %cs_key, servant = %req.s_servant_name, func = %req.s_func_name, "TarsTrace CS");
                    sc.full_key(false)
                } else {
                    trace_key
                };
                req.status
                    .insert(consts::STATUS_TRACE_KEY.to_string(), outgoing_key);
                req.add_message_type(consts::TARS_MESSAGE_TYPE_TRACE);
            }
        }
    }

    /// Compute effective timeout aligned with `TarsGo/tars/servant.go:167-180`:
    /// - Starts with proxy default `self.timeout()`.
    /// - Explicit `Context::client_timeout()` overrides default (NOT clamped by `.min(default)`).
    /// - Explicit `Context::remaining()` (deadline) overrides timeout (NOT clamped by `.min(default)`).
    /// - Returns `Err(TarsError::Timeout(0))` immediately if already expired.
    fn effective_timeout(&self, ctx: &Context) -> Result<Duration> {
        let mut timeout = self.timeout();
        if let Some(ct) = ctx.client_timeout() {
            if ct.is_zero() {
                return Err(TarsError::Timeout(0));
            }
            timeout = ct;
        }
        if let Some(rem) = ctx.remaining() {
            if rem.is_zero() {
                return Err(TarsError::Timeout(0));
            }
            timeout = rem;
        }
        Ok(timeout)
    }

    /// Apply `Context::client_hash()` to `Message` if hash routing was not already set explicitly.
    fn apply_client_hash(ctx: &Context, msg: &mut Message) {
        if !msg.is_hash {
            let ch = ctx.client_hash();
            if ch.is_hash {
                msg.is_hash = true;
                msg.hash_code = ch.hash_code;
                msg.hash_type = if ch.hash_type == 1 {
                    HashType::ConsistentHash
                } else {
                    HashType::ModHash
                };
                msg.req.add_message_type(consts::TARS_MESSAGE_TYPE_HASH);
            }
        }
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
        let timeout = self.effective_timeout(&ctx)?;
        let mut msg = Message::new();

        msg.req.i_version = self.version();
        msg.req.c_packet_type = consts::TARS_NORMAL;
        msg.req.i_request_id = gen_request_id();
        msg.req.s_servant_name = self.name.clone();
        msg.req.s_func_name = func_name.to_string();
        msg.req.s_buffer = buffer.into();
        msg.req.i_timeout = timeout.as_millis().min(i32::MAX as u128) as i32;
        msg.req.status = status;
        msg.req.context = context;

        Self::apply_context_to_request(&ctx, &mut msg.req);
        Self::apply_client_hash(&ctx, &mut msg);

        let finished = self.invoke_inner(ctx, msg, timeout).await?;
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
        let timeout = self.effective_timeout(&ctx)?;
        let mut msg = Message::new();

        msg.req.i_version = self.version();
        msg.req.c_packet_type = consts::TARS_ONEWAY;
        msg.req.i_request_id = gen_request_id();
        msg.req.s_servant_name = self.name.clone();
        msg.req.s_func_name = func_name.to_string();
        msg.req.s_buffer = buffer.into();
        msg.req.i_timeout = timeout.as_millis().min(i32::MAX as u128) as i32;
        msg.req.status = status;
        msg.req.context = context;

        Self::apply_context_to_request(&ctx, &mut msg.req);
        Self::apply_client_hash(&ctx, &mut msg);

        let _ = self.invoke_inner(ctx, msg, timeout).await?;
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
        let timeout = self.effective_timeout(&ctx)?;
        let mut msg = Message::new();

        msg.req.i_version = self.version();
        msg.req.c_packet_type = consts::TARS_NORMAL;
        msg.req.i_request_id = gen_request_id();
        msg.req.s_servant_name = self.name.clone();
        msg.req.s_func_name = func_name.to_string();
        msg.req.s_buffer = buffer.into();
        msg.req.i_timeout = timeout.as_millis().min(i32::MAX as u128) as i32;
        msg.req.add_message_type(consts::TARS_MESSAGE_TYPE_HASH);

        msg.is_hash = true;
        msg.hash_code = hash_code;
        msg.hash_type = hash_type;

        Self::apply_context_to_request(&ctx, &mut msg.req);

        let finished = self.invoke_inner(ctx, msg, timeout).await?;
        finished
            .resp
            .ok_or_else(|| TarsError::Protocol("invoke_hash returned without response".into()))
    }

    /// Unified invoke entry point: executes client filters (with `select_adapter` INSIDE the
    /// filter chain) and reports client-side `StatReporter` metrics once around the entire call.
    async fn invoke_inner(
        &self,
        ctx: Context,
        msg: Message,
        timeout: Duration,
    ) -> Result<Message> {
        let start = Instant::now();
        let func_name = msg.req.s_func_name.clone();
        let is_oneway = msg.req.c_packet_type == consts::TARS_ONEWAY;
        let selected_ep: Arc<RwLock<Option<Endpoint>>> = Arc::new(RwLock::new(None));
        let obj_queue_max = self.obj_queue_max.load(Ordering::Relaxed);

        let has_filters = self
            .filters
            .read()
            .as_ref()
            .map(|src| src.has_client_filters())
            .unwrap_or(false);

        let result = if has_filters {
            let pool = Arc::clone(&self.pool);
            let queue_len = Arc::clone(&self.queue_len);
            let ep_slot = Arc::clone(&selected_ep);
            let invoke_fn: InvokeFn = Arc::new(move |c, m, t| {
                let pool = Arc::clone(&pool);
                let queue_len = Arc::clone(&queue_len);
                let ep_slot = Arc::clone(&ep_slot);
                Box::pin(async move {
                    Self::do_invoke_core(pool, queue_len, obj_queue_max, ep_slot, c, m, t, false)
                        .await
                })
            });
            let filter_chain = self
                .filters
                .read()
                .as_ref()
                .and_then(|src| src.build_client_chain(Arc::clone(&invoke_fn)));
            if let Some(chain) = filter_chain {
                chain(ctx, msg, invoke_fn, timeout).await
            } else {
                invoke_fn(ctx, msg, timeout).await
            }
        } else {
            Self::do_invoke_core(
                Arc::clone(&self.pool),
                Arc::clone(&self.queue_len),
                obj_queue_max,
                Arc::clone(&selected_ep),
                ctx,
                msg,
                timeout,
                true,
            )
            .await
        };

        // Report client statistics ONCE around the entire invoke (covers selection errors,
        // queue full, filter errors, send errors, timeouts, server errors, oneway, success).
        if let Some(stat) = self.stat_reporter.read().clone() {
            let cost_ms = start.elapsed().as_millis() as i64;
            let ep = selected_ep.read().clone();
            let (slave_ip, slave_port, slave_set_id) = match ep {
                Some(ref e) => (e.host.as_str(), e.port as i32, e.set_id.as_str()),
                None => ("", 0, ""),
            };

            if is_oneway {
                let ret = match &result {
                    Ok(_) => 0,
                    Err(e) => e.error_code(),
                };
                stat.report_oneway(
                    &self.name,
                    &func_name,
                    slave_ip,
                    slave_port,
                    slave_set_id,
                    ret,
                    cost_ms,
                );
            } else {
                match &result {
                    Ok(_) => {
                        stat.report_client(
                            &self.name,
                            &func_name,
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
                            &func_name,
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
                            &func_name,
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

        result
    }

    /// Core transport invocation executed inside the filter chain (aligned with `TarsGo/tars/servant.go:227-295`).
    #[allow(clippy::too_many_arguments)]
    async fn do_invoke_core(
        pool: Arc<SharedEndpointPool>,
        queue_len: Arc<AtomicI32>,
        obj_queue_max: i32,
        selected_ep: Arc<RwLock<Option<Endpoint>>>,
        ctx: Context,
        mut msg: Message,
        timeout: Duration,
        take_body: bool,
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

        let req_id = msg.req.i_request_id;
        let is_oneway = msg.req.c_packet_type == consts::TARS_ONEWAY;

        // Cancel-safe guard releases `queue_len` and unregisters pending response on drop
        let mut guard = InvokeGuard::new(queue_len, req_id);
        if !is_oneway {
            guard.bind_adapter(Arc::clone(&adapter));
        }

        let ep = adapter.endpoint().clone();
        ctx.set_server_ip(ep.host.clone());
        ctx.set_server_port(ep.port);
        *selected_ep.write() = Some(ep.clone());

        if is_oneway {
            let send_res = if take_body {
                adapter.send_take_body(&mut msg.req).await
            } else {
                adapter.send(&msg.req).await
            };
            if let Err(e) = send_res {
                adapter.fail_add();
                return Err(e);
            }
            adapter.success_add();
            msg.status = 0;
            msg.finish();
            return Ok(msg);
        }

        let rx = adapter.register_response(req_id);
        let send_res = if take_body {
            adapter.send_take_body(&mut msg.req).await
        } else {
            adapter.send(&msg.req).await
        };
        if let Err(e) = send_res {
            adapter.unregister_response(req_id);
            adapter.fail_add();
            return Err(e);
        }

        let wait_res = tokio::time::timeout(timeout, rx).await;
        adapter.unregister_response(req_id);

        match wait_res {
            Ok(Ok(resp)) => {
                // On successful probe of a recovered adapter, call `reset()` to clear historical
                // failure counters and re-add the endpoint to all selectors!
                if need_check {
                    adapter.reset();
                    pool.add_alive_ep(ep).await;
                }
                adapter.success_add();

                // Write back response status & context onto shared Context state
                ctx.set_res_status(resp.status.clone());
                ctx.set_res_context(resp.context.clone());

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
            Ok(Err(_)) => {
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
}
