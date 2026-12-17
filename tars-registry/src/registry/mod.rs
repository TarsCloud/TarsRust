//! # Registry Module
//!
//! Service registration and discovery interface with full QueryF protocol support,
//! aligned with `TarsGo/tars/endpointmanager.go`, `tars/registry/tars/registry.go`,
//! and `tars/protocol/res/queryf/QueryF.tars.go`.
//!
//! ## Circuit Breaker
//!
//! This module implements a circuit breaker pattern for registry nodes:
//! - Each registry node (IP:Port) has its own circuit breaker state
//! - Nodes are marked as unavailable after timeout or error
//! - Automatic recovery after a configurable interval

use async_trait::async_trait;
use parking_lot::{Mutex, RwLock as SyncRwLock};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, Ordering};
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, error, info, warn};

use tars_core::codec::{Buffer, Reader};
use tars_core::{Result, TarsError};
use tars_protocol::endpoint::{parse_obj_name, ServantInstance};
use tars_protocol::protocol::queryf::{
    decode_endpoint_list, EndpointF, QUERY_FIND_OBJECT_BY_ID_IN_SAME_GROUP,
    QUERY_FIND_OBJECT_BY_ID_IN_SAME_SET,
};
use tars_protocol::protocol::RequestPacket;
use tars_protocol::Endpoint;
use tars_transport::transport::AsyncSimpleTarsClient;
use tars_util::util::appcache::{AppCache, ObjCache};

/// Default QueryF servant name when none is present in the locator string.
pub const DEFAULT_QUERY_SERVANT: &str = "tars.tarsregistry.QueryObj";

/// Compute IEEE 802.3 CRC32 checksum (matching Go `crc32.ChecksumIEEE`).
pub fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &byte in data {
        crc ^= byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// Canonical endpoint key helper (uses `ep.key` if populated, otherwise `ep.to_endpoint_string()`).
fn endpoint_key(ep: &Endpoint) -> std::borrow::Cow<'_, str> {
    if !ep.key.is_empty() {
        std::borrow::Cow::Borrowed(ep.key.as_str())
    } else {
        std::borrow::Cow::Owned(ep.to_endpoint_string())
    }
}

/// Sort endpoints deterministically by `crc32_ieee(ep.key)` (matching `TarsGo/tars/endpointmanager.go`).
pub fn sort_endpoints_by_crc32(endpoints: &mut [Endpoint]) {
    endpoints.sort_by(|a, b| {
        let ka = endpoint_key(a);
        let kb = endpoint_key(b);
        crc32_ieee(ka.as_bytes())
            .cmp(&crc32_ieee(kb.as_bytes()))
            .then_with(|| ka.cmp(&kb))
    });
}

/// Canonicalize `EndpointF` slice for change comparison (sorted by host/port/istcp).
fn canonical_endpoint_fs(endpoints: &[Endpoint]) -> Vec<EndpointF> {
    let mut epfs: Vec<EndpointF> = endpoints.iter().map(Endpoint::to_endpoint_f).collect();
    epfs.sort_by(|a, b| {
        a.host
            .cmp(&b.host)
            .then_with(|| a.port.cmp(&b.port))
            .then_with(|| a.istcp.cmp(&b.istcp))
            .then_with(|| a.set_id.cmp(&b.set_id))
    });
    epfs
}

/// Encode QueryF request body for `findObjectByIdInSameGroup` (`set == None`) or
/// `findObjectByIdInSameSet` (`set == Some(set_id)`), including empty out-parameter lists
/// at tags 2/3 (without set) or tags 3/4 (with set), matching `QueryF.tars.go`.
pub fn encode_query_request_body(id: &str, set: Option<&str>) -> Result<Vec<u8>> {
    let mut body_buf = Buffer::new();
    body_buf.write_string(id, 1)?; // id at tag 1

    if let Some(set_id) = set {
        body_buf.write_string(set_id, 2)?; // setId at tag 2
        body_buf.write_list(0, 3)?; // empty activeEp out-param at tag 3
        body_buf.write_list(0, 4)?; // empty inactiveEp out-param at tag 4
    } else {
        body_buf.write_list(0, 2)?; // empty activeEp out-param at tag 2
        body_buf.write_list(0, 3)?; // empty inactiveEp out-param at tag 3
    }

    Ok(body_buf.to_bytes())
}

/// Decode QueryF response body for `findObjectByIdInSameGroup` (`has_set == false`) or
/// `findObjectByIdInSameSet` (`has_set == true`), checking `ret == 0` at tag 0 and reading
/// `activeEp`/`inactiveEp` at tags 3/4 (with set) or tags 2/3 (without set).
pub fn decode_query_response_body(
    buf: &[u8],
    has_set: bool,
) -> Result<(Vec<Endpoint>, Vec<Endpoint>)> {
    let mut reader = Reader::new(buf);

    // Return value at tag 0
    let ret = reader.read_int32(0, true)?;
    if ret != 0 {
        return Err(TarsError::ServerError {
            code: ret,
            message: format!("QueryF returned non-zero ret={}", ret),
        });
    }

    let (active_tag, inactive_tag) = if has_set { (3, 4) } else { (2, 3) };

    let active_epf = decode_endpoint_list(&mut reader, active_tag, true)?;
    let inactive_epf = decode_endpoint_list(&mut reader, inactive_tag, false)?;

    let active: Vec<Endpoint> = active_epf.iter().map(Endpoint::from_endpoint_f).collect();
    let inactive: Vec<Endpoint> = inactive_epf.iter().map(Endpoint::from_endpoint_f).collect();

    Ok((active, inactive))
}

/// Circuit breaker state for a single registry node
#[derive(Debug)]
pub struct NodeCircuitBreaker {
    /// Node address (ip:port)
    address: String,
    /// Whether the node is available
    available: AtomicBool,
    /// Consecutive failure count
    fail_count: AtomicI32,
    /// Last failure timestamp (unix seconds)
    last_fail_time: AtomicI64,
    /// Last success timestamp (unix seconds)
    last_success_time: AtomicI64,
    /// Circuit open time (when it was marked unavailable)
    circuit_open_time: AtomicI64,
}

impl NodeCircuitBreaker {
    /// Create a new circuit breaker for a node
    pub fn new(address: &str) -> Self {
        let now = now_secs();
        Self {
            address: address.to_string(),
            available: AtomicBool::new(true),
            fail_count: AtomicI32::new(0),
            last_fail_time: AtomicI64::new(0),
            last_success_time: AtomicI64::new(now),
            circuit_open_time: AtomicI64::new(0),
        }
    }

    /// Check if the node is available
    pub fn is_available(&self) -> bool {
        if self.available.load(Ordering::Acquire) {
            return true;
        }

        // Check if we should try to recover (half-open state)
        let now = now_secs();
        let open_time = self.circuit_open_time.load(Ordering::Relaxed);

        // Try to recover after REGISTRY_RECOVER_INTERVAL seconds
        if now - open_time >= REGISTRY_RECOVER_INTERVAL {
            debug!(
                "Node {} entering half-open state for recovery attempt",
                self.address
            );
            return true;
        }

        false
    }

    /// Record a successful request
    pub fn record_success(&self) {
        self.available.store(true, Ordering::Release);
        self.fail_count.store(0, Ordering::Relaxed);
        self.last_success_time.store(now_secs(), Ordering::Relaxed);
        debug!("Node {} marked as available after success", self.address);
    }

    /// Record a failed request (timeout or error)
    /// Returns true if the circuit was just opened (node became unavailable)
    pub fn record_failure(&self) -> bool {
        let count = self.fail_count.fetch_add(1, Ordering::Relaxed) + 1;
        self.last_fail_time.store(now_secs(), Ordering::Relaxed);

        // Open circuit after REGISTRY_FAIL_THRESHOLD consecutive failures
        if count >= REGISTRY_FAIL_THRESHOLD {
            let was_available = self.available.swap(false, Ordering::AcqRel);
            if was_available {
                self.circuit_open_time.store(now_secs(), Ordering::Relaxed);
                warn!(
                    "Node {} circuit opened after {} consecutive failures",
                    self.address, count
                );
                return true;
            }
        }

        false
    }

    /// Get the node address
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Reset the circuit breaker state
    pub fn reset(&self) {
        self.available.store(true, Ordering::Release);
        self.fail_count.store(0, Ordering::Relaxed);
        self.circuit_open_time.store(0, Ordering::Relaxed);
    }
}

/// Registry circuit breaker manager
/// Manages circuit breakers for multiple registry nodes
pub struct RegistryCircuitBreaker {
    /// Circuit breakers by node address
    breakers: Mutex<HashMap<String, Arc<NodeCircuitBreaker>>>,
}

impl RegistryCircuitBreaker {
    /// Create a new registry circuit breaker manager
    pub fn new() -> Self {
        Self {
            breakers: Mutex::new(HashMap::new()),
        }
    }

    /// Get or create a circuit breaker for a node
    pub fn get_breaker(&self, address: &str) -> Arc<NodeCircuitBreaker> {
        let mut breakers = self.breakers.lock();
        breakers
            .entry(address.to_string())
            .or_insert_with(|| Arc::new(NodeCircuitBreaker::new(address)))
            .clone()
    }

    /// Get all available nodes from a list
    pub fn filter_available(&self, addresses: &[String]) -> Vec<String> {
        let breakers = self.breakers.lock();
        addresses
            .iter()
            .filter(|addr| {
                breakers
                    .get(*addr)
                    .map(|b| b.is_available())
                    .unwrap_or(true) // New nodes are considered available
            })
            .cloned()
            .collect()
    }

    /// Get the number of available nodes
    pub fn available_count(&self, addresses: &[String]) -> usize {
        self.filter_available(addresses).len()
    }

    /// Reset all circuit breakers
    pub fn reset_all(&self) {
        let breakers = self.breakers.lock();
        for breaker in breakers.values() {
            breaker.reset();
        }
    }
}

impl Default for RegistryCircuitBreaker {
    fn default() -> Self {
        Self::new()
    }
}

/// Get current time in seconds
fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// Registry circuit breaker constants
/// Number of consecutive failures before opening circuit
const REGISTRY_FAIL_THRESHOLD: i32 = 1; // Open immediately on first failure
/// Interval to try recovery (seconds)
const REGISTRY_RECOVER_INTERVAL: i64 = 30;

/// Registrar trait for service registration and discovery
// async_trait already marks its boxed futures as must_use.
#[allow(clippy::double_must_use)]
#[async_trait]
pub trait Registrar: Send + Sync {
    /// Register a servant instance
    async fn register(&self, servant: &ServantInstance) -> Result<()>;

    /// Deregister a servant instance
    async fn deregister(&self, servant: &ServantInstance) -> Result<()>;

    /// Query servant endpoints by object ID
    /// Returns (active_endpoints, inactive_endpoints)
    async fn query_servant(&self, id: &str) -> Result<(Vec<Endpoint>, Vec<Endpoint>)>;

    /// Query servant endpoints by object ID and SET division
    async fn query_servant_by_set(
        &self,
        id: &str,
        set: &str,
    ) -> Result<(Vec<Endpoint>, Vec<Endpoint>)>;
}

/// Direct registrar implementation (no service discovery)
pub struct DirectRegistrar {
    endpoints: Vec<Endpoint>,
}

impl DirectRegistrar {
    pub fn new(endpoints: Vec<Endpoint>) -> Self {
        Self { endpoints }
    }
}

#[async_trait]
impl Registrar for DirectRegistrar {
    async fn register(&self, _servant: &ServantInstance) -> Result<()> {
        Ok(())
    }

    async fn deregister(&self, _servant: &ServantInstance) -> Result<()> {
        Ok(())
    }

    async fn query_servant(&self, _id: &str) -> Result<(Vec<Endpoint>, Vec<Endpoint>)> {
        Ok((self.endpoints.clone(), vec![]))
    }

    async fn query_servant_by_set(
        &self,
        _id: &str,
        _set: &str,
    ) -> Result<(Vec<Endpoint>, Vec<Endpoint>)> {
        Ok((self.endpoints.clone(), vec![]))
    }
}

/// Tars registry client (communicates with the QueryF servant parsed from `locator`).
///
/// Supports multiple registry nodes with circuit breaker for each node, pooled async
/// connections, custom QueryF servant names, and `node_name` context propagation.
pub struct TarsRegistry {
    /// Locator string (e.g., "tars.tarsregistry.QueryObj@tcp -h 127.0.0.1 -p 17890")
    locator: String,
    /// QueryF servant name parsed from locator (defaults to "tars.tarsregistry.QueryObj")
    servant_name: String,
    /// All registry node addresses parsed from locator
    nodes: Vec<String>,
    /// Reusable async clients per registry node
    clients: Mutex<HashMap<String, Arc<AsyncSimpleTarsClient>>>,
    /// Circuit breaker for managing node availability
    circuit_breaker: RegistryCircuitBreaker,
    /// Current node index for round-robin selection
    current_index: std::sync::atomic::AtomicUsize,
    /// Query timeout in milliseconds
    timeout: i32,
    /// Optional local node_name sent in `req.context["node_name"]` (matches TarsGo `client.Context()`)
    node_name: SyncRwLock<Option<String>>,
}

impl TarsRegistry {
    pub fn new(locator: &str) -> Self {
        let (parsed_name, endpoints) = parse_obj_name(locator);
        let servant_name = if parsed_name.is_empty() {
            DEFAULT_QUERY_SERVANT.to_string()
        } else {
            parsed_name
        };
        let nodes: Vec<String> = endpoints.into_iter().map(|ep| ep.address()).collect();
        info!(
            "TarsRegistry initialized (servant={}) with {} nodes: {:?}",
            servant_name,
            nodes.len(),
            nodes
        );

        Self {
            locator: locator.to_string(),
            servant_name,
            nodes,
            clients: Mutex::new(HashMap::new()),
            circuit_breaker: RegistryCircuitBreaker::new(),
            current_index: std::sync::atomic::AtomicUsize::new(0),
            timeout: 5000,
            node_name: SyncRwLock::new(None),
        }
    }

    pub fn with_timeout(mut self, timeout_ms: i32) -> Self {
        self.timeout = timeout_ms;
        self
    }

    /// Configure `node_name` to propagate in `req.context["node_name"]` on QueryF calls.
    pub fn with_node_name(self, node_name: impl Into<String>) -> Self {
        let name = node_name.into();
        if !name.is_empty() {
            *self.node_name.write() = Some(name);
        }
        self
    }

    /// Update `node_name` at runtime.
    pub fn set_node_name(&self, node_name: impl Into<String>) {
        let name = node_name.into();
        *self.node_name.write() = if name.is_empty() { None } else { Some(name) };
    }

    /// Get configured `node_name`.
    pub fn node_name(&self) -> Option<String> {
        self.node_name.read().clone()
    }

    pub fn locator(&self) -> &str {
        &self.locator
    }

    /// Return the parsed QueryF servant name from the locator.
    pub fn servant_name(&self) -> &str {
        &self.servant_name
    }

    /// Get the circuit breaker for external access
    pub fn circuit_breaker(&self) -> &RegistryCircuitBreaker {
        &self.circuit_breaker
    }

    /// Get all configured nodes
    pub fn nodes(&self) -> &[String] {
        &self.nodes
    }

    /// Get available nodes count
    pub fn available_nodes_count(&self) -> usize {
        self.circuit_breaker.available_count(&self.nodes)
    }

    /// Build a `RequestPacket` for a QueryF invocation.
    pub fn build_query_request(
        &self,
        id: &str,
        func: &str,
        set: Option<&str>,
    ) -> Result<RequestPacket> {
        let body = encode_query_request_body(id, set)?;

        let mut req = RequestPacket::new();
        req.s_servant_name = self.servant_name.clone();
        req.s_func_name = func.to_string();
        req.s_buffer = body.into();
        req.i_timeout = self.timeout;

        if let Some(ref node_name) = *self.node_name.read() {
            if !node_name.is_empty() {
                req.context
                    .insert("node_name".to_string(), node_name.clone());
            }
        }

        Ok(req)
    }

    /// Select an available node using round-robin with circuit breaker
    fn select_node(&self) -> Option<String> {
        let available = self.circuit_breaker.filter_available(&self.nodes);

        if available.is_empty() {
            warn!(
                "No available registry nodes! All {} nodes are in circuit-open state",
                self.nodes.len()
            );
            if !self.nodes.is_empty() {
                let idx = self.current_index.fetch_add(1, Ordering::Relaxed) % self.nodes.len();
                return Some(self.nodes[idx].clone());
            }
            return None;
        }

        let idx = self.current_index.fetch_add(1, Ordering::Relaxed) % available.len();
        Some(available[idx].clone())
    }

    /// Get or create a pooled async client for the given registry node
    fn get_or_create_client(&self, addr: &str) -> Arc<AsyncSimpleTarsClient> {
        let mut clients = self.clients.lock();
        clients
            .entry(addr.to_string())
            .or_insert_with(|| Arc::new(AsyncSimpleTarsClient::new_lazy(addr)))
            .clone()
    }

    /// Convert EndpointF to Endpoint (delegating to `Endpoint::from_endpoint_f`)
    pub fn convert_endpoint(epf: &EndpointF) -> Endpoint {
        Endpoint::from_endpoint_f(epf)
    }

    /// Execute query on a specific node with circuit breaker
    async fn query_on_node(
        &self,
        addr: &str,
        id: &str,
        func: &str,
        set: Option<&str>,
    ) -> Result<(Vec<Endpoint>, Vec<Endpoint>)> {
        let breaker = self.circuit_breaker.get_breaker(addr);

        let result = self.do_query_internal(addr, id, func, set).await;

        match &result {
            Ok(_) => {
                breaker.record_success();
            }
            Err(e) => {
                warn!("Query failed on node {}: {}", addr, e);
                breaker.record_failure();
            }
        }

        result
    }

    /// Internal query implementation on a specific node (reuses pooled async connection)
    async fn do_query_internal(
        &self,
        addr: &str,
        id: &str,
        func: &str,
        set: Option<&str>,
    ) -> Result<(Vec<Endpoint>, Vec<Endpoint>)> {
        let client = self.get_or_create_client(addr);
        let req = self.build_query_request(id, func, set)?;

        // Invoke with timeout
        let timeout_duration = std::time::Duration::from_millis(self.timeout.max(1) as u64);
        let rsp = match tokio::time::timeout(timeout_duration, client.invoke(&req)).await {
            Ok(Ok(rsp)) => rsp,
            Ok(Err(e)) => return Err(e),
            Err(_) => return Err(TarsError::Timeout(self.timeout.max(1) as u64)),
        };

        if rsp.i_ret != 0 {
            return Err(TarsError::ServerError {
                code: rsp.i_ret,
                message: rsp.s_result_desc.clone(),
            });
        }

        let (active, inactive) = decode_query_response_body(&rsp.s_buffer, set.is_some())?;

        debug!(
            "Query {} ({}) on node {} returned {} active, {} inactive endpoints",
            id,
            func,
            addr,
            active.len(),
            inactive.len()
        );

        Ok((active, inactive))
    }

    /// Query endpoints with automatic failover
    async fn do_query(
        &self,
        id: &str,
        func: &str,
        set: Option<&str>,
    ) -> Result<(Vec<Endpoint>, Vec<Endpoint>)> {
        let mut last_error: Option<TarsError> = None;
        let mut tried_nodes = Vec::new();

        for _ in 0..self.nodes.len() {
            let node = match self.select_node() {
                Some(n) => n,
                None => {
                    return Err(TarsError::NoEndpoint);
                }
            };

            if tried_nodes.contains(&node) {
                continue;
            }
            tried_nodes.push(node.clone());

            debug!("Trying registry node: {}", node);

            match self.query_on_node(&node, id, func, set).await {
                Ok(result) => {
                    return Ok(result);
                }
                Err(e) => {
                    warn!(
                        "Registry query failed on node {}: {}, trying next...",
                        node, e
                    );
                    last_error = Some(e);
                }
            }
        }

        error!("All registry nodes failed for query: {}", id);
        Err(last_error.unwrap_or(TarsError::NoEndpoint))
    }
}

#[async_trait]
impl Registrar for TarsRegistry {
    async fn register(&self, _servant: &ServantInstance) -> Result<()> {
        warn!("TarsRegistry::register is not yet implemented");
        Ok(())
    }

    async fn deregister(&self, _servant: &ServantInstance) -> Result<()> {
        warn!("TarsRegistry::deregister is not yet implemented");
        Ok(())
    }

    async fn query_servant(&self, id: &str) -> Result<(Vec<Endpoint>, Vec<Endpoint>)> {
        self.do_query(id, QUERY_FIND_OBJECT_BY_ID_IN_SAME_GROUP, None)
            .await
    }

    async fn query_servant_by_set(
        &self,
        id: &str,
        set: &str,
    ) -> Result<(Vec<Endpoint>, Vec<Endpoint>)> {
        self.do_query(id, QUERY_FIND_OBJECT_BY_ID_IN_SAME_SET, Some(set))
            .await
    }
}

/// Endpoint manager for caching, SET routing, `.tarsdat` fallback, CRC32 ordering,
/// and locally-tripped node filtering (aligned with `TarsGo/tars/endpointmanager.go`).
pub struct EndpointManager {
    obj_name: String,
    registrar: Arc<dyn Registrar>,
    direct_proxy: bool,
    enable_set: bool,
    set_division: String,
    cache_path: Option<PathBuf>,
    locator: String,
    /// Healthy active endpoints (filtered against `tripped_keys`, sorted by `crc32_ieee(ep.key)`).
    active_endpoints: RwLock<Vec<Endpoint>>,
    /// All registry-reported active endpoints (unfiltered, sorted by `crc32_ieee(ep.key)`).
    all_active_endpoints: RwLock<Vec<Endpoint>>,
    /// Canonical `EndpointF` snapshot of `all_active_endpoints` for change detection.
    active_epf_snapshot: RwLock<Vec<EndpointF>>,
    /// Registry-reported inactive endpoints.
    inactive_endpoints: RwLock<Vec<Endpoint>>,
    /// Endpoint keys locally marked unhealthy/tripped by `AdapterProxy` circuit breakers.
    tripped_keys: SyncRwLock<HashSet<String>>,
    refresh_interval_ms: u64,
}

impl EndpointManager {
    pub fn new(obj_name: &str, registrar: Arc<dyn Registrar>) -> Self {
        Self {
            obj_name: obj_name.to_string(),
            registrar,
            direct_proxy: false,
            enable_set: false,
            set_division: String::new(),
            cache_path: None,
            locator: String::new(),
            active_endpoints: RwLock::new(vec![]),
            all_active_endpoints: RwLock::new(vec![]),
            active_epf_snapshot: RwLock::new(vec![]),
            inactive_endpoints: RwLock::new(vec![]),
            tripped_keys: SyncRwLock::new(HashSet::new()),
            refresh_interval_ms: 60_000, // 60 seconds default
        }
    }

    /// Create an `EndpointManager` in direct-endpoint mode (no registry refreshes).
    pub fn direct_endpoints(obj_name: &str, mut endpoints: Vec<Endpoint>) -> Self {
        sort_endpoints_by_crc32(&mut endpoints);
        let snapshot = canonical_endpoint_fs(&endpoints);
        let registrar: Arc<dyn Registrar> = Arc::new(DirectRegistrar::new(endpoints.clone()));
        Self {
            obj_name: obj_name.to_string(),
            registrar,
            direct_proxy: true,
            enable_set: false,
            set_division: String::new(),
            cache_path: None,
            locator: String::new(),
            active_endpoints: RwLock::new(endpoints.clone()),
            all_active_endpoints: RwLock::new(endpoints),
            active_epf_snapshot: RwLock::new(snapshot),
            inactive_endpoints: RwLock::new(vec![]),
            tripped_keys: SyncRwLock::new(HashSet::new()),
            refresh_interval_ms: 60_000,
        }
    }

    /// Enable SET routing with the given set division (e.g. `"sz.a.1"`).
    pub fn with_set(mut self, set_division: impl Into<String>) -> Self {
        let s = set_division.into();
        if !s.is_empty() {
            self.enable_set = true;
            self.set_division = s;
        }
        self
    }

    /// Configure `.tarsdat` `AppCache` path and locator for fallback & persistence.
    pub fn with_app_cache(
        mut self,
        cache_path: impl Into<PathBuf>,
        locator: impl Into<String>,
    ) -> Self {
        self.cache_path = Some(cache_path.into());
        self.locator = locator.into();
        self
    }

    pub fn with_refresh_interval(mut self, interval_ms: u64) -> Self {
        self.refresh_interval_ms = interval_ms;
        self
    }

    /// Return the managed object name.
    pub fn obj_name(&self) -> &str {
        &self.obj_name
    }

    /// Return whether this manager operates in direct-endpoint mode.
    pub fn is_direct(&self) -> bool {
        self.direct_proxy
    }

    /// Return whether SET routing is enabled.
    pub fn enable_set(&self) -> bool {
        self.enable_set
    }

    /// Return the configured SET division (empty if disabled).
    pub fn set_division(&self) -> &str {
        &self.set_division
    }

    /// Filter out locally tripped endpoints and sort deterministically by `crc32_ieee(ep.key)`.
    pub fn filter_healthy(&self, endpoints: Vec<Endpoint>) -> Vec<Endpoint> {
        let tripped = self.tripped_keys.read();
        let mut filtered: Vec<Endpoint> = endpoints
            .into_iter()
            .filter(|ep| !tripped.contains(endpoint_key(ep).as_ref()))
            .collect();
        sort_endpoints_by_crc32(&mut filtered);
        filtered
    }

    /// Mark an endpoint as locally tripped/unhealthy so refreshes do not re-enable it.
    pub fn mark_tripped(&self, ep: &Endpoint) {
        let key = endpoint_key(ep).into_owned();
        self.tripped_keys.write().insert(key.clone());
        if let Ok(mut guard) = self.active_endpoints.try_write() {
            guard.retain(|e| endpoint_key(e).as_ref() != key.as_str());
        }
    }

    /// Async variant of [`mark_tripped`](Self::mark_tripped) guaranteed to update `active_endpoints`.
    pub async fn mark_tripped_async(&self, ep: &Endpoint) {
        let key = endpoint_key(ep).into_owned();
        self.tripped_keys.write().insert(key.clone());
        let mut guard = self.active_endpoints.write().await;
        guard.retain(|e| endpoint_key(e).as_ref() != key.as_str());
    }

    /// Mark a previously tripped endpoint as healthy again and re-insert it if active.
    pub async fn mark_alive(&self, ep: &Endpoint) {
        let key = endpoint_key(ep).into_owned();
        self.tripped_keys.write().remove(&key);
        let all = self.all_active_endpoints.read().await;
        if let Some(found) = all.iter().find(|e| endpoint_key(e).as_ref() == key.as_str()) {
            let mut active = self.active_endpoints.write().await;
            if !active
                .iter()
                .any(|e| endpoint_key(e).as_ref() == key.as_str())
            {
                active.push(found.clone());
                sort_endpoints_by_crc32(&mut active);
            }
        }
    }

    /// Check whether an endpoint is currently marked locally tripped.
    pub fn is_tripped(&self, ep: &Endpoint) -> bool {
        let key = endpoint_key(ep);
        self.tripped_keys.read().contains(key.as_ref())
    }

    /// Check whether a candidate active endpoint list differs from the currently cached active list.
    pub async fn endpoints_changed(&self, candidate_active: &[Endpoint]) -> bool {
        let candidate_epf = canonical_endpoint_fs(candidate_active);
        let current = self.active_epf_snapshot.read().await;
        !Endpoint::is_equal(&candidate_epf, &current)
    }

    /// Load fallback endpoints from `.tarsdat` `AppCache` if configured and present.
    async fn load_from_app_cache(&self) -> bool {
        let Some(ref path) = self.cache_path else {
            return false;
        };
        let Ok(cache) = AppCache::load(path) else {
            return false;
        };
        let Some(obj_cache) = cache.find_obj(&self.obj_name, &self.set_division, &self.locator)
        else {
            return false;
        };
        if obj_cache.endpoints.is_empty() {
            return false;
        }

        let mut active: Vec<Endpoint> = obj_cache
            .endpoints
            .iter()
            .map(Endpoint::from_endpoint_f)
            .collect();
        let inactive: Vec<Endpoint> = obj_cache
            .inactive_endpoints
            .iter()
            .map(Endpoint::from_endpoint_f)
            .collect();

        sort_endpoints_by_crc32(&mut active);
        let snapshot = canonical_endpoint_fs(&active);
        let healthy = self.filter_healthy(active.clone());

        *self.all_active_endpoints.write().await = active;
        *self.active_epf_snapshot.write().await = snapshot;
        *self.active_endpoints.write().await = healthy;
        *self.inactive_endpoints.write().await = inactive;

        info!(
            "Loaded fallback endpoints for {} from AppCache {}",
            self.obj_name,
            path.display()
        );
        true
    }

    /// Persist current active/inactive endpoints into `.tarsdat` `AppCache` if configured.
    fn save_to_app_cache(&self, active: &[Endpoint], inactive: &[Endpoint]) {
        let Some(ref path) = self.cache_path else {
            return;
        };
        let mut cache = AppCache::load(path).unwrap_or_default();
        cache.modify_time = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
        if cache.tars_version.is_empty() {
            cache.tars_version = "1.4.5".to_string();
        }
        cache.upsert_obj(ObjCache {
            name: self.obj_name.clone(),
            set_id: self.set_division.clone(),
            locator: self.locator.clone(),
            endpoints: active.iter().map(Endpoint::to_endpoint_f).collect(),
            inactive_endpoints: inactive.iter().map(Endpoint::to_endpoint_f).collect(),
        });
        if let Err(e) = cache.save(path) {
            warn!(
                "Failed to save AppCache for {} to {}: {}",
                self.obj_name,
                path.display(),
                e
            );
        }
    }

    /// Refresh endpoints from registry. Returns `Ok(true)` if active endpoints changed,
    /// `Ok(false)` if unchanged, direct mode, or empty active response was ignored.
    pub async fn refresh_checked(&self) -> Result<bool> {
        if self.direct_proxy {
            return Ok(false);
        }

        let query_res = if self.enable_set && !self.set_division.is_empty() {
            self.registrar
                .query_servant_by_set(&self.obj_name, &self.set_division)
                .await
        } else {
            self.registrar.query_servant(&self.obj_name).await
        };

        let (mut active, inactive) = match query_res {
            Ok(pair) => pair,
            Err(e) => {
                // On initial refresh failure (no active endpoints yet), fall back to `.tarsdat` cache
                if self.all_active_endpoints.read().await.is_empty()
                    && self.load_from_app_cache().await
                {
                    return Ok(true);
                }
                return Err(e);
            }
        };

        // Ignore empty activeEp responses to protect against transient registry glitches
        if active.is_empty() {
            error!(
                "refreshEndpoints {}: empty active endpoint list, keeping existing endpoints",
                self.obj_name
            );
            return Ok(false);
        }

        sort_endpoints_by_crc32(&mut active);
        let new_snapshot = canonical_endpoint_fs(&active);

        let changed = {
            let current = self.active_epf_snapshot.read().await;
            !Endpoint::is_equal(&new_snapshot, &current)
        };

        // Always keep inactive list updated and clean tripped keys for endpoints removed entirely
        {
            let valid_keys: HashSet<String> = active
                .iter()
                .chain(inactive.iter())
                .map(|ep| endpoint_key(ep).into_owned())
                .collect();
            self.tripped_keys.write().retain(|k| valid_keys.contains(k));
        }

        let healthy = self.filter_healthy(active.clone());

        {
            let mut guard = self.all_active_endpoints.write().await;
            *guard = active.clone();
        }
        {
            let mut guard = self.active_epf_snapshot.write().await;
            *guard = new_snapshot;
        }
        {
            let mut guard = self.active_endpoints.write().await;
            *guard = healthy;
        }
        {
            let mut guard = self.inactive_endpoints.write().await;
            *guard = inactive.clone();
        }

        self.save_to_app_cache(&active, &inactive);

        Ok(changed)
    }

    /// Refresh endpoints from registry
    pub async fn refresh(&self) -> Result<()> {
        self.refresh_checked().await.map(|_| ())
    }

    /// Get healthy active endpoints (filtered against locally tripped nodes, sorted by `crc32(key)`).
    pub async fn get_active(&self) -> Vec<Endpoint> {
        let eps = self.active_endpoints.read().await.clone();
        self.filter_healthy(eps)
    }

    /// Alias for [`get_active`](Self::get_active): returns healthy active endpoints sorted by `crc32(key)`.
    pub async fn get_healthy_active(&self) -> Vec<Endpoint> {
        self.get_active().await
    }

    /// Get all registry-reported active endpoints (including locally tripped ones), sorted by `crc32(key)`.
    pub async fn get_all_active(&self) -> Vec<Endpoint> {
        self.all_active_endpoints.read().await.clone()
    }

    /// Get inactive endpoints
    pub async fn get_inactive(&self) -> Vec<Endpoint> {
        self.inactive_endpoints.read().await.clone()
    }

    /// Start background refresh task
    pub fn start_refresh_task(self: Arc<Self>) {
        if self.direct_proxy {
            return;
        }
        let interval = std::time::Duration::from_millis(self.refresh_interval_ms);
        let manager = self.clone();

        tokio::spawn(async move {
            let mut interval_timer = tokio::time::interval(interval);
            loop {
                interval_timer.tick().await;
                if let Err(e) = manager.refresh().await {
                    error!(
                        "Failed to refresh endpoints for {}: {}",
                        manager.obj_name, e
                    );
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn sample_epf(host: &str, port: i32, set_id: &str) -> EndpointF {
        EndpointF {
            host: host.to_string(),
            port,
            timeout: 3000,
            istcp: 1,
            grid: 0,
            groupworkid: 0,
            grouprealid: 0,
            set_id: set_id.to_string(),
            qos: 0,
            bak_flag: 0,
            weight: 100,
            weight_type: 0,
            auth_type: 0,
        }
    }

    fn encode_epf_list(buf: &mut Buffer, eps: &[EndpointF], tag: u8) {
        buf.write_list(eps.len(), tag).unwrap();
        for ep in eps {
            buf.write_struct_begin(0).unwrap();
            ep.encode(buf).unwrap();
            buf.write_struct_end().unwrap();
        }
    }

    #[test]
    fn test_crc32_ieee_known_vector() {
        assert_eq!(crc32_ieee(b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b""), 0x0000_0000);
    }

    #[test]
    fn test_query_request_wire_tags_no_set() {
        let bytes = encode_query_request_body("Test.HelloServer.HelloObj", None).unwrap();
        let mut r = Reader::new(&bytes);
        assert_eq!(r.read_string(1, true).unwrap(), "Test.HelloServer.HelloObj");
        assert_eq!(r.read_list_begin(2, true).unwrap(), 0);
        assert_eq!(r.read_list_begin(3, true).unwrap(), 0);
    }

    #[test]
    fn test_query_request_wire_tags_with_set() {
        let bytes = encode_query_request_body("Test.HelloServer.HelloObj", Some("sz.a.1")).unwrap();
        let mut r = Reader::new(&bytes);
        assert_eq!(r.read_string(1, true).unwrap(), "Test.HelloServer.HelloObj");
        assert_eq!(r.read_string(2, true).unwrap(), "sz.a.1");
        assert_eq!(r.read_list_begin(3, true).unwrap(), 0);
        assert_eq!(r.read_list_begin(4, true).unwrap(), 0);
    }

    #[test]
    fn test_query_response_wire_tags_no_set_and_with_set() {
        // Without set: ret at 0, activeEp at 2, inactiveEp at 3
        let mut buf = Buffer::new();
        buf.write_int32(0, 0).unwrap();
        encode_epf_list(&mut buf, &[sample_epf("10.0.0.1", 10000, "")], 2);
        encode_epf_list(&mut buf, &[sample_epf("10.0.0.2", 10001, "")], 3);

        let (active, inactive) = decode_query_response_body(buf.as_bytes(), false).unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].host, "10.0.0.1");
        assert_eq!(inactive.len(), 1);
        assert_eq!(inactive[0].host, "10.0.0.2");

        // With set: ret at 0, activeEp at 3, inactiveEp at 4
        let mut set_buf = Buffer::new();
        set_buf.write_int32(0, 0).unwrap();
        encode_epf_list(&mut set_buf, &[sample_epf("10.1.0.1", 20000, "sz.a.1")], 3);
        encode_epf_list(&mut set_buf, &[sample_epf("10.1.0.2", 20001, "sz.a.1")], 4);

        let (active_s, inactive_s) = decode_query_response_body(set_buf.as_bytes(), true).unwrap();
        assert_eq!(active_s.len(), 1);
        assert_eq!(active_s[0].host, "10.1.0.1");
        assert_eq!(active_s[0].set_id, "sz.a.1");
        assert_eq!(inactive_s.len(), 1);
        assert_eq!(inactive_s[0].host, "10.1.0.2");
    }

    #[test]
    fn test_query_response_nonzero_ret_returns_error() {
        let mut buf = Buffer::new();
        buf.write_int32(-1, 0).unwrap();
        encode_epf_list(&mut buf, &[], 2);
        encode_epf_list(&mut buf, &[], 3);

        let err = decode_query_response_body(buf.as_bytes(), false).unwrap_err();
        match err {
            TarsError::ServerError { code, .. } => assert_eq!(code, -1),
            other => panic!("expected ServerError(-1), got {:?}", other),
        }
    }

    #[test]
    fn test_tars_registry_parses_custom_servant_and_node_name() {
        let registry = TarsRegistry::new(
            "custom.registry.MyQueryObj@tcp -h 192.168.1.1 -p 17890:tcp -h 192.168.1.2 -p 17891",
        )
        .with_node_name("10.0.0.99");

        assert_eq!(registry.servant_name(), "custom.registry.MyQueryObj");
        assert_eq!(registry.nodes().len(), 2);
        assert_eq!(registry.node_name().as_deref(), Some("10.0.0.99"));

        let req = registry
            .build_query_request(
                "App.Server.Obj",
                QUERY_FIND_OBJECT_BY_ID_IN_SAME_GROUP,
                None,
            )
            .unwrap();
        assert_eq!(req.s_servant_name, "custom.registry.MyQueryObj");
        assert_eq!(req.s_func_name, "findObjectByIdInSameGroup");
        assert_eq!(
            req.context.get("node_name").map(String::as_str),
            Some("10.0.0.99")
        );
    }

    #[tokio::test]
    async fn test_direct_registrar() {
        let endpoints = vec![
            Endpoint::tcp("127.0.0.1", 10000),
            Endpoint::tcp("127.0.0.1", 10001),
        ];
        let registrar = DirectRegistrar::new(endpoints);

        let (active, inactive) = registrar.query_servant("Test.HelloObj").await.unwrap();
        assert_eq!(active.len(), 2);
        assert!(inactive.is_empty());
    }

    #[test]
    fn test_parse_single_node() {
        let registry = TarsRegistry::new("tars.tarsregistry.QueryObj@tcp -h 192.168.1.1 -p 17890");
        assert_eq!(registry.nodes().len(), 1);
        assert_eq!(registry.nodes()[0], "192.168.1.1:17890");
        assert_eq!(registry.servant_name(), "tars.tarsregistry.QueryObj");
    }

    #[test]
    fn test_parse_multiple_nodes() {
        let registry = TarsRegistry::new(
            "tars.tarsregistry.QueryObj@tcp -h 192.168.1.1 -p 17890:tcp -h 192.168.1.2 -p 17891",
        );
        assert_eq!(registry.nodes().len(), 2);
        assert!(registry.nodes().contains(&"192.168.1.1:17890".to_string()));
        assert!(registry.nodes().contains(&"192.168.1.2:17891".to_string()));
    }

    #[test]
    fn test_circuit_breaker_initial_state() {
        let breaker = NodeCircuitBreaker::new("127.0.0.1:17890");
        assert!(breaker.is_available());
    }

    #[test]
    fn test_circuit_breaker_opens_on_failure() {
        let breaker = NodeCircuitBreaker::new("127.0.0.1:17890");

        let opened = breaker.record_failure();
        assert!(opened);
        assert!(!breaker.available.load(Ordering::SeqCst));
    }

    #[test]
    fn test_circuit_breaker_success_resets() {
        let breaker = NodeCircuitBreaker::new("127.0.0.1:17890");

        breaker.record_failure();
        assert!(!breaker.available.load(Ordering::SeqCst));

        breaker.record_success();
        assert!(breaker.available.load(Ordering::SeqCst));
        assert_eq!(breaker.fail_count.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn test_registry_circuit_breaker_manager() {
        let manager = RegistryCircuitBreaker::new();
        let addresses = vec![
            "192.168.1.1:17890".to_string(),
            "192.168.1.2:17890".to_string(),
        ];

        let available = manager.filter_available(&addresses);
        assert_eq!(available.len(), 2);

        let breaker = manager.get_breaker("192.168.1.1:17890");
        breaker.record_failure();

        let available = manager.filter_available(&addresses);
        assert_eq!(available.len(), 1);
        assert_eq!(available[0], "192.168.1.2:17890");
    }

    #[test]
    fn test_convert_endpoint() {
        let epf = sample_epf("10.0.0.1", 8080, "test.1.1");
        let ep = TarsRegistry::convert_endpoint(&epf);
        assert_eq!(ep.host, "10.0.0.1");
        assert_eq!(ep.port, 8080);
        assert_eq!(ep.timeout, 3000);
        assert_eq!(ep.weight, 100);
        assert_eq!(ep.set_id, "test.1.1");
        assert_eq!(ep.key, "tcp -h 10.0.0.1 -p 8080 -t 3000");
    }

    type QueryResult = Result<(Vec<Endpoint>, Vec<Endpoint>)>;

    struct MockRegistrar {
        responses: Mutex<Vec<QueryResult>>,
        set_calls: AtomicUsize,
        normal_calls: AtomicUsize,
    }

    impl MockRegistrar {
        fn new(responses: Vec<QueryResult>) -> Self {
            Self {
                responses: Mutex::new(responses),
                set_calls: AtomicUsize::new(0),
                normal_calls: AtomicUsize::new(0),
            }
        }
    }

    #[async_trait]
    impl Registrar for MockRegistrar {
        async fn register(&self, _servant: &ServantInstance) -> Result<()> {
            Ok(())
        }
        async fn deregister(&self, _servant: &ServantInstance) -> Result<()> {
            Ok(())
        }
        async fn query_servant(&self, _id: &str) -> Result<(Vec<Endpoint>, Vec<Endpoint>)> {
            self.normal_calls.fetch_add(1, Ordering::SeqCst);
            let mut q = self.responses.lock();
            if q.is_empty() {
                Err(TarsError::NoEndpoint)
            } else {
                q.remove(0)
            }
        }
        async fn query_servant_by_set(
            &self,
            _id: &str,
            _set: &str,
        ) -> Result<(Vec<Endpoint>, Vec<Endpoint>)> {
            self.set_calls.fetch_add(1, Ordering::SeqCst);
            let mut q = self.responses.lock();
            if q.is_empty() {
                Err(TarsError::NoEndpoint)
            } else {
                q.remove(0)
            }
        }
    }

    #[tokio::test]
    async fn test_endpoint_manager_set_crc32_empty_protection_and_tripped_filtering() {
        let ep1 = Endpoint::tcp("10.0.0.1", 10001);
        let ep2 = Endpoint::tcp("10.0.0.2", 10002);
        let ep3 = Endpoint::tcp("10.0.0.3", 10003);
        let inactive_ep = Endpoint::tcp("10.0.0.9", 10009);

        let mock = Arc::new(MockRegistrar::new(vec![
            Ok((vec![ep3.clone(), ep1.clone(), ep2.clone()], vec![inactive_ep.clone()])),
            // Second refresh returns empty active -> must NOT wipe active endpoints
            Ok((vec![], vec![])),
            // Third refresh returns same active set -> changed == false, tripped node stays excluded
            Ok((vec![ep1.clone(), ep2.clone(), ep3.clone()], vec![inactive_ep.clone()])),
        ]));

        let mgr = EndpointManager::new("App.Server.Obj", mock.clone()).with_set("sz.a.1");
        assert!(mgr.enable_set());
        assert_eq!(mgr.set_division(), "sz.a.1");
        assert!(!mgr.is_direct());

        // 1st refresh: calls query_servant_by_set and sorts by crc32(key)
        assert!(mgr.refresh_checked().await.unwrap());
        assert_eq!(mock.set_calls.load(Ordering::SeqCst), 1);
        assert_eq!(mock.normal_calls.load(Ordering::SeqCst), 0);

        let active = mgr.get_active().await;
        assert_eq!(active.len(), 3);
        let mut expected_order = vec![ep1.clone(), ep2.clone(), ep3.clone()];
        sort_endpoints_by_crc32(&mut expected_order);
        assert_eq!(active, expected_order);
        assert_eq!(mgr.get_inactive().await.len(), 1);

        // 2nd refresh: empty active response ignored
        assert!(!mgr.refresh_checked().await.unwrap());
        assert_eq!(mgr.get_active().await.len(), 3);

        // Trip ep2 locally; 3rd refresh must NOT prematurely re-enable ep2
        mgr.mark_tripped_async(&ep2).await;
        assert!(mgr.is_tripped(&ep2));
        assert_eq!(mgr.get_active().await.len(), 2);
        assert!(!mgr.get_active().await.contains(&ep2));

        assert!(!mgr.refresh_checked().await.unwrap());
        assert!(!mgr.get_active().await.contains(&ep2));
        assert_eq!(mgr.get_all_active().await.len(), 3);

        // Mark alive again -> restored into active list in CRC32 order
        mgr.mark_alive(&ep2).await;
        assert_eq!(mgr.get_active().await, expected_order);
    }

    #[tokio::test]
    async fn test_endpoint_manager_appcache_save_and_fallback() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "tars_reg_appcache_test_{}_{}",
            std::process::id(),
            now_secs()
        ));
        let cache_path = AppCache::cache_path(&tmp_dir, "TestServer");
        let locator = "tars.tarsregistry.QueryObj@tcp -h 127.0.0.1 -p 17890";

        let ep1 = Endpoint::tcp("10.10.0.1", 11000);
        let ep2 = Endpoint::tcp("10.10.0.2", 11001);

        // First manager refreshes successfully and persists to `.tarsdat`
        let mock_ok = Arc::new(MockRegistrar::new(vec![Ok((
            vec![ep1.clone(), ep2.clone()],
            vec![],
        ))]));
        let mgr1 = EndpointManager::new("Demo.Svc.Obj", mock_ok)
            .with_set("gz.a.1")
            .with_app_cache(&cache_path, locator);
        mgr1.refresh().await.unwrap();
        assert!(cache_path.exists());

        // Second manager fails initial registry query -> falls back to `.tarsdat`!
        let mock_fail = Arc::new(MockRegistrar::new(vec![Err(TarsError::ConnectionClosed)]));
        let mgr2 = EndpointManager::new("Demo.Svc.Obj", mock_fail)
            .with_set("gz.a.1")
            .with_app_cache(&cache_path, locator);
        mgr2.refresh().await.unwrap();

        let fallback_active = mgr2.get_active().await;
        assert_eq!(fallback_active.len(), 2);
        assert!(fallback_active.contains(&ep1));
        assert!(fallback_active.contains(&ep2));

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn test_endpoint_manager_direct_mode() {
        let ep1 = Endpoint::tcp("127.0.0.1", 9001);
        let ep2 = Endpoint::tcp("127.0.0.1", 9002);
        let mgr = EndpointManager::direct_endpoints("Demo.Direct.Obj", vec![ep1.clone(), ep2.clone()]);
        assert!(mgr.is_direct());
        assert!(!mgr.refresh_checked().await.unwrap());
        let active = mgr.get_active().await;
        assert_eq!(active.len(), 2);
    }

    #[tokio::test]
    async fn test_tars_registry_end_to_end_tcp_queryf_group_set_and_nonzero_ret() {
        use tars_protocol::protocol::ResponsePacket;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 8192];
            for _ in 0..3 {
                let mut len_bytes = [0u8; 4];
                if sock.read_exact(&mut len_bytes).await.is_err() {
                    break;
                }
                let pkg_len = u32::from_be_bytes(len_bytes) as usize;
                buf.resize(pkg_len, 0);
                buf[..4].copy_from_slice(&len_bytes);
                sock.read_exact(&mut buf[4..]).await.unwrap();

                let req = RequestPacket::decode_framed(&buf).unwrap();
                assert_eq!(req.s_servant_name, "custom.reg.QueryObj");
                assert_eq!(
                    req.context.get("node_name").map(String::as_str),
                    Some("10.0.0.88")
                );

                let mut body = Buffer::new();
                if req.s_func_name == QUERY_FIND_OBJECT_BY_ID_IN_SAME_GROUP {
                    let mut r = Reader::new(&req.s_buffer);
                    let id = r.read_string(1, true).unwrap();
                    assert_eq!(r.read_list_begin(2, true).unwrap(), 0);
                    assert_eq!(r.read_list_begin(3, true).unwrap(), 0);
                    if id == "Err.Obj" {
                        body.write_int32(-2, 0).unwrap();
                        encode_epf_list(&mut body, &[], 2);
                        encode_epf_list(&mut body, &[], 3);
                    } else {
                        body.write_int32(0, 0).unwrap();
                        encode_epf_list(&mut body, &[sample_epf("10.20.0.1", 10010, "")], 2);
                        encode_epf_list(&mut body, &[sample_epf("10.20.0.2", 10011, "")], 3);
                    }
                } else if req.s_func_name == QUERY_FIND_OBJECT_BY_ID_IN_SAME_SET {
                    let mut r = Reader::new(&req.s_buffer);
                    assert_eq!(r.read_string(1, true).unwrap(), "Demo.Srv.Obj");
                    assert_eq!(r.read_string(2, true).unwrap(), "sz.a.1");
                    assert_eq!(r.read_list_begin(3, true).unwrap(), 0);
                    assert_eq!(r.read_list_begin(4, true).unwrap(), 0);
                    body.write_int32(0, 0).unwrap();
                    encode_epf_list(&mut body, &[sample_epf("10.30.0.1", 20010, "sz.a.1")], 3);
                    encode_epf_list(&mut body, &[sample_epf("10.30.0.2", 20011, "sz.a.1")], 4);
                } else {
                    panic!("unexpected QueryF func: {}", req.s_func_name);
                }

                let mut rsp = ResponsePacket::new();
                rsp.i_request_id = req.i_request_id;
                rsp.i_ret = 0;
                rsp.s_buffer = body.into_bytes();
                let encoded = rsp.encode().unwrap();
                sock.write_all(&encoded).await.unwrap();
            }
        });

        let locator = format!("custom.reg.QueryObj@tcp -h 127.0.0.1 -p {}", port);
        let reg = TarsRegistry::new(&locator).with_node_name("10.0.0.88");

        // 1. query_servant -> findObjectByIdInSameGroup (tags 2/3)
        let (act, inact) = reg.query_servant("Demo.Srv.Obj").await.unwrap();
        assert_eq!(act.len(), 1);
        assert_eq!(act[0].host, "10.20.0.1");
        assert_eq!(inact.len(), 1);
        assert_eq!(inact[0].host, "10.20.0.2");

        // 2. query_servant_by_set -> findObjectByIdInSameSet (tags 3/4)
        let (act_s, inact_s) = reg.query_servant_by_set("Demo.Srv.Obj", "sz.a.1").await.unwrap();
        assert_eq!(act_s.len(), 1);
        assert_eq!(act_s[0].host, "10.30.0.1");
        assert_eq!(act_s[0].set_id, "sz.a.1");
        assert_eq!(inact_s.len(), 1);
        assert_eq!(inact_s[0].host, "10.30.0.2");

        // 3. non-zero ret at tag 0 returns Err(ServerError)
        let err = reg.query_servant("Err.Obj").await.unwrap_err();
        match err {
            TarsError::ServerError { code, .. } => assert_eq!(code, -2),
            other => panic!("expected ServerError(-2), got {:?}", other),
        }

        server.await.unwrap();
    }
}
