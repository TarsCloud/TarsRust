//! Request/Response context
//!
//! Aligns with TarsGo `tars/util/current/tarscurrent.go` and `clientcurrent.go`.
//! All mutable per-RPC state is stored behind `Arc<RwLock<CurrentState>>` so cloned
//! and by-value `Context` handles share writebacks (`server_ip`, `server_port`,
//! `res_status`, `res_context`, etc.).

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::RwLock;

use crate::consts::{STATUS_DYED_KEY, STATUS_TRACE_KEY};

/// Client-side hash routing parameters (aligned with TarsGo `ClientCurrent`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientHash {
    pub is_hash: bool,
    pub hash_type: i32,
    pub hash_code: u32,
}

/// Shared mutable per-request state backing [`Context`].
#[derive(Debug, Default)]
pub struct CurrentState {
    /// Server IP (for client-side context writeback)
    pub server_ip: Option<String>,
    /// Server port (for client-side context writeback)
    pub server_port: Option<u16>,
    /// Client IP (for server-side context)
    pub client_ip: Option<String>,
    /// Client port (for server-side context)
    pub client_port: Option<u16>,
    /// Peer socket address (TCP or UDP)
    pub peer_addr: Option<SocketAddr>,
    /// Opaque connection identifier for raw connection hooks
    pub raw_conn_id: Option<u64>,
    /// Incoming/outgoing request status map
    pub req_status: HashMap<String, String>,
    /// Response status map written by server / received by client
    pub res_status: HashMap<String, String>,
    /// Incoming/outgoing request context map (also accessed via `set`/`get`/`values`)
    pub req_context: HashMap<String, String>,
    /// Response context map written by server / received by client
    pub res_context: HashMap<String, String>,
    /// Dyeing key
    pub dyeing_key: Option<String>,
    /// Dyeing user (aligned with TarsGo `GetDyeingUser`/`SetDyeingUser`)
    pub dyeing_user: Option<String>,
    /// Trace key
    pub trace_key: Option<String>,
    /// Packet type (`TARS_NORMAL` or `TARS_ONEWAY`)
    pub packet_type: i8,
    /// Receive package timestamp (Unix epoch ms)
    pub recv_pkg_ts: i64,
    /// Client hash routing info
    pub client_hash: ClientHash,
    /// Explicit per-call client timeout override
    pub client_timeout: Option<Duration>,
}

/// Context for request processing.
///
/// Cloning a `Context` shares the underlying [`CurrentState`] via `Arc<RwLock<_>>`,
/// so writebacks made during an RPC (e.g. `server_ip`, `server_port`, `res_status`,
/// `res_context`) remain visible to the caller holding another clone.
#[derive(Debug)]
pub struct Context {
    /// Request start time
    start_time: Instant,
    /// Deadline for the request
    deadline: Option<Instant>,
    /// Shared mutable current state
    state: Arc<RwLock<CurrentState>>,
    /// Local cache mirroring `state.dyeing_key` for `&str`-returning legacy getter `dyeing_key()`
    dyeing_key_cache: Option<String>,
    /// Local cache mirroring `state.trace_key` for `&str`-returning legacy getter `trace_key()`
    trace_key_cache: Option<String>,
}

impl Clone for Context {
    fn clone(&self) -> Self {
        let (dyeing_key_cache, trace_key_cache) = {
            let guard = self.state.read();
            (
                guard
                    .dyeing_key
                    .clone()
                    .or_else(|| self.dyeing_key_cache.clone()),
                guard
                    .trace_key
                    .clone()
                    .or_else(|| self.trace_key_cache.clone()),
            )
        };
        Self {
            start_time: self.start_time,
            deadline: self.deadline,
            state: Arc::clone(&self.state),
            dyeing_key_cache,
            trace_key_cache,
        }
    }
}

impl Default for Context {
    fn default() -> Self {
        Self::new()
    }
}

impl Context {
    /// Create a new context
    pub fn new() -> Self {
        let state = CurrentState {
            recv_pkg_ts: chrono::Utc::now().timestamp_millis(),
            ..CurrentState::default()
        };
        Self {
            start_time: Instant::now(),
            deadline: None,
            state: Arc::new(RwLock::new(state)),
            dyeing_key_cache: None,
            trace_key_cache: None,
        }
    }

    /// Create context with timeout (also sets explicit `client_timeout`)
    pub fn with_timeout(timeout: Duration) -> Self {
        let mut ctx = Self::new();
        ctx.set_timeout(timeout);
        ctx
    }

    /// Create context with deadline
    pub fn with_deadline(deadline: Instant) -> Self {
        let mut ctx = Self::new();
        ctx.deadline = Some(deadline);
        ctx
    }

    /// Set timeout (updates deadline and explicit `client_timeout`)
    pub fn set_timeout(&mut self, timeout: Duration) {
        self.deadline = Some(Instant::now() + timeout);
        self.state.write().client_timeout = Some(timeout);
    }

    /// Set explicit per-call client timeout override via shared state
    pub fn set_client_timeout(&self, timeout: Duration) {
        self.state.write().client_timeout = Some(timeout);
    }

    /// Get explicit per-call client timeout override
    pub fn client_timeout(&self) -> Option<Duration> {
        self.state.read().client_timeout
    }

    /// Get remaining time until deadline
    pub fn remaining(&self) -> Option<Duration> {
        self.deadline.map(|d| {
            let now = Instant::now();
            if d > now {
                d - now
            } else {
                Duration::ZERO
            }
        })
    }

    /// Check if deadline has passed
    pub fn is_expired(&self) -> bool {
        self.deadline.map(|d| Instant::now() >= d).unwrap_or(false)
    }

    /// Get elapsed time since context creation
    pub fn elapsed(&self) -> Duration {
        self.start_time.elapsed()
    }

    /// Set a request context value (operates on `req_context`)
    pub fn set(&self, key: impl Into<String>, value: impl Into<String>) {
        self.state.write().req_context.insert(key.into(), value.into());
    }

    /// Get a request context value (reads from `req_context`)
    pub fn get(&self, key: &str) -> Option<String> {
        self.state.read().req_context.get(key).cloned()
    }

    /// Remove a request context value (from `req_context`)
    pub fn remove(&self, key: &str) -> Option<String> {
        self.state.write().req_context.remove(key)
    }

    /// Get all request context values (cloned from `req_context`)
    pub fn values(&self) -> HashMap<String, String> {
        self.state.read().req_context.clone()
    }

    // ---- Request / Response Status & Context maps ----

    /// Replace request status map
    pub fn set_req_status(&self, status: HashMap<String, String>) {
        self.state.write().req_status = status;
    }

    /// Get a clone of the request status map
    pub fn req_status(&self) -> HashMap<String, String> {
        self.state.read().req_status.clone()
    }

    /// Set a single entry in the request status map
    pub fn set_req_status_value(&self, key: impl Into<String>, value: impl Into<String>) {
        self.state.write().req_status.insert(key.into(), value.into());
    }

    /// Get a single entry from the request status map
    pub fn req_status_value(&self, key: &str) -> Option<String> {
        self.state.read().req_status.get(key).cloned()
    }

    /// Replace response status map
    pub fn set_res_status(&self, status: HashMap<String, String>) {
        self.state.write().res_status = status;
    }

    /// Get a clone of the response status map
    pub fn res_status(&self) -> HashMap<String, String> {
        self.state.read().res_status.clone()
    }

    /// Set a single entry in the response status map
    pub fn set_res_status_value(&self, key: impl Into<String>, value: impl Into<String>) {
        self.state.write().res_status.insert(key.into(), value.into());
    }

    /// Get a single entry from the response status map
    pub fn res_status_value(&self, key: &str) -> Option<String> {
        self.state.read().res_status.get(key).cloned()
    }

    /// Replace request context map
    pub fn set_req_context(&self, context: HashMap<String, String>) {
        self.state.write().req_context = context;
    }

    /// Get a clone of the request context map
    pub fn req_context(&self) -> HashMap<String, String> {
        self.state.read().req_context.clone()
    }

    /// Replace response context map
    pub fn set_res_context(&self, context: HashMap<String, String>) {
        self.state.write().res_context = context;
    }

    /// Get a clone of the response context map
    pub fn res_context(&self) -> HashMap<String, String> {
        self.state.read().res_context.clone()
    }

    /// Set a single entry in the response context map
    pub fn set_res_context_value(&self, key: impl Into<String>, value: impl Into<String>) {
        self.state.write().res_context.insert(key.into(), value.into());
    }

    /// Get a single entry from the response context map
    pub fn res_context_value(&self, key: &str) -> Option<String> {
        self.state.read().res_context.get(key).cloned()
    }

    // ---- Endpoint / Connection Info ----

    /// Set server IP (shared across clones)
    pub fn set_server_ip(&self, ip: impl Into<String>) {
        self.state.write().server_ip = Some(ip.into());
    }

    /// Get server IP
    pub fn server_ip(&self) -> Option<String> {
        self.state.read().server_ip.clone()
    }

    /// Set server port (shared across clones)
    pub fn set_server_port(&self, port: u16) {
        self.state.write().server_port = Some(port);
    }

    /// Get server port
    pub fn server_port(&self) -> Option<u16> {
        self.state.read().server_port
    }

    /// Set client IP (shared across clones)
    pub fn set_client_ip(&self, ip: impl Into<String>) {
        self.state.write().client_ip = Some(ip.into());
    }

    /// Get client IP
    pub fn client_ip(&self) -> Option<String> {
        self.state.read().client_ip.clone()
    }

    /// Set client port (shared across clones)
    pub fn set_client_port(&self, port: u16) {
        self.state.write().client_port = Some(port);
    }

    /// Get client port
    pub fn client_port(&self) -> Option<u16> {
        self.state.read().client_port
    }

    /// Set peer socket address (also populates `client_ip` and `client_port`)
    pub fn set_peer_addr(&self, addr: SocketAddr) {
        let mut guard = self.state.write();
        guard.peer_addr = Some(addr);
        guard.client_ip = Some(addr.ip().to_string());
        guard.client_port = Some(addr.port());
    }

    /// Get peer socket address
    pub fn peer_addr(&self) -> Option<SocketAddr> {
        self.state.read().peer_addr
    }

    /// Set raw connection ID hook
    pub fn set_raw_conn_id(&self, id: u64) {
        self.state.write().raw_conn_id = Some(id);
    }

    /// Get raw connection ID hook
    pub fn raw_conn_id(&self) -> Option<u64> {
        self.state.read().raw_conn_id
    }

    // ---- Dyeing & Trace ----

    /// Set dyeing key (updates shared state, `req_status[STATUS_DYED_KEY]`, and local cache)
    pub fn set_dyeing_key(&mut self, key: impl Into<String>) {
        let k = key.into();
        {
            let mut guard = self.state.write();
            guard.req_status.insert(STATUS_DYED_KEY.to_string(), k.clone());
            guard.dyeing_key = Some(k.clone());
        }
        self.dyeing_key_cache = Some(k);
    }

    /// Set dyeing key via shared interior mutability (`&self`)
    pub fn set_dyeing_key_shared(&self, key: impl Into<String>) {
        let k = key.into();
        let mut guard = self.state.write();
        guard.req_status.insert(STATUS_DYED_KEY.to_string(), k.clone());
        guard.dyeing_key = Some(k);
    }

    /// Get dyeing key (legacy `&str` accessor)
    pub fn dyeing_key(&self) -> Option<&str> {
        self.dyeing_key_cache.as_deref()
    }

    /// Get dyeing key from shared state (checks `dyeing_key` and `req_status[STATUS_DYED_KEY]`)
    pub fn get_dyeing_key(&self) -> Option<String> {
        let guard = self.state.read();
        guard
            .dyeing_key
            .clone()
            .or_else(|| guard.req_status.get(STATUS_DYED_KEY).cloned())
    }

    /// Check if request is dyed
    pub fn is_dyed(&self) -> bool {
        let guard = self.state.read();
        guard.dyeing_key.is_some() || guard.req_status.contains_key(STATUS_DYED_KEY)
    }

    /// Set dyeing user (aligned with TarsGo `SetDyeingUser`)
    pub fn set_dyeing_user(&self, user: impl Into<String>) {
        self.state.write().dyeing_user = Some(user.into());
    }

    /// Get dyeing user (aligned with TarsGo `GetDyeingUser`)
    pub fn dyeing_user(&self) -> Option<String> {
        self.state.read().dyeing_user.clone()
    }

    /// Set trace key (updates shared state, `req_status[STATUS_TRACE_KEY]`, and local cache)
    pub fn set_trace_key(&mut self, key: impl Into<String>) {
        let k = key.into();
        {
            let mut guard = self.state.write();
            guard.req_status.insert(STATUS_TRACE_KEY.to_string(), k.clone());
            guard.trace_key = Some(k.clone());
        }
        self.trace_key_cache = Some(k);
    }

    /// Set trace key via shared interior mutability (`&self`)
    pub fn set_trace_key_shared(&self, key: impl Into<String>) {
        let k = key.into();
        let mut guard = self.state.write();
        guard.req_status.insert(STATUS_TRACE_KEY.to_string(), k.clone());
        guard.trace_key = Some(k);
    }

    /// Get trace key (legacy `&str` accessor)
    pub fn trace_key(&self) -> Option<&str> {
        self.trace_key_cache.as_deref()
    }

    /// Get trace key from shared state (checks `trace_key` and `req_status[STATUS_TRACE_KEY]`)
    pub fn get_trace_key(&self) -> Option<String> {
        let guard = self.state.read();
        guard
            .trace_key
            .clone()
            .or_else(|| guard.req_status.get(STATUS_TRACE_KEY).cloned())
    }

    /// Check if request is traced
    pub fn is_traced(&self) -> bool {
        let guard = self.state.read();
        guard.trace_key.is_some() || guard.req_status.contains_key(STATUS_TRACE_KEY)
    }

    // ---- Packet metadata & Client Hash ----

    /// Set packet type
    pub fn set_packet_type(&self, packet_type: i8) {
        self.state.write().packet_type = packet_type;
    }

    /// Get packet type
    pub fn packet_type(&self) -> i8 {
        self.state.read().packet_type
    }

    /// Set receive package timestamp (Unix epoch ms)
    pub fn set_recv_pkg_ts(&self, ts: i64) {
        self.state.write().recv_pkg_ts = ts;
    }

    /// Get receive package timestamp (Unix epoch ms)
    pub fn recv_pkg_ts(&self) -> i64 {
        self.state.read().recv_pkg_ts
    }

    /// Set client hash routing parameters (`is_hash = true`)
    pub fn set_client_hash(&self, hash_type: i32, hash_code: u32) {
        let mut guard = self.state.write();
        guard.client_hash = ClientHash {
            is_hash: true,
            hash_type,
            hash_code,
        };
    }

    /// Get client hash routing parameters
    pub fn client_hash(&self) -> ClientHash {
        self.state.read().client_hash
    }

    /// Clear client hash routing parameters
    pub fn clear_client_hash(&self) {
        self.state.write().client_hash = ClientHash::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_context_timeout() {
        let ctx = Context::with_timeout(Duration::from_secs(1));
        assert!(!ctx.is_expired());
        assert!(ctx.remaining().unwrap() <= Duration::from_secs(1));
        assert_eq!(ctx.client_timeout(), Some(Duration::from_secs(1)));
    }

    #[test]
    fn test_context_values() {
        let ctx = Context::new();
        ctx.set("key", "value");
        assert_eq!(ctx.get("key"), Some("value".to_string()));
        assert_eq!(ctx.req_context().get("key"), Some(&"value".to_string()));
        assert_eq!(ctx.get("nonexistent"), None);

        ctx.remove("key");
        assert_eq!(ctx.get("key"), None);
    }

    #[test]
    fn test_context_dyeing() {
        let mut ctx = Context::new();
        assert!(!ctx.is_dyed());

        ctx.set_dyeing_key("dye-123");
        assert!(ctx.is_dyed());
        assert_eq!(ctx.dyeing_key(), Some("dye-123"));
        assert_eq!(ctx.get_dyeing_key(), Some("dye-123".to_string()));
        assert_eq!(
            ctx.req_status_value(STATUS_DYED_KEY),
            Some("dye-123".to_string())
        );

        ctx.set_dyeing_user("alice");
        assert_eq!(ctx.dyeing_user(), Some("alice".to_string()));
    }

    #[test]
    fn test_context_clone_shares_writebacks() {
        let ctx = Context::new();
        ctx.set("key", "value");

        let ctx2 = ctx.clone();
        assert_eq!(ctx2.get("key"), Some("value".to_string()));

        // Modifications to cloned context should be visible to original
        // because they share the same Arc<RwLock<CurrentState>>
        ctx2.set("key2", "value2");
        ctx2.set_server_ip("10.0.0.5");
        ctx2.set_server_port(12345);
        ctx2.set_res_status_value("s_key", "s_val");
        ctx2.set_res_context_value("c_key", "c_val");
        ctx2.set_client_hash(1, 999);
        ctx2.set_raw_conn_id(42);

        assert_eq!(ctx.get("key2"), Some("value2".to_string()));
        assert_eq!(ctx.server_ip(), Some("10.0.0.5".to_string()));
        assert_eq!(ctx.server_port(), Some(12345));
        assert_eq!(ctx.res_status_value("s_key"), Some("s_val".to_string()));
        assert_eq!(ctx.res_context_value("c_key"), Some("c_val".to_string()));
        assert_eq!(
            ctx.client_hash(),
            ClientHash {
                is_hash: true,
                hash_type: 1,
                hash_code: 999
            }
        );
        assert_eq!(ctx.raw_conn_id(), Some(42));

        // Status and context maps are strictly separated
        assert!(ctx.req_status().is_empty());
        assert!(ctx.res_context().contains_key("c_key"));
        assert!(!ctx.req_context().contains_key("c_key"));
    }

    #[test]
    fn test_peer_addr_syncs_client_ip_port() {
        let ctx = Context::new();
        let addr: SocketAddr = "127.0.0.1:54321".parse().unwrap();
        ctx.set_peer_addr(addr);
        assert_eq!(ctx.peer_addr(), Some(addr));
        assert_eq!(ctx.client_ip(), Some("127.0.0.1".to_string()));
        assert_eq!(ctx.client_port(), Some(54321));
    }
}
