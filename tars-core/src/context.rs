//! Request/Response context
//!
//! Aligns with TarsGo `tars/util/current/tarscurrent.go` and `clientcurrent.go`.
//! All mutable per-RPC state is stored behind `Arc<RwLock<CurrentState>>` so cloned
//! and by-value `Context` handles share writebacks (`server_ip`, `server_port`,
//! `res_status`, `res_context`, etc.).

use std::cell::RefCell;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::ops::Deref;
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::RwLock;

use crate::consts::{STATUS_DYED_KEY, STATUS_TRACE_KEY};

/// Bounded, connection-local writer shared by server contexts.
#[derive(Clone)]
pub struct PushWriter(pub Arc<dyn Fn(Vec<u8>) -> crate::Result<()> + Send + Sync>);

impl std::fmt::Debug for PushWriter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PushWriter")
    }
}

/// Client-side hash routing parameters (aligned with TarsGo `ClientCurrent`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClientHash {
    pub is_hash: bool,
    pub hash_type: i32,
    pub hash_code: u32,
}

/// Per-thread recycling pool for uniquely-owned `Context` state allocations.
/// Eliminates `Arc<RwLock<CurrentState>>` heap churn on every `Context::new()` + drop.
const TLS_CTX_POOL_MAX: usize = 32;

thread_local! {
    static TLS_CTX_POOL: RefCell<Vec<Arc<RwLock<CurrentState>>>> =
        const { RefCell::new(Vec::new()) };
}

#[derive(Debug)]
struct SharedState(Option<Arc<RwLock<CurrentState>>>);

impl SharedState {
    #[inline]
    fn acquire_default() -> Self {
        let arc = TLS_CTX_POOL
            .try_with(|p| p.borrow_mut().pop())
            .ok()
            .flatten()
            .unwrap_or_else(|| Arc::new(RwLock::new(CurrentState::default())));
        Self(Some(arc))
    }

    #[inline]
    fn acquire_server(client_ip: Arc<str>, client_port: u16, recv_pkg_ts: i64) -> Self {
        let mut arc = TLS_CTX_POOL
            .try_with(|p| p.borrow_mut().pop())
            .ok()
            .flatten()
            .unwrap_or_else(|| Arc::new(RwLock::new(CurrentState::default())));
        if let Some(lock) = Arc::get_mut(&mut arc) {
            let st = lock.get_mut();
            st.client_ip = Some(client_ip);
            st.client_port = Some(client_port);
            st.recv_pkg_ts = recv_pkg_ts;
        }
        Self(Some(arc))
    }

    #[inline]
    fn clone_arc(&self) -> Self {
        Self(Some(Arc::clone(self.as_arc())))
    }

    #[inline(always)]
    fn as_arc(&self) -> &Arc<RwLock<CurrentState>> {
        self.0.as_ref().expect("SharedState initialized until drop")
    }

    #[inline]
    fn get_mut(&mut self) -> Option<&mut RwLock<CurrentState>> {
        self.0.as_mut().and_then(Arc::get_mut)
    }

    #[inline]
    fn is_shared(&self) -> bool {
        Arc::strong_count(self.as_arc()) > 1
    }
}

impl Deref for SharedState {
    type Target = RwLock<CurrentState>;

    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        self.as_arc()
    }
}

impl Drop for SharedState {
    fn drop(&mut self) {
        if let Some(mut arc) = self.0.take() {
            if let Some(lock) = Arc::get_mut(&mut arc) {
                *lock.get_mut() = CurrentState::default();
                let _ = TLS_CTX_POOL.try_with(|p| {
                    let mut pool = p.borrow_mut();
                    if pool.len() < TLS_CTX_POOL_MAX {
                        pool.push(arc);
                    }
                });
            }
        }
    }
}

#[inline]
#[allow(clippy::box_collection)]
fn map_mut(slot: &mut Option<Box<HashMap<String, String>>>) -> &mut HashMap<String, String> {
    slot.get_or_insert_with(|| Box::new(HashMap::new()))
}

/// Shared mutable per-request state backing [`Context`].
///
/// Maps are lazily boxed (`Option<Box<HashMap<...>>>`) so empty requests avoid
/// initializing four `HashMap` headers and shrink per-request allocation footprint.
#[derive(Debug, Default)]
#[allow(clippy::box_collection)]
pub struct CurrentState {
    /// Server IP (for client-side context writeback)
    pub server_ip: Option<String>,
    /// Server port (for client-side context writeback)
    pub server_port: Option<u16>,
    /// Client IP (for server-side context, shared per connection via `Arc<str>`)
    pub client_ip: Option<Arc<str>>,
    /// Client port (for server-side context)
    pub client_port: Option<u16>,
    /// Peer socket address (TCP or UDP)
    pub peer_addr: Option<SocketAddr>,
    /// Opaque connection identifier for raw connection hooks
    pub raw_conn_id: Option<u64>,
    pub push_writer: Option<PushWriter>,
    /// Incoming/outgoing request status map
    pub req_status: Option<Box<HashMap<String, String>>>,
    /// Response status map written by server / received by client
    pub res_status: Option<Box<HashMap<String, String>>>,
    /// Incoming/outgoing request context map (also accessed via `set`/`get`/`values`)
    pub req_context: Option<Box<HashMap<String, String>>>,
    /// Response context map written by server / received by client
    pub res_context: Option<Box<HashMap<String, String>>>,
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
    /// Shared mutable current state (recycled through thread-local pool on drop)
    state: SharedState,
    /// Local cache mirroring `state.dyeing_key` for `&str`-returning legacy getter `dyeing_key()`
    dyeing_key_cache: Option<String>,
    /// Local cache mirroring `state.trace_key` for `&str`-returning legacy getter `trace_key()`
    trace_key_cache: Option<String>,
    /// True when `recv_pkg_ts` was freshly stamped right before inline dispatch (`start_time` == now),
    /// allowing handlers to skip redundant `SystemTime::now()` / `Instant::now()` calls.
    fresh_recv_ts: bool,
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
            state: self.state.clone_arc(),
            dyeing_key_cache,
            trace_key_cache,
            fresh_recv_ts: self.fresh_recv_ts,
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
        Self {
            start_time: Instant::now(),
            deadline: None,
            state: SharedState::acquire_default(),
            dyeing_key_cache: None,
            trace_key_cache: None,
            fresh_recv_ts: false,
        }
    }

    /// Fast server-side constructor that populates connection metadata in one step
    /// without extra `RwLock::write()` calls or redundant clock reads.
    #[inline]
    pub fn new_server(
        client_ip: Arc<str>,
        client_port: u16,
        recv_pkg_ts: i64,
        start_time: Instant,
    ) -> Self {
        Self {
            start_time,
            deadline: None,
            state: SharedState::acquire_server(client_ip, client_port, recv_pkg_ts),
            dyeing_key_cache: None,
            trace_key_cache: None,
            fresh_recv_ts: true,
        }
    }

    /// Recycle this `Context` in place for the next inline request on the same connection.
    ///
    /// When the previous handler did not retain a cloned `Context` (`Arc::get_mut` succeeds),
    /// resets all per-request fields with zero heap allocations and zero atomic locks.
    /// Otherwise transparently allocates a fresh server `Context`.
    #[inline]
    pub fn reset_for_server(
        &mut self,
        client_ip: &Arc<str>,
        client_port: u16,
        recv_pkg_ts: i64,
        start_time: Instant,
    ) {
        if let Some(lock) = self.state.get_mut() {
            let st = lock.get_mut();
            st.server_ip = None;
            st.server_port = None;
            if st.client_ip.is_none() {
                st.client_ip = Some(Arc::clone(client_ip));
            }
            st.client_port = Some(client_port);
            st.peer_addr = None;
            st.raw_conn_id = None;
            st.push_writer = None;
            if let Some(ref mut m) = st.req_status {
                m.clear();
            }
            if let Some(ref mut m) = st.res_status {
                m.clear();
            }
            if let Some(ref mut m) = st.req_context {
                m.clear();
            }
            if let Some(ref mut m) = st.res_context {
                m.clear();
            }
            st.dyeing_key = None;
            st.dyeing_user = None;
            st.trace_key = None;
            st.packet_type = 0;
            st.recv_pkg_ts = recv_pkg_ts;
            st.client_hash = ClientHash::default();
            st.client_timeout = None;

            self.start_time = start_time;
            self.deadline = None;
            self.dyeing_key_cache = None;
            self.trace_key_cache = None;
            self.fresh_recv_ts = true;
        } else {
            *self = Self::new_server(Arc::clone(client_ip), client_port, recv_pkg_ts, start_time);
        }
    }

    /// Monotonic timestamp captured at request/batch start.
    #[inline]
    pub fn start_time(&self) -> Instant {
        self.start_time
    }

    /// True if `recv_pkg_ts` was freshly stamped for this inline batch so `elapsed_ms == 0`.
    #[inline]
    pub fn has_fresh_recv_ts(&self) -> bool {
        self.fresh_recv_ts
    }

    /// Clear the fresh-timestamp hint when wall-clock time has elapsed since the frame was read
    /// from the socket (e.g. across batched flushes or slow inline handlers), forcing downstream
    /// timeout checks to compare against the real current clock.
    #[inline]
    pub fn clear_fresh_recv_ts(&mut self) {
        self.fresh_recv_ts = false;
    }

    /// Explicit deadline set on this `Context` (if any), without calling `Instant::now()`.
    #[inline]
    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    /// Execute `f` with a shared read guard to [`CurrentState`] (consolidates multiple client
    /// metadata reads into a single `RwLock::read()` acquisition).
    #[inline]
    pub fn with_state_ref<R>(&self, f: impl FnOnce(&CurrentState) -> R) -> R {
        let guard = self.state.read();
        f(&guard)
    }

    /// Set both server IP and port in a single write lock.
    #[inline]
    pub fn set_server_addr(&self, ip: &str, port: u16) {
        let mut guard = self.state.write();
        guard.server_ip = Some(ip.to_owned());
        guard.server_port = Some(port);
    }

    /// Returns `true` if another cloned `Context` shares the underlying state.
    /// When `false`, writebacks to a moved-in `Context` cannot be observed externally.
    #[inline]
    pub fn is_shared(&self) -> bool {
        self.state.is_shared()
    }

    /// Execute `f` with mutable access to [`CurrentState`], bypassing `RwLock` locking
    /// whenever this `Context` is uniquely owned.
    #[inline]
    fn with_state_mut<R>(&mut self, f: impl FnOnce(&mut CurrentState) -> R) -> R {
        if let Some(lock) = self.state.get_mut() {
            f(lock.get_mut())
        } else {
            let mut guard = self.state.write();
            f(&mut guard)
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
        self.with_state_mut(|s| s.client_timeout = Some(timeout));
    }

    /// Set timeout using a caller-provided `now` timestamp (avoids extra `Instant::now()`).
    #[inline]
    pub fn set_timeout_at(&mut self, now: Instant, timeout: Duration) {
        self.deadline = Some(now + timeout);
        self.with_state_mut(|s| s.client_timeout = Some(timeout));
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
    #[inline]
    pub fn is_expired(&self) -> bool {
        self.deadline.map(|d| Instant::now() >= d).unwrap_or(false)
    }

    /// Check if deadline has passed against a caller-provided `now`.
    #[inline]
    pub fn is_expired_at(&self, now: Instant) -> bool {
        self.deadline.map(|d| now >= d).unwrap_or(false)
    }

    /// Get elapsed time since context creation
    pub fn elapsed(&self) -> Duration {
        self.start_time.elapsed()
    }

    /// Set a request context value (operates on `req_context`)
    pub fn set(&self, key: impl Into<String>, value: impl Into<String>) {
        let mut guard = self.state.write();
        map_mut(&mut guard.req_context).insert(key.into(), value.into());
    }

    /// Get a request context value (reads from `req_context`)
    pub fn get(&self, key: &str) -> Option<String> {
        self.state
            .read()
            .req_context
            .as_deref()
            .and_then(|m| m.get(key).cloned())
    }

    /// Remove a request context value (from `req_context`)
    pub fn remove(&self, key: &str) -> Option<String> {
        self.state
            .write()
            .req_context
            .as_deref_mut()
            .and_then(|m| m.remove(key))
    }

    /// Get all request context values (cloned from `req_context`)
    pub fn values(&self) -> HashMap<String, String> {
        self.state
            .read()
            .req_context
            .as_deref()
            .cloned()
            .unwrap_or_default()
    }

    // ---- Request / Response Status & Context maps ----

    /// Replace request status map
    pub fn set_req_status(&self, status: HashMap<String, String>) {
        let mut guard = self.state.write();
        if status.is_empty() {
            if let Some(ref mut m) = guard.req_status {
                m.clear();
            }
        } else {
            guard.req_status = Some(Box::new(status));
        }
    }

    /// Replace request status map via `&mut self` (lock-free when uniquely owned)
    #[inline]
    pub fn set_req_status_mut(&mut self, status: HashMap<String, String>) {
        self.with_state_mut(|s| {
            if status.is_empty() {
                if let Some(ref mut m) = s.req_status {
                    m.clear();
                }
            } else {
                s.req_status = Some(Box::new(status));
            }
        });
    }

    /// Get a clone of the request status map
    pub fn req_status(&self) -> HashMap<String, String> {
        self.state
            .read()
            .req_status
            .as_deref()
            .cloned()
            .unwrap_or_default()
    }

    /// Set a single entry in the request status map
    pub fn set_req_status_value(&self, key: impl Into<String>, value: impl Into<String>) {
        let mut guard = self.state.write();
        map_mut(&mut guard.req_status).insert(key.into(), value.into());
    }

    /// Get a single entry from the request status map
    pub fn req_status_value(&self, key: &str) -> Option<String> {
        self.state
            .read()
            .req_status
            .as_deref()
            .and_then(|m| m.get(key).cloned())
    }

    /// Replace response status map
    pub fn set_res_status(&self, status: HashMap<String, String>) {
        let mut guard = self.state.write();
        if status.is_empty() {
            if let Some(ref mut m) = guard.res_status {
                m.clear();
            }
        } else {
            guard.res_status = Some(Box::new(status));
        }
    }

    /// Get a clone of the response status map
    pub fn res_status(&self) -> HashMap<String, String> {
        self.state
            .read()
            .res_status
            .as_deref()
            .cloned()
            .unwrap_or_default()
    }

    /// Set a single entry in the response status map
    pub fn set_res_status_value(&self, key: impl Into<String>, value: impl Into<String>) {
        let mut guard = self.state.write();
        map_mut(&mut guard.res_status).insert(key.into(), value.into());
    }

    /// Get a single entry from the response status map
    pub fn res_status_value(&self, key: &str) -> Option<String> {
        self.state
            .read()
            .res_status
            .as_deref()
            .and_then(|m| m.get(key).cloned())
    }

    /// Replace request context map
    pub fn set_req_context(&self, context: HashMap<String, String>) {
        let mut guard = self.state.write();
        if context.is_empty() {
            if let Some(ref mut m) = guard.req_context {
                m.clear();
            }
        } else {
            guard.req_context = Some(Box::new(context));
        }
    }

    /// Replace request context map via `&mut self` (lock-free when uniquely owned)
    #[inline]
    pub fn set_req_context_mut(&mut self, context: HashMap<String, String>) {
        self.with_state_mut(|s| {
            if context.is_empty() {
                if let Some(ref mut m) = s.req_context {
                    m.clear();
                }
            } else {
                s.req_context = Some(Box::new(context));
            }
        });
    }

    /// Get a clone of the request context map
    pub fn req_context(&self) -> HashMap<String, String> {
        self.state
            .read()
            .req_context
            .as_deref()
            .cloned()
            .unwrap_or_default()
    }

    /// Replace response context map
    pub fn set_res_context(&self, context: HashMap<String, String>) {
        let mut guard = self.state.write();
        if context.is_empty() {
            if let Some(ref mut m) = guard.res_context {
                m.clear();
            }
        } else {
            guard.res_context = Some(Box::new(context));
        }
    }

    /// Get a clone of the response context map
    pub fn res_context(&self) -> HashMap<String, String> {
        self.state
            .read()
            .res_context
            .as_deref()
            .cloned()
            .unwrap_or_default()
    }

    /// Set a single entry in the response context map
    pub fn set_res_context_value(&self, key: impl Into<String>, value: impl Into<String>) {
        let mut guard = self.state.write();
        map_mut(&mut guard.res_context).insert(key.into(), value.into());
    }

    /// Get a single entry from the response context map
    pub fn res_context_value(&self, key: &str) -> Option<String> {
        self.state
            .read()
            .res_context
            .as_deref()
            .and_then(|m| m.get(key).cloned())
    }

    /// Merge any non-empty `res_status` and `res_context` entries from this `Context` into
    /// the provided outgoing maps, bypassing `RwLock` locking when uniquely owned and doing
    /// zero work when both maps are empty.
    #[inline]
    pub fn merge_response_meta_mut(
        &mut self,
        status: &mut HashMap<String, String>,
        context: &mut HashMap<String, String>,
    ) {
        self.with_state_mut(|s| {
            if let Some(ref m) = s.res_status {
                if !m.is_empty() {
                    for (k, v) in m.iter() {
                        status.insert(k.clone(), v.clone());
                    }
                }
            }
            if let Some(ref m) = s.res_context {
                if !m.is_empty() {
                    for (k, v) in m.iter() {
                        context.insert(k.clone(), v.clone());
                    }
                }
            }
        });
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
        self.state.write().client_ip = Some(Arc::from(ip.into()));
    }

    /// Set client IP from a pre-allocated connection-level `Arc<str>` (0 allocation)
    #[inline]
    pub fn set_client_ip_arc(&self, ip: Arc<str>) {
        self.state.write().client_ip = Some(ip);
    }

    /// Get client IP
    pub fn client_ip(&self) -> Option<String> {
        self.state
            .read()
            .client_ip
            .as_deref()
            .map(ToOwned::to_owned)
    }

    /// Get client IP as `Arc<str>` without copying
    pub fn client_ip_arc(&self) -> Option<Arc<str>> {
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
        guard.client_ip = Some(Arc::from(addr.ip().to_string()));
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

    /// Called by the transport before dispatch. The fresh context is normally exclusive.
    pub fn bind_push_writer(&mut self, id: u64, writer: PushWriter) {
        if let Some(lock) = self.state.get_mut() {
            let state = lock.get_mut();
            state.raw_conn_id = Some(id);
            state.push_writer = Some(writer);
        } else {
            let mut state = self.state.write();
            state.raw_conn_id = Some(id);
            state.push_writer = Some(writer);
        }
    }

    pub fn send_push_frame(&self, frame: Vec<u8>) -> crate::Result<()> {
        let writer = self
            .state
            .read()
            .push_writer
            .clone()
            .ok_or(crate::TarsError::ConnectionClosed)?;
        (writer.0)(frame)
    }

    // ---- Dyeing & Trace ----

    /// Set dyeing key (updates shared state, `req_status[STATUS_DYED_KEY]`, and local cache)
    pub fn set_dyeing_key(&mut self, key: impl Into<String>) {
        let k = key.into();
        self.with_state_mut(|guard| {
            map_mut(&mut guard.req_status).insert(STATUS_DYED_KEY.to_string(), k.clone());
            guard.dyeing_key = Some(k.clone());
        });
        self.dyeing_key_cache = Some(k);
    }

    /// Set dyeing key via shared interior mutability (`&self`)
    pub fn set_dyeing_key_shared(&self, key: impl Into<String>) {
        let k = key.into();
        let mut guard = self.state.write();
        map_mut(&mut guard.req_status).insert(STATUS_DYED_KEY.to_string(), k.clone());
        guard.dyeing_key = Some(k);
    }

    /// Get dyeing key (legacy `&str` accessor)
    pub fn dyeing_key(&self) -> Option<&str> {
        self.dyeing_key_cache.as_deref()
    }

    /// Get dyeing key from shared state (checks `dyeing_key` and `req_status[STATUS_DYED_KEY]`)
    pub fn get_dyeing_key(&self) -> Option<String> {
        let guard = self.state.read();
        guard.dyeing_key.clone().or_else(|| {
            guard
                .req_status
                .as_deref()
                .and_then(|m| m.get(STATUS_DYED_KEY).cloned())
        })
    }

    /// Check if request is dyed
    pub fn is_dyed(&self) -> bool {
        let guard = self.state.read();
        guard.dyeing_key.is_some()
            || guard
                .req_status
                .as_deref()
                .is_some_and(|m| m.contains_key(STATUS_DYED_KEY))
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
        self.with_state_mut(|guard| {
            map_mut(&mut guard.req_status).insert(STATUS_TRACE_KEY.to_string(), k.clone());
            guard.trace_key = Some(k.clone());
        });
        self.trace_key_cache = Some(k);
    }

    /// Set trace key via shared interior mutability (`&self`)
    pub fn set_trace_key_shared(&self, key: impl Into<String>) {
        let k = key.into();
        let mut guard = self.state.write();
        map_mut(&mut guard.req_status).insert(STATUS_TRACE_KEY.to_string(), k.clone());
        guard.trace_key = Some(k);
    }

    /// Get trace key (legacy `&str` accessor)
    pub fn trace_key(&self) -> Option<&str> {
        self.trace_key_cache.as_deref()
    }

    /// Get trace key from shared state (checks `trace_key` and `req_status[STATUS_TRACE_KEY]`)
    pub fn get_trace_key(&self) -> Option<String> {
        let guard = self.state.read();
        guard.trace_key.clone().or_else(|| {
            guard
                .req_status
                .as_deref()
                .and_then(|m| m.get(STATUS_TRACE_KEY).cloned())
        })
    }

    /// Check if request is traced
    pub fn is_traced(&self) -> bool {
        let guard = self.state.read();
        guard.trace_key.is_some()
            || guard
                .req_status
                .as_deref()
                .is_some_and(|m| m.contains_key(STATUS_TRACE_KEY))
    }

    // ---- Packet metadata & Client Hash ----

    /// Set packet type
    pub fn set_packet_type(&self, packet_type: i8) {
        self.state.write().packet_type = packet_type;
    }

    /// Set packet type via `&mut self` (lock-free when uniquely owned)
    #[inline]
    pub fn set_packet_type_mut(&mut self, packet_type: i8) {
        self.with_state_mut(|s| s.packet_type = packet_type);
    }

    /// Get packet type
    pub fn packet_type(&self) -> i8 {
        self.state.read().packet_type
    }

    /// Get packet type via `&mut self` (lock-free when uniquely owned)
    #[inline]
    pub fn packet_type_mut(&mut self) -> i8 {
        self.with_state_mut(|s| s.packet_type)
    }

    /// Set receive package timestamp (Unix epoch ms)
    pub fn set_recv_pkg_ts(&self, ts: i64) {
        self.state.write().recv_pkg_ts = ts;
    }

    /// Set receive package timestamp via `&mut self` (lock-free when uniquely owned)
    #[inline]
    pub fn set_recv_pkg_ts_mut(&mut self, ts: i64) {
        self.fresh_recv_ts = false;
        self.with_state_mut(|s| s.recv_pkg_ts = ts);
    }

    /// Get receive package timestamp (Unix epoch ms)
    pub fn recv_pkg_ts(&self) -> i64 {
        self.state.read().recv_pkg_ts
    }

    /// Get receive package timestamp via `&mut self` (lock-free when uniquely owned)
    #[inline]
    pub fn recv_pkg_ts_mut(&mut self) -> i64 {
        self.with_state_mut(|s| s.recv_pkg_ts)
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

    #[test]
    fn test_reset_for_server_reuses_and_isolates() {
        let ip: Arc<str> = Arc::from("127.0.0.1");
        let now = Instant::now();
        let mut ctx = Context::new_server(Arc::clone(&ip), 1234, 1000, now);
        ctx.set_res_status_value("k", "v");
        ctx.set_packet_type_mut(1);

        // Uniquely owned -> resets in place
        ctx.reset_for_server(&ip, 1234, 2000, now);
        assert!(ctx.res_status().is_empty());
        assert_eq!(ctx.packet_type_mut(), 0);
        assert_eq!(ctx.recv_pkg_ts_mut(), 2000);
        assert_eq!(ctx.client_ip(), Some("127.0.0.1".to_string()));

        // Shared clone held -> allocates fresh state without clobbering clone
        let leaked = ctx.clone();
        leaked.set_res_status_value("old", "1");
        ctx.reset_for_server(&ip, 1234, 3000, now);
        assert_eq!(leaked.res_status_value("old"), Some("1".to_string()));
        assert!(ctx.res_status().is_empty());
        assert_eq!(ctx.recv_pkg_ts_mut(), 3000);
    }
}
