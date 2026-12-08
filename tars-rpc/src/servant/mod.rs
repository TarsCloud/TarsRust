//! # Servant Module
//!
//! ServantProxy is the client-side RPC proxy for calling remote services.

use std::sync::Arc;
use std::sync::atomic::{AtomicI32, AtomicI64, Ordering};
use std::time::{Duration, Instant};
use std::collections::HashMap;
use parking_lot::RwLock;

use tars_core::{consts, Context, Result, TarsError};
use tars_protocol::protocol::{RequestPacket, ResponsePacket, TarsProtocol};
use tars_protocol::Endpoint;
use tars_registry::adapter::AdapterProxy;
use tars_registry::stat::StatReporter;
use tars_transport::filter::{Filters, InvokeFn, Message};
use tars_transport::transport::{create_client_config_with_native_roots, TarsClientConfig};
use tars_util::selector::{create_selector, ConsistentHash, HashType, ModHash, Selector};

/// Global request ID counter
static REQUEST_ID: AtomicI32 = AtomicI32::new(0);

/// Generate unique request ID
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

/// RAII guard ensuring `queue_len` and registered `DashMap` response entry are ALWAYS released,
/// even when the enclosing `do_invoke` future is cancelled or dropped mid-await (A2).
struct InvokeGuard<'a> {
    queue_len: &'a AtomicI32,
    adapter: Option<Arc<AdapterProxy>>,
    request_id: i32,
}

impl<'a> InvokeGuard<'a> {
    fn new(queue_len: &'a AtomicI32, request_id: i32) -> Self {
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

impl Drop for InvokeGuard<'_> {
    fn drop(&mut self) {
        if let Some(ref adapter) = self.adapter {
            adapter.unregister_response(self.request_id);
        }
        self.queue_len.fetch_sub(1, Ordering::AcqRel);
    }
}

/// ServantProxy for client-side RPC calls
pub struct ServantProxy {
    /// Service name (e.g., "Test.HelloServer.HelloObj")
    name: String,
    /// Protocol handler
    #[allow(dead_code)]
    protocol: Arc<TarsProtocol>,
    /// Default endpoint selector (RoundRobin with static weight support)
    selector: Arc<dyn Selector>,
    /// ModHash selector for hash-based calls
    mod_hash: ModHash,
    /// ConsistentHash selector for consistent-hash calls
    consistent_hash: ConsistentHash,
    /// Active adapters
    adapters: RwLock<HashMap<Endpoint, Arc<AdapterProxy>>>,
    /// Active endpoints
    active_endpoints: RwLock<Vec<Endpoint>>,
    /// Timeout in milliseconds
    timeout: AtomicI64,
    /// Protocol version
    version: i16,
    /// Queue length
    queue_len: AtomicI32,
    /// Base client config
    client_config: TarsClientConfig,
    /// Optional stat reporter wired into invoke lifecycle
    stat_reporter: RwLock<Option<Arc<StatReporter>>>,
    /// Optional client filters/middlewares wired into invoke lifecycle
    filters: RwLock<Option<Arc<Filters>>>,
}

impl ServantProxy {
    /// Create a new ServantProxy
    pub fn new(name: &str, endpoints: Vec<Endpoint>, config: TarsClientConfig) -> Self {
        let selector = create_selector("roundrobin");
        selector.refresh(endpoints.clone());
        let mod_hash = ModHash::with_nodes(endpoints.clone());
        let consistent_hash = ConsistentHash::with_nodes(endpoints.clone());

        let proxy = Self {
            name: name.to_string(),
            protocol: Arc::new(TarsProtocol::new()),
            selector,
            mod_hash,
            consistent_hash,
            adapters: RwLock::new(HashMap::new()),
            active_endpoints: RwLock::new(endpoints.clone()),
            timeout: AtomicI64::new(consts::DEFAULT_ASYNC_TIMEOUT as i64),
            version: consts::TARS_VERSION,
            queue_len: AtomicI32::new(0),
            client_config: config,
            stat_reporter: RwLock::new(None),
            filters: RwLock::new(None),
        };

        // Initialize adapters
        for ep in endpoints {
            proxy.get_or_create_adapter(&ep);
        }

        proxy
    }

    /// Attach a StatReporter for automatic client-side metrics reporting
    pub fn set_stat_reporter(&self, reporter: Arc<StatReporter>) {
        *self.stat_reporter.write() = Some(reporter);
    }

    /// Attach client Filters / middlewares to be executed around RPC calls
    pub fn set_filters(&self, filters: Arc<Filters>) {
        *self.filters.write() = Some(filters);
    }

    /// Get service name
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Get current in-flight queue length
    pub fn queue_len(&self) -> i32 {
        self.queue_len.load(Ordering::Relaxed)
    }

    /// Set timeout in milliseconds
    pub fn set_timeout(&self, timeout_ms: u64) {
        self.timeout.store(timeout_ms as i64, Ordering::Release);
    }

    /// Get timeout
    pub fn timeout(&self) -> Duration {
        Duration::from_millis(self.timeout.load(Ordering::Acquire).max(1) as u64)
    }

    /// Build appropriate TarsClientConfig for a specific endpoint (auto-enables TLS for SSL endpoints)
    fn config_for_endpoint(&self, endpoint: &Endpoint) -> TarsClientConfig {
        let mut cfg = self.client_config.clone();
        if endpoint.is_ssl() && !cfg.is_ssl() {
            cfg.proto = "ssl".to_string();
            if cfg.tls_config.is_none() {
                if let Ok(tls_cfg) = create_client_config_with_native_roots() {
                    cfg.tls_config = Some(Arc::new(tls_cfg));
                }
            }
        }
        cfg
    }

    /// Refresh endpoints
    pub fn refresh_endpoints(&self, endpoints: Vec<Endpoint>) {
        self.selector.refresh(endpoints.clone());
        self.mod_hash.refresh(endpoints.clone());
        self.consistent_hash.refresh(endpoints.clone());

        let mut adapters = self.adapters.write();
        let mut active = self.active_endpoints.write();

        // Remove old adapters
        let new_set: std::collections::HashSet<_> = endpoints.iter().collect();
        adapters.retain(|ep, adapter| {
            if new_set.contains(ep) {
                true
            } else {
                adapter.close();
                false
            }
        });

        // Add new adapters
        for ep in &endpoints {
            if !adapters.contains_key(ep) {
                let adapter = AdapterProxy::new(ep.clone(), self.config_for_endpoint(ep));
                adapters.insert(ep.clone(), adapter);
            }
        }

        *active = endpoints;
    }

    /// Get or create adapter for endpoint
    fn get_or_create_adapter(&self, endpoint: &Endpoint) -> Arc<AdapterProxy> {
        let adapters = self.adapters.read();
        if let Some(adapter) = adapters.get(endpoint) {
            return Arc::clone(adapter);
        }
        drop(adapters);

        let mut adapters = self.adapters.write();
        if let Some(adapter) = adapters.get(endpoint) {
            return Arc::clone(adapter);
        }

        let adapter = AdapterProxy::new(endpoint.clone(), self.config_for_endpoint(endpoint));
        adapters.insert(endpoint.clone(), Arc::clone(&adapter));
        adapter
    }

    /// Select an active adapter for the request, routing by hash when requested and filtering
    /// unhealthy adapters via `AdapterProxy::check_active`.
    fn select_adapter(&self, msg: &Message) -> Result<Arc<AdapterProxy>> {
        if msg.is_hash {
            let endpoint = match msg.hash_type {
                HashType::ModHash => self.mod_hash.select(msg)?,
                HashType::ConsistentHash => self.consistent_hash.select(msg)?,
            };
            let adapter = self.get_or_create_adapter(&endpoint);
            let (_first_inactive, need_check) = adapter.check_active();
            if adapter.is_active() || need_check {
                return Ok(adapter);
            }
            // Fall through to healthy fallback if the hashed target is currently tripped
        }

        let total = self.selector.len();
        if total == 0 {
            return Err(TarsError::NoEndpoint);
        }

        let mut fallback: Option<Arc<AdapterProxy>> = None;
        for _ in 0..total {
            let endpoint = self.selector.select(msg)?;
            let adapter = self.get_or_create_adapter(&endpoint);
            let (_first_inactive, need_check) = adapter.check_active();
            if adapter.is_active() || need_check {
                return Ok(adapter);
            }
            if fallback.is_none() {
                fallback = Some(adapter);
            }
        }

        // If every endpoint is currently marked inactive, probe one instead of hard-failing
        fallback.ok_or(TarsError::NoEndpoint)
    }

    /// Merge context key-values, dyeing, and trace keys into the outgoing RequestPacket (C6)
    fn apply_context_to_request(ctx: &Context, req: &mut RequestPacket) {
        for (k, v) in ctx.values() {
            req.context.entry(k).or_insert(v);
        }

        if let Some(dye_key) = ctx.dyeing_key() {
            req.status
                .insert(consts::STATUS_DYED_KEY.to_string(), dye_key.to_string());
            req.add_message_type(consts::TARS_MESSAGE_TYPE_DYED);
        }

        if let Some(trace_key) = ctx.trace_key() {
            req.status
                .insert(consts::STATUS_TRACE_KEY.to_string(), trace_key.to_string());
            req.add_message_type(consts::TARS_MESSAGE_TYPE_TRACE);
        }
    }

    /// Compute effective timeout respecting any caller-supplied Context deadline (A8)
    fn effective_timeout(&self, ctx: &Context) -> Result<Duration> {
        let default_timeout = self.timeout();
        match ctx.remaining() {
            Some(rem) if rem.is_zero() => Err(TarsError::Timeout(0)),
            Some(rem) => Ok(rem.min(default_timeout)),
            None => Ok(default_timeout),
        }
    }

    /// Invoke a remote method
    pub async fn invoke(
        &self,
        ctx: Context,
        func_name: &str,
        buffer: Vec<u8>,
        status: HashMap<String, String>,
        context: HashMap<String, String>,
    ) -> Result<ResponsePacket> {
        let timeout = self.effective_timeout(&ctx)?;
        let mut msg = Message::new();

        // Build request
        msg.req.i_version = self.version;
        msg.req.c_packet_type = consts::TARS_NORMAL;
        msg.req.i_request_id = gen_request_id();
        msg.req.s_servant_name = self.name.clone();
        msg.req.s_func_name = func_name.to_string();
        msg.req.s_buffer = buffer;
        msg.req.i_timeout = timeout.as_millis().min(i32::MAX as u128) as i32;
        msg.req.status = status;
        msg.req.context = context;

        Self::apply_context_to_request(&ctx, &mut msg.req);

        self.do_invoke_with_filters(ctx, msg, timeout).await
    }

    /// Invoke with oneway (no response)
    pub async fn invoke_oneway(
        &self,
        ctx: Context,
        func_name: &str,
        buffer: Vec<u8>,
        status: HashMap<String, String>,
        context: HashMap<String, String>,
    ) -> Result<()> {
        let timeout = self.effective_timeout(&ctx)?;
        let mut req = RequestPacket::new();
        req.i_version = self.version;
        req.c_packet_type = consts::TARS_ONEWAY;
        req.i_request_id = gen_request_id();
        req.s_servant_name = self.name.clone();
        req.s_func_name = func_name.to_string();
        req.s_buffer = buffer;
        req.i_timeout = timeout.as_millis().min(i32::MAX as u128) as i32;
        req.status = status;
        req.context = context;

        Self::apply_context_to_request(&ctx, &mut req);

        let msg = Message::with_request(req);
        let adapter = self.select_adapter(&msg)?;
        adapter.send(&msg.req).await?;
        adapter.success_add();

        Ok(())
    }

    /// Invoke with hash routing
    pub async fn invoke_hash(
        &self,
        ctx: Context,
        func_name: &str,
        buffer: Vec<u8>,
        hash_code: u32,
        hash_type: HashType,
    ) -> Result<ResponsePacket> {
        let timeout = self.effective_timeout(&ctx)?;
        let mut msg = Message::new();

        msg.req.i_version = self.version;
        msg.req.c_packet_type = consts::TARS_NORMAL;
        msg.req.i_request_id = gen_request_id();
        msg.req.s_servant_name = self.name.clone();
        msg.req.s_func_name = func_name.to_string();
        msg.req.s_buffer = buffer;
        msg.req.i_timeout = timeout.as_millis().min(i32::MAX as u128) as i32;
        msg.req.add_message_type(consts::TARS_MESSAGE_TYPE_HASH);

        msg.is_hash = true;
        msg.hash_code = hash_code;
        msg.hash_type = hash_type;

        Self::apply_context_to_request(&ctx, &mut msg.req);

        self.do_invoke_with_filters(ctx, msg, timeout).await
    }

    /// Run configured client filter chain if present, otherwise invoke directly
    async fn do_invoke_with_filters(
        &self,
        ctx: Context,
        msg: Message,
        timeout: Duration,
    ) -> Result<ResponsePacket> {
        let maybe_filters = self.filters.read().clone();
        if let Some(filters) = maybe_filters {
            if filters.has_client_filters() {
                // Execute through pre-filters / middlewares / post-filters
                let adapters = self.adapters.read().clone();
                let adapter = self.select_adapter(&msg)?;
                let stat = self.stat_reporter.read().clone();
                let _ = adapters;
                let request_id = msg.req.i_request_id;
                let queue_len_val = self.queue_len.fetch_add(1, Ordering::AcqRel);
                if queue_len_val > DEFAULT_OBJ_QUEUE_MAX {
                    self.queue_len.fetch_sub(1, Ordering::AcqRel);
                    return Err(TarsError::QueueFull);
                }
                let mut guard = InvokeGuard::new(&self.queue_len, request_id);
                guard.bind_adapter(Arc::clone(&adapter));

                let adapter_for_fn = Arc::clone(&adapter);
                let invoke_fn: InvokeFn = Arc::new(move |mut c, mut m, t| {
                    let adp = Arc::clone(&adapter_for_fn);
                    let stat = stat.clone();
                    Box::pin(async move {
                        let resp = Self::send_on_adapter(&mut c, &adp, &m.req, t, stat.as_deref()).await?;
                        m.status = resp.i_ret;
                        m.resp = Some(resp);
                        m.finish();
                        Ok(m)
                    })
                });
                let chain = filters.build_client_filter(Arc::clone(&invoke_fn));
                let finished = chain(ctx, msg, invoke_fn, timeout).await?;
                return finished
                    .resp
                    .ok_or_else(|| TarsError::Protocol("filter returned without response".into()));
            }
        }

        self.do_invoke(ctx, msg, timeout).await
    }

    /// Send request over an adapter and wait for response, updating health & stat metrics
    async fn send_on_adapter(
        ctx: &mut Context,
        adapter: &Arc<AdapterProxy>,
        req: &RequestPacket,
        timeout: Duration,
        stat: Option<&StatReporter>,
    ) -> Result<ResponsePacket> {
        let start = Instant::now();
        let ep = adapter.endpoint();
        ctx.set_server_ip(ep.host.clone());
        ctx.set_server_port(ep.port);

        let rx = adapter.register_response(req.i_request_id);

        if let Err(e) = adapter.send(req).await {
            adapter.unregister_response(req.i_request_id);
            adapter.fail_add();
            if let Some(s) = stat {
                s.report_exception(
                    &req.s_servant_name,
                    &req.s_func_name,
                    &ep.host,
                    ep.port as i32,
                    consts::TARS_SEND_REQUEST_ERR,
                    start.elapsed().as_millis() as i64,
                );
            }
            return Err(e);
        }

        let result = tokio::time::timeout(timeout, rx).await;
        adapter.unregister_response(req.i_request_id);
        let cost_ms = start.elapsed().as_millis() as i64;

        match result {
            Ok(Ok(resp)) => {
                adapter.success_add();
                if resp.is_success() {
                    if let Some(s) = stat {
                        s.report_success(
                            &req.s_servant_name,
                            &req.s_func_name,
                            &ep.host,
                            ep.port as i32,
                            cost_ms,
                        );
                    }
                    Ok(resp)
                } else {
                    if let Some(s) = stat {
                        s.report_exception(
                            &req.s_servant_name,
                            &req.s_func_name,
                            &ep.host,
                            ep.port as i32,
                            resp.i_ret,
                            cost_ms,
                        );
                    }
                    Err(TarsError::ServerError {
                        code: resp.i_ret,
                        message: resp.s_result_desc,
                    })
                }
            }
            Ok(Err(_)) => {
                adapter.fail_add();
                if let Some(s) = stat {
                    s.report_exception(
                        &req.s_servant_name,
                        &req.s_func_name,
                        &ep.host,
                        ep.port as i32,
                        consts::TARS_PROXY_CONNECT_ERR,
                        cost_ms,
                    );
                }
                Err(TarsError::ConnectionClosed)
            }
            Err(_) => {
                adapter.fail_add();
                if let Some(s) = stat {
                    s.report_timeout(
                        &req.s_servant_name,
                        &req.s_func_name,
                        &ep.host,
                        ep.port as i32,
                        cost_ms,
                    );
                }
                Err(TarsError::Timeout(timeout.as_millis() as u64))
            }
        }
    }

    /// Internal invoke implementation (cancel-safe via InvokeGuard)
    async fn do_invoke(
        &self,
        mut ctx: Context,
        msg: Message,
        timeout: Duration,
    ) -> Result<ResponsePacket> {
        // Check queue limit
        let queue_len = self.queue_len.fetch_add(1, Ordering::AcqRel);
        if queue_len > DEFAULT_OBJ_QUEUE_MAX {
            self.queue_len.fetch_sub(1, Ordering::AcqRel);
            return Err(TarsError::QueueFull);
        }

        // Guard ensures queue_len and response channel are ALWAYS cleaned up even on cancellation (A2)
        let mut guard = InvokeGuard::new(&self.queue_len, msg.req.i_request_id);

        // Preserve caller deadline if already tighter than default timeout (A8)
        if ctx.remaining().is_none() {
            ctx.set_timeout(timeout);
        }

        // Select adapter
        let adapter = self.select_adapter(&msg)?;
        guard.bind_adapter(Arc::clone(&adapter));

        let stat = self.stat_reporter.read().clone();
        Self::send_on_adapter(&mut ctx, &adapter, &msg.req, timeout, stat.as_deref()).await
    }
}

/// Default max queue size per object
const DEFAULT_OBJ_QUEUE_MAX: i32 = 10000;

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

    #[tokio::test]
    async fn test_servant_proxy_creation() {
        let endpoints = vec![Endpoint::tcp("127.0.0.1", 10000)];
        let config = TarsClientConfig::tcp();
        let proxy = ServantProxy::new("Test.HelloServer.HelloObj", endpoints, config);

        assert_eq!(proxy.name(), "Test.HelloServer.HelloObj");
    }

    #[tokio::test]
    async fn test_servant_proxy_timeout() {
        let endpoints = vec![Endpoint::tcp("127.0.0.1", 10000)];
        let config = TarsClientConfig::tcp();
        let proxy = ServantProxy::new("Test.HelloServer.HelloObj", endpoints, config);

        proxy.set_timeout(5000);
        assert_eq!(proxy.timeout(), Duration::from_millis(5000));
    }
}
