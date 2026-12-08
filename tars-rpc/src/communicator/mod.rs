//! # Communicator Module
//!
//! `Communicator` is the client-side communication manager, aligned with
//! `TarsGo/tars/communicator.go` and `TarsGo/tars/endpointmanager.go`.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Weak};

use once_cell::sync::OnceCell;
use parking_lot::RwLock;
use tokio::sync::Mutex as AsyncMutex;
use tracing::warn;

use crate::servant::{FilterSource, ServantProxy, SharedEndpointPool};
use tars_core::{Context, Result, TarsError};
use tars_protocol::endpoint::parse_obj_name;
use tars_protocol::{Endpoint, RequestPacket};
use tars_registry::logger::LogInvoker;
use tars_registry::registry::{EndpointManager, Registrar, TarsRegistry};
use tars_registry::stat::{StatInvoker, StatReporter};
use tars_transport::filter::Filters;
use tars_transport::transport::{create_client_tls_config, TarsClientConfig};
use tars_util::util::appcache::AppCache;
use tars_util::{ClientConfig, ServerConfig, TlsConfig};

/// Global communicator instance
static GLOBAL_COMMUNICATOR: OnceCell<Arc<Communicator>> = OnceCell::new();

/// Option applied when resolving an `EndpointManager` / `ServantProxy`
/// (matching TarsGo `EndpointManagerOption` / `WithSet`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EndpointManagerOption {
    /// Explicit SET division override (e.g., `"sz.a.1"`).
    pub set_division: Option<String>,
}

impl EndpointManagerOption {
    /// Target a specific Tars SET division (matching TarsGo `tars.WithSet(setDivision)`).
    pub fn with_set(set_division: impl Into<String>) -> Self {
        let s = set_division.into();
        Self {
            set_division: if s.is_empty() { None } else { Some(s) },
        }
    }
}

/// Convenience constructor matching TarsGo `tars.WithSet(setDivision)`.
pub fn with_set(set_division: impl Into<String>) -> EndpointManagerOption {
    EndpointManagerOption::with_set(set_division)
}

/// Parse boolean property strings matching Tars/TarsGo conventions.
fn parse_prop_bool(val: &str) -> Option<bool> {
    match val.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "y" | "yes" => Some(true),
        "false" | "0" | "n" | "no" => Some(false),
        _ => None,
    }
}

/// Compile a `TlsConfig` into a `TarsClientConfig` holding the built `rustls::ClientConfig`.
fn compile_client_tls_holder(tls: &TlsConfig) -> Option<TarsClientConfig> {
    if !tls.is_client_enabled() && tls.cert.is_empty() {
        return None;
    }
    match create_client_tls_config(&tls.ca, &tls.cert, &tls.key, &tls.ciphers) {
        Ok(cfg) => Some(TarsClientConfig::ssl(Arc::new(cfg))),
        Err(e) => {
            warn!("Failed to build client TLS config (ca='{}'): {}", tls.ca, e);
            None
        }
    }
}

/// Communicator manages client-side communication, deduplicated `SharedEndpointPool`s,
/// properties, TLS configs, and shared filters.
pub struct Communicator {
    /// Client configuration
    config: RwLock<ClientConfig>,
    /// Deduplicated endpoint pools keyed by `objName + ":" + comm.hash_key() + set_suffix`
    endpoint_pools: RwLock<HashMap<String, Arc<SharedEndpointPool>>>,
    /// Weak registry of live per-stub `ServantProxy` instances for runtime updates
    proxies: RwLock<Vec<Weak<ServantProxy>>>,
    /// Communicator properties (`"locator"`, `"isclient"`, `"enableset"`, `"setdivision"`, etc.)
    properties: RwLock<HashMap<String, String>>,
    /// Registry client for service discovery
    registrar: RwLock<Option<Arc<dyn Registrar>>>,
    /// Optional stat reporter propagated to created proxies
    stat_reporter: RwLock<Option<Arc<StatReporter>>>,
    /// Shared mutable filter handle (shared with `Application` when wired)
    shared_filters: RwLock<Arc<RwLock<Filters>>>,
    /// Active filter source propagated to created proxies
    filter_source: RwLock<FilterSource>,
    /// Global client TLS config holder (compiled from `ClientConfig.tls`)
    client_tls_config: RwLock<Option<TarsClientConfig>>,
    /// Per-object client TLS config holders (compiled from `ClientConfig.client_obj_tls_config`)
    client_obj_tls_config: RwLock<HashMap<String, TarsClientConfig>>,
    /// Optional `.tarsdat` AppCache file path (`<data_path>/<server>.tarsdat`)
    app_cache_path: RwLock<Option<PathBuf>>,
}

impl Default for Communicator {
    fn default() -> Self {
        Self::new()
    }
}

impl Communicator {
    /// Create a new Communicator with default properties (`isclient=true`, `enableset=false`).
    pub fn new() -> Self {
        let shared_filters = Arc::new(RwLock::new(Filters::new()));
        let mut props = HashMap::new();
        props.insert("locator".to_string(), String::new());
        props.insert("isclient".to_string(), "true".to_string());
        props.insert("enableset".to_string(), "false".to_string());

        Self {
            config: RwLock::new(ClientConfig::default()),
            endpoint_pools: RwLock::new(HashMap::new()),
            proxies: RwLock::new(Vec::new()),
            properties: RwLock::new(props),
            registrar: RwLock::new(None),
            stat_reporter: RwLock::new(None),
            filter_source: RwLock::new(FilterSource::Shared(Arc::clone(&shared_filters))),
            shared_filters: RwLock::new(shared_filters),
            client_tls_config: RwLock::new(None),
            client_obj_tls_config: RwLock::new(HashMap::new()),
            app_cache_path: RwLock::new(None),
        }
    }

    /// Create a Communicator initialized from a [`ClientConfig`].
    pub fn with_config(config: ClientConfig) -> Self {
        let comm = Self::new();
        comm.update_config(config);
        comm
    }

    /// Get the global communicator instance
    pub fn global() -> Arc<Communicator> {
        GLOBAL_COMMUNICATOR
            .get_or_init(|| Arc::new(Communicator::new()))
            .clone()
    }

    /// Get client configuration snapshot
    pub fn config(&self) -> ClientConfig {
        self.config.read().clone()
    }

    /// Update client configuration, refreshing locator/registrar, properties, and TLS configs.
    pub fn update_config(&self, config: ClientConfig) {
        let locator = config.locator.clone();
        let node_name = config.context.get("node_name").cloned().unwrap_or_default();

        // Compile global & per-object client TLS configs
        let global_tls = config.tls.as_ref().and_then(compile_client_tls_holder);
        let mut obj_tls = HashMap::new();
        for (obj, tls_cfg) in &config.client_obj_tls_config {
            if let Some(holder) = compile_client_tls_holder(tls_cfg) {
                obj_tls.insert(obj.clone(), holder);
            }
        }

        *self.client_tls_config.write() = global_tls;
        *self.client_obj_tls_config.write() = obj_tls;
        *self.config.write() = config;

        self.set_property("locator", &locator);
        if locator.is_empty() {
            *self.registrar.write() = None;
        } else {
            let mut reg = TarsRegistry::new(&locator);
            if !node_name.is_empty() {
                reg = reg.with_node_name(node_name);
            }
            *self.registrar.write() = Some(Arc::new(reg));
        }
    }

    /// Populate server-side communicator properties (`notify`, `node`, `server`, `isclient`,
    /// `enableset`, `setdivision`), `.tarsdat` cache path, and `node_name` from [`ServerConfig`],
    /// matching `TarsGo/tars/communicator.go:64-78`.
    pub fn apply_server_config(&self, svr_cfg: &ServerConfig) {
        self.set_property("notify", &svr_cfg.notify);
        self.set_property("node", &svr_cfg.node);
        self.set_property("server", &svr_cfg.server);
        self.set_property("isclient", "false");

        if svr_cfg.enable_set {
            self.set_property("enableset", "true");
            self.set_property("setdivision", &svr_cfg.set_division);
        } else {
            self.set_property("enableset", "false");
            self.properties.write().remove("setdivision");
        }

        if !svr_cfg.data_path.is_empty() && !svr_cfg.server.is_empty() {
            *self.app_cache_path.write() =
                Some(AppCache::cache_path(&svr_cfg.data_path, &svr_cfg.server));
        } else {
            *self.app_cache_path.write() = None;
        }

        if !svr_cfg.node_name.is_empty() {
            let mut cfg = self.config.write();
            cfg.context
                .entry("node_name".to_string())
                .or_insert_with(|| svr_cfg.node_name.clone());
            let locator = cfg.locator.clone();
            let node_name = cfg.context.get("node_name").cloned().unwrap_or_default();
            drop(cfg);
            if !locator.is_empty() {
                let reg = TarsRegistry::new(&locator).with_node_name(node_name);
                *self.registrar.write() = Some(Arc::new(reg));
            }
        }
    }

    /// Set `.tarsdat` AppCache file path explicitly.
    pub fn set_app_cache_path(&self, path: Option<PathBuf>) {
        *self.app_cache_path.write() = path;
    }

    /// Get configured `.tarsdat` AppCache file path.
    pub fn app_cache_path(&self) -> Option<PathBuf> {
        self.app_cache_path.read().clone()
    }

    /// Set locator (initializes `TarsRegistry` with `node_name`, or clears stale registrar if empty).
    pub fn set_locator(&self, locator: &str) {
        let node_name = {
            let mut cfg = self.config.write();
            cfg.locator = locator.to_string();
            cfg.context.get("node_name").cloned().unwrap_or_default()
        };
        self.set_property("locator", locator);
        if locator.is_empty() {
            *self.registrar.write() = None;
        } else {
            let mut reg = TarsRegistry::new(locator);
            if !node_name.is_empty() {
                reg = reg.with_node_name(node_name);
            }
            *self.registrar.write() = Some(Arc::new(reg));
        }
    }

    /// Check whether a registrar (built from locator or custom) is currently active.
    pub fn has_registrar(&self) -> bool {
        self.registrar.read().is_some()
    }

    /// Set a custom Registrar implementation (e.g., for testing or custom discovery backends)
    pub fn set_registrar(&self, registrar: Arc<dyn Registrar>) {
        *self.registrar.write() = Some(registrar);
    }

    /// Attach a `StatReporter` to be wired into newly created and existing live `ServantProxy` stubs.
    pub fn set_stat_reporter(&self, reporter: Arc<StatReporter>) {
        *self.stat_reporter.write() = Some(Arc::clone(&reporter));
        self.for_each_live_proxy(|proxy| {
            proxy.set_stat_reporter(Arc::clone(&reporter));
        });
    }

    /// Get the currently attached `StatReporter`, if any.
    pub fn stat_reporter(&self) -> Option<Arc<StatReporter>> {
        self.stat_reporter.read().clone()
    }

    /// Create a [`StatInvoker`] backed by this `Communicator` so `StatReporter` resolves
    /// `stat_obj` via Registry (or direct endpoints) with connection pooling and health checks.
    ///
    /// Uses a `Weak<Communicator>` to avoid reference cycles and disables stat reporting on the
    /// internal `StatObj` proxy to prevent recursive stat storms.
    pub fn create_stat_invoker(self: &Arc<Self>, stat_obj: impl Into<String>) -> StatInvoker {
        let stat_obj = stat_obj.into();
        let weak_comm = Arc::downgrade(self);
        let cached_proxy: Arc<AsyncMutex<Option<Arc<ServantProxy>>>> =
            Arc::new(AsyncMutex::new(None));

        Arc::new(move |req: RequestPacket| {
            let stat_obj = stat_obj.clone();
            let weak_comm = weak_comm.clone();
            let cached_proxy = Arc::clone(&cached_proxy);
            Box::pin(async move {
                let proxy = {
                    let mut guard = cached_proxy.lock().await;
                    if let Some(ref p) = *guard {
                        Arc::clone(p)
                    } else {
                        let Some(comm) = weak_comm.upgrade() else {
                            return Err(TarsError::ConnectionClosed);
                        };
                        let p = comm.string_to_proxy_async(&stat_obj).await?;
                        // Prevent StatObj calls from recursively reporting stats
                        p.clear_stat_reporter();
                        *guard = Some(Arc::clone(&p));
                        p
                    }
                };
                proxy
                    .invoke(
                        Context::new(),
                        &req.s_func_name,
                        req.s_buffer,
                        req.status,
                        req.context,
                    )
                    .await
            })
        })
    }

    /// Create a [`LogInvoker`] backed by this `Communicator` so remote `LogF` logging resolves
    /// `log_obj` via Registry (or direct endpoints) with connection pooling.
    pub fn create_log_invoker(self: &Arc<Self>, log_obj: impl Into<String>) -> LogInvoker {
        let log_obj = log_obj.into();
        let weak_comm = Arc::downgrade(self);
        let cached_proxy: Arc<AsyncMutex<Option<Arc<ServantProxy>>>> =
            Arc::new(AsyncMutex::new(None));

        Arc::new(move |req: RequestPacket| {
            let log_obj = log_obj.clone();
            let weak_comm = weak_comm.clone();
            let cached_proxy = Arc::clone(&cached_proxy);
            Box::pin(async move {
                let proxy = {
                    let mut guard = cached_proxy.lock().await;
                    if let Some(ref p) = *guard {
                        Arc::clone(p)
                    } else {
                        let Some(comm) = weak_comm.upgrade() else {
                            return Err(TarsError::ConnectionClosed);
                        };
                        let p = comm.string_to_proxy_async(&log_obj).await?;
                        *guard = Some(Arc::clone(&p));
                        p
                    }
                };
                proxy
                    .invoke(
                        Context::new(),
                        &req.s_func_name,
                        req.s_buffer,
                        req.status,
                        req.context,
                    )
                    .await
            })
        })
    }

    /// Return the live shared `Arc<RwLock<Filters>>` handle used by this `Communicator`.
    pub fn filters_handle(&self) -> Arc<RwLock<Filters>> {
        Arc::clone(&self.shared_filters.read())
    }

    /// Wire a shared `Arc<RwLock<Filters>>` (e.g. from `Application`) into this `Communicator`
    /// and all live `ServantProxy` stubs.
    pub fn set_shared_filters(&self, filters: Arc<RwLock<Filters>>) {
        *self.shared_filters.write() = Arc::clone(&filters);
        let src = FilterSource::Shared(Arc::clone(&filters));
        *self.filter_source.write() = src;
        self.for_each_live_proxy(|proxy| {
            proxy.set_shared_filters(Arc::clone(&filters));
        });
    }

    /// Attach a standalone client `Filters` snapshot (backwards-compatible API).
    pub fn set_filters(&self, filters: Arc<Filters>) {
        *self.filter_source.write() = FilterSource::Snapshot(Arc::clone(&filters));
        self.for_each_live_proxy(|proxy| {
            proxy.set_filters(Arc::clone(&filters));
        });
    }

    /// Programmatically set global client TLS config from a [`TlsConfig`].
    pub fn set_client_tls_config(&self, tls: &TlsConfig) -> Result<()> {
        let compiled = create_client_tls_config(&tls.ca, &tls.cert, &tls.key, &tls.ciphers)?;
        *self.client_tls_config.write() = Some(TarsClientConfig::ssl(Arc::new(compiled)));
        Ok(())
    }

    /// Programmatically set per-object client TLS config from a [`TlsConfig`].
    pub fn set_client_obj_tls_config(&self, obj_name: &str, tls: &TlsConfig) -> Result<()> {
        let compiled = create_client_tls_config(&tls.ca, &tls.cert, &tls.key, &tls.ciphers)?;
        self.client_obj_tls_config
            .write()
            .insert(obj_name.to_string(), TarsClientConfig::ssl(Arc::new(compiled)));
        Ok(())
    }

    /// Check whether a global client TLS config is compiled.
    pub fn has_client_tls_config(&self) -> bool {
        self.client_tls_config.read().is_some()
    }

    /// Check whether a per-object client TLS config is compiled for `obj_name`.
    pub fn has_obj_tls_config(&self, obj_name: &str) -> bool {
        self.client_obj_tls_config.read().contains_key(obj_name)
    }

    /// Get locator
    pub fn locator(&self) -> String {
        self.config.read().locator.clone()
    }

    /// Set a string property (handles `"trace_param_max_len"` -> `trace::set_trace_param_max_len`).
    pub fn set_property(&self, key: &str, value: &str) {
        self.properties
            .write()
            .insert(key.to_string(), value.to_string());
        if key == "trace_param_max_len" {
            if let Ok(len_kb) = value.trim().parse::<usize>() {
                tars_util::util::trace::set_trace_param_max_len(len_kb);
            }
        }
    }

    /// Set an integer property.
    pub fn set_property_int(&self, key: &str, value: i64) {
        self.set_property(key, &value.to_string());
    }

    /// Set a boolean property.
    pub fn set_property_bool(&self, key: &str, value: bool) {
        self.set_property(key, if value { "true" } else { "false" });
    }

    /// Get a string property.
    pub fn get_property(&self, key: &str) -> Option<String> {
        self.properties.read().get(key).cloned()
    }

    /// Get an integer property (matching TarsGo `GetPropertyInt`).
    pub fn get_property_int(&self, key: &str) -> Option<i64> {
        self.properties
            .read()
            .get(key)
            .and_then(|v| v.trim().parse::<i64>().ok())
    }

    /// Get a boolean property (matching TarsGo `GetPropertyBool`).
    pub fn get_property_bool(&self, key: &str) -> Option<bool> {
        self.properties
            .read()
            .get(key)
            .and_then(|v| parse_prop_bool(v))
    }

    /// Build base `TarsClientConfig` for `clean_name`, attaching per-object -> global TLS config.
    fn build_base_client_config(&self, clean_name: &str) -> TarsClientConfig {
        let cfg = self.config.read();
        let mut client_cfg = TarsClientConfig::tcp()
            .with_queue_len(cfg.queue_len)
            .with_idle_timeout(cfg.idle_timeout_duration())
            .with_read_timeout(cfg.read_timeout_duration())
            .with_write_timeout(cfg.write_timeout_duration())
            .with_dial_timeout(cfg.dial_timeout_duration());

        if let Some(holder) = self.client_obj_tls_config.read().get(clean_name) {
            client_cfg.tls_config = holder.tls_config.clone();
        } else if let Some(ref holder) = *self.client_tls_config.read() {
            client_cfg.tls_config = holder.tls_config.clone();
        }

        client_cfg
    }

    /// Compute the deduplication key for `SharedEndpointPool`:
    /// `objName + ":" + comm.hash_key() + (":" + set_division if WithSet)`.
    fn pool_key(&self, obj_name: &str, opts: &[EndpointManagerOption]) -> String {
        let mut key = format!("{}:{}", obj_name, self.hash_key());
        for opt in opts {
            if let Some(ref set_div) = opt.set_division {
                if !set_div.is_empty() {
                    key.push(':');
                    key.push_str(set_div);
                }
            }
        }
        key
    }

    /// Resolve effective SET division: explicit `WithSet` option takes precedence over
    /// communicator properties `"enableset"` + `"setdivision"`.
    fn resolve_set_division(&self, opts: &[EndpointManagerOption]) -> Option<String> {
        for opt in opts.iter().rev() {
            if let Some(ref set_div) = opt.set_division {
                if !set_div.is_empty() {
                    return Some(set_div.clone());
                }
            }
        }
        if self.get_property_bool("enableset").unwrap_or(false) {
            if let Some(div) = self.get_property("setdivision") {
                if !div.is_empty() {
                    return Some(div);
                }
            }
        }
        None
    }

    /// Run a callback on every live `ServantProxy` stub and prune dropped weak entries.
    fn for_each_live_proxy(&self, mut f: impl FnMut(&Arc<ServantProxy>)) {
        let mut proxies = self.proxies.write();
        proxies.retain(|w| {
            if let Some(p) = w.upgrade() {
                f(&p);
                true
            } else {
                false
            }
        });
    }

    /// Construct a fresh per-stub `Arc<ServantProxy>` bound to a shared `SharedEndpointPool`.
    fn make_stub_proxy(&self, clean_name: &str, pool: Arc<SharedEndpointPool>) -> Arc<ServantProxy> {
        let cfg = self.config.read();
        let proxy = Arc::new(ServantProxy::with_pool(clean_name, pool, cfg.obj_queue_max));
        proxy.set_timeout(cfg.async_invoke_timeout);
        drop(cfg);

        if let Some(ref reporter) = *self.stat_reporter.read() {
            proxy.set_stat_reporter(Arc::clone(reporter));
        }

        match self.filter_source.read().clone() {
            FilterSource::Snapshot(f) => proxy.set_filters(f),
            FilterSource::Shared(lock) => proxy.set_shared_filters(lock),
        }

        let mut proxies = self.proxies.write();
        proxies.retain(|w| w.strong_count() > 0);
        proxies.push(Arc::downgrade(&proxy));

        proxy
    }

    /// Get or create a deduplicated direct-endpoint `SharedEndpointPool`.
    fn get_or_create_direct_pool(
        &self,
        pool_key: &str,
        clean_name: &str,
        endpoints: Vec<Endpoint>,
    ) -> Arc<SharedEndpointPool> {
        if let Some(existing) = self.endpoint_pools.read().get(pool_key) {
            return Arc::clone(existing);
        }

        let mut pools = self.endpoint_pools.write();
        if let Some(existing) = pools.get(pool_key) {
            return Arc::clone(existing);
        }

        let cfg = self.config.read();
        let check_interval = cfg.check_status_interval;
        let keep_alive = cfg.keep_alive_interval;
        drop(cfg);

        let client_cfg = self.build_base_client_config(clean_name);
        let pool = SharedEndpointPool::new(
            clean_name,
            endpoints,
            Vec::new(),
            client_cfg,
            None,
            check_interval,
            keep_alive,
        );
        pools.insert(pool_key.to_string(), Arc::clone(&pool));
        pool
    }

    /// Create servant proxy from object name string (direct endpoint mode).
    ///
    /// Returns a fresh per-stub `Arc<ServantProxy>` sharing a deduplicated [`SharedEndpointPool`].
    pub fn string_to_proxy(&self, obj_name: &str) -> Result<Arc<ServantProxy>> {
        self.string_to_proxy_with_opts(obj_name, &[])
    }

    /// Create servant proxy (direct endpoint mode) with explicit [`EndpointManagerOption`]s.
    pub fn string_to_proxy_with_opts(
        &self,
        obj_name: &str,
        opts: &[EndpointManagerOption],
    ) -> Result<Arc<ServantProxy>> {
        if obj_name.is_empty() {
            return Err(TarsError::InvalidArgument("empty object name".into()));
        }

        let (clean_name, endpoints) = parse_obj_name(obj_name);
        if endpoints.is_empty() {
            return Err(TarsError::ServiceNotFound(clean_name));
        }

        let key = self.pool_key(obj_name, opts);
        let pool = self.get_or_create_direct_pool(&key, &clean_name, endpoints);
        Ok(self.make_stub_proxy(&clean_name, pool))
    }

    /// Create servant proxy with automatic TARS registry service discovery, `.tarsdat` fallback,
    /// SET routing, and periodic refresh.
    pub async fn string_to_proxy_async(&self, obj_name: &str) -> Result<Arc<ServantProxy>> {
        self.string_to_proxy_async_with_opts(obj_name, &[]).await
    }

    /// Create servant proxy (direct or registry-backed) with [`EndpointManagerOption`]s
    /// (such as [`with_set`]).
    pub async fn string_to_proxy_async_with_opts(
        &self,
        obj_name: &str,
        opts: &[EndpointManagerOption],
    ) -> Result<Arc<ServantProxy>> {
        if obj_name.is_empty() {
            return Err(TarsError::InvalidArgument("empty object name".into()));
        }

        let (clean_name, direct_eps) = parse_obj_name(obj_name);
        let key = self.pool_key(obj_name, opts);

        // Fast path: reuse deduplicated SharedEndpointPool
        if let Some(existing_pool) = self.endpoint_pools.read().get(&key).cloned() {
            return Ok(self.make_stub_proxy(&clean_name, existing_pool));
        }

        if !direct_eps.is_empty() {
            let pool = self.get_or_create_direct_pool(&key, &clean_name, direct_eps);
            return Ok(self.make_stub_proxy(&clean_name, pool));
        }

        let registrar = self
            .registrar
            .read()
            .clone()
            .ok_or_else(|| TarsError::ServiceNotFound(clean_name.clone()))?;

        let (refresh_interval_ms, check_interval_ms, keep_alive_ms) = {
            let cfg = self.config.read();
            (
                cfg.refresh_endpoint_interval.max(1000),
                cfg.check_status_interval,
                cfg.keep_alive_interval,
            )
        };

        let mut manager =
            EndpointManager::new(&clean_name, registrar).with_refresh_interval(refresh_interval_ms);
        if let Some(set_div) = self.resolve_set_division(opts) {
            manager = manager.with_set(set_div);
        }
        if let Some(cache_path) = self.app_cache_path.read().clone() {
            manager = manager.with_app_cache(cache_path, self.locator());
        }
        let manager = Arc::new(manager);

        manager.refresh().await?;

        let active = manager.get_all_active().await;
        let inactive = manager.get_inactive().await;
        if active.is_empty() {
            return Err(TarsError::ServiceNotFound(clean_name));
        }

        let client_cfg = self.build_base_client_config(&clean_name);

        // Insert deduplicated pool under write lock (double-checked)
        let (pool, created_new) = {
            let mut pools = self.endpoint_pools.write();
            if let Some(existing) = pools.get(&key) {
                (Arc::clone(existing), false)
            } else {
                let p = SharedEndpointPool::new(
                    &clean_name,
                    active,
                    inactive,
                    client_cfg,
                    Some(Arc::clone(&manager)),
                    check_interval_ms,
                    keep_alive_ms,
                );
                pools.insert(key, Arc::clone(&p));
                (p, true)
            }
        };

        if created_new {
            let weak_pool = Arc::downgrade(&pool);
            let interval = std::time::Duration::from_millis(refresh_interval_ms);
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(interval);
                // Skip immediate first tick since we just refreshed above
                ticker.tick().await;
                loop {
                    ticker.tick().await;
                    let Some(p) = weak_pool.upgrade() else {
                        break;
                    };
                    match manager.refresh_checked().await {
                        Ok(changed) => {
                            if changed {
                                let all_active = manager.get_all_active().await;
                                let inactive = manager.get_inactive().await;
                                if !all_active.is_empty() {
                                    p.refresh_endpoints_with_inactive(all_active, inactive);
                                }
                            }
                        }
                        Err(e) => {
                            warn!("Failed to refresh endpoints for {}: {}", p.obj_name(), e);
                        }
                    }
                }
            });
        }

        Ok(self.make_stub_proxy(&clean_name, pool))
    }

    /// Get or create servant proxy (alias for `string_to_proxy`)
    pub fn get_servant_proxy(&self, obj_name: &str) -> Result<Arc<ServantProxy>> {
        self.string_to_proxy(obj_name)
    }

    /// Refresh servant endpoints on any deduplicated pool matching `obj_name`
    pub fn refresh_servant(&self, obj_name: &str, endpoints: Vec<Endpoint>) -> Result<()> {
        let (clean_name, _) = parse_obj_name(obj_name);
        let pools = self.endpoint_pools.read();
        for (key, pool) in pools.iter() {
            if key == obj_name
                || key.starts_with(&format!("{}:", obj_name))
                || pool.obj_name() == clean_name
            {
                pool.refresh_endpoints(endpoints.clone());
            }
        }
        Ok(())
    }

    /// Return the number of deduplicated endpoint pools currently managed.
    pub fn endpoint_pool_count(&self) -> usize {
        self.endpoint_pools.read().len()
    }

    /// Calculate hash key for this communicator (for deduplicated endpoint managers),
    /// matching `TarsGo/tars/communicator.go:146-155`.
    pub fn hash_key(&self) -> String {
        use md5::{Digest, Md5};

        let mut hasher = Md5::new();
        let props = self.properties.read();

        for key in &["locator", "enableset", "setdivision"] {
            if let Some(value) = props.get(*key) {
                hasher.update(format!("{}:{}", key, value).as_bytes());
            }
        }

        hex::encode(hasher.finalize())
    }
}

/// Get the global communicator
pub fn get_communicator() -> Arc<Communicator> {
    Communicator::global()
}

/// Create a new communicator
pub fn new_communicator() -> Communicator {
    Communicator::new()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn test_communicator_creation_and_default_properties() {
        let comm = Communicator::new();
        assert!(comm.locator().is_empty());
        assert_eq!(comm.get_property_bool("isclient"), Some(true));
        assert_eq!(comm.get_property_bool("enableset"), Some(false));
    }

    #[test]
    fn test_communicator_properties_and_trace_param() {
        let comm = Communicator::new();
        comm.set_property("key", "value");
        assert_eq!(comm.get_property("key"), Some("value".to_string()));
        assert_eq!(comm.get_property("nonexistent"), None);

        comm.set_property_int("timeout", 5000);
        assert_eq!(comm.get_property_int("timeout"), Some(5000));

        comm.set_property_bool("enableset", true);
        assert_eq!(comm.get_property_bool("enableset"), Some(true));

        let prev = tars_util::util::trace::get_trace_param_max_len();
        comm.set_property("trace_param_max_len", "8");
        assert_eq!(tars_util::util::trace::get_trace_param_max_len(), 8);
        tars_util::util::trace::set_trace_param_max_len(prev);
    }

    #[test]
    fn test_communicator_locator_clears_stale_registrar() {
        let comm = Communicator::new();
        comm.set_locator("tars.tarsregistry.QueryObj@tcp -h 127.0.0.1 -p 17890");
        assert!(comm.locator().contains("QueryObj"));
        assert!(comm.has_registrar());

        // Setting empty locator must clear stale registrar
        comm.set_locator("");
        assert!(comm.locator().is_empty());
        assert!(!comm.has_registrar());
    }

    #[tokio::test]
    async fn test_per_stub_proxy_shares_deduplicated_pool_with_independent_timeouts() {
        let comm = Communicator::new();
        let obj = "Test.HelloServer.HelloObj@tcp -h 127.0.0.1 -p 10000";

        let p1 = comm.string_to_proxy(obj).unwrap();
        let p2 = comm.string_to_proxy(obj).unwrap();

        assert_eq!(p1.name(), "Test.HelloServer.HelloObj");
        // Separate per-stub ServantProxy instances...
        assert!(!Arc::ptr_eq(&p1, &p2));
        // ...sharing one deduplicated SharedEndpointPool!
        assert!(Arc::ptr_eq(p1.pool(), p2.pool()));
        assert_eq!(comm.endpoint_pool_count(), 1);

        // Changing timeout on p1 must NOT affect p2
        p1.set_timeout(1234);
        p2.set_timeout(5678);
        assert_eq!(p1.timeout(), Duration::from_millis(1234));
        assert_eq!(p2.timeout(), Duration::from_millis(5678));

        // Different WithSet creates a distinct deduplicated pool key
        let p3 = comm
            .string_to_proxy_with_opts(obj, &[with_set("sz.a.1")])
            .unwrap();
        assert!(!Arc::ptr_eq(p1.pool(), p3.pool()));
        assert_eq!(comm.endpoint_pool_count(), 2);
    }

    #[test]
    fn test_string_to_proxy_empty() {
        let comm = Communicator::new();
        let result = comm.string_to_proxy("");
        assert!(result.is_err());
    }

    #[test]
    fn test_hash_key() {
        let comm = Communicator::new();
        comm.set_property("locator", "test");
        let key1 = comm.hash_key();

        comm.set_property("locator", "test2");
        let key2 = comm.hash_key();

        assert_ne!(key1, key2);
    }

    #[test]
    fn test_apply_server_config_populates_properties() {
        let comm = Communicator::new();
        let svr = ServerConfig {
            app: "Demo".to_string(),
            server: "DemoServer".to_string(),
            notify: "tars.tarsnotify.NotifyObj".to_string(),
            node: "tars.tarsnode.ServerObj@tcp -h 127.0.0.1 -p 19386".to_string(),
            enable_set: true,
            set_division: "sz.a.1".to_string(),
            data_path: "/tmp/tars_data".to_string(),
            ..Default::default()
        };
        comm.apply_server_config(&svr);
        assert_eq!(comm.get_property_bool("isclient"), Some(false));
        assert_eq!(comm.get_property_bool("enableset"), Some(true));
        assert_eq!(comm.get_property("setdivision"), Some("sz.a.1".to_string()));
        assert_eq!(comm.get_property("server"), Some("DemoServer".to_string()));
        assert_eq!(
            comm.get_property("notify"),
            Some("tars.tarsnotify.NotifyObj".to_string())
        );
        assert_eq!(
            comm.app_cache_path(),
            Some(PathBuf::from("/tmp/tars_data/DemoServer.tarsdat"))
        );
    }
}
