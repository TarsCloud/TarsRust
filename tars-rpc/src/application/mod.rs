//! # Application Module
//!
//! Full Tars application lifecycle management aligned with `TarsGo/tars/application.go`,
//! `TarsGo/tars/servanthandle.go`, and `TarsGo/tars/registry.go`:
//! - `--config=<path>` CLI parsing & `.conf` loading (`ServerConfig`, `ClientConfig`, TLS, Set)
//! - Shared `Arc<RwLock<Filters>>` wired into both `Communicator` and every registered server
//! - Adapter config resolution (`tcp` / `udp` / `ssl`, TLS, limits, buffers, timeouts)
//! - `add_servant`, `add_servant_from_config`, `add_servant_with_config`,
//!   `add_servant_with_dispatch`, `add_servant_with_protocol`, and `add_http_servant`
//! - Auto-registration of `AdminObj` (`AdminF`), `StatReporter`, `NodeFHelper`, `NotifyHelper`
//! - External `Registrar` adapter registration/deregistration
//! - Signal handling (`SIGINT`, `SIGTERM`, Unix `SIGUSR1` graceful restart & `SIGUSR2` shutdown)
//! - Concurrent graceful shutdown of Tars servers, HTTP servers, and `Destroyable` hooks, plus
//!   `flush_logger()` on exit.

use std::collections::HashMap;
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use parking_lot::RwLock;
use tokio::sync::broadcast;
use tokio::task::JoinSet;
use tracing::{error, info, warn};

use crate::communicator::Communicator;
use crate::services::admin::{Admin, AdminCommandFn, AdminHooks};
use crate::services::httpserver::{TarsHttpConf, TarsHttpMux, TarsHttpServer};
use crate::services::nodef::NodeFHelper;
use crate::services::notifyf::{NotifyHelper, NotifyLevel};
use crate::services::rconfig::RConf;
use crate::tarsprotocol::{
    Destroyable, DispatchFuture, ServerStatCallback, TarsDispatch, TarsProtocol,
};
use tars_core::codec::PackageStatus;
use tars_core::{consts, Context, Result, TarsError};
use tars_protocol::endpoint::{parse_endpoint_string, ServantInstance};
use tars_protocol::{Endpoint, RequestPacket, ResponsePacket};
use tars_registry::logger::{
    flush_logger, init_log_config, set_log_level, set_remote_log_invoker, LogConfig, LogFormat,
    LogLevel,
};
use tars_registry::registry::Registrar;
use tars_registry::stat::{StatConfig, StatReporter};
use tars_transport::filter::{
    ClientFilter, ClientFilterMiddleware, DispatchFn, DispatchReporter, Filters, ServerFilter,
    ServerFilterMiddleware,
};
use tars_transport::transport::grace;
use tars_transport::transport::{
    create_server_tls_config, ServerProtocolHandler, TarsServer, TarsServerConfig,
};
use tars_util::util::appcache::AppCache;
use tars_util::{AdapterConfig, ClientConfig, Conf, ServerConfig, TlsConfig};

/// Application state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppState {
    /// Not yet started
    Init,
    /// Running
    Running,
    /// Shutting down
    ShuttingDown,
    /// Stopped
    Stopped,
}

fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Extract `--config=<path>` / `--config <path>` / `-config=<path>` / `-config <path>` from args.
pub fn parse_config_path_from_args<I, S>(args: I) -> Option<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter().skip(1);
    while let Some(arg) = iter.next() {
        let s = arg.as_ref();
        if let Some(val) = s
            .strip_prefix("--config=")
            .or_else(|| s.strip_prefix("-config="))
        {
            if !val.is_empty() {
                return Some(val.to_string());
            }
        } else if s == "--config" || s == "-config" {
            if let Some(next) = iter.next() {
                let val = next.as_ref();
                if !val.is_empty() {
                    return Some(val.to_string());
                }
            }
        }
    }
    None
}

/// Dynamic [`TarsDispatch`] wrapper reading `Application`'s live `Arc<RwLock<Filters>>`.
struct FilteredDispatch<D: TarsDispatch + 'static> {
    inner: Arc<D>,
    filters: Arc<RwLock<Filters>>,
}

impl<D: TarsDispatch + 'static> TarsDispatch for FilteredDispatch<D> {
    fn dispatch<'a>(&'a self, ctx: &'a Context, req: &'a RequestPacket) -> DispatchFuture<'a> {
        let inner = Arc::clone(&self.inner);
        let filters = Arc::clone(&self.filters);
        let ctx = ctx.clone();
        let req = req.clone();
        Box::pin(async move {
            let chain_opt = {
                let f = filters.read();
                f.cached_server_filter().map(|chain| {
                    let disp_inner = Arc::clone(&inner);
                    let disp_fn: DispatchFn = Arc::new(move |c, _imp, r, _wc| {
                        let d = Arc::clone(&disp_inner);
                        Box::pin(async move { d.dispatch(&c, &r).await })
                    });
                    (chain, disp_fn)
                })
            };
            if let Some((chain, disp_fn)) = chain_opt {
                let imp: Arc<dyn std::any::Any + Send + Sync> = inner;
                chain(ctx, disp_fn, imp, req, true).await
            } else {
                inner.dispatch(&ctx, &req).await
            }
        })
    }
}

/// Dynamic [`ServerProtocolHandler`] wrapper wiring `Application`'s live `Arc<RwLock<Filters>>`
/// and optional `StatReporter` around any user/generated `ServerProtocolHandler`
/// (e.g. `HelloServant`, custom handlers).
struct FilteredServerHandler<H: ServerProtocolHandler + 'static> {
    inner: Arc<H>,
    filters: Arc<RwLock<Filters>>,
    stat_reporter: Arc<RwLock<Option<Arc<StatReporter>>>>,
    report_stat: bool,
}

impl<H: ServerProtocolHandler + 'static> FilteredServerHandler<H> {
    fn new(
        inner: Arc<H>,
        filters: Arc<RwLock<Filters>>,
        stat_reporter: Arc<RwLock<Option<Arc<StatReporter>>>>,
        report_stat: bool,
    ) -> Self {
        Self {
            inner,
            filters,
            stat_reporter,
            report_stat,
        }
    }

    fn emit_stat_with(&self, stat: &StatReporter, func_name: &str, packet_type: i8, ret: i32, recv_ts: i64) {
        let cost_ms = (now_unix_ms() - recv_ts).max(0);
        if packet_type == consts::TARS_ONEWAY {
            stat.report_from_server(func_name, "one_way_client", ret, cost_ms);
        } else if packet_type == consts::TARS_NORMAL {
            stat.report_from_server(func_name, "stat_from_server", ret, cost_ms);
        }
    }

    fn active_stat_reporter(&self) -> Option<Arc<StatReporter>> {
        if !self.report_stat {
            return None;
        }
        self.stat_reporter.read().clone()
    }

    async fn handle_invoke_packet(
        &self,
        ctx: &mut Context,
        pkg: bytes::Bytes,
    ) -> tars_core::codec::PacketBuf {
        let cached_chain = self.filters.read().cached_server_filter();
        let stat_opt = self.active_stat_reporter();

        // Fast path: no server filters and no active StatReporter -> delegate directly zero-copy.
        if cached_chain.is_none() && stat_opt.is_none() {
            return self.inner.invoke_packet_bytes(ctx, pkg).await;
        }

        let recv_ts = {
            let ts = ctx.recv_pkg_ts();
            if ts > 0 {
                ts
            } else {
                let now = now_unix_ms();
                ctx.set_recv_pkg_ts(now);
                now
            }
        };

        let Some(chain) = cached_chain else {
            // No filters, but StatReporter is active: run zero-copy inner, then report stat.
            let out = self.inner.invoke_packet_bytes(ctx, pkg.clone()).await;
            if let Some(stat) = stat_opt {
                if let Ok(req) = RequestPacket::decode_framed(&pkg) {
                    let ret = if req.is_oneway() || out.is_empty() {
                        0
                    } else {
                        ResponsePacket::decode_framed(&out.to_vec())
                            .map(|r| r.i_ret)
                            .unwrap_or(0)
                    };
                    self.emit_stat_with(&stat, &req.s_func_name, req.c_packet_type, ret, recv_ts);
                }
            }
            return out;
        };

        // Decode request zero-copy for server filter chain; fall back to inner on non-Tars frames.
        let req = match RequestPacket::decode_framed_bytes(pkg.clone()) {
            Ok(r) => r,
            Err(_) => return self.inner.invoke_packet_bytes(ctx, pkg).await,
        };

        // Short-circuit `tars_ping` before business server filters (matching TarsGo)
        if req.s_func_name == "tars_ping" {
            let out = self.inner.invoke_packet_bytes(ctx, pkg).await;
            if let Some(stat) = stat_opt {
                self.emit_stat_with(&stat, &req.s_func_name, req.c_packet_type, 0, recv_ts);
            }
            return out;
        }

        // Populate context so pre-filters/middlewares can inspect request metadata
        ctx.set_packet_type(req.c_packet_type);
        if req.has_message_type(consts::TARS_MESSAGE_TYPE_DYED) {
            if let Some(dye) = req.status.get(consts::STATUS_DYED_KEY) {
                ctx.set_dyeing_key(dye.clone());
            }
        }
        if req.has_message_type(consts::TARS_MESSAGE_TYPE_TRACE) {
            if let Some(trace) = req.status.get(consts::STATUS_TRACE_KEY) {
                ctx.set_trace_key(trace.clone());
            }
        }
        ctx.set_req_status(req.status.clone());
        ctx.set_req_context(req.context.clone());

        let inner = Arc::clone(&self.inner);
        let original_pkg = pkg;
        let original_req = req.clone();
        let dispatch_fn: DispatchFn = Arc::new(move |mut c, _imp, r, _wc| {
            let inner = Arc::clone(&inner);
            let orig_pkg = original_pkg.clone();
            let orig_req = original_req.clone();
            Box::pin(async move {
                // Re-encode if a pre-filter mutated the RequestPacket; otherwise reuse original Bytes
                let wire_pkg = if r.s_func_name == orig_req.s_func_name
                    && r.s_buffer == orig_req.s_buffer
                    && r.context == orig_req.context
                    && r.status == orig_req.status
                    && r.i_message_type == orig_req.i_message_type
                {
                    orig_pkg
                } else {
                    bytes::Bytes::from(r.encode()?)
                };

                let resp_pkt = inner.invoke_packet_bytes(&mut c, wire_pkg).await;
                if r.is_oneway() || resp_pkt.is_empty() {
                    return Ok(ResponsePacket::success(r.i_request_id, Vec::new()).with_meta(
                        r.i_version,
                        r.c_packet_type,
                        0,
                        c.res_status(),
                        c.res_context(),
                    ));
                }

                let resp_bytes = resp_pkt.to_vec();
                // Decode either TARS v1 ResponsePacket or TUP v3 RequestPacket-framed response
                if r.i_version == consts::TUP_VERSION {
                    if let Ok(tup_req) = RequestPacket::decode_framed(&resp_bytes) {
                        return Ok(
                            ResponsePacket::success(tup_req.i_request_id, tup_req.s_buffer)
                                .with_meta(
                                    tup_req.i_version,
                                    tup_req.c_packet_type,
                                    tup_req.i_message_type,
                                    tup_req.status,
                                    tup_req.context,
                                ),
                        );
                    }
                }
                ResponsePacket::decode_framed(&resp_bytes)
                    .or_else(|_| ResponsePacket::decode(&resp_bytes))
            })
        });

        let imp: Arc<dyn std::any::Any + Send + Sync> = self.inner.clone();
        let res = chain(ctx.clone(), dispatch_fn, imp, req.clone(), true).await;

        let rsp = match res {
            Ok(r) => r,
            Err(e) => ResponsePacket::error(req.i_request_id, e.error_code(), &e.to_string()),
        };

        let mut res_status = rsp.status.clone();
        for (k, v) in ctx.res_status() {
            res_status.insert(k, v);
        }
        let mut res_context = rsp.context.clone();
        for (k, v) in ctx.res_context() {
            res_context.insert(k, v);
        }
        let msg_type = rsp.i_message_type;
        let rsp = rsp.with_meta(
            req.i_version,
            req.c_packet_type,
            msg_type,
            res_status,
            res_context,
        );

        if let Some(stat) = stat_opt {
            self.emit_stat_with(&stat, &req.s_func_name, req.c_packet_type, rsp.i_ret, recv_ts);
        }

        if req.is_oneway() {
            return tars_core::codec::PacketBuf::empty();
        }
        tars_core::codec::PacketBuf::from(rsp.encode_auto().unwrap_or_default())
    }
}

impl<H: ServerProtocolHandler + 'static> ServerProtocolHandler for FilteredServerHandler<H> {
    fn parse_package(&self, buff: &[u8]) -> (usize, PackageStatus) {
        self.inner.parse_package(buff)
    }

    fn invoke<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        ctx: &'life1 mut Context,
        pkg: &'life2 [u8],
    ) -> Pin<Box<dyn Future<Output = Vec<u8>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        let pkg_bytes = bytes::Bytes::copy_from_slice(pkg);
        Box::pin(async move { self.handle_invoke_packet(ctx, pkg_bytes).await.to_vec() })
    }

    fn invoke_packet<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        ctx: &'life1 mut Context,
        pkg: &'life2 [u8],
    ) -> Pin<Box<dyn Future<Output = tars_core::codec::PacketBuf> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        if !self.filters.read().has_server_filters() && self.active_stat_reporter().is_none() {
            return self.inner.invoke_packet(ctx, pkg);
        }
        let pkg_bytes = bytes::Bytes::copy_from_slice(pkg);
        Box::pin(self.handle_invoke_packet(ctx, pkg_bytes))
    }

    fn invoke_packet_bytes<'life0, 'life1, 'async_trait>(
        &'life0 self,
        ctx: &'life1 mut Context,
        pkg: bytes::Bytes,
    ) -> Pin<Box<dyn Future<Output = tars_core::codec::PacketBuf> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        if !self.filters.read().has_server_filters() && self.active_stat_reporter().is_none() {
            return self.inner.invoke_packet_bytes(ctx, pkg);
        }
        Box::pin(self.handle_invoke_packet(ctx, pkg))
    }

    fn invoke_packet_owned(
        self: Arc<Self>,
        mut ctx: Context,
        pkg: bytes::Bytes,
    ) -> Pin<Box<dyn Future<Output = (Context, tars_core::codec::PacketBuf)> + Send>> {
        if !self.filters.read().has_server_filters() && self.active_stat_reporter().is_none() {
            return Arc::clone(&self.inner).invoke_packet_owned(ctx, pkg);
        }
        Box::pin(async move {
            let resp = self.handle_invoke_packet(&mut ctx, pkg).await;
            (ctx, resp)
        })
    }

    fn invoke_timeout(&self, pkg: &[u8]) -> Vec<u8> {
        self.inner.invoke_timeout(pkg)
    }

    fn invoke_overload(&self, pkg: &[u8]) -> Vec<u8> {
        self.inner.invoke_overload(pkg)
    }

    fn get_close_msg(&self) -> Vec<u8> {
        let msg = self.inner.get_close_msg();
        if msg.is_empty() {
            ResponsePacket::close_msg().encode().unwrap_or_default()
        } else {
            msg
        }
    }

    fn do_close(&self, ctx: &Context) {
        self.inner.do_close(ctx);
    }
}

/// Application is the main entry point and lifecycle manager for Tars services.
pub struct Application {
    /// Parsed `.conf` handle (if loaded via `from_conf_file` / `from_args` / `from_conf_arc`)
    conf: RwLock<Option<Arc<Conf>>>,
    /// Server configuration
    server_config: RwLock<ServerConfig>,
    /// Client configuration
    client_config: RwLock<ClientConfig>,
    /// Shared Communicator (shares `filters` and `stat_reporter`)
    communicator: Arc<Communicator>,
    /// Registered Tars servers keyed by object name
    servers: RwLock<HashMap<String, Arc<TarsServer>>>,
    /// Registered HTTP servers keyed by object name
    http_servers: RwLock<HashMap<String, Arc<TarsHttpServer>>>,
    /// Registered object start order
    obj_run_list: RwLock<Vec<String>>,
    /// Shared live client & server filters (shared with `Communicator` and all servers)
    filters: Arc<RwLock<Filters>>,
    /// Optional StatReporter (shared with `Communicator`, `TarsProtocol`, and `TarsHttpServer`)
    stat_reporter: Arc<RwLock<Option<Arc<StatReporter>>>>,
    /// Built-in AdminF servant (auto-registered on `AdminObj` when `server_config.local` is set)
    admin: Arc<Admin>,
    /// Destroyable lifecycle hooks executed concurrently during graceful shutdown
    destroyables: RwLock<Vec<Arc<dyn Destroyable>>>,
    /// Optional external Registrar for server-side adapter registration/deregistration
    registrar: RwLock<Option<Arc<dyn Registrar>>>,
    /// NodeF helper (configured on `run()` when `server_config.node` is set)
    node_helper: Arc<NodeFHelper>,
    /// NotifyF helper (configured on `run()` when `server_config.notify` is set)
    notify_helper: Arc<NotifyHelper>,
    /// Application state
    state: RwLock<AppState>,
    /// Whether shutdown was requested via AdminObj
    shutdown_by_admin: Arc<AtomicBool>,
    /// Guard ensuring `shutdown()` runs gracefully at most once per `run()` cycle
    shutdown_started: AtomicBool,
    /// Shutdown broadcast channel
    shutdown_tx: broadcast::Sender<()>,
}

impl Default for Application {
    fn default() -> Self {
        Self::new()
    }
}

impl Application {
    /// Create a new Application with shared `Filters` wired directly into `Communicator`.
    pub fn new() -> Self {
        let (shutdown_tx, _) = broadcast::channel(4);
        let filters = Arc::new(RwLock::new(Filters::new()));
        let communicator = Arc::new(Communicator::new());
        communicator.set_shared_filters(Arc::clone(&filters));

        Self {
            conf: RwLock::new(None),
            server_config: RwLock::new(ServerConfig::default()),
            client_config: RwLock::new(ClientConfig::default()),
            communicator,
            servers: RwLock::new(HashMap::new()),
            http_servers: RwLock::new(HashMap::new()),
            obj_run_list: RwLock::new(Vec::new()),
            filters,
            stat_reporter: Arc::new(RwLock::new(None)),
            admin: Arc::new(Admin::new()),
            destroyables: RwLock::new(Vec::new()),
            registrar: RwLock::new(None),
            node_helper: Arc::new(NodeFHelper::new()),
            notify_helper: Arc::new(NotifyHelper::new()),
            state: RwLock::new(AppState::Init),
            shutdown_by_admin: Arc::new(AtomicBool::new(false)),
            shutdown_started: AtomicBool::new(false),
            shutdown_tx,
        }
    }

    /// Create an `Application` by parsing `--config=<path>` (or `-config=<path>`) from
    /// process CLI arguments. If no `--config` flag is passed, returns a default `Application`.
    pub fn from_args() -> Result<Self> {
        if let Some(path) = parse_config_path_from_args(std::env::args()) {
            Self::from_conf_file(path)
        } else {
            Ok(Self::new())
        }
    }

    /// Create an `Application` from a Tars `.conf` file path.
    pub fn from_conf_file(path: impl AsRef<Path>) -> Result<Self> {
        let conf = Conf::from_file(path)?;
        Self::from_conf_arc(Arc::new(conf))
    }

    /// Create an `Application` from a shared `Arc<Conf>` (retaining `app.conf()`).
    pub fn from_conf_arc(conf: Arc<Conf>) -> Result<Self> {
        let app = Self::from_conf(&conf)?;
        *app.conf.write() = Some(conf);
        Ok(app)
    }

    /// Create an `Application` from a parsed [`Conf`] (aligned with `TarsGo/tars/application.go:138-166`).
    pub fn from_conf(conf: &Conf) -> Result<Self> {
        let mut svr_cfg = ServerConfig::from_conf(conf);
        let clt_cfg = ClientConfig::from_conf(conf);

        // Load `.tarsdat` AppCache for log_level fallback (matching TarsGo application.go:149-160)
        if !svr_cfg.data_path.is_empty() && !svr_cfg.server.is_empty() {
            let cache_path = AppCache::cache_path(&svr_cfg.data_path, &svr_cfg.server);
            if let Ok(cache) = AppCache::load(&cache_path) {
                if svr_cfg.log_level.is_empty() && !cache.log_level.is_empty() {
                    svr_cfg.log_level = cache.log_level;
                }
            }
        }

        // Apply max package length globally
        if svr_cfg.max_package_length > 0 {
            tars_core::codec::set_max_package_length(svr_cfg.max_package_length);
        }

        // Initialize Tars local/remote logging config
        let log_level = LogLevel::from_str_lossy(&svr_cfg.log_level);
        init_log_config(LogConfig {
            app: svr_cfg.app.clone(),
            server: svr_cfg.server.clone(),
            log_path: PathBuf::from(&svr_cfg.log_path),
            log_size_mb: svr_cfg.log_size as usize,
            log_num: svr_cfg.log_num as usize,
            log_level,
            log_format: LogFormat::Text,
            enable_set: svr_cfg.enable_set,
            set_division: svr_cfg.set_division.clone(),
            remote_log_obj: if svr_cfg.log.is_empty() {
                tars_registry::logger::DEFAULT_LOG_OBJ.to_string()
            } else {
                svr_cfg.log.clone()
            },
            remote_server_addr: String::new(),
        });

        let app = Self::new();
        app.set_server_config(svr_cfg);
        app.set_client_config(clt_cfg);
        Ok(app)
    }

    /// Return the parsed `.conf` handle if this `Application` was loaded from a config file.
    pub fn conf(&self) -> Option<Arc<Conf>> {
        self.conf.read().clone()
    }

    /// Get server configuration snapshot.
    pub fn server_config(&self) -> ServerConfig {
        self.server_config.read().clone()
    }

    /// Set server configuration and propagate to `Communicator`, `Admin`, and codec limits.
    pub fn set_server_config(&self, config: ServerConfig) {
        if config.max_package_length > 0 {
            tars_core::codec::set_max_package_length(config.max_package_length);
        }
        self.communicator.apply_server_config(&config);
        self.admin.set_server_config(config.clone());
        *self.server_config.write() = config;
    }

    /// Get client configuration snapshot.
    pub fn client_config(&self) -> ClientConfig {
        self.client_config.read().clone()
    }

    /// Set client configuration and update `Communicator` (locator, registrar, TLS, properties).
    pub fn set_client_config(&self, config: ClientConfig) {
        self.communicator.update_config(config.clone());
        *self.client_config.write() = config;
    }

    /// Get the application's shared [`Communicator`].
    pub fn communicator(&self) -> Arc<Communicator> {
        Arc::clone(&self.communicator)
    }

    /// Get the shared `Arc<RwLock<Filters>>` handle wired into `Communicator` and all servers.
    pub fn filters_handle(&self) -> Arc<RwLock<Filters>> {
        Arc::clone(&self.filters)
    }

    /// Access the built-in [`Admin`] servant.
    pub fn admin(&self) -> Arc<Admin> {
        Arc::clone(&self.admin)
    }

    /// Register a custom admin command handler (matching TarsGo `RegisterAdmin`).
    pub fn register_admin(&self, cmd: impl Into<String>, handler: AdminCommandFn) {
        self.admin.register_admin(cmd, handler);
    }

    /// Register a [`Destroyable`] cleanup hook invoked concurrently on graceful shutdown.
    pub fn register_destroyable(&self, obj: Arc<dyn Destroyable>) {
        self.destroyables.write().push(obj);
    }

    /// Attach an external [`Registrar`] (builder style) for server adapter registration/deregistration.
    pub fn with_registrar(self, registrar: Arc<dyn Registrar>) -> Self {
        self.set_registrar(registrar);
        self
    }

    /// Attach an external [`Registrar`] for server adapter registration/deregistration.
    pub fn set_registrar(&self, registrar: Arc<dyn Registrar>) {
        *self.registrar.write() = Some(registrar);
    }

    /// Explicitly attach a [`StatReporter`] (propagates to `Communicator` and all servers).
    pub fn set_stat_reporter(&self, reporter: Arc<StatReporter>) {
        *self.stat_reporter.write() = Some(Arc::clone(&reporter));
        self.communicator.set_stat_reporter(reporter);
    }

    /// Get currently attached [`StatReporter`], if initialized.
    pub fn stat_reporter(&self) -> Option<Arc<StatReporter>> {
        self.stat_reporter.read().clone()
    }

    /// Get current application state.
    pub fn state(&self) -> AppState {
        *self.state.read()
    }

    /// Look up a registered [`TarsServer`] by object name.
    pub fn server(&self, obj_name: &str) -> Option<Arc<TarsServer>> {
        self.servers.read().get(obj_name).cloned()
    }

    /// Look up a registered [`TarsHttpServer`] by object name.
    pub fn http_server(&self, obj_name: &str) -> Option<Arc<TarsHttpServer>> {
        self.http_servers.read().get(obj_name).cloned()
    }

    /// Find matching [`AdapterConfig`] in `server_config.adapters` by servant name or adapter key.
    fn find_adapter_config(svr_cfg: &ServerConfig, obj_name: &str) -> Option<AdapterConfig> {
        if let Some(adp) = svr_cfg.adapters.get(obj_name) {
            return Some(adp.clone());
        }
        svr_cfg
            .adapters
            .values()
            .find(|a| a.servant == obj_name)
            .cloned()
    }

    /// Build a [`TarsServerConfig`] for `obj_name` using `server_config.adapters` (falling back
    /// to `explicit_address`), resolving tcp/udp/ssl, TLS, limits, buffers, and timeouts.
    fn resolve_tars_server_config(
        &self,
        obj_name: &str,
        explicit_address: Option<&str>,
    ) -> Result<TarsServerConfig> {
        let svr_cfg = self.server_config.read();
        let adapter_opt = Self::find_adapter_config(&svr_cfg, obj_name);

        let (proto, address, tls_opt, max_conn, queue_cap) = if let Some(ref adp) = adapter_opt {
            let parsed_ep = parse_endpoint_string(&adp.endpoint);
            let resolved_addr = match explicit_address {
                Some(addr) if !addr.is_empty() => addr.to_string(),
                _ => {
                    let ep = parsed_ep.as_ref().ok_or_else(|| {
                        TarsError::Config(format!(
                            "Invalid endpoint '{}' for servant '{}'",
                            adp.endpoint, obj_name
                        ))
                    })?;
                    let host = if !ep.bind.is_empty() {
                        &ep.bind
                    } else {
                        &ep.host
                    };
                    if host.contains(':') && !host.starts_with('[') {
                        format!("[{}]:{}", host, ep.port)
                    } else {
                        format!("{}:{}", host, ep.port)
                    }
                }
            };

            let proto = parsed_ep
                .as_ref()
                .map(|ep| {
                    if ep.is_udp() {
                        "udp"
                    } else if ep.is_ssl() {
                        "ssl"
                    } else {
                        "tcp"
                    }
                })
                .unwrap_or("tcp");

            let tls_cfg = if proto == "ssl" {
                adp.tls.clone().or_else(|| {
                    if svr_cfg.tls.is_server_enabled() {
                        Some(svr_cfg.tls.clone())
                    } else {
                        None
                    }
                })
            } else {
                None
            };

            let qcap = if adp.queue_cap > 0 {
                adp.queue_cap as usize
            } else {
                svr_cfg.queue_cap
            };

            (proto, resolved_addr, tls_cfg, adp.max_conn, qcap)
        } else {
            let addr = explicit_address
                .filter(|a| !a.is_empty())
                .ok_or_else(|| {
                    TarsError::Config(format!(
                        "No adapter config found for servant '{}' and no explicit address provided",
                        obj_name
                    ))
                })?
                .to_string();
            ("tcp", addr, None, 0, svr_cfg.queue_cap)
        };

        let mut cfg = match proto {
            "udp" => TarsServerConfig::udp(&address),
            "ssl" => {
                let tls = tls_opt.ok_or_else(|| {
                    TarsError::Config(format!(
                        "SSL endpoint for '{}' requires cert/key TLS config",
                        obj_name
                    ))
                })?;
                let rustls_cfg = create_server_tls_config(
                    &tls.ca,
                    &tls.cert,
                    &tls.key,
                    tls.verify_client,
                    &tls.ciphers,
                )?;
                TarsServerConfig::ssl(&address, Arc::new(rustls_cfg))
            }
            _ => TarsServerConfig::tcp(&address),
        };

        if max_conn > 0 {
            cfg = cfg.with_max_conn(max_conn);
        }

        let max_invoke = if obj_name == "AdminObj" {
            0
        } else {
            svr_cfg.max_invoke
        };

        cfg = cfg
            .with_max_invoke(max_invoke)
            .with_accept_timeout(svr_cfg.accept_timeout_duration())
            .with_read_timeout(svr_cfg.read_timeout_duration())
            .with_write_timeout(svr_cfg.write_timeout_duration())
            .with_handle_timeout(svr_cfg.handle_timeout_duration())
            .with_idle_timeout(svr_cfg.idle_timeout_duration())
            .with_gracedown_timeout(svr_cfg.gracedown_timeout_duration())
            .with_queue_cap(queue_cap)
            .with_tcp_read_buffer(svr_cfg.tcp_read_buffer)
            .with_tcp_write_buffer(svr_cfg.tcp_write_buffer)
            .with_tcp_no_delay(svr_cfg.tcp_no_delay);

        Ok(cfg)
    }

    /// Build a dynamic [`ServerStatCallback`] wired to `self.stat_reporter`.
    fn make_server_stat_callback(&self) -> ServerStatCallback {
        let stat_slot = Arc::clone(&self.stat_reporter);
        Arc::new(move |func: &str, master_name: &str, ret: i32, cost_ms: i64| {
            if let Some(stat) = stat_slot.read().as_ref() {
                stat.report_from_server(func, master_name, ret, cost_ms);
            }
        })
    }

    /// Add a servant with a `ServerProtocolHandler`.
    ///
    /// Pass `address = ""` to resolve bind address, protocol (`tcp`/`udp`/`ssl`), TLS, and
    /// limits automatically from `server_config.adapters`, or pass an explicit `"host:port"`
    /// for backwards-compatible manual binding.
    pub fn add_servant<H: ServerProtocolHandler + 'static>(
        &self,
        obj_name: &str,
        handler: H,
        address: &str,
    ) -> Result<()> {
        let explicit = if address.is_empty() {
            None
        } else {
            Some(address)
        };
        let config = self.resolve_tars_server_config(obj_name, explicit)?;
        self.add_servant_with_config(obj_name, handler, config)
    }

    /// Add a servant resolving bind address, protocol, TLS, and limits from `server_config.adapters`.
    pub fn add_servant_from_config<H: ServerProtocolHandler + 'static>(
        &self,
        obj_name: &str,
        handler: H,
    ) -> Result<()> {
        let config = self.resolve_tars_server_config(obj_name, None)?;
        self.add_servant_with_config(obj_name, handler, config)
    }

    /// Add a servant with an explicit [`TarsServerConfig`] (supports TCP, UDP, TLS/SSL, custom limits).
    /// Automatically wires `Application`'s live `Filters` and `StatReporter`.
    pub fn add_servant_with_config<H: ServerProtocolHandler + 'static>(
        &self,
        obj_name: &str,
        handler: H,
        config: TarsServerConfig,
    ) -> Result<()> {
        let wrapped = FilteredServerHandler::new(
            Arc::new(handler),
            Arc::clone(&self.filters),
            Arc::clone(&self.stat_reporter),
            true,
        );
        self.register_tars_server(obj_name, Arc::new(wrapped), config)
    }

    /// Add a servant backed by a [`TarsDispatch`] implementation wrapped in unified [`TarsProtocol`],
    /// automatically wired with `Application`'s live `Filters` and `StatReporter`.
    ///
    /// Pass `address = None` to resolve from `server_config.adapters`.
    pub fn add_servant_with_dispatch<D: TarsDispatch + 'static>(
        &self,
        obj_name: &str,
        dispatcher: D,
        address: Option<&str>,
    ) -> Result<()> {
        let config = self.resolve_tars_server_config(obj_name, address)?;
        let filtered_disp = FilteredDispatch {
            inner: Arc::new(dispatcher),
            filters: Arc::clone(&self.filters),
        };
        let proto = TarsProtocol::new(filtered_disp)
            .with_stat_callback(self.make_server_stat_callback());
        self.register_tars_server(obj_name, Arc::new(proto), config)
    }

    /// Add a servant with a custom [`ServerProtocolHandler`] protocol, resolving adapter config
    /// from `server_config.adapters` when `address` is `None`.
    pub fn add_servant_with_protocol<H: ServerProtocolHandler + 'static>(
        &self,
        obj_name: &str,
        protocol: H,
        address: Option<&str>,
    ) -> Result<()> {
        let config = self.resolve_tars_server_config(obj_name, address)?;
        self.add_servant_with_config(obj_name, protocol, config)
    }

    /// Internal helper to insert a `TarsServer` and track it in `obj_run_list`.
    fn register_tars_server(
        &self,
        obj_name: &str,
        handler: Arc<dyn ServerProtocolHandler>,
        config: TarsServerConfig,
    ) -> Result<()> {
        let address = config.address.clone();
        let proto = config.proto.clone();
        let server = TarsServer::new(handler, config);

        self.servers.write().insert(obj_name.to_string(), server);
        let mut run_list = self.obj_run_list.write();
        if !run_list.iter().any(|n| n == obj_name) {
            run_list.push(obj_name.to_string());
        }

        info!("Added servant: {} at {}://{}", obj_name, proto, address);
        Ok(())
    }

    /// Add an HTTP/1.1 servant backed by [`TarsHttpMux`] / [`TarsHttpServer`],
    /// resolving bind address & optional TLS from `server_config.adapters` when `address` is `None`,
    /// and wiring HTTP StatF reporting into `Application`'s `StatReporter`.
    pub fn add_http_servant(
        &self,
        obj_name: &str,
        mux: Arc<TarsHttpMux>,
        address: Option<&str>,
    ) -> Result<()> {
        let svr_cfg = self.server_config.read();
        let adapter_opt = Self::find_adapter_config(&svr_cfg, obj_name);

        let (resolved_addr, port, tls_opt): (String, i32, Option<TlsConfig>) =
            if let Some(ref adp) = adapter_opt {
                let parsed_ep = parse_endpoint_string(&adp.endpoint);
                let addr = match address {
                    Some(a) if !a.is_empty() => a.to_string(),
                    _ => {
                        let ep = parsed_ep.as_ref().ok_or_else(|| {
                            TarsError::Config(format!(
                                "Invalid HTTP endpoint '{}' for '{}'",
                                adp.endpoint, obj_name
                            ))
                        })?;
                        let host = if !ep.bind.is_empty() {
                            &ep.bind
                        } else {
                            &ep.host
                        };
                        format!("{}:{}", host, ep.port)
                    }
                };
                let port = parsed_ep.as_ref().map(|e| e.port as i32).unwrap_or(0);
                let tls = if parsed_ep.as_ref().map(|e| e.is_ssl()).unwrap_or(false) {
                    adp.tls.clone().or_else(|| {
                        if svr_cfg.tls.is_server_enabled() {
                            Some(svr_cfg.tls.clone())
                        } else {
                            None
                        }
                    })
                } else {
                    None
                };
                (addr, port, tls)
            } else {
                let addr = address
                    .filter(|a| !a.is_empty())
                    .ok_or_else(|| {
                        TarsError::Config(format!(
                            "No adapter config found for HTTP servant '{}' and no address provided",
                            obj_name
                        ))
                    })?
                    .to_string();
                let port = addr
                    .rsplit_once(':')
                    .and_then(|(_, p)| p.parse::<i32>().ok())
                    .unwrap_or(0);
                (addr, port, None)
            };

        let stat_slot = Arc::clone(&self.stat_reporter);
        let http_stat_cb: crate::services::httpserver::HttpStatCallback =
            Arc::new(move |head, body| {
                if let Some(stat) = stat_slot.read().as_ref() {
                    stat.report_base(head, body, true);
                }
            });

        let app_name = if !svr_cfg.app.is_empty() && !svr_cfg.server.is_empty() {
            format!("{}.{}", svr_cfg.app, svr_cfg.server)
        } else {
            obj_name.to_string()
        };

        let http_conf = TarsHttpConf {
            container: svr_cfg.container.clone(),
            app_name,
            ip: svr_cfg.local_ip.clone(),
            port,
            version: svr_cfg.version.clone(),
            set_id: if svr_cfg.enable_set {
                svr_cfg.set_division.clone()
            } else {
                String::new()
            },
            exception_status_checker: None,
            stat_callback: Some(http_stat_cb),
            read_timeout: svr_cfg.read_timeout_duration(),
            write_timeout: svr_cfg.write_timeout_duration(),
            ..TarsHttpConf::default()
        };
        drop(svr_cfg);

        let http_server = match tls_opt {
            Some(tls) if tls.is_server_enabled() => {
                TarsHttpServer::with_tls(&resolved_addr, mux, tls)
            }
            _ => TarsHttpServer::new(&resolved_addr, mux),
        };
        http_server.set_config(http_conf);

        self.http_servers
            .write()
            .insert(obj_name.to_string(), http_server);
        let mut run_list = self.obj_run_list.write();
        if !run_list.iter().any(|n| n == obj_name) {
            run_list.push(obj_name.to_string());
        }

        info!("Added HTTP servant: {} at {}", obj_name, resolved_addr);
        Ok(())
    }

    /// Initialize `StatReporter` automatically when `client_config.stat` is configured and
    /// no reporter was manually attached yet.
    fn init_stat_reporter_if_configured(&self) {
        if self.stat_reporter.read().is_some() {
            return;
        }
        let clt_cfg = self.client_config.read().clone();
        if clt_cfg.stat.is_empty() {
            return;
        }
        let svr_cfg = self.server_config.read().clone();

        // Only auto-start when there is a locator, custom registrar, or direct `@` endpoint in `stat`
        if !clt_cfg.stat.contains('@') && !self.communicator.has_registrar() {
            return;
        }

        let report_interval_ms = if svr_cfg.stat_report_interval > 0 {
            svr_cfg.stat_report_interval
        } else {
            clt_cfg.report_interval
        };

        let stat_cfg = StatConfig {
            report_interval_ms,
            channel_buf_size: svr_cfg.stat_report_channel_buf_len.max(1) as usize,
            server_addr: String::new(),
            stat_obj: clt_cfg.stat.clone(),
            tars_version: svr_cfg.version.clone(),
            module_name: clt_cfg.module_name.clone(),
            app: svr_cfg.app.clone(),
            server: svr_cfg.server.clone(),
            local_ip: svr_cfg.local_ip.clone(),
            enable_set: svr_cfg.enable_set,
            set_division: svr_cfg.set_division.clone(),
            context: clt_cfg.context.clone(),
        };

        let invoker = self.communicator.create_stat_invoker(clt_cfg.stat);
        let (reporter, handle) = StatReporter::new_with_invoker(stat_cfg, invoker);
        let reporter = Arc::new(reporter);
        self.set_stat_reporter(reporter);

        tokio::spawn(async move {
            handle.run().await;
        });
    }

    /// Auto-register `AdminObj` when `server_config.local` is configured and not already registered.
    fn init_admin_if_configured(&self) -> Result<()> {
        let svr_cfg = self.server_config.read().clone();
        if svr_cfg.local.is_empty() {
            return Ok(());
        }
        if self.servers.read().contains_key("AdminObj") {
            return Ok(());
        }

        let shutdown_tx = self.shutdown_tx.clone();
        let shutdown_by_admin = Arc::clone(&self.shutdown_by_admin);
        let notify_helper = Arc::clone(&self.notify_helper);
        let comm = Arc::clone(&self.communicator);
        let cfg_for_load = svr_cfg.clone();

        let hooks = AdminHooks {
            on_shutdown: Some(Arc::new(move || {
                shutdown_by_admin.store(true, Ordering::Release);
                let _ = shutdown_tx.send(());
            })),
            on_grace_restart: Some(Arc::new(|| {
                grace::grace_restart().map(|_| ())
            })),
            on_set_log_level: Some(Arc::new(|level: &str| {
                set_log_level(LogLevel::from_str_lossy(level));
                Ok(())
            })),
            on_load_config: Some(Arc::new(move |filename: &str| {
                if cfg_for_load.config.is_empty() {
                    return Err(TarsError::Config(
                        "server_config.config is empty".into(),
                    ));
                }
                let rconf = RConf::from_server_config(Arc::clone(&comm), &cfg_for_load);
                let fname = filename.to_string();
                let handle = tokio::runtime::Handle::try_current().map_err(|_| {
                    TarsError::Config("no active tokio runtime for loadconfig".into())
                })?;
                tokio::task::block_in_place(|| handle.block_on(rconf.get_config(&fname)))
            })),
            on_notify_report: Some(Arc::new(move |level: NotifyLevel, msg: String| {
                let nh = Arc::clone(&notify_helper);
                if tokio::runtime::Handle::try_current().is_ok() {
                    tokio::spawn(async move {
                        let _ = nh.report_notify_info(level, &msg).await;
                    });
                }
            })),
            on_view_status: None,
        };

        self.admin.set_server_config(svr_cfg.clone());
        self.admin.set_hooks(hooks);

        // Ensure AdminAdapter exists in server_config or parse `local` directly
        let ep = parse_endpoint_string(&svr_cfg.local).ok_or_else(|| {
            TarsError::Config(format!("Invalid local admin endpoint '{}'", svr_cfg.local))
        })?;
        let host = if !ep.bind.is_empty() {
            &ep.bind
        } else {
            &ep.host
        };
        let addr = format!("{}:{}", host, ep.port);

        let admin_cfg = TarsServerConfig::tcp(&addr)
            .with_max_invoke(0)
            .with_accept_timeout(svr_cfg.accept_timeout_duration())
            .with_read_timeout(svr_cfg.read_timeout_duration())
            .with_write_timeout(svr_cfg.write_timeout_duration())
            .with_handle_timeout(svr_cfg.handle_timeout_duration())
            .with_idle_timeout(svr_cfg.idle_timeout_duration())
            .with_gracedown_timeout(svr_cfg.gracedown_timeout_duration())
            .with_queue_cap(svr_cfg.queue_cap)
            .with_tcp_no_delay(svr_cfg.tcp_no_delay);

        let proto = TarsProtocol::from_arc(Arc::clone(&self.admin))
            .with_stat_callback(self.make_server_stat_callback());
        self.register_tars_server("AdminObj", Arc::new(proto), admin_cfg)
    }

    /// Build [`ServantInstance`] entries for external `Registrar` registration/deregistration.
    fn build_servant_instances(&self) -> Vec<ServantInstance> {
        let svr_cfg = self.server_config.read();
        let mut instances = Vec::new();

        for (adapter_name, adp) in &svr_cfg.adapters {
            if adapter_name == "AdminAdapter" || adp.servant == "AdminObj" {
                continue;
            }
            let Some(mut ep) = parse_endpoint_string(&adp.endpoint) else {
                continue;
            };
            if ep.host == "0.0.0.0" || ep.host.is_empty() {
                ep.host = svr_cfg.local_ip.clone();
            }
            instances.push(ServantInstance {
                tars_version: svr_cfg.version.clone(),
                app: svr_cfg.app.clone(),
                server: svr_cfg.server.clone(),
                enable_set: svr_cfg.enable_set,
                set_division: svr_cfg.set_division.clone(),
                protocol: adp.protocol.clone(),
                servant: adp.servant.clone(),
                endpoint: ep,
            });
        }

        // If no adapters in server_config, synthesize from registered servers
        if instances.is_empty() {
            for (obj_name, svr) in self.servers.read().iter() {
                if obj_name == "AdminObj" {
                    continue;
                }
                let cfg = svr.config();
                let (host, port) = cfg
                    .address
                    .rsplit_once(':')
                    .and_then(|(h, p)| p.parse::<u16>().ok().map(|port| (h, port)))
                    .unwrap_or((svr_cfg.local_ip.as_str(), 0));
                let ep = if cfg.is_udp() {
                    Endpoint::udp(host, port)
                } else if cfg.is_ssl() {
                    Endpoint::ssl(host, port)
                } else {
                    Endpoint::tcp(host, port)
                };
                instances.push(ServantInstance {
                    tars_version: svr_cfg.version.clone(),
                    app: svr_cfg.app.clone(),
                    server: svr_cfg.server.clone(),
                    enable_set: svr_cfg.enable_set,
                    set_division: svr_cfg.set_division.clone(),
                    protocol: cfg.proto.clone(),
                    servant: obj_name.clone(),
                    endpoint: ep,
                });
            }
        }

        instances
    }

    /// Run the application with full TarsGo lifecycle:
    /// 1. Auto-init `StatReporter`, remote logger invoker, `NotifyHelper`, `NodeFHelper`, `AdminObj`.
    /// 2. Start all Tars & HTTP servers concurrently.
    /// 3. Report `"restart"` to `NotifyF`, notify parent (`SIGUSR2`) if `GRACE_RESTART=1`,
    ///    and register adapters with external `Registrar`.
    /// 4. Run `main_loop` (`report_version` + periodic `keep_alive` skipping zombie servers).
    /// 5. Wait for `SIGINT` / `SIGTERM` / `SIGUSR1` (graceful restart) / `SIGUSR2` / `AdminObj::shutdown`.
    /// 6. Execute concurrent graceful shutdown, deregister adapters, run `Destroyable::destroy()`,
    ///    report `"stop"`, and flush loggers.
    pub async fn run(&self) -> Result<()> {
        self.shutdown_started.store(false, Ordering::Release);
        self.shutdown_by_admin.store(false, Ordering::Release);
        *self.state.write() = AppState::Running;
        info!("Application starting...");

        // 1. Wire StatReporter, remote logger invoker, NotifyHelper, NodeFHelper, AdminObj
        self.init_stat_reporter_if_configured();

        let svr_cfg = self.server_config.read().clone();
        if !svr_cfg.log.is_empty()
            && (svr_cfg.log.contains('@') || self.communicator.has_registrar())
        {
            set_remote_log_invoker(Some(
                self.communicator.create_log_invoker(svr_cfg.log.clone()),
            ));
        }

        if !svr_cfg.notify.is_empty() {
            self.notify_helper.set_notify_info(
                Arc::clone(&self.communicator),
                &svr_cfg.notify,
                &svr_cfg.app,
                &svr_cfg.server,
                &svr_cfg.container,
            );
            if !svr_cfg.node_name.is_empty() {
                self.notify_helper.set_node_name(svr_cfg.node_name.clone());
            }
        }

        if !svr_cfg.node.is_empty() {
            self.node_helper.set_node_info(
                Arc::clone(&self.communicator),
                &svr_cfg.node,
                &svr_cfg.app,
                &svr_cfg.server,
                &svr_cfg.container,
            );
        }

        self.init_admin_if_configured()?;

        // 2. Start all registered Tars & HTTP servers concurrently
        let obj_list = self.obj_run_list.read().clone();
        let tars_servers = self.servers.read().clone();
        let http_servers = self.http_servers.read().clone();

        let mut server_handles = Vec::new();
        for obj_name in &obj_list {
            if let Some(http_svr) = http_servers.get(obj_name).cloned() {
                let name = obj_name.clone();
                let nh = Arc::clone(&self.notify_helper);
                let shutdown_tx = self.shutdown_tx.clone();
                info!("Starting HTTP server: {} on {}", name, http_svr.address());
                let handle = tokio::spawn(async move {
                    if let Err(e) = http_svr.serve().await {
                        error!("HTTP server {} fatal error: {}", name, e);
                        let _ = nh
                            .report_notify_info(
                                NotifyLevel::Error,
                                &format!("server is fatal: {} ({})", name, e),
                            )
                            .await;
                        let _ = shutdown_tx.send(());
                    }
                });
                server_handles.push(handle);
            } else if let Some(tars_svr) = tars_servers.get(obj_name).cloned() {
                let name = obj_name.clone();
                let nh = Arc::clone(&self.notify_helper);
                let shutdown_tx = self.shutdown_tx.clone();
                info!("Starting Tars server: {} on {}", name, tars_svr.config().address);
                let handle = tokio::spawn(async move {
                    if let Err(e) = tars_svr.serve().await {
                        error!("Tars server {} fatal error: {}", name, e);
                        let _ = nh
                            .report_notify_info(
                                NotifyLevel::Error,
                                &format!("server is fatal: {} ({})", name, e),
                            )
                            .await;
                        let _ = shutdown_tx.send(());
                    }
                });
                server_handles.push(handle);
            }
        }

        // 3. Report startup "restart" notification & handle GRACE_RESTART parent notification
        if !svr_cfg.notify.is_empty() {
            let nh = Arc::clone(&self.notify_helper);
            tokio::spawn(async move {
                let _ = nh.report_notify_info(NotifyLevel::Normal, "restart").await;
            });
        }

        if grace::is_grace_restart() {
            if let Err(e) = grace::notify_parent_shutdown() {
                warn!("Failed to send SIGUSR2 to parent on grace restart: {}", e);
            }
        }

        // 4. Register adapters with external Registrar if configured
        if let Some(reg) = self.registrar.read().clone() {
            let instances = self.build_servant_instances();
            tokio::spawn(async move {
                for inst in instances {
                    if let Err(e) = reg.register(&inst).await {
                        error!("Failed to register servant {}: {}", inst.servant, e);
                    }
                }
            });
        }

        // 5. Spawn main_loop for NodeF report_version + periodic keep_alive with zombie check
        let main_loop_handle = if !svr_cfg.node.is_empty() {
            let node_helper = Arc::clone(&self.node_helper);
            let version = svr_cfg.version.clone();
            let ticker_dur = svr_cfg
                .main_loop_ticker_duration()
                .max(Duration::from_millis(100));
            let zombie_timeout = svr_cfg.zombie_timeout_duration();
            let adapters = svr_cfg.adapters.clone();
            let servers_map = self.servers.read().clone();
            let mut loop_shutdown_rx = self.shutdown_tx.subscribe();

            Some(tokio::spawn(async move {
                let _ = node_helper.report_version(&version).await;
                let _ = node_helper.keep_alive("").await;

                let mut ticker = tokio::time::interval(ticker_dur);
                ticker.tick().await; // skip immediate tick
                loop {
                    tokio::select! {
                        _ = loop_shutdown_rx.recv() => break,
                        _ = ticker.tick() => {
                            for (adp_name, adp_cfg) in &adapters {
                                if adp_cfg.protocol.eq_ignore_ascii_case("not_tars") {
                                    let _ = node_helper.keep_alive(adp_name).await;
                                    continue;
                                }
                                if let Some(svr) = servers_map.get(&adp_cfg.servant) {
                                    if !svr.is_zombie(zombie_timeout) {
                                        let _ = node_helper.keep_alive(adp_name).await;
                                    } else {
                                        warn!(
                                            adapter = %adp_name,
                                            servant = %adp_cfg.servant,
                                            "Server detected as zombie; skipping keep_alive"
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }))
        } else {
            None
        };

        // 6. Wait for OS signals (SIGINT, SIGTERM, SIGUSR1, SIGUSR2) or programmatic shutdown
        self.wait_for_shutdown().await;

        // 7. Concurrent graceful shutdown + deregister + destroyables + flush_logger
        self.shutdown().await?;

        if let Some(h) = main_loop_handle {
            let _ = h.await;
        }

        let join_timeout = self
            .server_config
            .read()
            .gracedown_timeout_duration()
            .min(Duration::from_secs(5));
        for handle in server_handles {
            let _ = tokio::time::timeout(join_timeout, handle).await;
        }

        if !svr_cfg.notify.is_empty() {
            let _ = self
                .notify_helper
                .report_notify_info(NotifyLevel::Normal, "stop")
                .await;
        }

        flush_logger();
        *self.state.write() = AppState::Stopped;
        info!("Application stopped");

        Ok(())
    }

    /// Wait for shutdown signal (`SIGINT`, `SIGTERM`, Unix `SIGUSR2`, programmatic `signal_shutdown`),
    /// while handling Unix `SIGUSR1` by triggering `grace::grace_restart()` and continuing to run.
    async fn wait_for_shutdown(&self) {
        let mut shutdown_rx = self.shutdown_tx.subscribe();

        #[cfg(unix)]
        {
            use tokio::signal::unix::{signal, SignalKind};
            let sig_term = signal(SignalKind::terminate());
            let sig_int = signal(SignalKind::interrupt());
            let sig_usr1 = signal(SignalKind::user_defined1());
            let sig_usr2 = signal(SignalKind::user_defined2());

            if let (Ok(mut term), Ok(mut int), Ok(mut usr1), Ok(mut usr2)) =
                (sig_term, sig_int, sig_usr1, sig_usr2)
            {
                loop {
                    tokio::select! {
                        _ = usr1.recv() => {
                            info!("Received SIGUSR1, triggering graceful restart...");
                            if let Err(e) = grace::grace_restart() {
                                error!("Graceful restart failed: {}", e);
                            }
                        }
                        _ = usr2.recv() => {
                            info!("Received SIGUSR2, shutting down gracefully...");
                            return;
                        }
                        _ = term.recv() => {
                            info!("Received SIGTERM, shutting down gracefully...");
                            return;
                        }
                        _ = int.recv() => {
                            info!("Received SIGINT, shutting down gracefully...");
                            return;
                        }
                        _ = shutdown_rx.recv() => {
                            info!("Received programmatic shutdown signal");
                            return;
                        }
                    }
                }
            }
        }

        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                info!("Received Ctrl+C, shutting down...");
            }
            _ = shutdown_rx.recv() => {
                info!("Received shutdown signal");
            }
        }
    }

    /// Shut down all Tars servers, HTTP servers, adapter registrations, and `Destroyable` hooks
    /// **concurrently** within `server_config.gracedown_timeout` (default 60s), and flush loggers.
    pub async fn shutdown(&self) -> Result<()> {
        if self.shutdown_started.swap(true, Ordering::AcqRel) {
            return Ok(());
        }
        *self.state.write() = AppState::ShuttingDown;
        let _ = self.shutdown_tx.send(());

        let gracedown_timeout = self.server_config.read().gracedown_timeout_duration();
        info!(
            "Shutting down application concurrently (timeout={:?})...",
            gracedown_timeout
        );

        let mut join_set = JoinSet::new();

        // 1. Deregister adapters from external Registrar concurrently
        if let Some(reg) = self.registrar.read().clone() {
            let instances = self.build_servant_instances();
            join_set.spawn(async move {
                for inst in instances {
                    if let Err(e) = reg.deregister(&inst).await {
                        error!("Failed to deregister servant {}: {}", inst.servant, e);
                    }
                }
            });
        }

        // 2. Run all Destroyable hooks concurrently
        let destroyables = self.destroyables.read().clone();
        for obj in destroyables {
            join_set.spawn(async move {
                let _ = tokio::task::spawn_blocking(move || {
                    obj.destroy();
                })
                .await;
            });
        }

        // 3. Shut down all Tars servers concurrently
        let servers = self.servers.read().clone();
        for (name, server) in servers {
            join_set.spawn(async move {
                info!("Shutting down Tars server: {}", name);
                server.shutdown_with_timeout(gracedown_timeout).await;
            });
        }

        // 4. Shut down all HTTP servers concurrently
        let http_servers = self.http_servers.read().clone();
        for (name, server) in http_servers {
            join_set.spawn(async move {
                info!("Shutting down HTTP server: {}", name);
                server.shutdown_with_timeout(gracedown_timeout).await;
            });
        }

        // Wait for all concurrent shutdown tasks bounded by `gracedown_timeout`
        let wait_all = async {
            while join_set.join_next().await.is_some() {}
        };
        if gracedown_timeout.is_zero() {
            wait_all.await;
        } else if tokio::time::timeout(gracedown_timeout, wait_all)
            .await
            .is_err()
        {
            warn!(
                "Graceful shutdown timed out after {:?}",
                gracedown_timeout
            );
            join_set.abort_all();
        }

        flush_logger();
        Ok(())
    }

    /// Send programmatic shutdown signal (wakes `run()`).
    pub fn signal_shutdown(&self) {
        let _ = self.shutdown_tx.send(());
    }

    // ---- Client & Server filter registration (shared live with Communicator & all servers) ----

    /// Register client filter middleware
    pub fn use_client_filter_middleware(&self, middleware: ClientFilterMiddleware) {
        self.filters.write().use_client_middleware(middleware);
    }

    /// Register pre-invoke client filter
    pub fn register_pre_client_filter(&self, filter: ClientFilter) {
        self.filters.write().register_pre_client_filter(filter);
    }

    /// Register post-invoke client filter
    pub fn register_post_client_filter(&self, filter: ClientFilter) {
        self.filters.write().register_post_client_filter(filter);
    }

    /// Register legacy client filter
    pub fn register_client_filter(&self, filter: ClientFilter) {
        self.filters.write().register_client_filter(filter);
    }

    /// Register server filter middleware
    pub fn use_server_filter_middleware(&self, middleware: ServerFilterMiddleware) {
        self.filters.write().use_server_middleware(middleware);
    }

    /// Register pre-invoke server filter
    pub fn register_pre_server_filter(&self, filter: ServerFilter) {
        self.filters.write().register_pre_server_filter(filter);
    }

    /// Register post-invoke server filter
    pub fn register_post_server_filter(&self, filter: ServerFilter) {
        self.filters.write().register_post_server_filter(filter);
    }

    /// Register legacy server filter
    pub fn register_server_filter(&self, filter: ServerFilter) {
        self.filters.write().register_server_filter(filter);
    }

    /// Register server dispatch reporter
    pub fn register_dispatch_reporter(&self, reporter: DispatchReporter) {
        self.filters.write().register_dispatch_reporter(reporter);
    }
}

/// Builder for [`Application`]
pub struct ApplicationBuilder {
    app: Application,
}

impl Default for ApplicationBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl ApplicationBuilder {
    pub fn new() -> Self {
        Self {
            app: Application::new(),
        }
    }

    pub fn server_config(self, config: ServerConfig) -> Self {
        self.app.set_server_config(config);
        self
    }

    pub fn client_config(self, config: ClientConfig) -> Self {
        self.app.set_client_config(config);
        self
    }

    pub fn registrar(self, registrar: Arc<dyn Registrar>) -> Self {
        self.app.set_registrar(registrar);
        self
    }

    pub fn build(self) -> Application {
        self.app
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn test_application_creation_and_shared_filters() {
        let app = Application::new();
        assert_eq!(app.state(), AppState::Init);

        // Application and Communicator share the exact same RwLock<Filters>
        assert!(Arc::ptr_eq(
            &app.filters_handle(),
            &app.communicator().filters_handle()
        ));
    }

    #[test]
    fn test_application_builder_updates_communicator() {
        let svr = ServerConfig {
            app: "Test".to_string(),
            server: "HelloServer".to_string(),
            enable_set: true,
            set_division: "sz.a.1".to_string(),
            ..Default::default()
        };
        let clt = ClientConfig {
            locator: "tars.tarsregistry.QueryObj@tcp -h 127.0.0.1 -p 17890".to_string(),
            ..Default::default()
        };

        let app = ApplicationBuilder::new()
            .server_config(svr)
            .client_config(clt)
            .build();

        assert_eq!(app.server_config().app, "Test");
        assert_eq!(app.server_config().server, "HelloServer");
        assert_eq!(
            app.communicator().locator(),
            "tars.tarsregistry.QueryObj@tcp -h 127.0.0.1 -p 17890"
        );
        assert!(app.communicator().has_registrar());
        assert_eq!(app.communicator().get_property_bool("enableset"), Some(true));
        assert_eq!(
            app.communicator().get_property("setdivision"),
            Some("sz.a.1".to_string())
        );
    }

    #[test]
    fn test_parse_config_path_from_args() {
        assert_eq!(
            parse_config_path_from_args(["bin", "--config=/etc/tars.conf"]),
            Some("/etc/tars.conf".to_string())
        );
        assert_eq!(
            parse_config_path_from_args(["bin", "-config", "/tmp/a.conf"]),
            Some("/tmp/a.conf".to_string())
        );
        assert_eq!(parse_config_path_from_args(["bin", "--other=1"]), None);
    }

    #[test]
    fn test_application_from_conf() {
        let conf_text = r#"
<tars>
    <application>
        enableset=Y
        setdivision=sz.a.1
        <server>
            app=Demo
            server=EchoServer
            localip=127.0.0.1
            local=tcp -h 127.0.0.1 -p 0 -t 3000
            logLevel=DEBUG
            maxPackageLength=16777216
            gracedowntimeout=5000
            <Demo.EchoServer.EchoObjAdapter>
                endpoint=tcp -h 127.0.0.1 -p 18888 -t 60000
                servant=Demo.EchoServer.EchoObj
                protocol=tars
                maxconns=500
                queuecap=2000
            </Demo.EchoServer.EchoObjAdapter>
        </server>
        <client>
            locator=tars.tarsregistry.QueryObj@tcp -h 127.0.0.1 -p 17890
            stat=tars.tarsstat.StatObj
            objqueuemax=50000
        </client>
    </application>
</tars>
"#;
        let conf = Conf::from_string(conf_text).unwrap();
        let app = Application::from_conf(&conf).unwrap();

        assert_eq!(app.server_config().app, "Demo");
        assert_eq!(app.server_config().server, "EchoServer");
        assert!(app.server_config().enable_set);
        assert_eq!(app.server_config().set_division, "sz.a.1");
        assert_eq!(app.server_config().gracedown_timeout, 5000);
        assert_eq!(app.client_config().obj_queue_max, 50000);
        assert_eq!(
            app.communicator().locator(),
            "tars.tarsregistry.QueryObj@tcp -h 127.0.0.1 -p 17890"
        );

        let resolved = app
            .resolve_tars_server_config("Demo.EchoServer.EchoObj", None)
            .unwrap();
        assert_eq!(resolved.address, "127.0.0.1:18888");
        assert_eq!(resolved.max_conn, 500);
        assert_eq!(resolved.queue_cap, 2000);
        assert_eq!(resolved.gracedown_timeout, Duration::from_millis(5000));
    }

    #[tokio::test]
    async fn test_concurrent_shutdown_runs_destroyables() {
        struct CountingDestroyable(Arc<AtomicUsize>);
        impl Destroyable for CountingDestroyable {
            fn destroy(&self) {
                std::thread::sleep(Duration::from_millis(60));
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        let app = Application::new();
        let count = Arc::new(AtomicUsize::new(0));
        for _ in 0..4 {
            app.register_destroyable(Arc::new(CountingDestroyable(Arc::clone(&count))));
        }

        let start = std::time::Instant::now();
        app.shutdown().await.unwrap();
        let elapsed = start.elapsed();

        assert_eq!(count.load(Ordering::SeqCst), 4);
        // 4 x 60ms concurrently should finish well under 200ms (serial would be >= 240ms)
        assert!(
            elapsed < Duration::from_millis(200),
            "destroyables should run concurrently, took {:?}",
            elapsed
        );
    }
}
