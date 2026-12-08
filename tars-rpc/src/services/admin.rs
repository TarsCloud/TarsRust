//! AdminF management servant (`Admin`), aligned with `TarsGo/tars/admin.go` and
//! `TarsGo/tars/util/rogger/dyeing.go`.

use std::backtrace::Backtrace;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use parking_lot::RwLock;
use tracing::{info, warn};

use crate::services::notifyf::NotifyLevel;
use crate::tarsprotocol::{DispatchFuture, TarsDispatch};
use tars_core::{consts, Context, Result, TarsError};
use tars_protocol::protocol::adminf::{
    decode_notify_req, encode_notify_rsp, ADMIN_NOTIFY, ADMIN_SHUTDOWN,
};
use tars_protocol::{RequestPacket, ResponsePacket};
use tars_util::util::DEFAULT_VERSION;
use tars_util::{ServerConfig, Set};

/// Signature for custom admin command handlers registered via [`Admin::register_admin`].
pub type AdminCommandFn = Arc<dyn Fn(&str) -> Result<String> + Send + Sync>;
/// Hook invoked when `tars.setloglevel` updates the log level.
pub type LogLevelHook = Arc<dyn Fn(&str) -> Result<()> + Send + Sync>;
/// Hook invoked when `tars.loadconfig <filename>` is received.
pub type LoadConfigHook = Arc<dyn Fn(&str) -> Result<String> + Send + Sync>;
/// Hook invoked when `tars.gracerestart` is received.
pub type GraceRestartHook = Arc<dyn Fn() -> Result<()> + Send + Sync>;
/// Hook invoked on every `notify` command to report audit events.
pub type NotifyReportHook = Arc<dyn Fn(NotifyLevel, String) + Send + Sync>;
/// Hook invoked on `tars.viewstatus` to supply runtime status.
pub type ViewStatusHook = Arc<dyn Fn() -> String + Send + Sync>;
/// Hook invoked on `AdminF::shutdown`.
pub type ShutdownHook = Arc<dyn Fn() + Send + Sync>;

/// Pluggable lifecycle and observability hooks invoked by [`Admin`].
#[derive(Default, Clone)]
pub struct AdminHooks {
    /// Invoked on `AdminF::shutdown`.
    pub on_shutdown: Option<ShutdownHook>,
    /// Invoked on `tars.gracerestart`.
    pub on_grace_restart: Option<GraceRestartHook>,
    /// Invoked on `tars.setloglevel <LEVEL>` after validation.
    pub on_set_log_level: Option<LogLevelHook>,
    /// Invoked on `tars.loadconfig <filename>` to fetch/reload remote config.
    pub on_load_config: Option<LoadConfigHook>,
    /// Invoked on every `notify` command to report audit events to NotifyF.
    pub on_notify_report: Option<NotifyReportHook>,
    /// Invoked on `tars.viewstatus` to supply custom runtime status details.
    pub on_view_status: Option<ViewStatusHook>,
}

/// AdminF servant implementing `shutdown`, `notify`, built-in Tars management commands,
/// dyeing user management (`dyeUserManage`), and user-registered custom commands.
pub struct Admin {
    server_config: RwLock<ServerConfig>,
    log_level: RwLock<String>,
    commands: RwLock<HashMap<String, AdminCommandFn>>,
    hooks: RwLock<AdminHooks>,
    dyeing_users: Arc<Set<String>>,
    shutdown_requested: AtomicBool,
}

impl Default for Admin {
    fn default() -> Self {
        Self::new()
    }
}

impl Admin {
    /// Create a new `Admin` servant with default [`ServerConfig`].
    pub fn new() -> Self {
        Self::with_config(ServerConfig::default())
    }

    /// Create a new `Admin` servant initialized from a [`ServerConfig`].
    pub fn with_config(mut config: ServerConfig) -> Self {
        if config.version.is_empty() {
            config.version = DEFAULT_VERSION.to_string();
        }
        let log_level = if config.log_level.is_empty() {
            "INFO".to_string()
        } else {
            config.log_level.clone()
        };
        Self {
            server_config: RwLock::new(config),
            log_level: RwLock::new(log_level),
            commands: RwLock::new(HashMap::new()),
            hooks: RwLock::new(AdminHooks::default()),
            dyeing_users: Arc::new(Set::new()),
            shutdown_requested: AtomicBool::new(false),
        }
    }

    /// Replace all admin hooks at once.
    pub fn set_hooks(&self, hooks: AdminHooks) {
        *self.hooks.write() = hooks;
    }

    /// Register a hook invoked when `shutdown` is received.
    pub fn set_shutdown_hook(&self, hook: ShutdownHook) {
        self.hooks.write().on_shutdown = Some(hook);
    }

    /// Register a hook invoked when `tars.gracerestart` is received.
    pub fn set_grace_restart_hook(&self, hook: GraceRestartHook) {
        self.hooks.write().on_grace_restart = Some(hook);
    }

    /// Register a hook invoked when `tars.setloglevel` updates the log level.
    pub fn set_log_level_hook(&self, hook: LogLevelHook) {
        self.hooks.write().on_set_log_level = Some(hook);
    }

    /// Register a hook invoked when `tars.loadconfig <filename>` is received.
    pub fn set_load_config_hook(&self, hook: LoadConfigHook) {
        self.hooks.write().on_load_config = Some(hook);
    }

    /// Register a hook invoked whenever `notify` receives an admin command.
    pub fn set_notify_hook(&self, hook: NotifyReportHook) {
        self.hooks.write().on_notify_report = Some(hook);
    }

    /// Register a hook invoked when `tars.viewstatus` is received.
    pub fn set_view_status_hook(&self, hook: ViewStatusHook) {
        self.hooks.write().on_view_status = Some(hook);
    }

    /// Register a custom admin command handler (matching TarsGo `RegisterAdmin`).
    pub fn register_admin(&self, name: impl Into<String>, handler: AdminCommandFn) {
        self.commands.write().insert(name.into(), handler);
    }

    /// Update the server configuration snapshot exposed by built-in admin commands.
    pub fn set_server_config(&self, config: ServerConfig) {
        *self.server_config.write() = config;
    }

    /// Current log level string.
    pub fn log_level(&self) -> String {
        self.log_level.read().clone()
    }

    /// Whether `shutdown` has been triggered via `AdminF`.
    pub fn is_shutdown_requested(&self) -> bool {
        self.shutdown_requested.load(Ordering::Acquire)
    }

    /// Access the thread-safe dyeing user set managed by `dyeUserManage`.
    pub fn dyeing_users(&self) -> Arc<Set<String>> {
        Arc::clone(&self.dyeing_users)
    }

    /// Check whether `user` is currently enabled for dyeing logs.
    pub fn is_dyeing_user(&self, user: &str) -> bool {
        self.dyeing_users.has(&user.to_string())
    }

    /// Handle `AdminF::shutdown`.
    pub fn shutdown(&self) -> Result<()> {
        info!("AdminF::shutdown invoked");
        self.shutdown_requested.store(true, Ordering::Release);
        if let Some(hook) = self.hooks.read().on_shutdown.clone() {
            hook();
        }
        Ok(())
    }

    /// Handle `AdminF::notify(string command)`.
    pub fn notify(&self, command: &str) -> Result<String> {
        let trimmed = command.trim();
        let parts: Vec<&str> = trimmed.split_whitespace().collect();
        if parts.is_empty() {
            return Ok(format!("{} not support now!", command));
        }

        if let Some(notify_hook) = self.hooks.read().on_notify_report.clone() {
            notify_hook(
                NotifyLevel::Normal,
                format!("AdminServant::notify:{}", command),
            );
        }

        match parts[0] {
            "tars.viewversion" => {
                let version = self.server_config.read().version.clone();
                Ok(version)
            }
            "tars.setloglevel" => {
                if parts.len() < 2 {
                    return Ok(format!("{} failed: missing loglevel!", parts[0]));
                }
                let level = parts[1];
                match level {
                    "INFO" | "WARN" | "ERROR" | "DEBUG" | "NONE" => {
                        *self.log_level.write() = level.to_string();
                        self.server_config.write().log_level = level.to_string();
                        if let Some(hook) = self.hooks.read().on_set_log_level.clone() {
                            hook(level)?;
                        }
                        Ok(format!("{} succ", command))
                    }
                    _ => Ok(format!(
                        "{} failed: unknown log level [{}]!",
                        parts[0], level
                    )),
                }
            }
            "tars.loadconfig" => {
                if parts.len() < 2 {
                    return Err(TarsError::InvalidArgument(
                        "tars.loadconfig requires a filename".into(),
                    ));
                }
                let filename = parts[1];
                if let Some(hook) = self.hooks.read().on_load_config.clone() {
                    match hook(filename) {
                        Ok(_) => Ok(format!("Getconfig Success!: {}", filename)),
                        Err(e) => Err(TarsError::Config(format!(
                            "Getconfig Error!: {} ({})",
                            filename, e
                        ))),
                    }
                } else {
                    Err(TarsError::Config(format!(
                        "Getconfig Error!: {} (loadconfig hook not configured)",
                        filename
                    )))
                }
            }
            "tars.dumpstack" => {
                let bt = Backtrace::force_capture();
                warn!("tars.dumpstack:\n{}", bt);
                Ok(format!("{} succ", command))
            }
            "tars.gracerestart" => {
                if let Some(hook) = self.hooks.read().on_grace_restart.clone() {
                    hook()?;
                }
                Ok("restart gracefully!".to_string())
            }
            "tars.viewstatus" => {
                if let Some(hook) = self.hooks.read().on_view_status.clone() {
                    return Ok(hook());
                }
                let cfg = self.server_config.read();
                let mut adapter_names: Vec<&str> =
                    cfg.adapters.keys().map(String::as_str).collect();
                adapter_names.sort_unstable();
                Ok(format!(
                    "app={}\nserver={}\nversion={}\nloglevel={}\nlocal_ip={}\nset_enabled={}\nset_division={}\nadapters={}\nshutdown_requested={}",
                    cfg.app,
                    cfg.server,
                    cfg.version,
                    self.log_level.read(),
                    cfg.local_ip,
                    cfg.enable_set,
                    cfg.set_division,
                    adapter_names.join(","),
                    self.is_shutdown_requested(),
                ))
            }
            "tars.connection" => Ok(format!("{} not support now!", command)),
            "dyeUserManage" => self.handle_dye_user_manage(&parts),
            cmd_name => {
                let custom = self.commands.read().get(cmd_name).cloned();
                if let Some(handler) = custom {
                    handler(command)
                } else {
                    Ok(format!("{} not support now!", command))
                }
            }
        }
    }

    /// Handle `dyeUserManage` admin subcommands matching `TarsGo/tars/util/rogger/dyeing.go:182-255`.
    fn handle_dye_user_manage(&self, parts: &[&str]) -> Result<String> {
        if parts.len() <= 1 {
            return Err(TarsError::InvalidArgument(
                "dyeing param error see help".into(),
            ));
        }
        match parts[1] {
            "help" => Ok(concat!(
                "command format : dyeUserManage sub command [parameter]\n",
                "sub command and parameter:\n",
                "add dyeinguser                 : add single dyeing key\n",
                "adds dyeinguser1,dyeinguser2...      : add multi dyeing keys\n",
                "remove dyeinguser              : delete single dyeing key\n",
                "removes dyeinguser1,dyeinguser2...   : delete multi dyeing keys\n",
                "removeall                : delete all dyeing key\n",
                "getall                   : get all dyeing key\n",
            )
            .to_string()),
            "add" | "adds" => {
                if parts.len() != 3 {
                    return Err(TarsError::InvalidArgument(
                        "dyeing param err see help".into(),
                    ));
                }
                for key in parts[2].split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    self.dyeing_users.add(key.to_string());
                }
                Ok("OK".to_string())
            }
            "remove" | "removes" => {
                if parts.len() != 3 {
                    return Err(TarsError::InvalidArgument(
                        "dyeing param err see help".into(),
                    ));
                }
                for key in parts[2].split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    self.dyeing_users.remove(&key.to_string());
                }
                Ok("OK".to_string())
            }
            "removeall" => {
                self.dyeing_users.clear();
                Ok("OK".to_string())
            }
            "getall" => {
                let mut users = self.dyeing_users.slice();
                users.sort();
                Ok(users.join(","))
            }
            _ => Err(TarsError::InvalidArgument("param error see help".into())),
        }
    }
}

impl TarsDispatch for Admin {
    fn dispatch<'a>(&'a self, _ctx: &'a Context, req: &'a RequestPacket) -> DispatchFuture<'a> {
        Box::pin(async move {
            match req.s_func_name.as_str() {
                ADMIN_SHUTDOWN => {
                    self.shutdown()?;
                    Ok(ResponsePacket::success(req.i_request_id, Vec::new()))
                }
                ADMIN_NOTIFY => {
                    let command = decode_notify_req(&req.s_buffer)?;
                    let result = self.notify(&command)?;
                    let out = encode_notify_rsp(&result)?;
                    Ok(ResponsePacket::success(req.i_request_id, out))
                }
                other => Err(TarsError::server(
                    consts::TARS_SERVER_NO_FUNC_ERR,
                    format!("AdminF unknown method: {}", other),
                )),
            }
        })
    }
}
