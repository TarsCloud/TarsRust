//! Logging Module (Local Rolling/Date Loggers, Remote LogF, Dyeing Logs & Trace Log)
//!
//! Aligned with `TarsGo/tars/logger.go`, `tars/remotelogger.go`, and
//! `tars/util/rogger/{logger.go,logwriter.go,dyeing.go}`.

pub mod dyeing;
pub mod remote;
pub mod writer;

pub use dyeing::{
    add_dyeing_user, drain_dyeing_logs, dye_user_manage, dyeing_log_queue_len,
    flush_dyeing_writer, get_dyeing_users, is_dyeing_user, pop_dyeing_log, push_dyeing_log,
    remove_dyeing_user, set_dyeing_user, set_dyeing_writer, DyeingLogValue, DYE_USER_MANAGE_CMD,
};
pub use remote::{
    build_logger_by_info_request, build_logger_request, encode_logger_5arg,
    encode_logger_by_info, LogInvoker, LogMonitorCallback, RemoteLogConfig, RemoteLogHandle,
    RemoteTimeWriter, DEFAULT_LOG_OBJ,
};
pub use writer::{ConsoleWriter, DateType, DateWriter, LogWriter, RollFileWriter};

use std::collections::HashMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;

use once_cell::sync::Lazy;
use parking_lot::RwLock;
use tars_core::{Context, Result, TarsError};

/// Log level (aligned with `rogger.LogLevel`, keeping `Trace` compatibility).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum LogLevel {
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
    Off = 5,
}

impl LogLevel {
    pub fn as_str(&self) -> &'static str {
        match self {
            LogLevel::Trace => "TRACE",
            LogLevel::Debug => "DEBUG",
            LogLevel::Info => "INFO",
            LogLevel::Warn => "WARN",
            LogLevel::Error => "ERROR",
            LogLevel::Off => "OFF",
        }
    }

    fn from_u8(v: u8) -> Self {
        match v {
            0 => LogLevel::Trace,
            1 => LogLevel::Debug,
            2 => LogLevel::Info,
            3 => LogLevel::Warn,
            4 => LogLevel::Error,
            _ => LogLevel::Off,
        }
    }

    /// Parse level string case-insensitively, defaulting to `Debug` (matching `rogger.StringToLevel`).
    pub fn from_str_lossy(level: &str) -> Self {
        match level.trim().to_ascii_uppercase().as_str() {
            "TRACE" => LogLevel::Trace,
            "DEBUG" => LogLevel::Debug,
            "INFO" => LogLevel::Info,
            "WARN" | "WARNING" => LogLevel::Warn,
            "ERROR" => LogLevel::Error,
            "OFF" | "NONE" => LogLevel::Off,
            _ => LogLevel::Debug,
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for LogLevel {
    type Err = TarsError;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "TRACE" => Ok(LogLevel::Trace),
            "DEBUG" => Ok(LogLevel::Debug),
            "INFO" => Ok(LogLevel::Info),
            "WARN" | "WARNING" => Ok(LogLevel::Warn),
            "ERROR" => Ok(LogLevel::Error),
            "OFF" | "NONE" => Ok(LogLevel::Off),
            other => Err(TarsError::InvalidArgument(format!(
                "unknown log level: {}",
                other
            ))),
        }
    }
}

/// Log output format (aligned with `rogger.LogFormat`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum LogFormat {
    /// Pipe-delimited text line format (`"LINE"`).
    Text = 0,
    /// Structured JSON line format (`"JSON"`).
    Json = 1,
}

impl LogFormat {
    pub fn as_str(&self) -> &'static str {
        match self {
            LogFormat::Text => "LINE",
            LogFormat::Json => "JSON",
        }
    }

    fn from_u8(v: u8) -> Self {
        match v {
            1 => LogFormat::Json,
            _ => LogFormat::Text,
        }
    }
}

impl fmt::Display for LogFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Global logging configuration initialized via [`init_log_config`].
#[derive(Debug, Clone)]
pub struct LogConfig {
    pub app: String,
    pub server: String,
    pub log_path: PathBuf,
    pub log_size_mb: usize,
    pub log_num: usize,
    pub log_level: LogLevel,
    pub log_format: LogFormat,
    pub enable_set: bool,
    pub set_division: String,
    pub remote_log_obj: String,
    pub remote_server_addr: String,
}

impl Default for LogConfig {
    fn default() -> Self {
        Self {
            app: String::new(),
            server: String::new(),
            log_path: PathBuf::new(),
            log_size_mb: 100,
            log_num: 10,
            log_level: LogLevel::Debug,
            log_format: LogFormat::Text,
            enable_set: false,
            set_division: String::new(),
            remote_log_obj: DEFAULT_LOG_OBJ.to_string(),
            remote_server_addr: String::new(),
        }
    }
}

static GLOBAL_LOG_LEVEL: AtomicU8 = AtomicU8::new(LogLevel::Debug as u8);
static GLOBAL_LOG_FORMAT: AtomicU8 = AtomicU8::new(LogFormat::Text as u8);
static GLOBAL_LOG_CONFIG: Lazy<RwLock<Option<LogConfig>>> = Lazy::new(|| RwLock::new(None));
static GLOBAL_REMOTE_INVOKER: Lazy<RwLock<Option<LogInvoker>>> = Lazy::new(|| RwLock::new(None));
static GLOBAL_LOGGERS: Lazy<RwLock<HashMap<String, Arc<TarsLogger>>>> =
    Lazy::new(|| RwLock::new(HashMap::new()));

/// Set the global minimum [`LogLevel`] (matches `rogger.SetLevel`).
pub fn set_log_level(level: LogLevel) {
    GLOBAL_LOG_LEVEL.store(level as u8, Ordering::Release);
}

/// Get the current global [`LogLevel`].
pub fn get_log_level() -> LogLevel {
    LogLevel::from_u8(GLOBAL_LOG_LEVEL.load(Ordering::Acquire))
}

/// Set the global [`LogFormat`] (`Text` or `Json`, matches `rogger.SetFormat`).
pub fn set_log_format(format: LogFormat) {
    GLOBAL_LOG_FORMAT.store(format as u8, Ordering::Release);
}

/// Get the current global [`LogFormat`].
pub fn get_log_format() -> LogFormat {
    LogFormat::from_u8(GLOBAL_LOG_FORMAT.load(Ordering::Acquire))
}

/// Initialize global logger configuration (sets global level/format and stores app/server/path).
pub fn init_log_config(config: LogConfig) {
    set_log_level(config.log_level);
    set_log_format(config.log_format);
    *GLOBAL_LOG_CONFIG.write() = Some(config);
}

/// Return a snapshot of the global [`LogConfig`], if initialized.
pub fn get_log_config() -> Option<LogConfig> {
    GLOBAL_LOG_CONFIG.read().clone()
}

/// Configure a global [`LogInvoker`] used by [`get_remote_logger`] to send logs via `Communicator`.
pub fn set_remote_log_invoker(invoker: Option<LogInvoker>) {
    *GLOBAL_REMOTE_INVOKER.write() = invoker;
}

fn get_or_create_raw_logger(name: &str) -> Arc<TarsLogger> {
    if let Some(existing) = GLOBAL_LOGGERS.read().get(name) {
        return Arc::clone(existing);
    }
    let mut map = GLOBAL_LOGGERS.write();
    if let Some(existing) = map.get(name) {
        return Arc::clone(existing);
    }
    let logger = Arc::new(TarsLogger::with_console(name));
    map.insert(name.to_string(), Arc::clone(&logger));
    logger
}

fn resolve_logger_name_and_path(name: &str) -> (Option<PathBuf>, Option<LogConfig>, Arc<TarsLogger>) {
    let cfg = GLOBAL_LOG_CONFIG.read().clone();
    let Some(cfg) = cfg else {
        return (None, None, get_or_create_raw_logger(name));
    };

    let full_name = if cfg.app.is_empty() && cfg.server.is_empty() {
        name.to_string()
    } else if name.is_empty() {
        format!("{}.{}", cfg.app, cfg.server)
    } else {
        format!("{}.{}_{}", cfg.app, cfg.server, name)
    };

    let log_dir = if cfg.log_path.as_os_str().is_empty() {
        None
    } else if !cfg.app.is_empty() && !cfg.server.is_empty() {
        Some(cfg.log_path.join(&cfg.app).join(&cfg.server))
    } else {
        Some(cfg.log_path.clone())
    };

    let lg = get_or_create_raw_logger(&full_name);
    (log_dir, Some(cfg), lg)
}

/// Get a size-rolling file logger from the global registry (aligned with `TarsGo/tars/logger.go:38-49`).
pub fn get_logger(name: &str) -> Arc<TarsLogger> {
    let (log_dir, cfg, lg) = resolve_logger_name_and_path(name);
    if !lg.is_console_writer() {
        return lg;
    }
    if let (Some(dir), Some(cfg)) = (log_dir, cfg) {
        let _ = lg.set_file_roller(dir, cfg.log_num.max(1), cfg.log_size_mb.max(1));
    }
    lg
}

/// Get a daily-rolling logger from the global registry (aligned with `TarsGo/tars/logger.go:67-75`).
pub fn get_day_logger(name: &str, num_day: usize) -> Arc<TarsLogger> {
    let (log_dir, _cfg, lg) = resolve_logger_name_and_path(name);
    if !lg.is_console_writer() {
        return lg;
    }
    if let Some(dir) = log_dir {
        let _ = lg.set_day_roller(dir, num_day);
    }
    lg
}

/// Get an hourly-rolling logger from the global registry (aligned with `TarsGo/tars/logger.go:78-86`).
pub fn get_hour_logger(name: &str, num_hour: usize) -> Arc<TarsLogger> {
    let (log_dir, _cfg, lg) = resolve_logger_name_and_path(name);
    if !lg.is_console_writer() {
        return lg;
    }
    if let Some(dir) = log_dir {
        let _ = lg.set_hour_roller(dir, num_hour);
    }
    lg
}

/// Get a remote logger backed by [`RemoteTimeWriter`] from the global registry
/// (aligned with `TarsGo/tars/logger.go:89-104`).
pub fn get_remote_logger(name: &str) -> Arc<TarsLogger> {
    let lg = get_or_create_raw_logger(name);
    if !lg.is_console_writer() {
        return lg;
    }

    let cfg = GLOBAL_LOG_CONFIG.read().clone().unwrap_or_default();
    let remote_cfg = RemoteLogConfig::default()
        .with_log_obj(&cfg.remote_log_obj)
        .with_server_addr(&cfg.remote_server_addr);

    let (mut remote_writer, mut handle) = RemoteTimeWriter::new(remote_cfg.clone());
    let set_div = if cfg.enable_set {
        cfg.set_division.as_str()
    } else {
        ""
    };
    remote_writer.init_server_info(&cfg.app, &cfg.server, name, set_div);

    if let Some(invoker) = GLOBAL_REMOTE_INVOKER.read().clone() {
        handle = handle.with_invoker(invoker);
    }

    let writer_arc = Arc::new(remote_writer);
    lg.set_writer(writer_arc);

    if tokio::runtime::Handle::try_current().is_ok() {
        tokio::spawn(async move {
            handle.run_with_config(remote_cfg).await;
        });
    }

    lg
}

/// Return the global framework logger `"TLOG"` (aligned with TarsGo `TLOG`).
pub fn tlog() -> Arc<TarsLogger> {
    get_or_create_raw_logger("TLOG")
}

/// Flush all registered loggers and the global dyeing log writer (aligned with `rogger.FlushLogger`).
pub fn flush_logger() {
    let loggers: Vec<Arc<TarsLogger>> = GLOBAL_LOGGERS.read().values().cloned().collect();
    for lg in loggers {
        lg.flush();
    }
    flush_dyeing_writer();
}

/// Standard RFC 4648 Base64 encoder (zero extra crate dependencies).
pub fn base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let mut chunks = input.chunks_exact(3);
    for chunk in &mut chunks {
        let n = ((chunk[0] as u32) << 16) | ((chunk[1] as u32) << 8) | (chunk[2] as u32);
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
        out.push(TABLE[(n & 0x3F) as usize] as char);
    }
    let rem = chunks.remainder();
    match rem.len() {
        1 => {
            let n = (rem[0] as u32) << 16;
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = ((rem[0] as u32) << 16) | ((rem[1] as u32) << 8);
            out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3F) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

/// Format a Tars trace span log line matching `TarsGo/tars/logger.go:33`:
/// `{traceKey}|{annotation}|{client}|{server}|{funcName}|{timestamp_ms}|{ret}|{base64(data)}|{ex}`.
#[allow(clippy::too_many_arguments)]
pub fn format_trace_log(
    trace_key: &str,
    annotation: &str,
    client: &str,
    server: &str,
    func_name: &str,
    timestamp_ms: i64,
    ret: i32,
    data: &[u8],
    ex: &str,
) -> String {
    format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}",
        trace_key,
        annotation,
        client,
        server,
        func_name,
        timestamp_ms,
        ret,
        base64_encode(data),
        ex
    )
}

/// Write a pipe-delimited base64-encoded trace span to remote logger `"_t_trace_"`
/// (aligned with `TarsGo/tars/logger.go:19-35`).
#[allow(clippy::too_many_arguments)]
pub fn trace_log(
    trace_key: &str,
    annotation: &str,
    client: &str,
    server: &str,
    func_name: &str,
    ret: i32,
    data: &[u8],
    ex: &str,
) {
    let now_ms = chrono::Utc::now().timestamp_millis();
    let msg = format_trace_log(
        trace_key, annotation, client, server, func_name, now_ms, ret, data, ex,
    );
    let trace_logger = get_remote_logger("_t_trace_");
    trace_logger.trace_raw(&msg);
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Tars logger supporting local rotating/date files, console, remote LogF, JSON/Text formatting,
/// and dyeing log emission (aligned with `rogger.Logger`).
pub struct TarsLogger {
    name: String,
    prefix: RwLock<String>,
    writer: RwLock<Option<Arc<dyn LogWriter>>>,
    /// Optional per-logger level override; when `None`, uses global `get_log_level()`.
    local_level: RwLock<Option<LogLevel>>,
    /// Optional per-logger format override; when `None`, uses global `get_log_format()`.
    local_format: RwLock<Option<LogFormat>>,
    /// Whether standalone `TarsLogger::new` also forwards to `tracing` macros.
    forward_to_tracing: bool,
}

impl TarsLogger {
    /// Create a standalone `TarsLogger` (preserves backward-compatible `Info` default and
    /// `tracing` forwarding until a custom writer is attached).
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_string(),
            prefix: RwLock::new(String::new()),
            writer: RwLock::new(None),
            local_level: RwLock::new(Some(LogLevel::Info)),
            local_format: RwLock::new(None),
            forward_to_tracing: true,
        }
    }

    /// Create a registry logger initialized with `ConsoleWriter` and following global level/format.
    pub fn with_console(name: &str) -> Self {
        Self {
            name: name.to_string(),
            prefix: RwLock::new(String::new()),
            writer: RwLock::new(Some(Arc::new(ConsoleWriter))),
            local_level: RwLock::new(None),
            local_format: RwLock::new(None),
            forward_to_tracing: false,
        }
    }

    /// Attach a [`RemoteTimeWriter`] as the destination writer.
    pub fn with_remote(self, writer: Arc<RemoteTimeWriter>) -> Self {
        *self.writer.write() = Some(writer);
        self
    }

    /// Return logger name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Set log line prefix (matching `rogger.Logger.SetPrefix`).
    pub fn set_prefix(&self, prefix: impl Into<String>) {
        *self.prefix.write() = prefix.into();
    }

    /// Return current log line prefix.
    pub fn prefix(&self) -> String {
        self.prefix.read().clone()
    }

    /// Set per-logger minimum level (`&mut self`, preserving legacy signature).
    pub fn set_level(&mut self, level: LogLevel) {
        *self.local_level.write() = Some(level);
    }

    /// Set per-logger minimum level via shared `&self`.
    pub fn set_level_shared(&self, level: LogLevel) {
        *self.local_level.write() = Some(level);
    }

    /// Clear per-logger level override so this logger follows global [`get_log_level`].
    pub fn use_global_level(&self) {
        *self.local_level.write() = None;
    }

    /// Get effective minimum [`LogLevel`] for this logger.
    pub fn level(&self) -> LogLevel {
        self.local_level.read().unwrap_or_else(get_log_level)
    }

    /// Set per-logger output [`LogFormat`] (`Text` or `Json`).
    pub fn set_format(&self, format: LogFormat) {
        *self.local_format.write() = Some(format);
    }

    /// Get effective [`LogFormat`] for this logger.
    pub fn format(&self) -> LogFormat {
        self.local_format.read().unwrap_or_else(get_log_format)
    }

    /// Replace the underlying [`LogWriter`].
    pub fn set_writer(&self, writer: Arc<dyn LogWriter>) {
        *self.writer.write() = Some(writer);
    }

    /// Get the currently configured [`LogWriter`], if any.
    pub fn writer(&self) -> Option<Arc<dyn LogWriter>> {
        self.writer.read().clone()
    }

    /// Return `true` if the current writer is [`ConsoleWriter`] (or none).
    pub fn is_console_writer(&self) -> bool {
        self.writer
            .read()
            .as_ref()
            .map(|w| w.is_console())
            .unwrap_or(true)
    }

    /// Configure size-based file rolling (`RollFileWriter`).
    pub fn set_file_roller(
        &self,
        log_path: impl AsRef<Path>,
        num: usize,
        size_mb: usize,
    ) -> Result<()> {
        fs::create_dir_all(log_path.as_ref()).map_err(TarsError::Transport)?;
        let w = Arc::new(RollFileWriter::new(log_path, &self.name, num, size_mb));
        self.set_writer(w);
        Ok(())
    }

    /// Configure daily log rolling (`DateWriter` with `DateType::Day`).
    pub fn set_day_roller(&self, log_path: impl AsRef<Path>, num: usize) -> Result<()> {
        fs::create_dir_all(log_path.as_ref()).map_err(TarsError::Transport)?;
        let w = Arc::new(DateWriter::new(log_path, &self.name, DateType::Day, num));
        self.set_writer(w);
        Ok(())
    }

    /// Configure hourly log rolling (`DateWriter` with `DateType::Hour`).
    pub fn set_hour_roller(&self, log_path: impl AsRef<Path>, num: usize) -> Result<()> {
        fs::create_dir_all(log_path.as_ref()).map_err(TarsError::Transport)?;
        let w = Arc::new(DateWriter::new(log_path, &self.name, DateType::Hour, num));
        self.set_writer(w);
        Ok(())
    }

    /// Switch writer back to [`ConsoleWriter`].
    pub fn set_console(&self) {
        self.set_writer(Arc::new(ConsoleWriter));
    }

    /// Flush the underlying writer.
    pub fn flush(&self) {
        if let Some(ref w) = *self.writer.read() {
            w.flush();
        }
    }

    /// Write raw bytes directly to the writer, ignoring level and prefix (matches `rogger.WriteLog`).
    pub fn write_raw(&self, data: &[u8]) {
        if let Some(ref w) = *self.writer.read() {
            w.write(data);
        }
    }

    /// Write a trace span log line bypassing level filtering (matches `rogger.Logger.Trace`).
    pub fn trace_raw(&self, msg: &str) {
        let writer = self.writer.read().clone();
        let need_prefix = writer.as_ref().map(|w| w.need_prefix()).unwrap_or(true);
        let payload = if need_prefix {
            let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
            format!("{}|{}\n", ts, msg)
        } else {
            msg.to_string()
        };
        if let Some(w) = writer {
            w.write(payload.as_bytes());
        }
    }

    fn format_entry(&self, level: LogLevel, msg: &str, need_prefix: bool) -> String {
        let prefix = self.prefix.read().clone();
        match self.format() {
            LogFormat::Json => {
                let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f");
                let mut out = String::with_capacity(msg.len() + 96);
                out.push('{');
                if !prefix.is_empty() {
                    out.push_str("\"pre\":");
                    out.push_str(&json_escape(&prefix));
                    out.push(',');
                }
                out.push_str("\"time\":\"");
                out.push_str(&ts.to_string());
                out.push_str("\",\"level\":\"");
                out.push_str(level.as_str());
                out.push_str("\",\"logger\":");
                out.push_str(&json_escape(&self.name));
                out.push_str(",\"msg\":");
                out.push_str(&json_escape(msg));
                out.push_str("}\n");
                out
            }
            LogFormat::Text => {
                if !need_prefix {
                    return msg.to_string();
                }
                let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f");
                if prefix.is_empty() {
                    format!("{}|{}|{}|{}\n", ts, level.as_str(), self.name, msg)
                } else {
                    format!(
                        "{}|{}|{}|{}|{}\n",
                        ts,
                        prefix,
                        level.as_str(),
                        self.name,
                        msg
                    )
                }
            }
        }
    }

    fn log(&self, level: LogLevel, msg: &str) {
        let min_level = self.level();
        if level == LogLevel::Off || min_level == LogLevel::Off || level < min_level {
            return;
        }

        let writer = self.writer.read().clone();
        let need_prefix = writer.as_ref().map(|w| w.need_prefix()).unwrap_or(true);
        let formatted = self.format_entry(level, msg, need_prefix);

        if let Some(w) = writer {
            w.write(formatted.as_bytes());
        }

        if self.forward_to_tracing {
            let trimmed = formatted.trim_end_matches('\n');
            match level {
                LogLevel::Trace => tracing::trace!("{}", trimmed),
                LogLevel::Debug => tracing::debug!("{}", trimmed),
                LogLevel::Info => tracing::info!("{}", trimmed),
                LogLevel::Warn => tracing::warn!("{}", trimmed),
                LogLevel::Error => tracing::error!("{}", trimmed),
                LogLevel::Off => {}
            }
        }
    }

    fn dyeing_log(&self, ctx: &Context, level: LogLevel, ext: Option<&str>, msg: &str) {
        self.log(level, msg);

        let dyeing_key = ctx.get_dyeing_key().or_else(|| {
            ctx.dyeing_user()
                .filter(|u| is_dyeing_user(u))
        });

        let Some(dyeing_key) = dyeing_key else {
            return;
        };

        let writer = self.writer.read().clone();
        let need_prefix = writer.as_ref().map(|w| w.need_prefix()).unwrap_or(true);
        let formatted = self.format_entry(level, msg, need_prefix);

        push_dyeing_log(DyeingLogValue {
            level,
            value: formatted.into_bytes(),
            dyeing_key,
            ext_info: ext.map(str::to_string),
        });
    }

    pub fn trace(&self, msg: &str) {
        self.log(LogLevel::Trace, msg);
    }

    pub fn debug(&self, msg: &str) {
        self.log(LogLevel::Debug, msg);
    }

    pub fn info(&self, msg: &str) {
        self.log(LogLevel::Info, msg);
    }

    pub fn warn(&self, msg: &str) {
        self.log(LogLevel::Warn, msg);
    }

    pub fn error(&self, msg: &str) {
        self.log(LogLevel::Error, msg);
    }

    pub fn dyeing_debug(&self, ctx: &Context, ext: Option<&str>, msg: &str) {
        self.dyeing_log(ctx, LogLevel::Debug, ext, msg);
    }

    pub fn dyeing_info(&self, ctx: &Context, ext: Option<&str>, msg: &str) {
        self.dyeing_log(ctx, LogLevel::Info, ext, msg);
    }

    pub fn dyeing_warn(&self, ctx: &Context, ext: Option<&str>, msg: &str) {
        self.dyeing_log(ctx, LogLevel::Warn, ext, msg);
    }

    pub fn dyeing_error(&self, ctx: &Context, ext: Option<&str>, msg: &str) {
        self.dyeing_log(ctx, LogLevel::Error, ext, msg);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration as ChronoDuration, Local};
    use parking_lot::Mutex;
    use tars_core::codec::Reader;
    use tars_protocol::protocol::logf::{LogInfo, LOG_LOGGER, LOG_LOGGER_BY_INFO};
    use tars_protocol::protocol::{RequestPacket, ResponsePacket};

    #[test]
    fn test_log_level_ordering_and_off() {
        assert!(LogLevel::Trace < LogLevel::Debug);
        assert!(LogLevel::Debug < LogLevel::Info);
        assert!(LogLevel::Info < LogLevel::Warn);
        assert!(LogLevel::Warn < LogLevel::Error);
        assert!(LogLevel::Error < LogLevel::Off);
        assert_eq!(LogLevel::from_str_lossy("off"), LogLevel::Off);
        assert_eq!(LogLevel::from_str_lossy("WARN"), LogLevel::Warn);
        assert_eq!(LogLevel::Off.as_str(), "OFF");
    }

    #[test]
    fn test_logf_loggerbyinfo_wire_tags_1_and_2() {
        let mut info = LogInfo::new("DemoApp", "DemoServer", "biz");
        info.has_suffix = false;
        info.concat_str = "-".to_string();
        let logs = vec!["line1".to_string(), "line2".to_string()];

        let req = build_logger_by_info_request(DEFAULT_LOG_OBJ, &info, &logs, &HashMap::new())
            .unwrap();
        assert_eq!(req.s_servant_name, DEFAULT_LOG_OBJ);
        assert_eq!(req.s_func_name, LOG_LOGGER_BY_INFO);
        // Must be normal two-way RPC (not TARS_ONEWAY)
        assert_eq!(req.c_packet_type, tars_core::consts::TARS_NORMAL);

        let mut reader = Reader::new(&req.s_buffer);
        // Tag 1 = LogInfo struct
        assert!(reader.skip_to_struct_begin(1, true).unwrap());
        let decoded_info = LogInfo::decode(&mut reader).unwrap();
        reader.skip_to_struct_end().unwrap();
        assert_eq!(decoded_info, info);

        // Tag 2 = vector<string> buffer
        let count = reader.read_list_begin(2, true).unwrap();
        assert_eq!(count, 2);
        assert_eq!(reader.read_string(0, true).unwrap(), "line1");
        assert_eq!(reader.read_string(0, true).unwrap(), "line2");
    }

    #[test]
    fn test_logf_5arg_logger_wire_tags_1_to_5() {
        let logs = vec!["hello".to_string()];
        let req = build_logger_request(
            "custom.log.LogObj",
            "App",
            "Server",
            "custom",
            "%Y%m%d",
            &logs,
            &HashMap::new(),
        )
        .unwrap();
        assert_eq!(req.s_servant_name, "custom.log.LogObj");
        assert_eq!(req.s_func_name, LOG_LOGGER);
        assert_eq!(req.c_packet_type, tars_core::consts::TARS_NORMAL);

        let mut r = Reader::new(&req.s_buffer);
        assert_eq!(r.read_string(1, true).unwrap(), "App");
        assert_eq!(r.read_string(2, true).unwrap(), "Server");
        assert_eq!(r.read_string(3, true).unwrap(), "custom");
        assert_eq!(r.read_string(4, true).unwrap(), "%Y%m%d");
        assert_eq!(r.read_list_begin(5, true).unwrap(), 1);
        assert_eq!(r.read_string(0, true).unwrap(), "hello");
    }

    #[tokio::test]
    async fn test_remote_time_writer_setters_invoker_and_monitoring() {
        let cfg = RemoteLogConfig::default()
            .with_log_obj("custom.tarslog.LogObj")
            .with_max_batch_size(2)
            .with_flush_interval_ms(50);
        let (mut writer, handle) = RemoteTimeWriter::new(cfg.clone());
        writer.init_server_info("AppA", "SrvB", "audit", "sz.a.1");
        writer.enable_suffix(false);
        writer.enable_prefix(false);
        writer.set_file_name_concat_str("-");
        writer.set_separator(",");
        writer.enable_square_wrapper(true);
        writer.set_log_type("1hour");
        writer.init_format("%Y%m%d%H");
        writer.set_prefix(false);

        assert!(!writer.need_prefix());
        assert!(!writer.log_info().has_suffix);
        assert!(!writer.log_info().has_app_prefix);
        assert_eq!(writer.log_info().concat_str, "-");
        assert_eq!(writer.log_info().separator, ",");
        assert!(writer.log_info().has_square_bracket);
        assert_eq!(writer.log_info().log_type, "1hour");
        assert_eq!(writer.log_info().format, "%Y%m%d%H");

        let sent_reqs: Arc<Mutex<Vec<RequestPacket>>> = Arc::new(Mutex::new(Vec::new()));
        let sent_reqs_clone = Arc::clone(&sent_reqs);
        let invoker: LogInvoker = Arc::new(move |req| {
            let s = Arc::clone(&sent_reqs_clone);
            Box::pin(async move {
                s.lock().push(req);
                Ok(ResponsePacket::new())
            })
        });

        let monitored: Arc<Mutex<Vec<(String, usize, bool)>>> = Arc::new(Mutex::new(Vec::new()));
        let monitored_clone = Arc::clone(&monitored);
        let monitor: LogMonitorCallback = Arc::new(move |name, count, ok| {
            monitored_clone
                .lock()
                .push((name.to_string(), count, ok));
        });

        let task = tokio::spawn(
            handle
                .with_invoker(invoker)
                .with_monitor(monitor)
                .run_with_config(cfg),
        );

        writer.write("first");
        writer.write("second");
        drop(writer);
        task.await.unwrap();

        let reqs = sent_reqs.lock();
        assert_eq!(reqs.len(), 1);
        assert_eq!(reqs[0].s_servant_name, "custom.tarslog.LogObj");
        assert_eq!(reqs[0].c_packet_type, tars_core::consts::TARS_NORMAL);

        let events = monitored.lock();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0, "AppA.SrvB.audit_log_send_succ");
        assert_eq!(events[0].1, 2);
        assert!(events[0].2);
    }

    #[test]
    fn test_roll_file_writer_rotates_with_backups() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "tars_roll_writer_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);

        let writer = RollFileWriter::with_max_bytes(&tmp_dir, "demo", 3, 20);
        writer.write(b"01234567890123456789\n"); // >= 20 bytes -> rotates to demo1.log
        writer.write(b"abcdefghijklmnopqrst\n"); // >= 20 bytes -> demo1 -> demo2, curr -> demo1
        writer.write(b"current-line\n");
        writer.flush();

        let curr = fs::read_to_string(tmp_dir.join("demo.log")).unwrap();
        let bak1 = fs::read_to_string(tmp_dir.join("demo1.log")).unwrap();
        let bak2 = fs::read_to_string(tmp_dir.join("demo2.log")).unwrap();

        assert_eq!(curr, "current-line\n");
        assert_eq!(bak1, "abcdefghijklmnopqrst\n");
        assert_eq!(bak2, "01234567890123456789\n");

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_date_writer_day_and_hour_rotation_and_cleanup() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "tars_date_writer_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);

        let now = Local::now();
        let old_day = now - ChronoDuration::days(5);
        let next_day = now + ChronoDuration::days(1);

        let writer = DateWriter::new(&tmp_dir, "daily", DateType::Day, 2);
        // Seed an expired file (5 days old, while num = 2)
        let expired_path = tmp_dir.join(format!("daily_{}.log", old_day.format("%Y%m%d")));
        fs::write(&expired_path, b"stale").unwrap();
        assert!(expired_path.exists());

        writer.write_at(b"today\n", now);
        writer.write_at(b"tomorrow\n", next_day);
        writer.flush();

        // Rollover to next_day must have cleaned up expired file and created tomorrow's file
        assert!(!expired_path.exists());
        let tomorrow_path = tmp_dir.join(format!("daily_{}.log", next_day.format("%Y%m%d")));
        assert_eq!(fs::read_to_string(&tomorrow_path).unwrap(), "tomorrow\n");

        // Hour writer test
        let h_writer = DateWriter::new(&tmp_dir, "hourly", DateType::Hour, 2);
        let next_hour = now + ChronoDuration::hours(1);
        h_writer.write_at(b"h0\n", now);
        h_writer.write_at(b"h1\n", next_hour);
        h_writer.flush();
        let next_hour_path = tmp_dir.join(format!("hourly_{}.log", next_hour.format("%Y%m%d%H")));
        assert_eq!(fs::read_to_string(&next_hour_path).unwrap(), "h1\n");

        let _ = fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_json_and_text_formatting_and_off_level() {
        struct MemWriter(Mutex<Vec<String>>);
        impl LogWriter for MemWriter {
            fn write(&self, data: &[u8]) {
                self.0
                    .lock()
                    .push(String::from_utf8_lossy(data).into_owned());
            }
        }

        let sink = Arc::new(MemWriter(Mutex::new(Vec::new())));
        let lg = TarsLogger::with_console("fmt_test");
        lg.set_writer(Arc::clone(&sink) as Arc<dyn LogWriter>);
        lg.set_prefix("req-42");
        lg.set_level_shared(LogLevel::Info);
        lg.set_format(LogFormat::Json);

        lg.debug("filtered out");
        lg.info("hello \"json\"");

        lg.set_level_shared(LogLevel::Off);
        lg.error("suppressed when off");

        let lines = sink.0.lock();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("\"pre\":\"req-42\""));
        assert!(lines[0].contains("\"level\":\"INFO\""));
        assert!(lines[0].contains("\"msg\":\"hello \\\"json\\\"\""));
    }

    #[test]
    fn test_dyeing_users_admin_and_dyeing_logs() {
        // Clear state
        set_dyeing_user(vec![]);
        let _ = drain_dyeing_logs();

        assert_eq!(dye_user_manage("dyeUserManage add u1").unwrap(), "OK");
        assert_eq!(dye_user_manage("dyeUserManage adds u2,u3").unwrap(), "OK");
        assert!(is_dyeing_user("u1"));
        assert!(is_dyeing_user("u2"));
        assert_eq!(dye_user_manage("dyeUserManage getall").unwrap(), "u1,u2,u3");

        assert_eq!(dye_user_manage("dyeUserManage remove u2").unwrap(), "OK");
        assert!(!is_dyeing_user("u2"));
        assert_eq!(get_dyeing_users(), vec!["u1".to_string(), "u3".to_string()]);

        let help = dye_user_manage("dyeUserManage help").unwrap();
        assert!(help.contains("dyeUserManage"));

        // Emit dyeing log with dyeing_key on Context
        let lg = TarsLogger::with_console("dye_test");
        let mut ctx = Context::new();
        ctx.set_dyeing_key("dye-user-99");
        lg.dyeing_info(&ctx, Some("extra"), "traced message");

        let entries = drain_dyeing_logs();
        assert!(entries
            .iter()
            .any(|e| e.dyeing_key == "dye-user-99"
                && e.ext_info.as_deref() == Some("extra")
                && String::from_utf8_lossy(&e.value).contains("traced message")));

        assert_eq!(dye_user_manage("dyeUserManage removeall").unwrap(), "OK");
        assert!(get_dyeing_users().is_empty());
    }

    #[test]
    fn test_base64_and_trace_log_format() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");

        let formatted = format_trace_log(
            "trace-123",
            "cs",
            "App.Client",
            "App.Server",
            "sayHello",
            1_700_000_000_000,
            0,
            b"payload",
            "ex-info",
        );
        assert_eq!(
            formatted,
            "trace-123|cs|App.Client|App.Server|sayHello|1700000000000|0|cGF5bG9hZA==|ex-info"
        );
    }

    #[tokio::test]
    async fn test_global_logger_registry_and_trace_log() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "tars_global_logger_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&tmp_dir);

        let sent_trace: Arc<Mutex<Vec<RequestPacket>>> = Arc::new(Mutex::new(Vec::new()));
        let sent_trace_clone = Arc::clone(&sent_trace);
        set_remote_log_invoker(Some(Arc::new(move |req| {
            let st = Arc::clone(&sent_trace_clone);
            Box::pin(async move {
                st.lock().push(req);
                Ok(ResponsePacket::new())
            })
        })));

        init_log_config(LogConfig {
            app: "TestApp".to_string(),
            server: "TestSrv".to_string(),
            log_path: tmp_dir.clone(),
            log_size_mb: 1,
            log_num: 3,
            log_level: LogLevel::Debug,
            log_format: LogFormat::Text,
            enable_set: false,
            set_division: String::new(),
            remote_log_obj: DEFAULT_LOG_OBJ.to_string(),
            remote_server_addr: String::new(),
        });

        let roll_lg = get_logger("biz");
        roll_lg.info("roll hello");
        let day_lg = get_day_logger("daily_biz", 3);
        day_lg.warn("day hello");
        let hour_lg = get_hour_logger("hourly_biz", 5);
        hour_lg.error("hour hello");
        let _tl = tlog();
        flush_logger();

        let log_dir = tmp_dir.join("TestApp").join("TestSrv");
        let roll_file = log_dir.join("TestApp.TestSrv_biz.log");
        assert!(fs::read_to_string(&roll_file).unwrap().contains("roll hello"));

        let day_file = log_dir.join(format!(
            "TestApp.TestSrv_daily_biz_{}.log",
            Local::now().format("%Y%m%d")
        ));
        assert!(fs::read_to_string(&day_file).unwrap().contains("day hello"));

        let hour_file = log_dir.join(format!(
            "TestApp.TestSrv_hourly_biz_{}.log",
            Local::now().format("%Y%m%d%H")
        ));
        assert!(fs::read_to_string(&hour_file).unwrap().contains("hour hello"));

        // Verify trace_log writes to `_t_trace_` remote logger
        trace_log("tk-1", "sr", "C", "S", "foo", 0, b"abc", "");
        let trace_lg = get_remote_logger("_t_trace_");
        assert!(!trace_lg.is_console_writer());

        set_remote_log_invoker(None);
        let _ = fs::remove_dir_all(&tmp_dir);
    }
}
