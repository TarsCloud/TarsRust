//! Remote LogF writer & background batch flusher,
//! aligned with `TarsGo/tars/remotelogger.go` and `tars/protocol/res/logf/Log.tars.go`.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use parking_lot::RwLock;
use tokio::sync::mpsc;
use tracing::{debug, error, info};

use tars_core::codec::Buffer;
use tars_core::{consts, Result};
use tars_protocol::protocol::logf::{
    encode_log_buffer, LogInfo, LOG_LOGGER, LOG_LOGGER_BY_INFO,
};
use tars_protocol::protocol::{RequestPacket, ResponsePacket};
use tars_transport::transport::AsyncSimpleTarsClient;

use super::writer::LogWriter;

/// Default remote log servant object name.
pub const DEFAULT_LOG_OBJ: &str = "tars.tarslog.LogObj";

/// Pluggable async invoker allowing `Communicator` to resolve `LogObj` via Registry.
pub type LogInvoker = Arc<
    dyn Fn(RequestPacket) -> Pin<Box<dyn Future<Output = Result<ResponsePacket>> + Send>>
        + Send
        + Sync,
>;

/// Self-monitoring callback invoked after each remote log flush batch.
///
/// Arguments: `(metric_name, batch_len, succeeded)`, where `metric_name` is
/// `<app>.<server>.<filename>_log_send_succ` on success or
/// `<app>.<server>.<filename>_log_send_fail` on failure (matching `remotelogger.go:87-94`).
pub type LogMonitorCallback = Arc<dyn Fn(&str, usize, bool) + Send + Sync>;

/// Encode `LogF.loggerbyInfo` request body:
/// - `info` (`LogInfo`) at **Tag 1**
/// - `buffer` (`vector<string>`) at **Tag 2**
///
/// Matches `TarsGo/tars/protocol/res/logf/Log.tars.go:237-255`.
pub fn encode_logger_by_info(log_info: &LogInfo, buffer: &[String]) -> Result<Vec<u8>> {
    let mut body_buf = Buffer::new();
    body_buf.write_struct_begin(1)?;
    log_info.encode(&mut body_buf)?;
    body_buf.write_struct_end()?;
    encode_log_buffer(&mut body_buf, buffer, 2)?;
    Ok(body_buf.to_bytes())
}

/// Build a normal two-way `RequestPacket` for `LogF.loggerbyInfo`
/// (matching `TarsGo/tars/remotelogger.go:76` and `Log.tars.go:267`).
pub fn build_logger_by_info_request(
    log_obj: &str,
    log_info: &LogInfo,
    buffer: &[String],
    context: &HashMap<String, String>,
) -> Result<RequestPacket> {
    let body = encode_logger_by_info(log_info, buffer)?;
    let mut req = RequestPacket::new();
    req.s_servant_name = if log_obj.is_empty() {
        DEFAULT_LOG_OBJ.to_string()
    } else {
        log_obj.to_string()
    };
    req.s_func_name = LOG_LOGGER_BY_INFO.to_string();
    req.s_buffer = body.into();
    req.i_timeout = 3000;
    req.c_packet_type = consts::TARS_NORMAL;
    if !context.is_empty() {
        req.context = context.clone();
    }
    Ok(req)
}

/// Encode 5-argument `LogF.logger` request body:
/// - `app` at **Tag 1**
/// - `server` at **Tag 2**
/// - `file` at **Tag 3**
/// - `format` at **Tag 4**
/// - `buffer` (`vector<string>`) at **Tag 5**
///
/// Matches `TarsGo/tars/protocol/res/logf/Log.tars.go:81-115`.
pub fn encode_logger_5arg(
    app: &str,
    server: &str,
    file: &str,
    format: &str,
    buffer: &[String],
) -> Result<Vec<u8>> {
    let mut body_buf = Buffer::new();
    body_buf.write_string(app, 1)?;
    body_buf.write_string(server, 2)?;
    body_buf.write_string(file, 3)?;
    body_buf.write_string(format, 4)?;
    encode_log_buffer(&mut body_buf, buffer, 5)?;
    Ok(body_buf.to_bytes())
}

/// Build a normal two-way `RequestPacket` for the 5-argument `LogF.logger` method.
pub fn build_logger_request(
    log_obj: &str,
    app: &str,
    server: &str,
    file: &str,
    format: &str,
    buffer: &[String],
    context: &HashMap<String, String>,
) -> Result<RequestPacket> {
    let body = encode_logger_5arg(app, server, file, format, buffer)?;
    let mut req = RequestPacket::new();
    req.s_servant_name = if log_obj.is_empty() {
        DEFAULT_LOG_OBJ.to_string()
    } else {
        log_obj.to_string()
    };
    req.s_func_name = LOG_LOGGER.to_string();
    req.s_buffer = body.into();
    req.i_timeout = 3000;
    req.c_packet_type = consts::TARS_NORMAL;
    if !context.is_empty() {
        req.context = context.clone();
    }
    Ok(req)
}

/// Configuration for remote logging
#[derive(Debug, Clone)]
pub struct RemoteLogConfig {
    /// Queue size for buffering logs (default 500_000)
    pub queue_size: usize,
    /// Max logs to send in one batch (default 2000)
    pub max_batch_size: usize,
    /// Interval for flushing logs in milliseconds (default 1000ms)
    pub flush_interval_ms: u64,
    /// Direct remote log server address fallback (e.g., `"127.0.0.1:17892"`)
    pub server_addr: String,
    /// Remote LogF object name (default `"tars.tarslog.LogObj"`)
    pub log_obj: String,
    /// Optional request context propagated on `loggerbyInfo`
    pub context: HashMap<String, String>,
}

impl Default for RemoteLogConfig {
    fn default() -> Self {
        Self {
            queue_size: 500_000,
            max_batch_size: 2000,
            flush_interval_ms: 1000,
            server_addr: String::new(),
            log_obj: DEFAULT_LOG_OBJ.to_string(),
            context: HashMap::new(),
        }
    }
}

impl RemoteLogConfig {
    pub fn with_log_obj(mut self, log_obj: impl Into<String>) -> Self {
        let s = log_obj.into();
        if !s.is_empty() {
            self.log_obj = s;
        }
        self
    }

    pub fn with_server_addr(mut self, addr: impl Into<String>) -> Self {
        self.server_addr = addr.into();
        self
    }

    pub fn with_queue_size(mut self, queue_size: usize) -> Self {
        self.queue_size = queue_size.max(1);
        self
    }

    pub fn with_max_batch_size(mut self, max_batch_size: usize) -> Self {
        self.max_batch_size = max_batch_size.max(1);
        self
    }

    pub fn with_flush_interval_ms(mut self, flush_interval_ms: u64) -> Self {
        self.flush_interval_ms = flush_interval_ms.max(1);
        self
    }
}

/// Remote log writer that buffers and sends logs asynchronously
/// (aligned with `TarsGo/tars/remotelogger.go`).
pub struct RemoteTimeWriter {
    log_info: LogInfo,
    shared_log_info: Arc<RwLock<LogInfo>>,
    has_prefix: AtomicBool,
    sender: mpsc::Sender<String>,
    config: RemoteLogConfig,
}

impl RemoteTimeWriter {
    /// Create a new remote time writer and its background flush handle.
    pub fn new(config: RemoteLogConfig) -> (Self, RemoteLogHandle) {
        let (tx, rx) = mpsc::channel(config.queue_size.max(1));
        let initial_info = LogInfo::default();
        let shared_log_info = Arc::new(RwLock::new(initial_info.clone()));

        let writer = Self {
            log_info: initial_info,
            shared_log_info: Arc::clone(&shared_log_info),
            has_prefix: AtomicBool::new(true),
            sender: tx,
            config: config.clone(),
        };

        let handle = RemoteLogHandle {
            receiver: rx,
            shared_log_info,
            log_obj: config.log_obj,
            context: config.context,
            invoker: None,
            monitor: None,
        };

        (writer, handle)
    }

    fn sync_shared_info(&self) {
        *self.shared_log_info.write() = self.log_info.clone();
    }

    /// Initialize server info (preserves existing format/suffix/prefix flags unless reset).
    pub fn init_server_info(&mut self, app: &str, server: &str, filename: &str, set_division: &str) {
        self.log_info.appname = app.to_string();
        self.log_info.servername = server.to_string();
        self.log_info.filename = filename.to_string();
        self.log_info.setdivision = set_division.to_string();
        self.sync_shared_info();
    }

    /// Enable or disable date suffix on remote log filenames (`LogInfo.has_suffix`).
    pub fn enable_suffix(&mut self, has_suffix: bool) {
        self.log_info.has_suffix = has_suffix;
        self.sync_shared_info();
    }

    /// Enable or disable app/server prefix on remote log filenames (`LogInfo.has_app_prefix`).
    pub fn enable_prefix(&mut self, has_app_prefix: bool) {
        self.log_info.has_app_prefix = has_app_prefix;
        self.sync_shared_info();
    }

    /// Set the filename concatenation string (`LogInfo.concat_str`, default `"_"`).
    pub fn set_file_name_concat_str(&mut self, s: &str) {
        self.log_info.concat_str = s.to_string();
        self.sync_shared_info();
    }

    /// Set the field separator (`LogInfo.separator`, default `"|"`).
    pub fn set_separator(&mut self, s: &str) {
        self.log_info.separator = s.to_string();
        self.sync_shared_info();
    }

    /// Enable or disable square-bracket wrapping (`LogInfo.has_square_bracket`).
    pub fn enable_square_wrapper(&mut self, has_square_bracket: bool) {
        self.log_info.has_square_bracket = has_square_bracket;
        self.sync_shared_info();
    }

    /// Set remote log type (`LogInfo.log_type`, e.g. `"1day"` or `"1hour"`).
    pub fn set_log_type(&mut self, log_type: &str) {
        self.log_info.log_type = log_type.to_string();
        self.sync_shared_info();
    }

    /// Set remote log date format (`LogInfo.format`, default `"%Y%m%d"`).
    pub fn init_format(&mut self, format: &str) {
        self.log_info.format = format.to_string();
        self.sync_shared_info();
    }

    /// Return whether log lines written through this writer need a timestamp/level prefix.
    pub fn need_prefix(&self) -> bool {
        self.has_prefix.load(Ordering::Acquire)
    }

    /// Set whether log lines written through this writer need a timestamp/level prefix.
    pub fn set_prefix(&mut self, enable: bool) {
        self.has_prefix.store(enable, Ordering::Release);
    }

    /// Interior-mutable variant of [`set_prefix`](Self::set_prefix).
    pub fn set_prefix_shared(&self, enable: bool) {
        self.has_prefix.store(enable, Ordering::Release);
    }

    /// Write a log message (non-blocking).
    pub fn write(&self, msg: &str) {
        if self.sender.try_send(msg.to_string()).is_err() {
            eprintln!("Remote log channel is full, dropping log");
        }
    }

    /// Get log info
    pub fn log_info(&self) -> &LogInfo {
        &self.log_info
    }

    /// Get server address
    pub fn server_addr(&self) -> &str {
        &self.config.server_addr
    }

    /// Get remote log configuration
    pub fn config(&self) -> &RemoteLogConfig {
        &self.config
    }
}

impl LogWriter for RemoteTimeWriter {
    fn write(&self, data: &[u8]) {
        let s = String::from_utf8_lossy(data);
        RemoteTimeWriter::write(self, &s);
    }

    fn need_prefix(&self) -> bool {
        RemoteTimeWriter::need_prefix(self)
    }
}

/// Handle for the background log sender task
pub struct RemoteLogHandle {
    receiver: mpsc::Receiver<String>,
    shared_log_info: Arc<RwLock<LogInfo>>,
    log_obj: String,
    context: HashMap<String, String>,
    invoker: Option<LogInvoker>,
    monitor: Option<LogMonitorCallback>,
}

impl RemoteLogHandle {
    /// Attach a pluggable async [`LogInvoker`] (for Registry-backed `LogObj` resolution).
    pub fn with_invoker(mut self, invoker: LogInvoker) -> Self {
        self.invoker = Some(invoker);
        self
    }

    /// Attach a self-monitoring callback receiving `_log_send_succ` / `_log_send_fail` events.
    pub fn with_monitor(mut self, monitor: LogMonitorCallback) -> Self {
        self.monitor = Some(monitor);
        self
    }

    /// Override target LogF servant name.
    pub fn with_log_obj(mut self, log_obj: impl Into<String>) -> Self {
        let s = log_obj.into();
        if !s.is_empty() {
            self.log_obj = s;
        }
        self
    }

    /// Set request context propagated on `loggerbyInfo`.
    pub fn with_context(mut self, context: HashMap<String, String>) -> Self {
        self.context = context;
        self
    }

    /// Run the background log sender using the provided [`RemoteLogConfig`] and dynamically
    /// synced `LogInfo` from [`RemoteTimeWriter`].
    pub async fn run_with_config(self, config: RemoteLogConfig) {
        let log_info = self.shared_log_info.read().clone();
        self.run(
            log_info,
            config.server_addr,
            config.max_batch_size,
            config.flush_interval_ms,
        )
        .await;
    }

    /// Run the background log sender (uses configured `invoker` if present, otherwise connects
    /// lazily via `AsyncSimpleTarsClient` when `server_addr` is non-empty).
    pub async fn run(
        mut self,
        log_info: LogInfo,
        server_addr: String,
        max_batch_size: usize,
        flush_interval_ms: u64,
    ) {
        let batch_cap = max_batch_size.max(1);
        let flush_interval = Duration::from_millis(flush_interval_ms.max(1));
        let mut buffer: Vec<String> = Vec::with_capacity(batch_cap);

        let direct_client: Option<Arc<AsyncSimpleTarsClient>> =
            if self.invoker.is_none() && !server_addr.is_empty() {
                info!("Configured remote log server: {}", server_addr);
                Some(Arc::new(AsyncSimpleTarsClient::new_lazy(&server_addr)))
            } else {
                None
            };

        let mut interval = tokio::time::interval(flush_interval);

        loop {
            tokio::select! {
                msg = self.receiver.recv() => {
                    match msg {
                        Some(log) => {
                            buffer.push(log);
                            if buffer.len() >= batch_cap {
                                Self::flush_logs(
                                    self.invoker.as_ref(),
                                    direct_client.as_ref(),
                                    self.monitor.as_ref(),
                                    &self.log_obj,
                                    &self.context,
                                    &log_info,
                                    &mut buffer,
                                )
                                .await;
                            }
                        }
                        None => {
                            if !buffer.is_empty() {
                                Self::flush_logs(
                                    self.invoker.as_ref(),
                                    direct_client.as_ref(),
                                    self.monitor.as_ref(),
                                    &self.log_obj,
                                    &self.context,
                                    &log_info,
                                    &mut buffer,
                                )
                                .await;
                            }
                            break;
                        }
                    }
                }
                _ = interval.tick() => {
                    if !buffer.is_empty() {
                        Self::flush_logs(
                            self.invoker.as_ref(),
                            direct_client.as_ref(),
                            self.monitor.as_ref(),
                            &self.log_obj,
                            &self.context,
                            &log_info,
                            &mut buffer,
                        )
                        .await;
                    }
                }
            }
        }
    }

    async fn flush_logs(
        invoker: Option<&LogInvoker>,
        direct_client: Option<&Arc<AsyncSimpleTarsClient>>,
        monitor: Option<&LogMonitorCallback>,
        log_obj: &str,
        context: &HashMap<String, String>,
        log_info: &LogInfo,
        buffer: &mut Vec<String>,
    ) {
        if buffer.is_empty() {
            return;
        }
        if invoker.is_none() && direct_client.is_none() {
            buffer.clear();
            return;
        }

        let batch_len = buffer.len();
        let req = match build_logger_by_info_request(log_obj, log_info, buffer, context) {
            Ok(r) => r,
            Err(e) => {
                error!("Failed to encode loggerbyInfo request: {}", e);
                buffer.clear();
                return;
            }
        };

        // Normal two-way RPC (matching `TarsGo/tars/remotelogger.go:76`)
        let res = if let Some(inv) = invoker {
            (inv)(req).await
        } else if let Some(client) = direct_client {
            client.invoke(&req).await
        } else {
            buffer.clear();
            return;
        };

        let server_info = format!(
            "{}.{}.{}",
            log_info.appname, log_info.servername, log_info.filename
        );

        match res {
            Ok(rsp) if rsp.i_ret == 0 => {
                debug!("Flushed {} logs to remote server {}", batch_len, log_obj);
                if let Some(cb) = monitor {
                    let metric = format!("{}_log_send_succ", server_info);
                    cb(&metric, batch_len, true);
                }
            }
            Ok(rsp) => {
                error!(
                    "Remote log server {} returned error i_ret={}: {}",
                    log_obj, rsp.i_ret, rsp.s_result_desc
                );
                if let Some(cb) = monitor {
                    let metric = format!("{}_log_send_fail", server_info);
                    cb(&metric, batch_len, false);
                }
            }
            Err(e) => {
                error!("Failed to flush logs to {}: {}", log_obj, e);
                if let Some(cb) = monitor {
                    let metric = format!("{}_log_send_fail", server_info);
                    cb(&metric, batch_len, false);
                }
            }
        }

        buffer.clear();
    }
}
