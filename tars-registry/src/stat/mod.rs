//! Statistics Reporting Module
//!
//! Provides call statistics collection and reporting to `tars.tarsstat.StatObj`,
//! aligned with `TarsGo/tars/statf.go` and `tars/protocol/res/statf/StatF.tars.go`.

use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tracing::{debug, error, info};

use tars_core::codec::Buffer;
use tars_core::Result;
use tars_protocol::protocol::statf::{
    encode_stat_map, StatInfo, StatMicMsgBody, StatMicMsgHead, STAT_REPORT_MIC_MSG, TIME_POINTS,
};
use tars_protocol::protocol::{RequestPacket, ResponsePacket};
use tars_transport::transport::AsyncSimpleTarsClient;

/// Default StatF servant object name.
pub const DEFAULT_STAT_OBJ: &str = "tars.tarsstat.StatObj";

/// Default Tars version reported in `StatMicMsgHead.tars_version`.
pub const DEFAULT_TARS_VERSION: &str = "1.4.5";

/// Default server-side master name for normal RPCs (aligned with `TarsGo/tars/tarsprotocol.go`).
pub const STAT_FROM_SERVER: &str = "stat_from_server";

/// Server-side master name for one-way RPCs (aligned with `TarsGo/tars/tarsprotocol.go`).
pub const STAT_ONE_WAY_CLIENT: &str = "one_way_client";

/// Pluggable async invoker allowing `Communicator` to resolve `StatObj` via Registry.
pub type StatInvoker = Arc<
    dyn Fn(RequestPacket) -> Pin<Box<dyn Future<Output = Result<ResponsePacket>> + Send>>
        + Send
        + Sync,
>;

/// Configuration for statistics reporting
#[derive(Debug, Clone)]
pub struct StatConfig {
    /// Report interval in milliseconds (default 5000ms)
    pub report_interval_ms: u64,
    /// Channel buffer size (default 100_000)
    pub channel_buf_size: usize,
    /// Direct statistics server address fallback (e.g., `"127.0.0.1:17891"`)
    pub server_addr: String,
    /// Target StatF object name (default `"tars.tarsstat.StatObj"`)
    pub stat_obj: String,
    /// Tars version string (default `"1.4.5"`)
    pub tars_version: String,
    /// Client module name (used for `master_name` when SET is disabled)
    pub module_name: String,
    /// Application name (used for `App.Server[.set]`)
    pub app: String,
    /// Server name (used for `App.Server[.set]`)
    pub server: String,
    /// Local IP override (defaults via `tars_util::util::conf::get_local_ip()`)
    pub local_ip: String,
    /// Whether SET routing is enabled for this process
    pub enable_set: bool,
    /// SET division string (`"setname.setarea.setgroup"`)
    pub set_division: String,
    /// Optional request context propagated on `reportMicMsg` (e.g., `node_name`)
    pub context: HashMap<String, String>,
}

impl Default for StatConfig {
    fn default() -> Self {
        Self {
            report_interval_ms: 5_000,
            channel_buf_size: 100_000,
            server_addr: String::new(),
            stat_obj: DEFAULT_STAT_OBJ.to_string(),
            tars_version: DEFAULT_TARS_VERSION.to_string(),
            module_name: String::new(),
            app: String::new(),
            server: String::new(),
            local_ip: String::new(),
            enable_set: false,
            set_division: String::new(),
            context: HashMap::new(),
        }
    }
}

impl StatConfig {
    pub fn with_stat_obj(mut self, stat_obj: impl Into<String>) -> Self {
        let s = stat_obj.into();
        if !s.is_empty() {
            self.stat_obj = s;
        }
        self
    }

    pub fn with_server_addr(mut self, addr: impl Into<String>) -> Self {
        self.server_addr = addr.into();
        self
    }

    pub fn with_module_name(mut self, module_name: impl Into<String>) -> Self {
        self.module_name = module_name.into();
        self
    }

    pub fn with_app_server(mut self, app: impl Into<String>, server: impl Into<String>) -> Self {
        self.app = app.into();
        self.server = server.into();
        self
    }

    pub fn with_local_ip(mut self, ip: impl Into<String>) -> Self {
        self.local_ip = ip.into();
        self
    }

    pub fn with_set(mut self, set_division: impl Into<String>) -> Self {
        let s = set_division.into();
        if !s.is_empty() {
            self.enable_set = true;
            self.set_division = s;
        }
        self
    }
}

/// Split a 3-part Tars SET division (`"setname.setarea.setgroup"`).
fn split_set_division(set_division: &str) -> Option<(&str, &str, &str)> {
    let mut parts = set_division.split('.');
    let name = parts.next()?;
    let area = parts.next()?;
    let id = parts.next()?;
    if parts.next().is_some() || name.is_empty() || area.is_empty() || id.is_empty() {
        return None;
    }
    Some((name, area, id))
}

/// Format `slave_name` and `(slave_set_name, slave_set_area, slave_set_id)` from a servant name
/// (e.g. `"App.Server.Obj"` -> `"App.Server"` or `"App.Server.<name><area><id>"`), matching
/// `TarsGo/tars/statf.go:222-238`.
pub fn format_slave_name_and_set(
    servant: &str,
    slave_set_id: &str,
) -> (String, String, String, String) {
    let parts: Vec<&str> = servant.split('.').collect();
    let base = if parts.len() >= 2 {
        format!("{}.{}", parts[0], parts[1])
    } else {
        servant.to_string()
    };

    if !slave_set_id.is_empty() {
        if let Some((s_name, s_area, s_id)) = split_set_division(slave_set_id) {
            return (
                format!("{}.{}{}{}", base, s_name, s_area, s_id),
                s_name.to_string(),
                s_area.to_string(),
                s_id.to_string(),
            );
        }
    }

    (base, String::new(), String::new(), String::new())
}

/// Encode `StatF.reportMicMsg` request body:
/// - `msg` (`map<StatMicMsgHead, StatMicMsgBody>`) at **Tag 1**
/// - `bFromClient` (`bool`) at **Tag 2**
///
/// Matches `TarsGo/tars/protocol/res/statf/StatF.tars.go:82-104`.
pub fn encode_report_mic_msg(
    stats: &HashMap<StatMicMsgHead, StatMicMsgBody>,
    from_client: bool,
) -> Result<Vec<u8>> {
    let mut body_buf = Buffer::new();
    encode_stat_map(&mut body_buf, stats, 1)?;
    body_buf.write_bool(from_client, 2)?;
    Ok(body_buf.to_bytes())
}

/// Build a complete `RequestPacket` for `StatF.reportMicMsg`.
pub fn build_report_mic_msg_request(
    stat_obj: &str,
    stats: &HashMap<StatMicMsgHead, StatMicMsgBody>,
    from_client: bool,
    context: &HashMap<String, String>,
) -> Result<RequestPacket> {
    let body = encode_report_mic_msg(stats, from_client)?;
    let mut req = RequestPacket::new();
    req.s_servant_name = if stat_obj.is_empty() {
        DEFAULT_STAT_OBJ.to_string()
    } else {
        stat_obj.to_string()
    };
    req.s_func_name = STAT_REPORT_MIC_MSG.to_string();
    req.s_buffer = body.into();
    req.i_timeout = 3000;
    if !context.is_empty() {
        req.context = context.clone();
    }
    Ok(req)
}

/// Ensure a `StatMicMsgBody` has its 9 `TIME_POINTS` buckets initialized if the caller provided
/// a raw body without calling `add_response_time`.
fn normalize_body_intervals(body: &mut StatMicMsgBody) {
    if !body.interval_count.is_empty() {
        return;
    }
    let rsp_time = body.total_rsp_time as i32;
    let mut matched = false;
    for &point in &TIME_POINTS {
        if !matched && rsp_time < point {
            matched = true;
            body.interval_count.insert(point, 1);
        } else {
            body.interval_count.insert(point, 0);
        }
    }
}

/// Statistics reporter that collects and reports client-side and server-side call metrics
/// over separate channels (aligned with `TarsGo/tars/statf.go`).
pub struct StatReporter {
    client_tx: mpsc::Sender<StatInfo>,
    server_tx: mpsc::Sender<StatInfo>,
    local_ip: String,
    tars_version: String,
    module_name: String,
    app: String,
    server: String,
    enable_set: bool,
    set_division: String,
}

impl StatReporter {
    /// Create a new statistics reporter and its background flush handle.
    pub fn new(config: StatConfig) -> (Self, StatReportHandle) {
        let buf_size = config.channel_buf_size.max(1);
        let (client_tx, client_rx) = mpsc::channel(buf_size);
        let (server_tx, server_rx) = mpsc::channel(buf_size);

        let local_ip = if config.local_ip.is_empty() {
            tars_util::util::conf::get_local_ip()
        } else {
            config.local_ip.clone()
        };
        let tars_version = if config.tars_version.is_empty() {
            DEFAULT_TARS_VERSION.to_string()
        } else {
            config.tars_version.clone()
        };

        let reporter = Self {
            client_tx,
            server_tx,
            local_ip,
            tars_version,
            module_name: config.module_name.clone(),
            app: config.app.clone(),
            server: config.server.clone(),
            enable_set: config.enable_set,
            set_division: config.set_division.clone(),
        };

        let handle = StatReportHandle {
            client_rx,
            server_rx,
            config,
            invoker: None,
        };

        (reporter, handle)
    }

    /// Create a new statistics reporter wired to a custom async [`StatInvoker`]
    /// (for Registry-backed `StatObj` resolution through `Communicator`).
    pub fn new_with_invoker(
        config: StatConfig,
        invoker: StatInvoker,
    ) -> (Self, StatReportHandle) {
        let (reporter, handle) = Self::new(config);
        (reporter, handle.with_invoker(invoker))
    }

    /// Build the client-side `master_name` matching `TarsGo/tars/statf.go:213-219`.
    pub fn client_master_name(&self) -> String {
        if self.enable_set && !self.app.is_empty() && !self.server.is_empty() {
            if let Some((s0, s1, s2)) = split_set_division(&self.set_division) {
                return format!(
                    "{}.{}.{}{}{}@{}",
                    self.app, self.server, s0, s1, s2, self.tars_version
                );
            }
        }
        if !self.module_name.is_empty() {
            return self.module_name.clone();
        }
        if !self.app.is_empty() && !self.server.is_empty() {
            return format!("{}.{}", self.app, self.server);
        }
        String::new()
    }

    /// Build the server-side `(slave_name, slave_set_name, slave_set_area, slave_set_id)`
    /// matching `TarsGo/tars/statf.go:259-267`.
    pub fn server_slave_identity(&self) -> (String, String, String, String) {
        let base = if !self.app.is_empty() && !self.server.is_empty() {
            format!("{}.{}", self.app, self.server)
        } else if !self.module_name.is_empty() {
            self.module_name.clone()
        } else {
            String::new()
        };

        if self.enable_set {
            if let Some((s0, s1, s2)) = split_set_division(&self.set_division) {
                return (
                    format!("{}.{}{}{}", base, s0, s1, s2),
                    s0.to_string(),
                    s1.to_string(),
                    s2.to_string(),
                );
            }
        }
        (base, String::new(), String::new(), String::new())
    }

    /// Return the resolved local IP used in reported headers.
    pub fn local_ip(&self) -> &str {
        &self.local_ip
    }

    /// Base reporting helper matching `TarsGo/tars/statf.go:196-206`.
    pub fn report_base(
        &self,
        mut head: StatMicMsgHead,
        mut body: StatMicMsgBody,
        from_server: bool,
    ) {
        if head.tars_version.is_empty() {
            head.tars_version = self.tars_version.clone();
        }
        normalize_body_intervals(&mut body);
        let info = StatInfo::new(head, body);
        if from_server {
            let _ = self.server_tx.try_send(info);
        } else {
            let _ = self.client_tx.try_send(info);
        }
    }

    /// Full client-side reporting helper (supports target endpoint `slave_set_id`).
    #[allow(clippy::too_many_arguments)]
    pub fn report_client(
        &self,
        servant: &str,
        func: &str,
        slave_ip: &str,
        slave_port: i32,
        slave_set_id: &str,
        ret: i32,
        succ: i32,
        timeout: i32,
        exec: i32,
        cost_ms: i64,
    ) {
        let (slave_name, set_name, set_area, set_id) =
            format_slave_name_and_set(servant, slave_set_id);

        let head = StatMicMsgHead {
            master_name: self.client_master_name(),
            slave_name,
            interface_name: func.to_string(),
            master_ip: self.local_ip.clone(),
            slave_ip: slave_ip.to_string(),
            slave_port,
            return_value: ret,
            slave_set_name: set_name,
            slave_set_area: set_area,
            slave_set_id: set_id,
            tars_version: self.tars_version.clone(),
        };

        let mut body = StatMicMsgBody::new();
        body.count = succ;
        body.timeout_count = timeout;
        body.exec_count = exec;
        body.add_response_time(cost_ms);

        let _ = self.client_tx.try_send(StatInfo::new(head, body));
    }

    /// Report a successful call from client side
    pub fn report_success(
        &self,
        servant: &str,
        func: &str,
        slave_ip: &str,
        slave_port: i32,
        cost_ms: i64,
    ) {
        self.report_client(servant, func, slave_ip, slave_port, "", 0, 1, 0, 0, cost_ms);
    }

    /// Report a timeout call from client side
    pub fn report_timeout(
        &self,
        servant: &str,
        func: &str,
        slave_ip: &str,
        slave_port: i32,
        cost_ms: i64,
    ) {
        self.report_client(
            servant,
            func,
            slave_ip,
            slave_port,
            "",
            tars_core::consts::TARS_INVOKE_TIMEOUT,
            0,
            1,
            0,
            cost_ms,
        );
    }

    /// Report an exception call from client side
    pub fn report_exception(
        &self,
        servant: &str,
        func: &str,
        slave_ip: &str,
        slave_port: i32,
        ret: i32,
        cost_ms: i64,
    ) {
        self.report_client(servant, func, slave_ip, slave_port, "", ret, 0, 0, 1, cost_ms);
    }

    /// Report a one-way call from client side.
    #[allow(clippy::too_many_arguments)]
    pub fn report_oneway(
        &self,
        servant: &str,
        func: &str,
        slave_ip: &str,
        slave_port: i32,
        slave_set_id: &str,
        ret: i32,
        cost_ms: i64,
    ) {
        let (succ, exec) = if ret == 0 { (1, 0) } else { (0, 1) };
        self.report_client(
            servant,
            func,
            slave_ip,
            slave_port,
            slave_set_id,
            ret,
            succ,
            0,
            exec,
            cost_ms,
        );
    }

    /// Report a call from server side with explicit `master_name` and optional `master_ip`.
    pub fn report_server_call(
        &self,
        func: &str,
        master_name: &str,
        master_ip: &str,
        ret: i32,
        cost_ms: i64,
    ) {
        let (slave_name, set_name, set_area, set_id) = self.server_slave_identity();
        let resolved_master = if master_name.is_empty() {
            STAT_FROM_SERVER.to_string()
        } else {
            master_name.to_string()
        };

        let head = StatMicMsgHead {
            master_name: resolved_master,
            slave_name,
            interface_name: func.to_string(),
            master_ip: master_ip.to_string(),
            slave_ip: self.local_ip.clone(),
            slave_port: 0,
            return_value: ret,
            slave_set_name: set_name,
            slave_set_area: set_area,
            slave_set_id: set_id,
            tars_version: self.tars_version.clone(),
        };

        let mut body = StatMicMsgBody::new();
        if ret == 0 {
            body.count = 1;
        } else {
            body.exec_count = 1;
        }
        body.add_response_time(cost_ms);

        let _ = self.server_tx.try_send(StatInfo::new(head, body));
    }

    /// Report a one-way call from server side (`master_name = "one_way_client"`).
    pub fn report_server_oneway(&self, func: &str, master_ip: &str, ret: i32, cost_ms: i64) {
        self.report_server_call(func, STAT_ONE_WAY_CLIENT, master_ip, ret, cost_ms);
    }

    /// Report from server side.
    ///
    /// Accepts either a TarsGo `master_name` (e.g. `"stat_from_server"`, `"one_way_client"`,
    /// `"http_client"`) or a peer IP address (setting `master_ip` and defaulting `master_name`
    /// to `"stat_from_server"`).
    pub fn report_from_server(&self, func: &str, master_or_ip: &str, ret: i32, cost_ms: i64) {
        if master_or_ip.is_empty() {
            self.report_server_call(func, STAT_FROM_SERVER, "", ret, cost_ms);
        } else if master_or_ip.parse::<IpAddr>().is_ok() {
            self.report_server_call(func, STAT_FROM_SERVER, master_or_ip, ret, cost_ms);
        } else {
            self.report_server_call(func, master_or_ip, "", ret, cost_ms);
        }
    }
}

/// Handle for the background statistics sender task
pub struct StatReportHandle {
    client_rx: mpsc::Receiver<StatInfo>,
    server_rx: mpsc::Receiver<StatInfo>,
    config: StatConfig,
    invoker: Option<StatInvoker>,
}

impl StatReportHandle {
    /// Attach a pluggable async [`StatInvoker`] (overrides direct `server_addr` client).
    pub fn with_invoker(mut self, invoker: StatInvoker) -> Self {
        self.invoker = Some(invoker);
        self
    }

    fn merge_entry(
        stats: &mut HashMap<StatMicMsgHead, StatMicMsgBody>,
        mut info: StatInfo,
    ) {
        normalize_body_intervals(&mut info.body);
        if let Some(existing) = stats.get_mut(&info.head) {
            existing.merge(&info.body);
        } else {
            stats.insert(info.head, info.body);
        }
    }

    /// Run the background statistics sender (uses configured `invoker` if provided, otherwise
    /// falls back to a lazy direct `AsyncSimpleTarsClient` when `server_addr` is non-empty).
    pub async fn run(mut self) {
        let report_interval = Duration::from_millis(self.config.report_interval_ms.max(1));

        let mut client_stats: HashMap<StatMicMsgHead, StatMicMsgBody> = HashMap::new();
        let mut server_stats: HashMap<StatMicMsgHead, StatMicMsgBody> = HashMap::new();

        let direct_client: Option<Arc<AsyncSimpleTarsClient>> =
            if self.invoker.is_none() && !self.config.server_addr.is_empty() {
                info!("Configured stat server: {}", self.config.server_addr);
                Some(Arc::new(AsyncSimpleTarsClient::new_lazy(
                    &self.config.server_addr,
                )))
            } else {
                None
            };

        let mut interval = tokio::time::interval(report_interval);
        let mut client_closed = false;
        let mut server_closed = false;

        loop {
            if client_closed && server_closed {
                if !client_stats.is_empty() {
                    Self::report_stats(
                        self.invoker.as_ref(),
                        direct_client.as_ref(),
                        &self.config,
                        &client_stats,
                        true,
                    )
                    .await;
                }
                if !server_stats.is_empty() {
                    Self::report_stats(
                        self.invoker.as_ref(),
                        direct_client.as_ref(),
                        &self.config,
                        &server_stats,
                        false,
                    )
                    .await;
                }
                break;
            }

            tokio::select! {
                msg = self.client_rx.recv(), if !client_closed => {
                    match msg {
                        Some(info) => Self::merge_entry(&mut client_stats, info),
                        None => client_closed = true,
                    }
                }
                msg = self.server_rx.recv(), if !server_closed => {
                    match msg {
                        Some(info) => Self::merge_entry(&mut server_stats, info),
                        None => server_closed = true,
                    }
                }
                _ = interval.tick() => {
                    if !client_stats.is_empty() {
                        Self::report_stats(
                            self.invoker.as_ref(),
                            direct_client.as_ref(),
                            &self.config,
                            &client_stats,
                            true,
                        ).await;
                        client_stats.clear();
                    }
                    if !server_stats.is_empty() {
                        Self::report_stats(
                            self.invoker.as_ref(),
                            direct_client.as_ref(),
                            &self.config,
                            &server_stats,
                            false,
                        ).await;
                        server_stats.clear();
                    }
                }
            }
        }
    }

    async fn report_stats(
        invoker: Option<&StatInvoker>,
        direct_client: Option<&Arc<AsyncSimpleTarsClient>>,
        config: &StatConfig,
        stats: &HashMap<StatMicMsgHead, StatMicMsgBody>,
        from_client: bool,
    ) {
        if stats.is_empty() {
            return;
        }
        if invoker.is_none() && direct_client.is_none() {
            return;
        }

        let req = match build_report_mic_msg_request(
            &config.stat_obj,
            stats,
            from_client,
            &config.context,
        ) {
            Ok(r) => r,
            Err(e) => {
                error!("Failed to encode reportMicMsg request: {}", e);
                return;
            }
        };

        let result = if let Some(inv) = invoker {
            (inv)(req).await
        } else if let Some(client) = direct_client {
            client.invoke(&req).await
        } else {
            return;
        };

        match result {
            Ok(_rsp) => {
                debug!(
                    "Reported {} stat entries to {} (from_client={})",
                    stats.len(),
                    config.stat_obj,
                    from_client
                );
            }
            Err(e) => {
                error!("Failed to report stats to {}: {}", config.stat_obj, e);
            }
        }
    }
}

/// Global stat reporter instance
#[derive(Default)]
pub struct GlobalStatReporter {
    reporter: Option<Arc<StatReporter>>,
}

impl GlobalStatReporter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn init(&mut self, reporter: Arc<StatReporter>) {
        self.reporter = Some(reporter);
    }

    pub fn reporter(&self) -> Option<Arc<StatReporter>> {
        self.reporter.clone()
    }
}

// Convenience functions for reporting
impl StatReporter {
    /// Create a call timer for measuring latency
    pub fn start_call(&self) -> CallTimer {
        CallTimer {
            start: Instant::now(),
        }
    }
}

/// Timer for measuring call latency
pub struct CallTimer {
    start: Instant,
}

impl CallTimer {
    pub fn elapsed_ms(&self) -> i64 {
        self.start.elapsed().as_millis() as i64
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;
    use tars_core::codec::Reader;

    #[test]
    fn test_stat_report_mic_msg_wire_tags_1_and_2() {
        let head = StatMicMsgHead {
            master_name: "Demo.Client".to_string(),
            slave_name: "Demo.Server".to_string(),
            interface_name: "sayHello".to_string(),
            master_ip: "10.0.0.1".to_string(),
            slave_ip: "10.0.0.2".to_string(),
            slave_port: 10000,
            return_value: 0,
            slave_set_name: "sz".to_string(),
            slave_set_area: "a".to_string(),
            slave_set_id: "1".to_string(),
            tars_version: "1.4.5".to_string(),
        };
        let mut body = StatMicMsgBody::new();
        body.count = 3;
        body.add_response_time(25);

        let mut stats = HashMap::new();
        stats.insert(head.clone(), body.clone());

        let bytes = encode_report_mic_msg(&stats, true).unwrap();
        let mut reader = Reader::new(&bytes);

        // Tag 1 must be the map<StatMicMsgHead, StatMicMsgBody>
        let map_len = reader.read_map_begin(1, true).unwrap();
        assert_eq!(map_len, 1);

        assert!(reader.skip_to_struct_begin(0, true).unwrap());
        let decoded_head = StatMicMsgHead::decode(&mut reader).unwrap();
        reader.skip_to_struct_end().unwrap();

        assert!(reader.skip_to_struct_begin(1, true).unwrap());
        let decoded_body = StatMicMsgBody::decode(&mut reader).unwrap();
        reader.skip_to_struct_end().unwrap();

        // Tag 2 must be bFromClient
        let from_client = reader.read_bool(2, true).unwrap();
        assert!(from_client);
        assert_eq!(decoded_head, head);
        assert_eq!(decoded_body, body);
    }

    #[tokio::test]
    async fn test_stat_reporter_dual_channels_and_head_population() {
        let cfg = StatConfig::default()
            .with_stat_obj("custom.tarsstat.StatObj")
            .with_app_server("MyApp", "MyServer")
            .with_local_ip("10.1.2.3")
            .with_set("sz.a.1");

        let captured: Arc<Mutex<Vec<RequestPacket>>> = Arc::new(Mutex::new(Vec::new()));
        let captured_clone = Arc::clone(&captured);
        let invoker: StatInvoker = Arc::new(move |req: RequestPacket| {
            let cap = Arc::clone(&captured_clone);
            Box::pin(async move {
                cap.lock().push(req);
                Ok(ResponsePacket::new())
            })
        });

        let (reporter, handle) = StatReporter::new_with_invoker(cfg, invoker);
        let task = tokio::spawn(handle.run());

        // Client call with target SET endpoint
        reporter.report_client(
            "TargetApp.TargetSrv.HelloObj",
            "echo",
            "10.2.3.4",
            12000,
            "gz.b.2",
            0,
            1,
            0,
            0,
            12,
        );
        // Client oneway call
        reporter.report_oneway(
            "TargetApp.TargetSrv.HelloObj",
            "notify",
            "10.2.3.4",
            12000,
            "",
            0,
            3,
        );
        // Server normal call and oneway call
        reporter.report_from_server("handle", "stat_from_server", 0, 8);
        reporter.report_server_oneway("ping", "10.9.9.9", 0, 2);

        // Drop reporter so both channels close and handle flushes immediately
        drop(reporter);
        task.await.unwrap();

        let reqs = captured.lock();
        assert_eq!(reqs.len(), 2);

        let mut saw_client = false;
        let mut saw_server = false;

        for req in reqs.iter() {
            assert_eq!(req.s_servant_name, "custom.tarsstat.StatObj");
            assert_eq!(req.s_func_name, STAT_REPORT_MIC_MSG);

            let mut reader = Reader::new(&req.s_buffer);
            let count = reader.read_map_begin(1, true).unwrap();
            let mut entries = Vec::new();
            for _ in 0..count {
                assert!(reader.skip_to_struct_begin(0, true).unwrap());
                let h = StatMicMsgHead::decode(&mut reader).unwrap();
                reader.skip_to_struct_end().unwrap();
                assert!(reader.skip_to_struct_begin(1, true).unwrap());
                let b = StatMicMsgBody::decode(&mut reader).unwrap();
                reader.skip_to_struct_end().unwrap();
                entries.push((h, b));
            }
            let from_client = reader.read_bool(2, true).unwrap();

            if from_client {
                saw_client = true;
                assert_eq!(entries.len(), 2);
                let echo_entry = entries
                    .iter()
                    .find(|(h, _)| h.interface_name == "echo")
                    .unwrap();
                assert_eq!(echo_entry.0.master_name, "MyApp.MyServer.sza1@1.4.5");
                assert_eq!(echo_entry.0.master_ip, "10.1.2.3");
                assert_eq!(echo_entry.0.slave_name, "TargetApp.TargetSrv.gzb2");
                assert_eq!(echo_entry.0.slave_set_name, "gz");
                assert_eq!(echo_entry.0.slave_set_area, "b");
                assert_eq!(echo_entry.0.slave_set_id, "2");
                assert_eq!(echo_entry.0.tars_version, "1.4.5");
                assert_eq!(echo_entry.1.count, 1);

                let oneway_entry = entries
                    .iter()
                    .find(|(h, _)| h.interface_name == "notify")
                    .unwrap();
                assert_eq!(oneway_entry.0.slave_name, "TargetApp.TargetSrv");
                assert_eq!(oneway_entry.1.count, 1);
            } else {
                saw_server = true;
                assert_eq!(entries.len(), 2);
                let normal_entry = entries
                    .iter()
                    .find(|(h, _)| h.interface_name == "handle")
                    .unwrap();
                assert_eq!(normal_entry.0.master_name, "stat_from_server");
                assert_eq!(normal_entry.0.slave_name, "MyApp.MyServer.sza1");
                assert_eq!(normal_entry.0.slave_ip, "10.1.2.3");
                assert_eq!(normal_entry.0.slave_set_name, "sz");
                assert_eq!(normal_entry.0.slave_set_area, "a");
                assert_eq!(normal_entry.0.slave_set_id, "1");

                let oneway_srv = entries
                    .iter()
                    .find(|(h, _)| h.interface_name == "ping")
                    .unwrap();
                assert_eq!(oneway_srv.0.master_name, "one_way_client");
                assert_eq!(oneway_srv.0.master_ip, "10.9.9.9");
            }
        }

        assert!(saw_client);
        assert!(saw_server);
    }

    #[test]
    fn test_stat_body_merge() {
        let mut body1 = StatMicMsgBody::new();
        body1.count = 5;
        body1.total_rsp_time = 100;
        body1.max_rsp_time = 30;
        body1.min_rsp_time = 10;

        let mut body2 = StatMicMsgBody::new();
        body2.count = 3;
        body2.total_rsp_time = 60;
        body2.max_rsp_time = 40;
        body2.min_rsp_time = 5;

        body1.merge(&body2);

        assert_eq!(body1.count, 8);
        assert_eq!(body1.total_rsp_time, 160);
        assert_eq!(body1.max_rsp_time, 40);
        assert_eq!(body1.min_rsp_time, 5);
    }

    #[test]
    fn test_call_timer() {
        let timer = CallTimer {
            start: Instant::now(),
        };
        std::thread::sleep(std::time::Duration::from_millis(10));
        let elapsed = timer.elapsed_ms();
        assert!(elapsed >= 10);
    }
}
