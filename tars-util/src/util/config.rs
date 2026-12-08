//! Configuration structures aligned with TarsGo (`tars/setting.go`, `tars/config.go`, `tars/application.go`).

use std::collections::HashMap;
use std::time::Duration;
use serde::{Deserialize, Serialize};
use tars_core::{Result, TarsError};
use tars_protocol::parse_endpoint_string;
use super::conf::{get_local_ip, parse_log_num, parse_log_size_mb, parse_str_bool, Conf};

/// Default Tars framework version (matching TarsGo `setting.go`).
pub const DEFAULT_VERSION: &str = "1.4.5";

/// Default server/client setting constants aligned with TarsGo `tars/setting.go`.
pub mod defaults {
    pub const VERSION: &str = "1.4.5";

    // Server defaults
    pub const ACCEPT_TIMEOUT_MS: u64 = 500;
    pub const READ_TIMEOUT_MS: u64 = 0;
    pub const WRITE_TIMEOUT_MS: u64 = 0;
    pub const HANDLE_TIMEOUT_MS: u64 = 0;
    pub const IDLE_TIMEOUT_MS: u64 = 600_000;
    pub const ZOMBIE_TIMEOUT_MS: u64 = 10_000;
    pub const QUEUE_CAP: usize = 10_000_000;
    pub const MAX_INVOKE: i32 = 0;
    pub const TCP_READ_BUFFER: usize = 128 * 1024 * 1024;
    pub const TCP_WRITE_BUFFER: usize = 128 * 1024 * 1024;
    pub const TCP_NO_DELAY: bool = false;
    pub const PROPERTY_REPORT_INTERVAL_MS: u64 = 10_000;
    pub const STAT_REPORT_INTERVAL_MS: u64 = 10_000;
    pub const MAIN_LOOP_TICKER_MS: u64 = 10_000;
    pub const STAT_REPORT_CHANNEL_BUF_LEN: i32 = 100_000;
    pub const MAX_PACKAGE_LENGTH: usize = 10 * 1024 * 1024; // 10_485_760
    pub const GRACEDOWN_TIMEOUT_MS: u64 = 60_000;
    pub const LOG_SIZE_MB: u64 = 100;
    pub const LOG_NUM: u64 = 10;
    pub const LOG_LEVEL: &str = "INFO";
    pub const SAMPLE_ENCODING: &str = "json";

    // Client defaults
    pub const STAT_OBJ: &str = "tars.tarsstat.StatObj";
    pub const PROPERTY_OBJ: &str = "tars.tarsproperty.PropertyObj";
    pub const MODULE_NAME: &str = "tup_client";
    pub const ASYNC_INVOKE_TIMEOUT_MS: u64 = 3_000;
    pub const REFRESH_ENDPOINT_INTERVAL_MS: u64 = 60_000;
    pub const REPORT_INTERVAL_MS: u64 = 5_000;
    pub const CHECK_STATUS_INTERVAL_MS: u64 = 1_000;
    pub const KEEP_ALIVE_INTERVAL_MS: u64 = 0;
    pub const SAMPLE_RATE: u32 = 1_000;
    pub const MAX_SAMPLE_COUNT: u32 = 100;
    pub const CLIENT_QUEUE_LEN: usize = 10_000;
    pub const CLIENT_IDLE_TIMEOUT_MS: u64 = 600_000;
    pub const CLIENT_READ_TIMEOUT_MS: u64 = 100;
    pub const CLIENT_WRITE_TIMEOUT_MS: u64 = 3_000;
    pub const CLIENT_DIAL_TIMEOUT_MS: u64 = 3_000;
    pub const REQ_DEFAULT_TIMEOUT_MS: i32 = 3_000;
    pub const OBJ_QUEUE_MAX: i32 = 100_000;
}

/// TLS certificate / key / cipher configuration for servers, adapters, clients, and per-object overrides.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsConfig {
    /// CA certificate path
    #[serde(default)]
    pub ca: String,
    /// Certificate path
    #[serde(default)]
    pub cert: String,
    /// Private key path
    #[serde(default)]
    pub key: String,
    /// Whether server requires and verifies client certificates
    #[serde(default)]
    pub verify_client: bool,
    /// Cipher suite / encrypted key password specification
    #[serde(default)]
    pub ciphers: String,
}

impl TlsConfig {
    /// True when server-side TLS credentials (`cert` and `key`) are configured.
    pub fn is_server_enabled(&self) -> bool {
        !self.cert.is_empty() && !self.key.is_empty()
    }

    /// True when client-side TLS CA (`ca`) is configured.
    pub fn is_client_enabled(&self) -> bool {
        !self.ca.is_empty()
    }
}

/// Server configuration (aligned with TarsGo `serverConfig`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    /// Application name
    #[serde(default)]
    pub app: String,
    /// Server name
    #[serde(default)]
    pub server: String,
    /// Base path
    #[serde(default)]
    pub base_path: String,
    /// Data path
    #[serde(default)]
    pub data_path: String,
    /// Log path
    #[serde(default)]
    pub log_path: String,
    /// Log size per file in MB
    #[serde(default = "default_log_size")]
    pub log_size: u64,
    /// Max number of rotated log files
    #[serde(default = "default_log_num")]
    pub log_num: u64,
    /// Log level
    #[serde(default = "default_log_level")]
    pub log_level: String,
    /// Framework version
    #[serde(default = "default_version")]
    pub version: String,
    /// Node name (defaults to `local_ip`)
    #[serde(default)]
    pub node_name: String,
    /// Local IP address
    #[serde(default = "default_local_ip")]
    pub local_ip: String,
    /// Local endpoint (admin port)
    #[serde(default)]
    pub local: String,
    /// Node endpoint
    #[serde(default)]
    pub node: String,
    /// Log server endpoint
    #[serde(default)]
    pub log: String,
    /// Config server endpoint
    #[serde(default)]
    pub config: String,
    /// Notify server endpoint
    #[serde(default)]
    pub notify: String,
    /// Container name
    #[serde(default)]
    pub container: String,
    /// Running inside Docker
    #[serde(default)]
    pub is_docker: bool,
    /// Enable SET routing
    #[serde(default)]
    pub enable_set: bool,
    /// SET division (e.g., "sz.app.1")
    #[serde(default)]
    pub set_division: String,
    /// Accept timeout (ms)
    #[serde(default = "default_accept_timeout")]
    pub accept_timeout: u64,
    /// Read timeout (ms, 0 = no deadline)
    #[serde(default = "default_read_timeout")]
    pub read_timeout: u64,
    /// Write timeout (ms, 0 = no deadline)
    #[serde(default = "default_write_timeout")]
    pub write_timeout: u64,
    /// Handle timeout (ms, 0 = no deadline)
    #[serde(default = "default_handle_timeout")]
    pub handle_timeout: u64,
    /// Idle timeout (ms)
    #[serde(default = "default_idle_timeout")]
    pub idle_timeout: u64,
    /// Zombie check timeout (ms)
    #[serde(default = "default_zombie_timeout")]
    pub zombie_timeout: u64,
    /// Max concurrent invokes (0 = unlimited)
    #[serde(default = "default_max_invoke")]
    pub max_invoke: i32,
    /// Queue capacity
    #[serde(default = "default_queue_cap")]
    pub queue_cap: usize,
    /// TCP read buffer size (bytes)
    #[serde(default = "default_tcp_read_buffer")]
    pub tcp_read_buffer: usize,
    /// TCP write buffer size (bytes)
    #[serde(default = "default_tcp_write_buffer")]
    pub tcp_write_buffer: usize,
    /// TCP no delay
    #[serde(default = "default_tcp_no_delay")]
    pub tcp_no_delay: bool,
    /// Property report interval (ms)
    #[serde(default = "default_property_report_interval")]
    pub property_report_interval: u64,
    /// Stat report interval (ms)
    #[serde(default = "default_stat_report_interval")]
    pub stat_report_interval: u64,
    /// Main loop ticker interval (ms)
    #[serde(default = "default_main_loop_ticker")]
    pub main_loop_ticker: u64,
    /// Stat report channel buffer length
    #[serde(default = "default_stat_report_channel_buf_len")]
    pub stat_report_channel_buf_len: i32,
    /// Maximum Tars packet length (bytes)
    #[serde(default = "default_max_package_length")]
    pub max_package_length: usize,
    /// Graceful shutdown timeout (ms)
    #[serde(default = "default_gracedown_timeout")]
    pub gracedown_timeout: u64,
    /// Server-level TLS configuration
    #[serde(default)]
    pub tls: TlsConfig,
    /// Tracing sample rate
    #[serde(default)]
    pub sample_rate: f64,
    /// Tracing sample type
    #[serde(default)]
    pub sample_type: String,
    /// Tracing sample collector address
    #[serde(default)]
    pub sample_address: String,
    /// Tracing sample encoding (default `"json"`)
    #[serde(default = "default_sample_encoding")]
    pub sample_encoding: String,
    /// Adapter configurations
    #[serde(default)]
    pub adapters: HashMap<String, AdapterConfig>,
}

fn default_log_size() -> u64 { defaults::LOG_SIZE_MB }
fn default_log_num() -> u64 { defaults::LOG_NUM }
fn default_log_level() -> String { defaults::LOG_LEVEL.to_string() }
fn default_version() -> String { defaults::VERSION.to_string() }
fn default_local_ip() -> String { get_local_ip() }
fn default_accept_timeout() -> u64 { defaults::ACCEPT_TIMEOUT_MS }
fn default_read_timeout() -> u64 { defaults::READ_TIMEOUT_MS }
fn default_write_timeout() -> u64 { defaults::WRITE_TIMEOUT_MS }
fn default_handle_timeout() -> u64 { defaults::HANDLE_TIMEOUT_MS }
fn default_idle_timeout() -> u64 { defaults::IDLE_TIMEOUT_MS }
fn default_zombie_timeout() -> u64 { defaults::ZOMBIE_TIMEOUT_MS }
fn default_max_invoke() -> i32 { defaults::MAX_INVOKE }
fn default_queue_cap() -> usize { defaults::QUEUE_CAP }
fn default_tcp_read_buffer() -> usize { defaults::TCP_READ_BUFFER }
fn default_tcp_write_buffer() -> usize { defaults::TCP_WRITE_BUFFER }
fn default_tcp_no_delay() -> bool { defaults::TCP_NO_DELAY }
fn default_property_report_interval() -> u64 { defaults::PROPERTY_REPORT_INTERVAL_MS }
fn default_stat_report_interval() -> u64 { defaults::STAT_REPORT_INTERVAL_MS }
fn default_main_loop_ticker() -> u64 { defaults::MAIN_LOOP_TICKER_MS }
fn default_stat_report_channel_buf_len() -> i32 { defaults::STAT_REPORT_CHANNEL_BUF_LEN }
fn default_max_package_length() -> usize { defaults::MAX_PACKAGE_LENGTH }
fn default_gracedown_timeout() -> u64 { defaults::GRACEDOWN_TIMEOUT_MS }
fn default_sample_encoding() -> String { defaults::SAMPLE_ENCODING.to_string() }

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            app: String::new(),
            server: String::new(),
            base_path: String::new(),
            data_path: String::new(),
            log_path: String::new(),
            log_size: default_log_size(),
            log_num: default_log_num(),
            log_level: default_log_level(),
            version: default_version(),
            node_name: String::new(),
            local_ip: default_local_ip(),
            local: String::new(),
            node: String::new(),
            log: String::new(),
            config: String::new(),
            notify: String::new(),
            container: String::new(),
            is_docker: false,
            enable_set: false,
            set_division: String::new(),
            accept_timeout: default_accept_timeout(),
            read_timeout: default_read_timeout(),
            write_timeout: default_write_timeout(),
            handle_timeout: default_handle_timeout(),
            idle_timeout: default_idle_timeout(),
            zombie_timeout: default_zombie_timeout(),
            max_invoke: default_max_invoke(),
            queue_cap: default_queue_cap(),
            tcp_read_buffer: default_tcp_read_buffer(),
            tcp_write_buffer: default_tcp_write_buffer(),
            tcp_no_delay: default_tcp_no_delay(),
            property_report_interval: default_property_report_interval(),
            stat_report_interval: default_stat_report_interval(),
            main_loop_ticker: default_main_loop_ticker(),
            stat_report_channel_buf_len: default_stat_report_channel_buf_len(),
            max_package_length: default_max_package_length(),
            gracedown_timeout: default_gracedown_timeout(),
            tls: TlsConfig::default(),
            sample_rate: 0.0,
            sample_type: String::new(),
            sample_address: String::new(),
            sample_encoding: default_sample_encoding(),
            adapters: HashMap::new(),
        }
    }
}

fn detect_conf_root(conf: &Conf) -> &'static str {
    if conf.has_path("/tars") {
        "/tars"
    } else if conf.has_path("/taf") {
        "/taf"
    } else {
        "/tars"
    }
}

impl ServerConfig {
    /// Parse a `ServerConfig` from a Tars `.conf` object (matching TarsGo `application.go:168-290`).
    ///
    /// Reads `/tars/application` (falling back to `/taf/application` for legacy TAF configs).
    pub fn from_conf(conf: &Conf) -> Self {
        Self::from_conf_with_root(conf, detect_conf_root(conf))
    }

    /// Parse a `ServerConfig` from a `Conf` under an explicit root domain (e.g. `"/tars"` or `"/taf"`).
    pub fn from_conf_with_root(conf: &Conf, root: &str) -> Self {
        let root = root.trim_end_matches('/');
        let app_path = format!("{}/application", root);
        let svr_path = format!("{}/server", app_path);

        let mut cfg = Self::default();

        if conf
            .get_string(&format!("{}<enableset>", app_path))
            .eq_ignore_ascii_case("Y")
        {
            cfg.enable_set = true;
            cfg.set_division = conf.get_string(&format!("{}<setdivision>", app_path));
        }

        cfg.container = conf.get_string(&format!("{}<container>", app_path));
        let is_docker_str = conf.get_string(&format!("{}<isdocker>", app_path));
        cfg.is_docker =
            is_docker_str.eq_ignore_ascii_case("Y") || parse_str_bool(&is_docker_str);

        let s_map = conf.get_map(&svr_path);
        cfg.node = s_map.get("node").cloned().unwrap_or_default();
        cfg.app = s_map.get("app").cloned().unwrap_or_default();
        cfg.server = s_map.get("server").cloned().unwrap_or_default();
        cfg.local_ip =
            conf.get_string_with_def(&format!("{}<localip>", svr_path), &cfg.local_ip);
        cfg.node_name =
            conf.get_string_with_def(&format!("{}<node_name>", svr_path), &cfg.local_ip);
        cfg.local = conf.get_string(&format!("{}<local>", svr_path));

        // Log config
        cfg.log_path = s_map.get("logpath").cloned().unwrap_or_default();
        cfg.log_size = parse_log_size_mb(s_map.get("logsize").map(String::as_str).unwrap_or(""));
        cfg.log_num = parse_log_num(s_map.get("lognum").map(String::as_str).unwrap_or(""));
        if let Some(level) = s_map.get("logLevel").or_else(|| s_map.get("loglevel")) {
            if !level.is_empty() {
                cfg.log_level = level.clone();
            }
        }
        cfg.config = s_map.get("config").cloned().unwrap_or_default();
        cfg.notify = s_map.get("notify").cloned().unwrap_or_default();
        cfg.base_path = s_map.get("basepath").cloned().unwrap_or_default();
        cfg.data_path = s_map.get("datapath").cloned().unwrap_or_default();
        cfg.log = s_map.get("log").cloned().unwrap_or_default();
        cfg.version = defaults::VERSION.to_string();

        // Timeouts & capacity
        cfg.accept_timeout = conf
            .get_int_with_def(
                &format!("{}<accepttimeout>", svr_path),
                defaults::ACCEPT_TIMEOUT_MS as i64,
            )
            .max(0) as u64;
        cfg.read_timeout = conf
            .get_int_with_def(
                &format!("{}<readtimeout>", svr_path),
                defaults::READ_TIMEOUT_MS as i64,
            )
            .max(0) as u64;
        cfg.write_timeout = conf
            .get_int_with_def(
                &format!("{}<writetimeout>", svr_path),
                defaults::WRITE_TIMEOUT_MS as i64,
            )
            .max(0) as u64;
        cfg.handle_timeout = conf
            .get_int_with_def(
                &format!("{}<handletimeout>", svr_path),
                defaults::HANDLE_TIMEOUT_MS as i64,
            )
            .max(0) as u64;
        cfg.idle_timeout = conf
            .get_int_with_def(
                &format!("{}<idletimeout>", svr_path),
                defaults::IDLE_TIMEOUT_MS as i64,
            )
            .max(0) as u64;
        cfg.zombie_timeout = conf
            .get_int_with_def(
                &format!("{}<zombietimeout>", svr_path),
                defaults::ZOMBIE_TIMEOUT_MS as i64,
            )
            .max(0) as u64;
        cfg.queue_cap = conf
            .get_int_with_def(
                &format!("{}<queuecap>", svr_path),
                defaults::QUEUE_CAP as i64,
            )
            .max(0) as usize;
        cfg.gracedown_timeout = conf
            .get_int_with_def(
                &format!("{}<gracedowntimeout>", svr_path),
                defaults::GRACEDOWN_TIMEOUT_MS as i64,
            )
            .max(0) as u64;

        // TCP config
        cfg.tcp_read_buffer = conf
            .get_int_with_def(
                &format!("{}<tcpreadbuffer>", svr_path),
                defaults::TCP_READ_BUFFER as i64,
            )
            .max(0) as usize;
        cfg.tcp_write_buffer = conf
            .get_int_with_def(
                &format!("{}<tcpwritebuffer>", svr_path),
                defaults::TCP_WRITE_BUFFER as i64,
            )
            .max(0) as usize;
        cfg.tcp_no_delay = conf.get_bool_with_def(
            &format!("{}<tcpnodelay>", svr_path),
            defaults::TCP_NO_DELAY,
        );

        // Concurrency & reporting
        cfg.max_invoke = conf.get_int32_with_def(
            &format!("{}<maxroutine>", svr_path),
            defaults::MAX_INVOKE,
        );
        cfg.property_report_interval = conf
            .get_int_with_def(
                &format!("{}<propertyreportinterval>", svr_path),
                defaults::PROPERTY_REPORT_INTERVAL_MS as i64,
            )
            .max(0) as u64;
        cfg.stat_report_interval = conf
            .get_int_with_def(
                &format!("{}<statreportinterval>", svr_path),
                defaults::STAT_REPORT_INTERVAL_MS as i64,
            )
            .max(0) as u64;
        cfg.main_loop_ticker = conf
            .get_int_with_def(
                &format!("{}<mainloopticker>", svr_path),
                defaults::MAIN_LOOP_TICKER_MS as i64,
            )
            .max(0) as u64;
        cfg.stat_report_channel_buf_len = conf.get_int32_with_def(
            &format!("{}<statreportchannelbuflen>", svr_path),
            defaults::STAT_REPORT_CHANNEL_BUF_LEN,
        );
        let max_pkg_key = if conf.has_path(&format!("{}<maxPackageLength>", svr_path)) {
            format!("{}<maxPackageLength>", svr_path)
        } else {
            format!("{}<maxpackagelength>", svr_path)
        };
        cfg.max_package_length = conf
            .get_int_with_def(&max_pkg_key, defaults::MAX_PACKAGE_LENGTH as i64)
            .max(0) as usize;

        // Server TLS
        let key = conf.get_string(&format!("{}<key>", svr_path));
        let cert = conf.get_string(&format!("{}<cert>", svr_path));
        if !key.is_empty() && !cert.is_empty() {
            cfg.tls = TlsConfig {
                ca: conf.get_string(&format!("{}<ca>", svr_path)),
                cert,
                key,
                verify_client: conf.get_string_with_def(&format!("{}<verifyclient>", svr_path), "0")
                    != "0",
                ciphers: conf.get_string(&format!("{}<ciphers>", svr_path)),
            };
        }

        // Tracing sample config
        cfg.sample_rate = conf.get_float_with_def(&format!("{}<samplerate>", svr_path), 0.0);
        cfg.sample_type = conf.get_string(&format!("{}<sampletype>", svr_path));
        cfg.sample_address = conf.get_string(&format!("{}<sampleaddress>", svr_path));
        cfg.sample_encoding = conf.get_string_with_def(
            &format!("{}<sampleencoding>", svr_path),
            defaults::SAMPLE_ENCODING,
        );

        // Adapters
        for adapter_name in conf.get_domain(&svr_path) {
            let adp_path = format!("{}/{}", svr_path, adapter_name);
            let endpoint_str = conf.get_string(&format!("{}<endpoint>", adp_path));
            let servant = conf.get_string(&format!("{}<servant>", adp_path));
            let protocol = conf.get_string_with_def(&format!("{}<protocol>", adp_path), "tars");
            let max_conn = conf.get_int32_with_def(&format!("{}<maxconns>", adp_path), 0);
            let threads = conf.get_int32_with_def(&format!("{}<threads>", adp_path), 0);
            let queue_cap = conf.get_int32_with_def(
                &format!("{}<queuecap>", adp_path),
                cfg.queue_cap as i32,
            );
            let queue_timeout = conf.get_int32_with_def(&format!("{}<queuetimeout>", adp_path), 0);

            let is_ssl = parse_endpoint_string(&endpoint_str)
                .map(|ep| ep.is_ssl())
                .unwrap_or(false);
            let adp_key = conf.get_string(&format!("{}<key>", adp_path));
            let adp_cert = conf.get_string(&format!("{}<cert>", adp_path));
            let adp_tls = if !adp_key.is_empty() && !adp_cert.is_empty() {
                Some(TlsConfig {
                    ca: conf.get_string(&format!("{}<ca>", adp_path)),
                    cert: adp_cert,
                    key: adp_key,
                    verify_client: conf
                        .get_string_with_def(&format!("{}<verifyclient>", adp_path), "0")
                        != "0",
                    ciphers: conf.get_string(&format!("{}<ciphers>", adp_path)),
                })
            } else if is_ssl && cfg.tls.is_server_enabled() {
                Some(cfg.tls.clone())
            } else {
                None
            };

            cfg.adapters.insert(
                adapter_name,
                AdapterConfig {
                    servant,
                    endpoint: endpoint_str,
                    protocol,
                    max_conn,
                    threads,
                    queue_cap,
                    queue_timeout,
                    tls: adp_tls,
                },
            );
        }

        // AdminAdapter when `<local>` is configured (matching TarsGo `application.go:281-287`)
        if !cfg.local.is_empty() {
            let admin_proto = parse_endpoint_string(&cfg.local)
                .map(|ep| ep.protocol().to_string())
                .unwrap_or_else(|| "tcp".to_string());
            cfg.adapters.insert(
                "AdminAdapter".to_string(),
                AdapterConfig {
                    servant: "AdminObj".to_string(),
                    endpoint: cfg.local.clone(),
                    protocol: admin_proto,
                    max_conn: 0,
                    threads: 1,
                    queue_cap: cfg.queue_cap as i32,
                    queue_timeout: 0,
                    tls: None,
                },
            );
        }

        cfg
    }

    pub fn accept_timeout_duration(&self) -> Duration {
        Duration::from_millis(self.accept_timeout)
    }

    pub fn read_timeout_duration(&self) -> Duration {
        Duration::from_millis(self.read_timeout)
    }

    pub fn write_timeout_duration(&self) -> Duration {
        Duration::from_millis(self.write_timeout)
    }

    pub fn handle_timeout_duration(&self) -> Duration {
        Duration::from_millis(self.handle_timeout)
    }

    pub fn idle_timeout_duration(&self) -> Duration {
        Duration::from_millis(self.idle_timeout)
    }

    pub fn zombie_timeout_duration(&self) -> Duration {
        Duration::from_millis(self.zombie_timeout)
    }

    pub fn gracedown_timeout_duration(&self) -> Duration {
        Duration::from_millis(self.gracedown_timeout)
    }

    pub fn property_report_interval_duration(&self) -> Duration {
        Duration::from_millis(self.property_report_interval)
    }

    pub fn stat_report_interval_duration(&self) -> Duration {
        Duration::from_millis(self.stat_report_interval)
    }

    pub fn main_loop_ticker_duration(&self) -> Duration {
        Duration::from_millis(self.main_loop_ticker)
    }
}

/// Adapter (servant) configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdapterConfig {
    /// Servant name (e.g., "App.Server.Obj")
    #[serde(default)]
    pub servant: String,
    /// Endpoint (e.g., "tcp -h 0.0.0.0 -p 10000")
    #[serde(default)]
    pub endpoint: String,
    /// Protocol type
    #[serde(default = "default_adapter_protocol")]
    pub protocol: String,
    /// Max connections
    #[serde(default)]
    pub max_conn: i32,
    /// Thread pool size
    #[serde(default)]
    pub threads: i32,
    /// Queue capacity
    #[serde(default)]
    pub queue_cap: i32,
    /// Queue timeout (ms)
    #[serde(default)]
    pub queue_timeout: i32,
    /// Adapter-specific TLS configuration (or inherited server TLS for SSL endpoints)
    #[serde(default)]
    pub tls: Option<TlsConfig>,
}

fn default_adapter_protocol() -> String {
    "tars".to_string()
}

impl Default for AdapterConfig {
    fn default() -> Self {
        Self {
            servant: String::new(),
            endpoint: String::new(),
            protocol: default_adapter_protocol(),
            max_conn: 0,
            threads: 0,
            queue_cap: 0,
            queue_timeout: 0,
            tls: None,
        }
    }
}

/// Client configuration (aligned with TarsGo `clientConfig`)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConfig {
    /// Locator endpoint
    #[serde(default)]
    pub locator: String,
    /// Stat server endpoint
    #[serde(default = "default_stat")]
    pub stat: String,
    /// Property server endpoint
    #[serde(default = "default_property")]
    pub property: String,
    /// Caller module name
    #[serde(default = "default_module_name")]
    pub module_name: String,
    /// Async invoke timeout (ms)
    #[serde(default = "default_async_timeout")]
    pub async_invoke_timeout: u64,
    /// Refresh endpoint interval (ms)
    #[serde(default = "default_refresh_interval")]
    pub refresh_endpoint_interval: u64,
    /// Report interval (ms)
    #[serde(default = "default_report_interval")]
    pub report_interval: u64,
    /// Endpoint health check interval (ms)
    #[serde(default = "default_check_status_interval")]
    pub check_status_interval: u64,
    /// Sample rate
    #[serde(default = "default_sample_rate")]
    pub sample_rate: u32,
    /// Max sample count
    #[serde(default = "default_max_sample_count")]
    pub max_sample_count: u32,
    /// Client dial timeout (ms)
    #[serde(default = "default_dial_timeout")]
    pub dial_timeout: u64,
    /// Client idle timeout (ms)
    #[serde(default = "default_client_idle_timeout")]
    pub idle_timeout: u64,
    /// Client read timeout (ms)
    #[serde(default = "default_client_read_timeout")]
    pub read_timeout: u64,
    /// Client write timeout (ms)
    #[serde(default = "default_client_write_timeout")]
    pub write_timeout: u64,
    /// Client queue length
    #[serde(default = "default_client_queue_len")]
    pub queue_len: usize,
    /// Default request timeout (ms)
    #[serde(default = "default_req_default_timeout")]
    pub req_default_timeout: i32,
    /// Max queue size per object
    #[serde(default = "default_obj_queue_max")]
    pub obj_queue_max: i32,
    /// Keep alive interval (ms, 0 = disabled)
    #[serde(default = "default_keep_alive_interval")]
    pub keep_alive_interval: u64,
    /// Default client context key-value pairs (e.g. `node_name`)
    #[serde(default)]
    pub context: HashMap<String, String>,
    /// Client-level TLS configuration
    #[serde(default)]
    pub tls: Option<TlsConfig>,
    /// Per-object client TLS configurations keyed by servant object name
    #[serde(default)]
    pub client_obj_tls_config: HashMap<String, TlsConfig>,
    /// Raw per-object client auth/TLS info map keyed by servant object name
    #[serde(default)]
    pub client_obj_info: HashMap<String, HashMap<String, String>>,
}

fn default_stat() -> String { defaults::STAT_OBJ.to_string() }
fn default_property() -> String { defaults::PROPERTY_OBJ.to_string() }
fn default_module_name() -> String { defaults::MODULE_NAME.to_string() }
fn default_async_timeout() -> u64 { defaults::ASYNC_INVOKE_TIMEOUT_MS }
fn default_refresh_interval() -> u64 { defaults::REFRESH_ENDPOINT_INTERVAL_MS }
fn default_report_interval() -> u64 { defaults::REPORT_INTERVAL_MS }
fn default_check_status_interval() -> u64 { defaults::CHECK_STATUS_INTERVAL_MS }
fn default_sample_rate() -> u32 { defaults::SAMPLE_RATE }
fn default_max_sample_count() -> u32 { defaults::MAX_SAMPLE_COUNT }
fn default_dial_timeout() -> u64 { defaults::CLIENT_DIAL_TIMEOUT_MS }
fn default_client_idle_timeout() -> u64 { defaults::CLIENT_IDLE_TIMEOUT_MS }
fn default_client_read_timeout() -> u64 { defaults::CLIENT_READ_TIMEOUT_MS }
fn default_client_write_timeout() -> u64 { defaults::CLIENT_WRITE_TIMEOUT_MS }
fn default_client_queue_len() -> usize { defaults::CLIENT_QUEUE_LEN }
fn default_req_default_timeout() -> i32 { defaults::REQ_DEFAULT_TIMEOUT_MS }
fn default_obj_queue_max() -> i32 { defaults::OBJ_QUEUE_MAX }
fn default_keep_alive_interval() -> u64 { defaults::KEEP_ALIVE_INTERVAL_MS }

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            locator: String::new(),
            stat: default_stat(),
            property: default_property(),
            module_name: default_module_name(),
            async_invoke_timeout: default_async_timeout(),
            refresh_endpoint_interval: default_refresh_interval(),
            report_interval: default_report_interval(),
            check_status_interval: default_check_status_interval(),
            sample_rate: default_sample_rate(),
            max_sample_count: default_max_sample_count(),
            dial_timeout: default_dial_timeout(),
            idle_timeout: default_client_idle_timeout(),
            read_timeout: default_client_read_timeout(),
            write_timeout: default_client_write_timeout(),
            queue_len: default_client_queue_len(),
            req_default_timeout: default_req_default_timeout(),
            obj_queue_max: default_obj_queue_max(),
            keep_alive_interval: default_keep_alive_interval(),
            context: HashMap::new(),
            tls: None,
            client_obj_tls_config: HashMap::new(),
            client_obj_info: HashMap::new(),
        }
    }
}

impl ClientConfig {
    /// Parse a `ClientConfig` from a Tars `.conf` object (matching TarsGo `application.go:292-344`).
    ///
    /// Reads `/tars/application/client` (falling back to `/taf/application/client` for legacy TAF configs).
    pub fn from_conf(conf: &Conf) -> Self {
        Self::from_conf_with_root(conf, detect_conf_root(conf))
    }

    /// Parse a `ClientConfig` from a `Conf` under an explicit root domain (e.g. `"/tars"` or `"/taf"`).
    pub fn from_conf_with_root(conf: &Conf, root: &str) -> Self {
        let root = root.trim_end_matches('/');
        let app_path = format!("{}/application", root);
        let svr_path = format!("{}/server", app_path);
        let clt_path = format!("{}/client", app_path);

        let mut cfg = Self::default();

        if conf.has_path(&clt_path) {
            let c_map = conf.get_map(&clt_path);
            cfg.locator = c_map.get("locator").cloned().unwrap_or_default();
            cfg.stat = c_map.get("stat").cloned().unwrap_or_default();
            cfg.property = c_map.get("property").cloned().unwrap_or_default();
            cfg.module_name = c_map.get("modulename").cloned().unwrap_or_default();
        }

        cfg.async_invoke_timeout = conf
            .get_int_with_def(
                &format!("{}<async-invoke-timeout>", clt_path),
                defaults::ASYNC_INVOKE_TIMEOUT_MS as i64,
            )
            .max(0) as u64;
        cfg.refresh_endpoint_interval = conf
            .get_int_with_def(
                &format!("{}<refresh-endpoint-interval>", clt_path),
                defaults::REFRESH_ENDPOINT_INTERVAL_MS as i64,
            )
            .max(0) as u64;
        cfg.report_interval = conf
            .get_int_with_def(
                &format!("{}<report-interval>", clt_path),
                defaults::REPORT_INTERVAL_MS as i64,
            )
            .max(0) as u64;
        cfg.check_status_interval = conf
            .get_int_with_def(
                &format!("{}<check-status-interval>", clt_path),
                defaults::CHECK_STATUS_INTERVAL_MS as i64,
            )
            .max(0) as u64;
        cfg.keep_alive_interval = conf
            .get_int_with_def(
                &format!("{}<keep-alive-interval>", clt_path),
                defaults::KEEP_ALIVE_INTERVAL_MS as i64,
            )
            .max(0) as u64;
        cfg.sample_rate = conf
            .get_int_with_def(
                &format!("{}<sample-rate>", clt_path),
                defaults::SAMPLE_RATE as i64,
            )
            .max(0) as u32;
        cfg.max_sample_count = conf
            .get_int_with_def(
                &format!("{}<max-sample-count>", clt_path),
                defaults::MAX_SAMPLE_COUNT as i64,
            )
            .max(0) as u32;

        // Client timeouts & queues
        cfg.queue_len = conf
            .get_int_with_def(
                &format!("{}<clientqueuelen>", clt_path),
                defaults::CLIENT_QUEUE_LEN as i64,
            )
            .max(0) as usize;
        cfg.idle_timeout = conf
            .get_int_with_def(
                &format!("{}<clientidletimeout>", clt_path),
                defaults::CLIENT_IDLE_TIMEOUT_MS as i64,
            )
            .max(0) as u64;
        cfg.read_timeout = conf
            .get_int_with_def(
                &format!("{}<clientreadtimeout>", clt_path),
                defaults::CLIENT_READ_TIMEOUT_MS as i64,
            )
            .max(0) as u64;
        cfg.write_timeout = conf
            .get_int_with_def(
                &format!("{}<clientwritetimeout>", clt_path),
                defaults::CLIENT_WRITE_TIMEOUT_MS as i64,
            )
            .max(0) as u64;
        cfg.dial_timeout = conf
            .get_int_with_def(
                &format!("{}<clientdialtimeout>", clt_path),
                defaults::CLIENT_DIAL_TIMEOUT_MS as i64,
            )
            .max(0) as u64;
        cfg.req_default_timeout = conf.get_int32_with_def(
            &format!("{}<reqdefaulttimeout>", clt_path),
            defaults::REQ_DEFAULT_TIMEOUT_MS,
        );
        cfg.obj_queue_max = conf.get_int32_with_def(
            &format!("{}<objqueuemax>", clt_path),
            defaults::OBJ_QUEUE_MAX,
        );

        // Populate `node_name` context matching TarsGo `application.go:178-179,313`
        let local_ip = conf.get_string_with_def(&format!("{}<localip>", svr_path), &get_local_ip());
        let node_name = conf.get_string_with_def(&format!("{}<node_name>", svr_path), &local_ip);
        cfg.context.insert("node_name".to_string(), node_name);

        // Client-level TLS
        let ca = conf.get_string(&format!("{}<ca>", clt_path));
        if !ca.is_empty() {
            cfg.tls = Some(TlsConfig {
                ca,
                cert: conf.get_string(&format!("{}<cert>", clt_path)),
                key: conf.get_string(&format!("{}<key>", clt_path)),
                verify_client: false,
                ciphers: conf.get_string(&format!("{}<ciphers>", clt_path)),
            });
        }

        // Per-object TLS / auth info under `/tars/application/client/<objName>`
        for obj_name in conf.get_domain(&clt_path) {
            let obj_path = format!("{}/{}", clt_path, obj_name);
            let ca = conf.get_string(&format!("{}<ca>", obj_path));
            let cert = conf.get_string(&format!("{}<cert>", obj_path));
            let key = conf.get_string(&format!("{}<key>", obj_path));
            let ciphers = conf.get_string(&format!("{}<ciphers>", obj_path));

            let mut info = HashMap::new();
            info.insert("ca".to_string(), ca.clone());
            info.insert("cert".to_string(), cert.clone());
            info.insert("key".to_string(), key.clone());
            info.insert("ciphers".to_string(), ciphers.clone());
            cfg.client_obj_info.insert(obj_name.clone(), info);

            if !ca.is_empty() {
                cfg.client_obj_tls_config.insert(
                    obj_name,
                    TlsConfig {
                        ca,
                        cert,
                        key,
                        verify_client: false,
                        ciphers,
                    },
                );
            }
        }

        cfg
    }

    pub fn locator_empty(&self) -> bool {
        self.locator.is_empty()
    }

    pub fn validate_stat(&self) -> Result<()> {
        if self.stat.is_empty() || (self.locator_empty() && !self.stat.contains('@')) {
            return Err(TarsError::Config("stat config empty".to_string()));
        }
        Ok(())
    }

    pub fn validate_property(&self) -> Result<()> {
        if self.property.is_empty() || (self.locator_empty() && !self.property.contains('@')) {
            return Err(TarsError::Config("property config empty".to_string()));
        }
        Ok(())
    }

    pub fn async_timeout_duration(&self) -> Duration {
        Duration::from_millis(self.async_invoke_timeout)
    }

    pub fn dial_timeout_duration(&self) -> Duration {
        Duration::from_millis(self.dial_timeout)
    }

    pub fn idle_timeout_duration(&self) -> Duration {
        Duration::from_millis(self.idle_timeout)
    }

    pub fn read_timeout_duration(&self) -> Duration {
        Duration::from_millis(self.read_timeout)
    }

    pub fn write_timeout_duration(&self) -> Duration {
        Duration::from_millis(self.write_timeout)
    }

    pub fn check_status_interval_duration(&self) -> Duration {
        Duration::from_millis(self.check_status_interval)
    }

    pub fn keep_alive_interval_duration(&self) -> Duration {
        Duration::from_millis(self.keep_alive_interval)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_server_config_default_matches_tarsgo() {
        let config = ServerConfig::default();
        assert_eq!(config.accept_timeout, 500);
        assert_eq!(config.read_timeout, 0);
        assert_eq!(config.write_timeout, 0);
        assert_eq!(config.handle_timeout, 0);
        assert_eq!(config.idle_timeout, 600_000);
        assert_eq!(config.zombie_timeout, 10_000);
        assert_eq!(config.max_invoke, 0);
        assert_eq!(config.queue_cap, 10_000_000);
        assert_eq!(config.tcp_read_buffer, 128 * 1024 * 1024);
        assert_eq!(config.tcp_write_buffer, 128 * 1024 * 1024);
        assert!(!config.tcp_no_delay);
        assert_eq!(config.max_package_length, 10 * 1024 * 1024);
        assert_eq!(config.gracedown_timeout, 60_000);
        assert_eq!(config.log_size, 100);
        assert_eq!(config.log_num, 10);
        assert_eq!(config.log_level, "INFO");
        assert_eq!(config.version, "1.4.5");
        assert_eq!(config.property_report_interval, 10_000);
        assert_eq!(config.stat_report_interval, 10_000);
        assert_eq!(config.main_loop_ticker, 10_000);
        assert_eq!(config.stat_report_channel_buf_len, 100_000);
        assert_eq!(config.sample_encoding, "json");
    }

    #[test]
    fn test_client_config_default_matches_tarsgo() {
        let config = ClientConfig::default();
        assert_eq!(config.stat, "tars.tarsstat.StatObj");
        assert_eq!(config.property, "tars.tarsproperty.PropertyObj");
        assert_eq!(config.module_name, "tup_client");
        assert_eq!(config.async_invoke_timeout, 3_000);
        assert_eq!(config.refresh_endpoint_interval, 60_000);
        assert_eq!(config.report_interval, 5_000);
        assert_eq!(config.check_status_interval, 1_000);
        assert_eq!(config.keep_alive_interval, 0);
        assert_eq!(config.dial_timeout, 3_000);
        assert_eq!(config.idle_timeout, 600_000);
        assert_eq!(config.read_timeout, 100);
        assert_eq!(config.write_timeout, 3_000);
        assert_eq!(config.queue_len, 10_000);
        assert_eq!(config.req_default_timeout, 3_000);
        assert_eq!(config.obj_queue_max, 100_000);
    }

    #[test]
    fn test_timeout_duration() {
        let config = ClientConfig::default();
        assert_eq!(config.async_timeout_duration(), Duration::from_millis(3000));
        assert_eq!(config.read_timeout_duration(), Duration::from_millis(100));
    }

    #[test]
    fn test_from_conf_full_tars_config() {
        let raw = r#"
<tars>
    <application>
        enableset=Y
        setdivision=sz.app.1
        container=pod-hello-1
        isdocker=Y
        <server>
            node=tars.tarsnode.ServerObj@tcp -h 10.0.0.1 -p 19386 -t 60000
            app=TestApp
            server=HelloServer
            localip=10.0.0.2
            node_name=node-east-1
            local=tcp -h 127.0.0.1 -p 19387 -t 3000
            basepath=/data/app/bin/
            datapath=/data/app/data/
            logpath=/data/app/log/
            logsize=15M
            lognum=20
            logLevel=DEBUG
            config=tars.tarsconfig.ConfigObj
            notify=tars.tarsnotify.NotifyObj
            log=tars.tarslog.LogObj
            accepttimeout=1000
            readtimeout=2000
            writetimeout=3000
            handletimeout=4000
            idletimeout=120000
            zombietimeout=15000
            queuecap=50000
            gracedowntimeout=30000
            tcpreadbuffer=65536
            tcpwritebuffer=65536
            tcpnodelay=true
            maxroutine=1024
            propertyreportinterval=20000
            statreportinterval=15000
            mainloopticker=5000
            statreportchannelbuflen=20000
            maxPackageLength=20971520
            ca=/etc/ssl/ca.crt
            cert=/etc/ssl/server.crt
            key=/etc/ssl/server.key
            verifyclient=1
            ciphers=ECDHE-RSA-AES128-GCM-SHA256
            samplerate=0.5
            sampletype=zipkin
            sampleaddress=http://127.0.0.1:9411
            sampleencoding=proto
            <TestApp.HelloServer.HelloObjAdapter>
                endpoint=ssl -h 10.0.0.2 -p 10000 -t 60000
                servant=TestApp.HelloServer.HelloObj
                protocol=tars
                maxconns=200000
                threads=4
                queuecap=20000
                queuetimeout=60000
            </TestApp.HelloServer.HelloObjAdapter>
            <TestApp.HelloServer.SecureObjAdapter>
                endpoint=ssl -h 10.0.0.2 -p 10001 -t 60000
                servant=TestApp.HelloServer.SecureObj
                protocol=tars
                ca=/etc/ssl/adp_ca.crt
                cert=/etc/ssl/adp.crt
                key=/etc/ssl/adp.key
                verifyclient=0
                ciphers=AES256
            </TestApp.HelloServer.SecureObjAdapter>
        </server>
        <client>
            locator=tars.tarsregistry.QueryObj@tcp -h 10.0.0.10 -p 17890
            stat=tars.tarsstat.StatObj
            property=tars.tarsproperty.PropertyObj
            modulename=TestApp.HelloServer
            async-invoke-timeout=5000
            refresh-endpoint-interval=30000
            report-interval=8000
            check-status-interval=2000
            keep-alive-interval=15000
            clientqueuelen=5000
            clientidletimeout=300000
            clientreadtimeout=250
            clientwritetimeout=4000
            clientdialtimeout=1500
            reqdefaulttimeout=6000
            objqueuemax=50000
            ca=/etc/ssl/client_ca.crt
            cert=/etc/ssl/client.crt
            key=/etc/ssl/client.key
            ciphers=TLS13
            <TestApp.PeerServer.PeerObj>
                ca=/etc/ssl/peer_ca.crt
                cert=/etc/ssl/peer.crt
                key=/etc/ssl/peer.key
                ciphers=PEER_CIPHER
            </TestApp.PeerServer.PeerObj>
        </client>
    </application>
</tars>
"#;
        let conf = Conf::from_string(raw).unwrap();
        let svr = ServerConfig::from_conf(&conf);
        let clt = ClientConfig::from_conf(&conf);

        // Server assertions
        assert!(svr.enable_set);
        assert_eq!(svr.set_division, "sz.app.1");
        assert_eq!(svr.container, "pod-hello-1");
        assert!(svr.is_docker);
        assert_eq!(svr.app, "TestApp");
        assert_eq!(svr.server, "HelloServer");
        assert_eq!(svr.local_ip, "10.0.0.2");
        assert_eq!(svr.node_name, "node-east-1");
        assert_eq!(svr.log_size, 15);
        assert_eq!(svr.log_num, 20);
        assert_eq!(svr.log_level, "DEBUG");
        assert_eq!(svr.accept_timeout, 1000);
        assert_eq!(svr.read_timeout, 2000);
        assert_eq!(svr.write_timeout, 3000);
        assert_eq!(svr.handle_timeout, 4000);
        assert_eq!(svr.idle_timeout, 120_000);
        assert_eq!(svr.zombie_timeout, 15_000);
        assert_eq!(svr.queue_cap, 50_000);
        assert_eq!(svr.gracedown_timeout, 30_000);
        assert_eq!(svr.tcp_read_buffer, 65536);
        assert_eq!(svr.tcp_write_buffer, 65536);
        assert!(svr.tcp_no_delay);
        assert_eq!(svr.max_invoke, 1024);
        assert_eq!(svr.property_report_interval, 20_000);
        assert_eq!(svr.stat_report_interval, 15_000);
        assert_eq!(svr.main_loop_ticker, 5_000);
        assert_eq!(svr.stat_report_channel_buf_len, 20_000);
        assert_eq!(svr.max_package_length, 20_971_520);
        assert!(svr.tls.is_server_enabled());
        assert!(svr.tls.verify_client);
        assert_eq!(svr.tls.ca, "/etc/ssl/ca.crt");
        assert!((svr.sample_rate - 0.5).abs() < 1e-9);
        assert_eq!(svr.sample_type, "zipkin");
        assert_eq!(svr.sample_address, "http://127.0.0.1:9411");
        assert_eq!(svr.sample_encoding, "proto");

        // Adapters: HelloObjAdapter inherits server TLS; SecureObjAdapter overrides it; AdminAdapter added from local
        let hello_adp = svr.adapters.get("TestApp.HelloServer.HelloObjAdapter").unwrap();
        assert_eq!(hello_adp.servant, "TestApp.HelloServer.HelloObj");
        assert_eq!(hello_adp.threads, 4);
        assert_eq!(hello_adp.queue_cap, 20_000);
        assert_eq!(hello_adp.tls.as_ref().unwrap().cert, "/etc/ssl/server.crt");

        let secure_adp = svr.adapters.get("TestApp.HelloServer.SecureObjAdapter").unwrap();
        assert_eq!(secure_adp.tls.as_ref().unwrap().cert, "/etc/ssl/adp.crt");
        assert!(!secure_adp.tls.as_ref().unwrap().verify_client);

        let admin_adp = svr.adapters.get("AdminAdapter").unwrap();
        assert_eq!(admin_adp.servant, "AdminObj");
        assert_eq!(admin_adp.endpoint, "tcp -h 127.0.0.1 -p 19387 -t 3000");

        // Client assertions
        assert_eq!(
            clt.locator,
            "tars.tarsregistry.QueryObj@tcp -h 10.0.0.10 -p 17890"
        );
        assert_eq!(clt.stat, "tars.tarsstat.StatObj");
        assert_eq!(clt.property, "tars.tarsproperty.PropertyObj");
        assert_eq!(clt.module_name, "TestApp.HelloServer");
        assert_eq!(clt.async_invoke_timeout, 5_000);
        assert_eq!(clt.refresh_endpoint_interval, 30_000);
        assert_eq!(clt.report_interval, 8_000);
        assert_eq!(clt.check_status_interval, 2_000);
        assert_eq!(clt.keep_alive_interval, 15_000);
        assert_eq!(clt.queue_len, 5_000);
        assert_eq!(clt.idle_timeout, 300_000);
        assert_eq!(clt.read_timeout, 250);
        assert_eq!(clt.write_timeout, 4_000);
        assert_eq!(clt.dial_timeout, 1_500);
        assert_eq!(clt.req_default_timeout, 6_000);
        assert_eq!(clt.obj_queue_max, 50_000);
        assert_eq!(
            clt.context.get("node_name").map(String::as_str),
            Some("node-east-1")
        );
        assert!(clt.validate_stat().is_ok());
        assert!(clt.validate_property().is_ok());

        // Client TLS & per-object TLS
        let clt_tls = clt.tls.as_ref().unwrap();
        assert_eq!(clt_tls.ca, "/etc/ssl/client_ca.crt");
        assert_eq!(clt_tls.ciphers, "TLS13");

        let peer_tls = clt
            .client_obj_tls_config
            .get("TestApp.PeerServer.PeerObj")
            .unwrap();
        assert_eq!(peer_tls.ca, "/etc/ssl/peer_ca.crt");
        assert_eq!(peer_tls.key, "/etc/ssl/peer.key");
        assert_eq!(peer_tls.ciphers, "PEER_CIPHER");
    }
}
