//! Transport configuration structures

use std::time::Duration;
use std::sync::Arc;
use tokio_rustls::rustls;

/// Client transport configuration
#[derive(Clone)]
pub struct TarsClientConfig {
    /// Protocol type: "tcp", "udp", "ssl"
    pub proto: String,
    /// Send queue length
    pub queue_len: usize,
    /// Connection idle timeout
    pub idle_timeout: Duration,
    /// Read timeout
    pub read_timeout: Duration,
    /// Write timeout
    pub write_timeout: Duration,
    /// Connection dial timeout
    pub dial_timeout: Duration,
    /// TLS configuration (for SSL)
    pub tls_config: Option<Arc<rustls::ClientConfig>>,
    /// Number of parallel TCP connections per endpoint (`>= 1`, default `1`).
    /// Values `> 1` stripe RPCs across independent `TarsClient` + `ResponseSlotTable` shards
    /// to scale across multi-core Tokio workers.
    pub conns_per_endpoint: usize,
}

impl Default for TarsClientConfig {
    fn default() -> Self {
        Self {
            proto: "tcp".to_string(),
            queue_len: 10000,
            idle_timeout: Duration::from_secs(600),
            read_timeout: Duration::from_millis(100),
            write_timeout: Duration::from_secs(3),
            dial_timeout: Duration::from_secs(3),
            tls_config: None,
            conns_per_endpoint: 1,
        }
    }
}

impl TarsClientConfig {
    /// Create a new TCP client config
    pub fn tcp() -> Self {
        Self::default()
    }

    /// Create a new UDP client config
    pub fn udp() -> Self {
        Self {
            proto: "udp".to_string(),
            ..Self::default()
        }
    }

    /// Create a new SSL client config
    pub fn ssl(tls_config: Arc<rustls::ClientConfig>) -> Self {
        Self {
            proto: "ssl".to_string(),
            tls_config: Some(tls_config),
            ..Self::default()
        }
    }

    /// Set queue length
    pub fn with_queue_len(mut self, len: usize) -> Self {
        self.queue_len = len;
        self
    }

    /// Set idle timeout
    pub fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout;
        self
    }

    /// Set read timeout
    pub fn with_read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = timeout;
        self
    }

    /// Set write timeout
    pub fn with_write_timeout(mut self, timeout: Duration) -> Self {
        self.write_timeout = timeout;
        self
    }

    /// Set dial timeout
    pub fn with_dial_timeout(mut self, timeout: Duration) -> Self {
        self.dial_timeout = timeout;
        self
    }

    /// Set TLS configuration
    pub fn with_tls_config(mut self, tls_config: Arc<rustls::ClientConfig>) -> Self {
        self.tls_config = Some(tls_config);
        self
    }

    /// Set number of parallel connections per endpoint (`>= 1`).
    pub fn with_conns_per_endpoint(mut self, conns: usize) -> Self {
        self.conns_per_endpoint = conns.max(1);
        self
    }

    /// Check if TCP
    pub fn is_tcp(&self) -> bool {
        self.proto == "tcp"
    }

    /// Check if UDP
    pub fn is_udp(&self) -> bool {
        self.proto == "udp"
    }

    /// Check if SSL
    pub fn is_ssl(&self) -> bool {
        self.proto == "ssl"
    }
}

/// Server transport configuration
#[derive(Clone)]
pub struct TarsServerConfig {
    /// Protocol type: "tcp", "udp", "ssl"
    pub proto: String,
    /// Bind address (e.g., "0.0.0.0:10000")
    pub address: String,
    /// Max concurrent connections (0 = unlimited)
    pub max_conn: i32,
    /// Max concurrent invokes (0 = unlimited)
    pub max_invoke: i32,
    /// Accept timeout (0 = no deadline)
    pub accept_timeout: Duration,
    /// Read timeout (0 = no deadline)
    pub read_timeout: Duration,
    /// Write timeout (0 = no deadline)
    pub write_timeout: Duration,
    /// Handle timeout (0 = no deadline)
    pub handle_timeout: Duration,
    /// Idle connection timeout (0 = disabled)
    pub idle_timeout: Duration,
    /// Graceful shutdown timeout
    pub gracedown_timeout: Duration,
    /// Queue capacity
    pub queue_cap: usize,
    /// TCP read buffer size (bytes; 0 = OS default)
    pub tcp_read_buffer: usize,
    /// TCP write buffer size (bytes; 0 = OS default)
    pub tcp_write_buffer: usize,
    /// TCP no delay
    pub tcp_no_delay: bool,
    /// TLS configuration (for SSL)
    pub tls_config: Option<Arc<rustls::ServerConfig>>,
}

impl Default for TarsServerConfig {
    fn default() -> Self {
        Self {
            proto: "tcp".to_string(),
            address: "0.0.0.0:10000".to_string(),
            max_conn: 10000,
            max_invoke: 0,
            accept_timeout: Duration::from_millis(500),
            read_timeout: Duration::ZERO,
            write_timeout: Duration::ZERO,
            handle_timeout: Duration::ZERO,
            idle_timeout: Duration::from_secs(600),
            gracedown_timeout: Duration::from_secs(60),
            queue_cap: 10_000_000,
            tcp_read_buffer: 128 * 1024 * 1024,
            tcp_write_buffer: 128 * 1024 * 1024,
            tcp_no_delay: false,
            tls_config: None,
        }
    }
}

impl TarsServerConfig {
    /// Create a new TCP server config
    pub fn tcp(address: &str) -> Self {
        Self {
            address: address.to_string(),
            ..Self::default()
        }
    }

    /// Create a new UDP server config
    pub fn udp(address: &str) -> Self {
        Self {
            proto: "udp".to_string(),
            address: address.to_string(),
            ..Self::default()
        }
    }

    /// Create a new SSL server config
    pub fn ssl(address: &str, tls_config: Arc<rustls::ServerConfig>) -> Self {
        Self {
            proto: "ssl".to_string(),
            address: address.to_string(),
            tls_config: Some(tls_config),
            ..Self::default()
        }
    }

    /// Set max concurrent connections (0 = unlimited)
    pub fn with_max_conn(mut self, max: i32) -> Self {
        self.max_conn = max;
        self
    }

    /// Set max concurrent invokes
    pub fn with_max_invoke(mut self, max: i32) -> Self {
        self.max_invoke = max;
        self
    }

    /// Set accept timeout
    pub fn with_accept_timeout(mut self, timeout: Duration) -> Self {
        self.accept_timeout = timeout;
        self
    }

    /// Set read timeout
    pub fn with_read_timeout(mut self, timeout: Duration) -> Self {
        self.read_timeout = timeout;
        self
    }

    /// Set write timeout
    pub fn with_write_timeout(mut self, timeout: Duration) -> Self {
        self.write_timeout = timeout;
        self
    }

    /// Set handle timeout
    pub fn with_handle_timeout(mut self, timeout: Duration) -> Self {
        self.handle_timeout = timeout;
        self
    }

    /// Set idle timeout
    pub fn with_idle_timeout(mut self, timeout: Duration) -> Self {
        self.idle_timeout = timeout;
        self
    }

    /// Set graceful shutdown timeout
    pub fn with_gracedown_timeout(mut self, timeout: Duration) -> Self {
        self.gracedown_timeout = timeout;
        self
    }

    /// Set queue capacity
    pub fn with_queue_cap(mut self, cap: usize) -> Self {
        self.queue_cap = cap;
        self
    }

    /// Set TCP read buffer size
    pub fn with_tcp_read_buffer(mut self, size: usize) -> Self {
        self.tcp_read_buffer = size;
        self
    }

    /// Set TCP write buffer size
    pub fn with_tcp_write_buffer(mut self, size: usize) -> Self {
        self.tcp_write_buffer = size;
        self
    }

    /// Set TCP no delay
    pub fn with_tcp_no_delay(mut self, no_delay: bool) -> Self {
        self.tcp_no_delay = no_delay;
        self
    }

    /// Set TLS configuration
    pub fn with_tls_config(mut self, tls_config: Arc<rustls::ServerConfig>) -> Self {
        self.tls_config = Some(tls_config);
        self
    }

    /// Check if TCP
    pub fn is_tcp(&self) -> bool {
        self.proto == "tcp"
    }

    /// Check if UDP
    pub fn is_udp(&self) -> bool {
        self.proto == "udp"
    }

    /// Check if SSL
    pub fn is_ssl(&self) -> bool {
        self.proto == "ssl"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_client_config_default() {
        let config = TarsClientConfig::default();
        assert!(config.is_tcp());
        assert_eq!(config.queue_len, 10000);
    }

    #[test]
    fn test_client_config_builder() {
        let config = TarsClientConfig::tcp()
            .with_queue_len(5000)
            .with_idle_timeout(Duration::from_secs(300));

        assert!(config.is_tcp());
        assert_eq!(config.queue_len, 5000);
        assert_eq!(config.idle_timeout, Duration::from_secs(300));
    }

    #[test]
    fn test_server_config_default() {
        let config = TarsServerConfig::tcp("0.0.0.0:10000");
        assert!(config.is_tcp());
        assert_eq!(config.address, "0.0.0.0:10000");
    }

    #[test]
    fn test_server_config_builder() {
        let config = TarsServerConfig::tcp("0.0.0.0:10000")
            .with_max_invoke(100000)
            .with_tcp_no_delay(true);

        assert_eq!(config.max_invoke, 100000);
        assert!(config.tcp_no_delay);
    }
}
