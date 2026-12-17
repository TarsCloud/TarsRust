//! # Endpoint Module
//!
//! This module defines endpoint structures and endpoint parsing/conversion helpers,
//! aligned with `TarsGo/tars/util/endpoint/{endpoint.go,convert.go,parse.go}`.

use std::fmt;
use std::hash::{Hash, Hasher};

use crate::protocol::{EndpointF, TransportProtocol};

/// Weight type for load balancing
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(i16)]
pub enum WeightType {
    /// Round-robin (no weight)
    #[default]
    Loop = 0,
    /// Static weight
    StaticWeight = 1,
}

impl WeightType {
    pub fn from_i16(value: i16) -> Option<Self> {
        match value {
            0 => Some(WeightType::Loop),
            1 => Some(WeightType::StaticWeight),
            _ => None,
        }
    }

    pub fn as_i16(self) -> i16 {
        self as i16
    }
}

/// Authentication type for an endpoint (`AUTH_TYPE` in `AuthF.tars` / `TarsGo/tars/util/endpoint/endpoint.go`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(i32)]
pub enum AuthType {
    /// No authentication
    #[default]
    None = 0,
    /// Local AK/SK authentication
    Local = 1,
}

impl AuthType {
    pub fn from_i32(value: i32) -> Option<Self> {
        match value {
            0 => Some(AuthType::None),
            1 => Some(AuthType::Local),
            _ => None,
        }
    }

    pub fn as_i32(self) -> i32 {
        self as i32
    }
}

/// Service endpoint information
#[derive(Debug, Clone, Default)]
pub struct Endpoint {
    /// Host address
    pub host: String,
    /// Port number
    pub port: u16,
    /// Timeout in milliseconds
    pub timeout: u64,
    /// Transport type: 0=UDP, 1=TCP, 2=SSL
    pub istcp: i32,
    /// Grid identifier
    pub grid: i32,
    /// QoS level
    pub qos: i32,
    /// Non-negative weight value (0 when unset/`-1` sentinel on loop endpoints)
    pub weight: u32,
    /// Signed raw Tars weight (preserves `-1` sentinel when `-w` is omitted)
    pub raw_weight: i32,
    /// Weight type (0=loop, 1=static weight)
    pub weight_type: i16,
    /// Auth type (0=none, 1=local)
    pub auth_type: i32,
    /// Protocol string ("tcp" for TCP/SSL, "udp" for UDP, matching TarsGo)
    pub proto: String,
    /// Optional bind address (`-b` flag)
    pub bind: String,
    /// Container name
    pub container: String,
    /// SET ID (format: setname.setarea.setgroup)
    pub set_id: String,
    /// Canonical endpoint key (`"{proto} -h {host} -p {port} -t {timeout}"`)
    pub key: String,
}

impl Endpoint {
    /// Create a new TCP endpoint
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        let mut ep = Self {
            host: host.into(),
            port,
            timeout: 3000,
            istcp: TransportProtocol::Tcp.as_i32(),
            grid: 0,
            qos: 0,
            weight: 100,
            raw_weight: 100,
            weight_type: WeightType::Loop.as_i16(),
            auth_type: AuthType::None.as_i32(),
            proto: "tcp".to_string(),
            bind: String::new(),
            container: String::new(),
            set_id: String::new(),
            key: String::new(),
        };
        ep.key = ep.to_endpoint_string();
        ep
    }

    /// Create a TCP endpoint
    pub fn tcp(host: impl Into<String>, port: u16) -> Self {
        Self::new(host, port)
    }

    /// Create a UDP endpoint
    pub fn udp(host: impl Into<String>, port: u16) -> Self {
        let mut ep = Self::new(host, port);
        ep.istcp = TransportProtocol::Udp.as_i32();
        ep.proto = "udp".to_string();
        ep.key = ep.to_endpoint_string();
        ep
    }

    /// Create an SSL endpoint (in TarsGo `istcp = 2`, `proto = "tcp"`, `is_tcp() == true`)
    pub fn ssl(host: impl Into<String>, port: u16) -> Self {
        let mut ep = Self::new(host, port);
        ep.istcp = TransportProtocol::Ssl.as_i32();
        ep.proto = "tcp".to_string();
        ep.key = ep.to_endpoint_string();
        ep
    }

    /// Convert a wire [`EndpointF`] to [`Endpoint`] (aligned with TarsGo `Tars2endpoint`).
    pub fn from_endpoint_f(end: &EndpointF) -> Self {
        let proto = if end.istcp == TransportProtocol::Udp.as_i32() {
            "udp".to_string()
        } else {
            "tcp".to_string()
        };
        let mut ep = Self {
            host: end.host.clone(),
            port: end.port.clamp(0, u16::MAX as i32) as u16,
            timeout: end.timeout.max(0) as u64,
            istcp: end.istcp,
            grid: end.grid,
            qos: end.qos,
            weight: end.weight.max(0) as u32,
            raw_weight: end.weight,
            weight_type: end.weight_type as i16,
            auth_type: end.auth_type,
            proto,
            bind: String::new(),
            container: String::new(),
            set_id: end.set_id.clone(),
            key: String::new(),
        };
        ep.key = ep.to_endpoint_string();
        ep
    }

    /// Convert this [`Endpoint`] to a wire [`EndpointF`] (aligned with TarsGo `Endpoint2tars`).
    pub fn to_endpoint_f(&self) -> EndpointF {
        let weight = if self.raw_weight < 0 && self.weight == 0 {
            self.raw_weight
        } else {
            self.weight as i32
        };
        EndpointF {
            host: self.host.clone(),
            port: self.port as i32,
            timeout: self.timeout as i32,
            istcp: self.istcp,
            grid: self.grid,
            groupworkid: 0,
            grouprealid: 0,
            set_id: self.set_id.clone(),
            qos: self.qos,
            bak_flag: 0,
            weight,
            weight_type: self.weight_type as i32,
            auth_type: self.auth_type,
        }
    }

    /// Compare two `EndpointF` lists for routing equality (aligned with TarsGo `endpoint.IsEqual`).
    pub fn is_equal(a: &[EndpointF], b: &[EndpointF]) -> bool {
        is_equal(a, b)
    }

    /// Get transport protocol
    pub fn protocol(&self) -> TransportProtocol {
        TransportProtocol::from_i32(self.istcp).unwrap_or(TransportProtocol::Tcp)
    }

    /// Check if TCP-based transport (returns `true` for both TCP (`1`) and SSL (`2`),
    /// matching `TarsGo/tars/util/endpoint/endpoint.go:50-52`).
    pub fn is_tcp(&self) -> bool {
        self.istcp == TransportProtocol::Tcp.as_i32()
            || self.istcp == TransportProtocol::Ssl.as_i32()
    }

    /// Check if UDP
    pub fn is_udp(&self) -> bool {
        self.istcp == TransportProtocol::Udp.as_i32()
    }

    /// Check if SSL
    pub fn is_ssl(&self) -> bool {
        self.istcp == TransportProtocol::Ssl.as_i32()
    }

    /// Return the consistent-hash key for this endpoint (`&self.host`, matching
    /// `TarsGo/tars/util/endpoint/endpoint.go:46-48`).
    pub fn hash_key(&self) -> &str {
        &self.host
    }

    /// Get weight type
    pub fn get_weight_type(&self) -> WeightType {
        WeightType::from_i16(self.weight_type).unwrap_or(WeightType::Loop)
    }

    /// Get auth type
    pub fn get_auth_type(&self) -> AuthType {
        AuthType::from_i32(self.auth_type).unwrap_or(AuthType::None)
    }

    /// Check if static weight is enabled
    pub fn is_static_weight(&self) -> bool {
        self.get_weight_type() == WeightType::StaticWeight
    }

    /// Get address string "host:port" (brackets IPv6 hosts as "[host]:port")
    pub fn address(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Format as endpoint string (`"{proto} -h {host} -p {port} -t {timeout}"`)
    pub fn to_endpoint_string(&self) -> String {
        let proto = if !self.proto.is_empty() {
            self.proto.as_str()
        } else if self.is_udp() {
            "udp"
        } else {
            "tcp"
        };
        format!(
            "{} -h {} -p {} -t {}",
            proto, self.host, self.port, self.timeout
        )
    }

    /// Parse from endpoint string
    pub fn from_string(s: &str) -> Option<Self> {
        parse_endpoint_string(s)
    }
}

/// Convert [`EndpointF`] to [`Endpoint`] (free-function alias for [`Endpoint::from_endpoint_f`]).
pub fn from_endpoint_f(end: &EndpointF) -> Endpoint {
    Endpoint::from_endpoint_f(end)
}

/// Convert [`Endpoint`] to [`EndpointF`] (free-function alias for [`Endpoint::to_endpoint_f`]).
pub fn to_endpoint_f(end: &Endpoint) -> EndpointF {
    end.to_endpoint_f()
}

/// Compare two `EndpointF` slices for routing equality (aligned with TarsGo `endpoint.IsEqual`).
pub fn is_equal(a: &[EndpointF], b: &[EndpointF]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).all(|(x, y)| {
        x.host == y.host
            && x.port == y.port
            && x.istcp == y.istcp
            && x.weight_type == y.weight_type
            && x.weight == y.weight
    })
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_endpoint_string())
    }
}

impl PartialEq for Endpoint {
    fn eq(&self, other: &Self) -> bool {
        self.host == other.host && self.port == other.port && self.istcp == other.istcp
    }
}

impl Eq for Endpoint {}

impl Hash for Endpoint {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.host.hash(state);
        self.port.hash(state);
        self.istcp.hash(state);
    }
}

/// Servant instance information (for service registration)
#[derive(Debug, Clone, Default)]
pub struct ServantInstance {
    /// Tars version
    pub tars_version: String,
    /// Application name
    pub app: String,
    /// Server name
    pub server: String,
    /// Enable SET routing
    pub enable_set: bool,
    /// SET division
    pub set_division: String,
    /// Protocol type
    pub protocol: String,
    /// Servant name
    pub servant: String,
    /// Endpoint
    pub endpoint: Endpoint,
}

impl ServantInstance {
    /// Create a new servant instance
    pub fn new(app: &str, server: &str, servant: &str, endpoint: Endpoint) -> Self {
        Self {
            tars_version: "1.0.0".to_string(),
            app: app.to_string(),
            server: server.to_string(),
            enable_set: false,
            set_division: String::new(),
            protocol: "tars".to_string(),
            servant: servant.to_string(),
            endpoint,
        }
    }

    /// Get full object name
    pub fn object_name(&self) -> String {
        format!("{}.{}.{}", self.app, self.server, self.servant)
    }
}

/// Parse endpoint string like `"tcp -h 127.0.0.1 -p 10000 -t 3000 -w 100 -v 1 -e 0 -b 0.0.0.0 -s set.a.1"`.
///
/// Matches TarsGo `tars/util/endpoint/parse.go`:
/// - `ssl` sets `istcp = 2` and `proto = "tcp"`.
/// - `-w` defaults to `-1` sentinel; if `weight_type != 0 && (weight <= 0 || weight > 100)`, clamps to `100`.
/// - `-b` sets `bind`.
/// - `key` is set to `ep.to_endpoint_string()`.
pub fn parse_endpoint_string(s: &str) -> Option<Endpoint> {
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.is_empty() {
        return None;
    }

    let (istcp, proto) = match parts[0].to_lowercase().as_str() {
        "tcp" => (TransportProtocol::Tcp.as_i32(), "tcp".to_string()),
        "udp" => (TransportProtocol::Udp.as_i32(), "udp".to_string()),
        "ssl" => (TransportProtocol::Ssl.as_i32(), "tcp".to_string()),
        _ => return None,
    };

    let mut host = String::new();
    let mut bind = String::new();
    let mut port: u16 = 0;
    let mut timeout: u64 = 3000;
    let mut grid: i32 = 0;
    let mut qos: i32 = 0;
    let mut raw_weight: i32 = -1;
    let mut weight_type: i16 = WeightType::Loop.as_i16();
    let mut auth_type: i32 = AuthType::None.as_i32();
    let mut set_id = String::new();

    let mut i = 1;
    while i < parts.len() {
        match parts[i] {
            "-h" if i + 1 < parts.len() => {
                host = parts[i + 1].trim_matches(&['[', ']'][..]).to_string();
                i += 2;
            }
            "-p" if i + 1 < parts.len() => {
                port = parts[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "-t" if i + 1 < parts.len() => {
                timeout = parts[i + 1].parse().unwrap_or(3000);
                i += 2;
            }
            "-g" if i + 1 < parts.len() => {
                grid = parts[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "-q" if i + 1 < parts.len() => {
                qos = parts[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "-w" if i + 1 < parts.len() => {
                raw_weight = parts[i + 1].parse().unwrap_or(-1);
                i += 2;
            }
            "-v" if i + 1 < parts.len() => {
                weight_type = parts[i + 1].parse().unwrap_or(WeightType::Loop.as_i16());
                i += 2;
            }
            "-e" if i + 1 < parts.len() => {
                auth_type = parts[i + 1].parse().unwrap_or(AuthType::None.as_i32());
                i += 2;
            }
            "-b" if i + 1 < parts.len() => {
                bind = parts[i + 1].trim_matches(&['[', ']'][..]).to_string();
                i += 2;
            }
            "-s" if i + 1 < parts.len() => {
                set_id = parts[i + 1].to_string();
                i += 2;
            }
            _ => {
                i += 1;
            }
        }
    }

    if host.is_empty() || port == 0 {
        return None;
    }

    if weight_type != 0 && (raw_weight <= 0 || raw_weight > 100) {
        raw_weight = 100;
    }

    let mut ep = Endpoint {
        host,
        port,
        timeout,
        istcp,
        grid,
        qos,
        weight: if raw_weight < 0 { 0 } else { raw_weight as u32 },
        raw_weight,
        weight_type,
        auth_type,
        proto,
        bind,
        container: String::new(),
        set_id,
        key: String::new(),
    };
    ep.key = ep.to_endpoint_string();
    Some(ep)
}

/// Split an endpoint list string like "tcp -h ::1 -p 10000:ssl -h 127.0.0.1 -p 10001"
/// on ':' delimiters that introduce a new endpoint protocol (tcp/udp/ssl),
/// preserving colons inside IPv6 addresses.
fn split_endpoint_list(s: &str) -> Vec<&str> {
    let bytes = s.as_bytes();
    let mut segments = Vec::new();
    let mut start = 0;
    let mut i = 0;

    while i < bytes.len() {
        if bytes[i] == b':' {
            let rest = s[i + 1..].trim_start();
            let rest_lower = rest.as_bytes();
            let is_proto = (rest_lower.len() >= 4
                && (rest_lower[..3].eq_ignore_ascii_case(b"tcp")
                    || rest_lower[..3].eq_ignore_ascii_case(b"udp")
                    || rest_lower[..3].eq_ignore_ascii_case(b"ssl"))
                && rest_lower[3].is_ascii_whitespace())
                || (rest_lower.len() == 3
                    && (rest_lower.eq_ignore_ascii_case(b"tcp")
                        || rest_lower.eq_ignore_ascii_case(b"udp")
                        || rest_lower.eq_ignore_ascii_case(b"ssl")));
            if is_proto {
                segments.push(s[start..i].trim());
                start = i + 1;
            }
        }
        i += 1;
    }
    if start < s.len() {
        segments.push(s[start..].trim());
    }
    segments
}

/// Parse object name with optional endpoints.
///
/// Supports `"App.Server.Obj"`, `"tars://App.Server.Obj"`, and
/// `"App.Server.Obj@tcp -h 127.0.0.1 -p 10000:ssl -h 127.0.0.1 -p 10001"`.
/// Strips any `scheme://` prefix and trims surrounding whitespace.
pub fn parse_obj_name(obj_name: &str) -> (String, Vec<Endpoint>) {
    let trimmed = obj_name.trim();
    let parts: Vec<&str> = trimmed.splitn(2, '@').collect();
    let mut raw_name = parts[0].trim();
    if let Some(pos) = raw_name.find("://") {
        raw_name = raw_name[pos + 3..].trim();
    }
    let name = raw_name.to_string();

    let endpoints = if parts.len() > 1 {
        split_endpoint_list(parts[1])
            .into_iter()
            .filter_map(parse_endpoint_string)
            .collect()
    } else {
        Vec::new()
    };

    (name, endpoints)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_endpoint_new() {
        let ep = Endpoint::new("127.0.0.1", 10000);
        assert_eq!(ep.host, "127.0.0.1");
        assert_eq!(ep.port, 10000);
        assert!(ep.is_tcp());
        assert_eq!(ep.hash_key(), "127.0.0.1");
        assert_eq!(ep.proto, "tcp");
        assert_eq!(ep.key, "tcp -h 127.0.0.1 -p 10000 -t 3000");
    }

    #[test]
    fn test_endpoint_protocols() {
        let tcp = Endpoint::tcp("127.0.0.1", 10000);
        assert!(tcp.is_tcp());
        assert!(!tcp.is_udp());
        assert!(!tcp.is_ssl());

        let udp = Endpoint::udp("127.0.0.1", 10000);
        assert!(!udp.is_tcp());
        assert!(udp.is_udp());
        assert!(!udp.is_ssl());
        assert_eq!(udp.proto, "udp");

        // Aligned with TarsGo: SSL has istcp=2, proto="tcp", and is_tcp() == true
        let ssl = Endpoint::ssl("127.0.0.1", 10000);
        assert!(ssl.is_tcp());
        assert!(ssl.is_ssl());
        assert!(!ssl.is_udp());
        assert_eq!(ssl.proto, "tcp");
    }

    #[test]
    fn test_endpoint_equality() {
        let ep1 = Endpoint::tcp("127.0.0.1", 10000);
        let ep2 = Endpoint::tcp("127.0.0.1", 10000);
        let ep3 = Endpoint::tcp("127.0.0.1", 10001);

        assert_eq!(ep1, ep2);
        assert_ne!(ep1, ep3);
    }

    #[test]
    fn test_endpoint_string() {
        let ep = Endpoint::tcp("127.0.0.1", 10000);
        let s = ep.to_endpoint_string();
        assert!(s.contains("tcp"));
        assert!(s.contains("127.0.0.1"));
        assert!(s.contains("10000"));
    }

    #[test]
    fn test_endpoint_address() {
        let ep = Endpoint::tcp("127.0.0.1", 10000);
        assert_eq!(ep.address(), "127.0.0.1:10000");
    }

    #[test]
    fn test_servant_instance() {
        let ep = Endpoint::tcp("127.0.0.1", 10000);
        let instance = ServantInstance::new("Test", "HelloServer", "HelloObj", ep);
        assert_eq!(instance.object_name(), "Test.HelloServer.HelloObj");
    }

    #[test]
    fn test_parse_endpoint_string_and_weight_clamping() {
        let ep = parse_endpoint_string("tcp -h 127.0.0.1 -p 10000 -t 5000 -b 0.0.0.0").unwrap();
        assert_eq!(ep.host, "127.0.0.1");
        assert_eq!(ep.port, 10000);
        assert_eq!(ep.timeout, 5000);
        assert_eq!(ep.istcp, 1);
        assert_eq!(ep.proto, "tcp");
        assert_eq!(ep.bind, "0.0.0.0");
        assert_eq!(ep.raw_weight, -1);
        assert_eq!(ep.weight, 0);
        assert_eq!(ep.key, "tcp -h 127.0.0.1 -p 10000 -t 5000");

        // Static weight clamping: weight <= 0 or > 100 clamps to 100
        let ep_clamped_hi = parse_endpoint_string("ssl -h 10.0.0.1 -p 8443 -w 250 -v 1 -e 1").unwrap();
        assert!(ep_clamped_hi.is_tcp());
        assert!(ep_clamped_hi.is_ssl());
        assert_eq!(ep_clamped_hi.proto, "tcp");
        assert_eq!(ep_clamped_hi.weight, 100);
        assert_eq!(ep_clamped_hi.raw_weight, 100);
        assert_eq!(ep_clamped_hi.get_auth_type(), AuthType::Local);

        let ep_clamped_unset = parse_endpoint_string("tcp -h 10.0.0.1 -p 8080 -v 1").unwrap();
        assert_eq!(ep_clamped_unset.weight, 100);
        assert_eq!(ep_clamped_unset.raw_weight, 100);

        let ep_clamped_zero = parse_endpoint_string("tcp -h 10.0.0.1 -p 8080 -w 0 -v 1").unwrap();
        assert_eq!(ep_clamped_zero.weight, 100);

        let ep_valid = parse_endpoint_string("tcp -h 10.0.0.1 -p 8080 -w 40 -v 1").unwrap();
        assert_eq!(ep_valid.weight, 40);

        let ep_udp = parse_endpoint_string("udp -h 192.168.1.1 -p 8080").unwrap();
        assert_eq!(ep_udp.host, "192.168.1.1");
        assert_eq!(ep_udp.port, 8080);
        assert_eq!(ep_udp.istcp, 0);
        assert_eq!(ep_udp.proto, "udp");
    }

    #[test]
    fn test_from_to_endpoint_f_and_is_equal() {
        let ep = parse_endpoint_string("ssl -h 10.0.0.2 -p 9000 -t 4000 -w 50 -v 1 -e 1 -s sz.a.1").unwrap();
        let epf = ep.to_endpoint_f();
        assert_eq!(epf.host, "10.0.0.2");
        assert_eq!(epf.port, 9000);
        assert_eq!(epf.istcp, 2);
        assert_eq!(epf.weight, 50);
        assert_eq!(epf.weight_type, 1);
        assert_eq!(epf.auth_type, 1);
        assert_eq!(epf.set_id, "sz.a.1");

        let back = Endpoint::from_endpoint_f(&epf);
        assert_eq!(back.host, ep.host);
        assert_eq!(back.port, ep.port);
        assert_eq!(back.istcp, 2);
        assert_eq!(back.proto, "tcp");
        assert_eq!(back.weight, 50);
        assert_eq!(back.key, "tcp -h 10.0.0.2 -p 9000 -t 4000");

        let mut epf2 = epf.clone();
        assert!(is_equal(std::slice::from_ref(&epf), &[epf2.clone()]));
        epf2.weight = 60;
        assert!(!is_equal(&[epf], &[epf2]));
    }

    #[test]
    fn test_parse_obj_name_strips_scheme_and_whitespace() {
        let (name, eps) = parse_obj_name("  Test.HelloServer.HelloObj  ");
        assert_eq!(name, "Test.HelloServer.HelloObj");
        assert!(eps.is_empty());

        let (name, eps) = parse_obj_name("  tars://Test.HelloServer.HelloObj @ tcp -h 127.0.0.1 -p 10000 ");
        assert_eq!(name, "Test.HelloServer.HelloObj");
        assert_eq!(eps.len(), 1);
        assert_eq!(eps[0].host, "127.0.0.1");
        assert_eq!(eps[0].port, 10000);

        let (name, eps) = parse_obj_name("Test.HelloServer.HelloObj@tcp -h 127.0.0.1 -p 10000:tcp -h 127.0.0.1 -p 10001");
        assert_eq!(name, "Test.HelloServer.HelloObj");
        assert_eq!(eps.len(), 2);
    }
}
