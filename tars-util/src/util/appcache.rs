//! Application endpoint cache (`.tarsdat`) persistence,
//! aligned with TarsGo (`tars/appcache.go`, `application.go:149-158`, `endpointmanager.go:140-157`).

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use tars_core::{Result, TarsError};
use tars_protocol::EndpointF;

/// Application-level persistent cache stored in `<DataPath>/<Server>.tarsdat` as JSON.
#[derive(Debug, Clone, Default)]
pub struct AppCache {
    pub tars_version: String,
    pub modify_time: String,
    pub log_level: String,
    pub obj_caches: Vec<ObjCache>,
}

/// Cached endpoint list for a single servant object (and optional set/locator).
#[derive(Debug, Clone, Default)]
pub struct ObjCache {
    pub name: String,
    pub set_id: String,
    pub locator: String,
    pub endpoints: Vec<EndpointF>,
    pub inactive_endpoints: Vec<EndpointF>,
}

impl AppCache {
    /// Create a new empty `AppCache`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Compute standard `.tarsdat` cache file path (`<data_path>/<server>.tarsdat`).
    pub fn cache_path(data_path: impl AsRef<Path>, server: &str) -> PathBuf {
        data_path.as_ref().join(format!("{}.tarsdat", server))
    }

    /// Load an `AppCache` from a `.tarsdat` JSON file.
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path_ref = path.as_ref();
        let data = std::fs::read_to_string(path_ref).map_err(|e| {
            TarsError::Config(format!("read appcache {} error: {}", path_ref.display(), e))
        })?;
        Self::from_json(&data)
    }

    /// Save this `AppCache` to a `.tarsdat` JSON file (4-space indented, matching TarsGo).
    pub fn save(&self, path: impl AsRef<Path>) -> Result<()> {
        let path_ref = path.as_ref();
        if let Some(parent) = path_ref.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|e| {
                    TarsError::Config(format!(
                        "create appcache dir {} error: {}",
                        parent.display(),
                        e
                    ))
                })?;
            }
        }
        let json = self.to_json();
        std::fs::write(path_ref, json).map_err(|e| {
            TarsError::Config(format!("write appcache {} error: {}", path_ref.display(), e))
        })
    }

    /// Find a cached object entry matching `(name, set_id, locator)`.
    pub fn find_obj(&self, name: &str, set_id: &str, locator: &str) -> Option<&ObjCache> {
        self.obj_caches
            .iter()
            .find(|c| c.name == name && c.set_id == set_id && c.locator == locator)
    }

    /// Insert or update an `ObjCache` entry keyed by `(name, set_id, locator)`.
    pub fn upsert_obj(&mut self, cache: ObjCache) {
        if let Some(existing) = self.obj_caches.iter_mut().find(|c| {
            c.name == cache.name && c.set_id == cache.set_id && c.locator == cache.locator
        }) {
            *existing = cache;
        } else {
            self.obj_caches.push(cache);
        }
    }

    /// Serialize to TarsGo-compatible 4-space indented JSON.
    pub fn to_json(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str("{\n");
        write_kv_str(&mut out, 1, "TarsVersion", &self.tars_version, true);
        write_kv_str(&mut out, 1, "ModifyTime", &self.modify_time, true);
        write_kv_str(&mut out, 1, "LogLevel", &self.log_level, true);
        write_indent(&mut out, 1);
        out.push_str("\"ObjCaches\": ");
        write_obj_caches(&mut out, 1, &self.obj_caches);
        out.push_str("\n}");
        out
    }

    /// Deserialize from a TarsGo `.tarsdat` JSON string.
    pub fn from_json(input: &str) -> Result<Self> {
        let mut parser = JsonParser::new(input);
        let value = parser.parse_value()?;
        parser.skip_ws();
        if !parser.is_eof() {
            return Err(TarsError::Config(
                "unexpected trailing characters in appcache JSON".to_string(),
            ));
        }
        let obj = match value {
            JsonValue::Object(map) => map,
            JsonValue::Null => return Ok(Self::default()),
            _ => {
                return Err(TarsError::Config(
                    "expected top-level JSON object for AppCache".to_string(),
                ))
            }
        };

        let mut cache = Self::default();
        if let Some(v) = get_field(&obj, "TarsVersion") {
            cache.tars_version = v.as_str().unwrap_or_default().to_string();
        }
        if let Some(v) = get_field(&obj, "ModifyTime") {
            cache.modify_time = v.as_str().unwrap_or_default().to_string();
        }
        if let Some(v) = get_field(&obj, "LogLevel") {
            cache.log_level = v.as_str().unwrap_or_default().to_string();
        }
        if let Some(v) = get_field(&obj, "ObjCaches") {
            cache.obj_caches = parse_obj_caches(v)?;
        }
        Ok(cache)
    }
}

fn write_indent(out: &mut String, level: usize) {
    for _ in 0..level {
        out.push_str("    ");
    }
}

fn write_escaped_str(out: &mut String, s: &str) {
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
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn write_kv_str(out: &mut String, level: usize, key: &str, val: &str, comma: bool) {
    write_indent(out, level);
    write_escaped_str(out, key);
    out.push_str(": ");
    write_escaped_str(out, val);
    if comma {
        out.push(',');
    }
    out.push('\n');
}

fn write_kv_i32(out: &mut String, level: usize, key: &str, val: i32, comma: bool) {
    write_indent(out, level);
    write_escaped_str(out, key);
    out.push_str(": ");
    let _ = write!(out, "{}", val);
    if comma {
        out.push(',');
    }
    out.push('\n');
}

fn write_obj_caches(out: &mut String, level: usize, caches: &[ObjCache]) {
    if caches.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for (idx, oc) in caches.iter().enumerate() {
        write_indent(out, level + 1);
        out.push_str("{\n");
        write_kv_str(out, level + 2, "Name", &oc.name, true);
        write_kv_str(out, level + 2, "SetID", &oc.set_id, true);
        write_kv_str(out, level + 2, "Locator", &oc.locator, true);

        write_indent(out, level + 2);
        out.push_str("\"Endpoints\": ");
        write_endpoints(out, level + 2, &oc.endpoints);
        out.push_str(",\n");

        write_indent(out, level + 2);
        out.push_str("\"InactiveEndpoints\": ");
        write_endpoints(out, level + 2, &oc.inactive_endpoints);
        out.push('\n');

        write_indent(out, level + 1);
        out.push('}');
        if idx + 1 < caches.len() {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, level);
    out.push(']');
}

fn write_endpoints(out: &mut String, level: usize, eps: &[EndpointF]) {
    if eps.is_empty() {
        out.push_str("[]");
        return;
    }
    out.push_str("[\n");
    for (idx, ep) in eps.iter().enumerate() {
        write_indent(out, level + 1);
        out.push_str("{\n");
        write_kv_str(out, level + 2, "host", &ep.host, true);
        write_kv_i32(out, level + 2, "port", ep.port, true);
        write_kv_i32(out, level + 2, "timeout", ep.timeout, true);
        write_kv_i32(out, level + 2, "istcp", ep.istcp, true);
        write_kv_i32(out, level + 2, "grid", ep.grid, true);
        write_kv_i32(out, level + 2, "groupworkid", ep.groupworkid, true);
        write_kv_i32(out, level + 2, "grouprealid", ep.grouprealid, true);
        write_kv_str(out, level + 2, "setId", &ep.set_id, true);
        write_kv_i32(out, level + 2, "qos", ep.qos, true);
        write_kv_i32(out, level + 2, "bakFlag", ep.bak_flag, true);
        write_kv_i32(out, level + 2, "weight", ep.weight, true);
        write_kv_i32(out, level + 2, "weightType", ep.weight_type, true);
        write_kv_i32(out, level + 2, "authType", ep.auth_type, false);
        write_indent(out, level + 1);
        out.push('}');
        if idx + 1 < eps.len() {
            out.push(',');
        }
        out.push('\n');
    }
    write_indent(out, level);
    out.push(']');
}

// --- Minimal zero-dependency RFC 8259 JSON parser ---

#[derive(Debug)]
enum JsonValue {
    Null,
    Bool,
    Number(f64, i64),
    String(String),
    Array(Vec<JsonValue>),
    Object(HashMap<String, JsonValue>),
}

impl JsonValue {
    fn as_str(&self) -> Option<&str> {
        match self {
            JsonValue::String(s) => Some(s),
            _ => None,
        }
    }

    fn as_i32(&self) -> Option<i32> {
        match self {
            JsonValue::Number(f, i) => {
                if *i != 0 || *f == 0.0 {
                    Some(*i as i32)
                } else {
                    Some(*f as i32)
                }
            }
            _ => None,
        }
    }
}

fn get_field<'a>(map: &'a HashMap<String, JsonValue>, name: &str) -> Option<&'a JsonValue> {
    if let Some(v) = map.get(name) {
        return Some(v);
    }
    // Case-insensitive match mirroring Go's `encoding/json`
    map.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

fn parse_obj_caches(val: &JsonValue) -> Result<Vec<ObjCache>> {
    match val {
        JsonValue::Null => Ok(Vec::new()),
        JsonValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let JsonValue::Object(map) = item else {
                    return Err(TarsError::Config(
                        "expected JSON object for ObjCache".to_string(),
                    ));
                };
                let mut oc = ObjCache::default();
                if let Some(v) = get_field(map, "Name") {
                    oc.name = v.as_str().unwrap_or_default().to_string();
                }
                if let Some(v) = get_field(map, "SetID") {
                    oc.set_id = v.as_str().unwrap_or_default().to_string();
                }
                if let Some(v) = get_field(map, "Locator") {
                    oc.locator = v.as_str().unwrap_or_default().to_string();
                }
                if let Some(v) = get_field(map, "Endpoints") {
                    oc.endpoints = parse_endpoints(v)?;
                }
                if let Some(v) = get_field(map, "InactiveEndpoints") {
                    oc.inactive_endpoints = parse_endpoints(v)?;
                }
                out.push(oc);
            }
            Ok(out)
        }
        _ => Err(TarsError::Config(
            "expected JSON array for ObjCaches".to_string(),
        )),
    }
}

fn parse_endpoints(val: &JsonValue) -> Result<Vec<EndpointF>> {
    match val {
        JsonValue::Null => Ok(Vec::new()),
        JsonValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let JsonValue::Object(map) = item else {
                    return Err(TarsError::Config(
                        "expected JSON object for EndpointF".to_string(),
                    ));
                };
                let mut ep = EndpointF::default();
                if let Some(v) = get_field(map, "host") {
                    ep.host = v.as_str().unwrap_or_default().to_string();
                }
                if let Some(v) = get_field(map, "port") {
                    ep.port = v.as_i32().unwrap_or(0);
                }
                if let Some(v) = get_field(map, "timeout") {
                    ep.timeout = v.as_i32().unwrap_or(0);
                }
                if let Some(v) = get_field(map, "istcp") {
                    ep.istcp = v.as_i32().unwrap_or(0);
                }
                if let Some(v) = get_field(map, "grid") {
                    ep.grid = v.as_i32().unwrap_or(0);
                }
                if let Some(v) = get_field(map, "groupworkid") {
                    ep.groupworkid = v.as_i32().unwrap_or(0);
                }
                if let Some(v) = get_field(map, "grouprealid") {
                    ep.grouprealid = v.as_i32().unwrap_or(0);
                }
                if let Some(v) = get_field(map, "setId") {
                    ep.set_id = v.as_str().unwrap_or_default().to_string();
                }
                if let Some(v) = get_field(map, "qos") {
                    ep.qos = v.as_i32().unwrap_or(0);
                }
                if let Some(v) = get_field(map, "bakFlag") {
                    ep.bak_flag = v.as_i32().unwrap_or(0);
                }
                if let Some(v) = get_field(map, "weight") {
                    ep.weight = v.as_i32().unwrap_or(0);
                }
                if let Some(v) = get_field(map, "weightType") {
                    ep.weight_type = v.as_i32().unwrap_or(0);
                }
                if let Some(v) = get_field(map, "authType") {
                    ep.auth_type = v.as_i32().unwrap_or(0);
                }
                out.push(ep);
            }
            Ok(out)
        }
        _ => Err(TarsError::Config(
            "expected JSON array for Endpoints".to_string(),
        )),
    }
}

struct JsonParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self) -> Result<JsonValue> {
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(TarsError::Config("unexpected EOF in JSON".to_string()));
        };
        match b {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => self.parse_string().map(JsonValue::String),
            b't' => self.expect_literal("true").map(|_| JsonValue::Bool),
            b'f' => self.expect_literal("false").map(|_| JsonValue::Bool),
            b'n' => self.expect_literal("null").map(|_| JsonValue::Null),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => Err(TarsError::Config(format!(
                "unexpected byte '{}' at pos {} in JSON",
                b as char, self.pos
            ))),
        }
    }

    fn expect_literal(&mut self, lit: &str) -> Result<()> {
        if self.src[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(TarsError::Config(format!(
                "expected '{}' at pos {}",
                lit, self.pos
            )))
        }
    }

    fn parse_object(&mut self) -> Result<JsonValue> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut map = HashMap::new();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(TarsError::Config(format!(
                    "expected string key at pos {}",
                    self.pos
                )));
            }
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(TarsError::Config(format!(
                    "expected ':' at pos {}",
                    self.pos
                )));
            }
            self.pos += 1;
            let val = self.parse_value()?;
            map.insert(key, val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(TarsError::Config(format!(
                        "expected ',' or '}}' at pos {}",
                        self.pos
                    )));
                }
            }
        }
        Ok(JsonValue::Object(map))
    }

    fn parse_array(&mut self) -> Result<JsonValue> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut arr = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonValue::Array(arr));
        }
        loop {
            let val = self.parse_value()?;
            arr.push(val);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(TarsError::Config(format!(
                        "expected ',' or ']' at pos {}",
                        self.pos
                    )));
                }
            }
        }
        Ok(JsonValue::Array(arr))
    }

    fn parse_string(&mut self) -> Result<String> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while !self.is_eof() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let Some(esc) = self.peek() else {
                        return Err(TarsError::Config("unterminated escape in JSON".to_string()));
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\x08'),
                        b'f' => out.push('\x0c'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code) {
                                // High surrogate: expect low surrogate
                                if self.src[self.pos..].starts_with("\\u") {
                                    self.pos += 2;
                                    let low = self.parse_hex4()?;
                                    if (0xDC00..=0xDFFF).contains(&low) {
                                        let cp = 0x10000
                                            + (((code as u32 - 0xD800) << 10)
                                                | (low as u32 - 0xDC00));
                                        if let Some(ch) = char::from_u32(cp) {
                                            out.push(ch);
                                            continue;
                                        }
                                    }
                                }
                                out.push(char::REPLACEMENT_CHARACTER);
                            } else if let Some(ch) = char::from_u32(code as u32) {
                                out.push(ch);
                            } else {
                                out.push(char::REPLACEMENT_CHARACTER);
                            }
                        }
                        other => {
                            return Err(TarsError::Config(format!(
                                "invalid escape '\\{}' in JSON",
                                other as char
                            )));
                        }
                    }
                }
                _ => {
                    let ch = self.src[self.pos..]
                        .chars()
                        .next()
                        .ok_or_else(|| TarsError::Config("invalid UTF-8 in JSON".to_string()))?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(TarsError::Config("unterminated string in JSON".to_string()))
    }

    fn parse_hex4(&mut self) -> Result<u16> {
        if self.pos + 4 > self.bytes.len() {
            return Err(TarsError::Config(
                "incomplete \\uXXXX escape in JSON".to_string(),
            ));
        }
        let hex_str = &self.src[self.pos..self.pos + 4];
        self.pos += 4;
        u16::from_str_radix(hex_str, 16)
            .map_err(|_| TarsError::Config(format!("invalid hex escape '{}'", hex_str)))
    }

    fn parse_number(&mut self) -> Result<JsonValue> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while let Some(b) = self.peek() {
            if b.is_ascii_digit() {
                self.pos += 1;
            } else {
                break;
            }
        }
        let mut is_float = false;
        if self.peek() == Some(b'.') {
            is_float = true;
            self.pos += 1;
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            is_float = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            while let Some(b) = self.peek() {
                if b.is_ascii_digit() {
                    self.pos += 1;
                } else {
                    break;
                }
            }
        }
        let slice = &self.src[start..self.pos];
        if !is_float {
            if let Ok(i) = slice.parse::<i64>() {
                return Ok(JsonValue::Number(i as f64, i));
            }
        }
        let f = slice
            .parse::<f64>()
            .map_err(|_| TarsError::Config(format!("invalid number '{}' in JSON", slice)))?;
        Ok(JsonValue::Number(f, f as i64))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_endpoint(host: &str, port: i32, weight: i32) -> EndpointF {
        EndpointF {
            host: host.to_string(),
            port,
            timeout: 60000,
            istcp: 1,
            grid: 0,
            groupworkid: 1,
            grouprealid: 2,
            set_id: "sz.a.1".to_string(),
            qos: 0,
            bak_flag: 0,
            weight,
            weight_type: 1,
            auth_type: 0,
        }
    }

    #[test]
    fn test_appcache_roundtrip_json_and_file() {
        let mut cache = AppCache {
            tars_version: "1.4.5".to_string(),
            modify_time: "2026-12-08 19:00:00".to_string(),
            log_level: "DEBUG".to_string(),
            obj_caches: vec![ObjCache {
                name: "Test.HelloServer.HelloObj".to_string(),
                set_id: "sz.a.1".to_string(),
                locator: "tars.tarsregistry.QueryObj@tcp -h 10.0.0.1 -p 17890".to_string(),
                endpoints: vec![
                    sample_endpoint("10.0.0.2", 10000, 100),
                    sample_endpoint("10.0.0.3", 10001, 200),
                ],
                inactive_endpoints: vec![sample_endpoint("10.0.0.4", 10002, 50)],
            }],
        };

        let tmp_dir = std::env::temp_dir().join(format!("tars_appcache_test_{}", std::process::id()));
        let path = AppCache::cache_path(&tmp_dir, "HelloServer");
        assert!(path.to_string_lossy().ends_with("HelloServer.tarsdat"));

        cache.save(&path).unwrap();
        let loaded = AppCache::load(&path).unwrap();

        assert_eq!(loaded.tars_version, "1.4.5");
        assert_eq!(loaded.modify_time, "2026-12-08 19:00:00");
        assert_eq!(loaded.log_level, "DEBUG");
        assert_eq!(loaded.obj_caches.len(), 1);

        let oc = loaded
            .find_obj(
                "Test.HelloServer.HelloObj",
                "sz.a.1",
                "tars.tarsregistry.QueryObj@tcp -h 10.0.0.1 -p 17890",
            )
            .unwrap();
        assert_eq!(oc.endpoints.len(), 2);
        assert_eq!(oc.endpoints[0].host, "10.0.0.2");
        assert_eq!(oc.endpoints[0].port, 10000);
        assert_eq!(oc.endpoints[0].set_id, "sz.a.1");
        assert_eq!(oc.endpoints[1].weight, 200);
        assert_eq!(oc.endpoints[1].weight_type, 1);
        assert_eq!(oc.inactive_endpoints.len(), 1);
        assert_eq!(oc.inactive_endpoints[0].host, "10.0.0.4");

        // Upsert replaces existing entry cleanly
        cache.upsert_obj(ObjCache {
            name: "Test.HelloServer.HelloObj".to_string(),
            set_id: "sz.a.1".to_string(),
            locator: "tars.tarsregistry.QueryObj@tcp -h 10.0.0.1 -p 17890".to_string(),
            endpoints: vec![sample_endpoint("10.0.0.9", 20000, 100)],
            inactive_endpoints: vec![],
        });
        assert_eq!(cache.obj_caches.len(), 1);
        assert_eq!(cache.obj_caches[0].endpoints[0].host, "10.0.0.9");

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_appcache_parses_tarsgo_null_slices() {
        // Go json.Marshal writes `null` for nil slices
        let go_json = r#"{
    "TarsVersion": "1.4.5",
    "ModifyTime": "2026-01-01 00:00:00",
    "LogLevel": "INFO",
    "ObjCaches": [
        {
            "Name": "Demo.App.Obj",
            "SetID": "",
            "Locator": "tars.tarsregistry.QueryObj@tcp -h 127.0.0.1 -p 17890",
            "Endpoints": [
                {
                    "host": "127.0.0.1",
                    "port": 10000,
                    "timeout": 3000,
                    "istcp": 1,
                    "grid": 0,
                    "groupworkid": 0,
                    "grouprealid": 0,
                    "setId": "",
                    "qos": 0,
                    "bakFlag": 0,
                    "weight": 100,
                    "weightType": 0,
                    "authType": 0
                }
            ],
            "InactiveEndpoints": null
        }
    ]
}"#;
        let parsed = AppCache::from_json(go_json).unwrap();
        assert_eq!(parsed.tars_version, "1.4.5");
        assert_eq!(parsed.obj_caches.len(), 1);
        assert_eq!(parsed.obj_caches[0].endpoints.len(), 1);
        assert!(parsed.obj_caches[0].inactive_endpoints.is_empty());
    }
}
