//! Tars XML-like `.conf` configuration parser and utility helpers,
//! aligned with TarsGo (`tars/util/conf/conf.go` and `tars/util/tools/{parser.go,ip.go}`).

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, UdpSocket};
use std::path::Path;
use std::sync::OnceLock;
use parking_lot::RwLock;
use tars_core::{Result, TarsError};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ElemKind {
    Node,
    Leaf,
}

#[derive(Debug, Clone)]
struct Elem {
    kind: ElemKind,
    name: String,
    value: String,
    children: HashMap<String, Elem>,
    lines: Vec<String>,
}

impl Elem {
    fn new_node(name: impl Into<String>) -> Self {
        Self {
            kind: ElemKind::Node,
            name: name.into(),
            value: String::new(),
            children: HashMap::new(),
            lines: Vec::new(),
        }
    }

    fn new_leaf(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self {
            kind: ElemKind::Leaf,
            name: name.into(),
            value: value.into(),
            children: HashMap::new(),
            lines: Vec::new(),
        }
    }

    fn is_node(&self) -> bool {
        self.kind == ElemKind::Node
    }

    fn is_leaf(&self) -> bool {
        self.kind == ElemKind::Leaf
    }

    fn to_string_indented(&self, depth: usize) -> String {
        let indent = "\t".repeat(depth);
        if self.is_leaf() {
            return format!("\n{}{}:{}", indent, self.name, self.value);
        }
        let mut ret = format!("\n{}{}:", indent, self.name);
        for child in self.children.values() {
            ret.push_str(&child.to_string_indented(depth + 1));
        }
        ret
    }

    fn get_elem(&self, path_vec: &[String]) -> Option<&Elem> {
        let mut target = self;
        for item in path_vec {
            target = target.children.get(item)?;
        }
        Some(target)
    }

    /// Parse paths like `/A/B/C<key>`, `/A/B/C/<key>`, `/A/B/C`, `/A/B/C/`
    fn analysis_path(path: &str) -> Vec<String> {
        let mut parts: Vec<&str> = path.split('/').collect();
        let last_item = parts.pop().unwrap_or("");
        let mut raw: Vec<String> = parts.into_iter().map(|s| s.to_string()).collect();

        if let Some((left, right)) = last_item.split_once('<') {
            raw.push(left.to_string());
            raw.push(right.trim_matches('>').to_string());
        } else {
            raw.push(last_item.to_string());
        }

        raw.into_iter().filter(|item| !item.is_empty()).collect()
    }

    fn get_domain(&self, path: &str) -> Option<Vec<String>> {
        let path_vec = Self::analysis_path(path);
        let target = self.get_elem(&path_vec)?;
        let domains = target
            .children
            .values()
            .filter(|c| c.is_node())
            .map(|c| c.name.clone())
            .collect();
        Some(domains)
    }

    fn get_domain_key(&self, path: &str) -> Option<Vec<String>> {
        let path_vec = Self::analysis_path(path);
        let target = self.get_elem(&path_vec)?;
        let keys = target
            .children
            .values()
            .filter(|c| c.is_leaf())
            .map(|c| c.name.clone())
            .collect();
        Some(keys)
    }

    fn get_domain_line(&self, path: &str) -> Option<Vec<String>> {
        let path_vec = Self::analysis_path(path);
        let target = self.get_elem(&path_vec)?;
        Some(target.lines.clone())
    }

    fn get_map(&self, path: &str) -> Option<HashMap<String, String>> {
        let path_vec = Self::analysis_path(path);
        let target = self.get_elem(&path_vec)?;
        let mut map = HashMap::new();
        for child in target.children.values() {
            if child.is_leaf() {
                map.insert(child.name.clone(), child.value.clone());
            }
        }
        Some(map)
    }

    fn get_value(&self, path: &str) -> Option<&str> {
        let path_vec = Self::analysis_path(path);
        let target = self.get_elem(&path_vec)?;
        Some(&target.value)
    }
}

fn node_mut_at<'a>(root: &'a mut Elem, path: &[String]) -> &'a mut Elem {
    let mut curr = root;
    for seg in path {
        curr = curr
            .children
            .get_mut(seg)
            .expect("path stack segment must exist in root");
    }
    curr
}

fn trim_ws(s: &str) -> &str {
    s.trim_matches(|c| matches!(c, ' ' | '\n' | '\t' | '\r'))
}

fn unescape_xml_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_string();
    }
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn parse_char_data(curr: &mut Elem, text: &str) {
    let decoded = unescape_xml_entities(text);
    for raw_line in decoded.lines() {
        let line = trim_ws(raw_line);
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        curr.lines.push(line.to_string());
        let (k, v) = match line.split_once('=') {
            Some((left, right)) => (trim_ws(left), trim_ws(right)),
            None => (line, ""),
        };
        if k.is_empty() {
            continue;
        }
        curr.children
            .insert(k.to_string(), Elem::new_leaf(k, v));
    }
}

fn parse_conf_tree(content: &str) -> Result<Elem> {
    let mut root = Elem::new_node("root");
    let mut path_stack: Vec<String> = Vec::new();

    let bytes = content.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        if bytes[i] == b'<' {
            // XML comment: <!-- ... -->
            if content[i..].starts_with("<!--") {
                if let Some(end_rel) = content[i + 4..].find("-->") {
                    i += 4 + end_rel + 3;
                    continue;
                } else {
                    return Err(TarsError::Config("unterminated xml comment".to_string()));
                }
            }
            // Processing instruction: <? ... ?>
            if content[i..].starts_with("<?") {
                if let Some(end_rel) = content[i + 2..].find("?>") {
                    i += 2 + end_rel + 2;
                    continue;
                } else {
                    return Err(TarsError::Config(
                        "unterminated xml processing instruction".to_string(),
                    ));
                }
            }
            // CDATA: <![CDATA[ ... ]]>
            if content[i..].starts_with("<![CDATA[") {
                if let Some(end_rel) = content[i + 9..].find("]]>") {
                    let cdata = &content[i + 9..i + 9 + end_rel];
                    let curr = node_mut_at(&mut root, &path_stack);
                    parse_char_data(curr, cdata);
                    i += 9 + end_rel + 3;
                    continue;
                } else {
                    return Err(TarsError::Config("unterminated CDATA section".to_string()));
                }
            }

            let Some(gt_rel) = content[i + 1..].find('>') else {
                return Err(TarsError::Config("unterminated xml tag".to_string()));
            };
            let tag_inner = trim_ws(&content[i + 1..i + 1 + gt_rel]);
            i += 1 + gt_rel + 1;

            if tag_inner.is_empty() {
                continue;
            }

            if let Some(rest) = tag_inner.strip_prefix('/') {
                let end_name = trim_ws(rest).split_whitespace().next().unwrap_or("");
                let expected = path_stack.last().map(|s| s.as_str());
                if expected != Some(end_name) {
                    return Err(TarsError::Config(format!(
                        "xml end not match :{}",
                        end_name
                    )));
                }
                path_stack.pop();
            } else {
                let (tag_body, self_closing) = match tag_inner.strip_suffix('/') {
                    Some(b) => (trim_ws(b), true),
                    None => (tag_inner, false),
                };
                let start_name = tag_body.split_whitespace().next().unwrap_or("");
                if start_name.is_empty() {
                    continue;
                }
                let curr = node_mut_at(&mut root, &path_stack);
                curr.children
                    .entry(start_name.to_string())
                    .or_insert_with(|| Elem::new_node(start_name));
                if !self_closing {
                    path_stack.push(start_name.to_string());
                }
            }
        } else {
            let next_lt = content[i..]
                .find('<')
                .map(|rel| i + rel)
                .unwrap_or(len);
            let text = &content[i..next_lt];
            let curr = node_mut_at(&mut root, &path_stack);
            parse_char_data(curr, text);
            i = next_lt;
        }
    }

    Ok(root)
}

struct ConfInner {
    content: Vec<u8>,
    root: Elem,
}

/// Thread-safe parser for XML-like Tars `.conf` files, aligned with TarsGo `conf.Conf`.
pub struct Conf {
    inner: RwLock<ConfInner>,
}

impl Default for Conf {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Conf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Conf")
            .field("tree", &self.to_string_tree())
            .finish()
    }
}

impl fmt::Display for Conf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.to_string_tree())
    }
}

impl Conf {
    /// Create a new empty `Conf`.
    pub fn new() -> Self {
        Self {
            inner: RwLock::new(ConfInner {
                content: Vec::new(),
                root: Elem::new_node("root"),
            }),
        }
    }

    /// Create and initialize a `Conf` from a file path (matches TarsGo `NewConf`).
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let conf = Self::new();
        conf.init_from_file(path)?;
        Ok(conf)
    }

    /// Create and initialize a `Conf` from a string.
    pub fn from_string(content: &str) -> Result<Self> {
        let conf = Self::new();
        conf.init_from_string(content)?;
        Ok(conf)
    }

    /// Initialize configuration from a file.
    pub fn init_from_file(&self, path: impl AsRef<Path>) -> Result<()> {
        let path_ref = path.as_ref();
        let content = std::fs::read(path_ref).map_err(|e| {
            TarsError::Config(format!("read file {} error: {}", path_ref.display(), e))
        })?;
        self.init_from_bytes(&content)
    }

    /// Initialize configuration from a UTF-8 string.
    pub fn init_from_string(&self, content: &str) -> Result<()> {
        self.init_from_bytes(content.as_bytes())
    }

    /// Initialize configuration from raw bytes.
    pub fn init_from_bytes(&self, content: &[u8]) -> Result<()> {
        let text = String::from_utf8_lossy(content);
        let root = parse_conf_tree(&text)?;
        let mut inner = self.inner.write();
        inner.content = content.to_vec();
        inner.root = root;
        Ok(())
    }

    /// Raw bytes most recently loaded into this `Conf`.
    pub fn raw_bytes(&self) -> Vec<u8> {
        self.inner.read().content.clone()
    }

    /// Get string value for `path` (e.g. `"/tars/application/server<node>"`), or `def_val` if absent.
    pub fn get_string_with_def(&self, path: &str, def_val: &str) -> String {
        let inner = self.inner.read();
        inner
            .root
            .get_value(path)
            .map(|s| s.to_string())
            .unwrap_or_else(|| def_val.to_string())
    }

    /// Get string value for `path`, or `""` if absent.
    pub fn get_string(&self, path: &str) -> String {
        self.get_string_with_def(path, "")
    }

    /// Get integer value for `path`, or `def_val` if absent or unparseable.
    pub fn get_int_with_def(&self, path: &str, def_val: i64) -> i64 {
        let inner = self.inner.read();
        inner
            .root
            .get_value(path)
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(def_val)
    }

    /// Get integer value for `path`, or `0` if absent or unparseable.
    pub fn get_int(&self, path: &str) -> i64 {
        self.get_int_with_def(path, 0)
    }

    /// Get `i32` value for `path`, or `def_val` if absent or unparseable.
    pub fn get_int32_with_def(&self, path: &str, def_val: i32) -> i32 {
        let inner = self.inner.read();
        inner
            .root
            .get_value(path)
            .and_then(|v| v.parse::<i32>().ok())
            .unwrap_or(def_val)
    }

    /// Get `bool` value for `path` (Go `strconv.ParseBool` semantics), or `def_val` if absent or invalid.
    pub fn get_bool_with_def(&self, path: &str, def_val: bool) -> bool {
        let inner = self.inner.read();
        inner
            .root
            .get_value(path)
            .and_then(parse_go_bool)
            .unwrap_or(def_val)
    }

    /// Get `f64` value for `path`, or `def_val` if absent or unparseable.
    pub fn get_float_with_def(&self, path: &str, def_val: f64) -> f64 {
        let inner = self.inner.read();
        inner
            .root
            .get_value(path)
            .and_then(|v| v.parse::<f64>().ok())
            .unwrap_or(def_val)
    }

    /// Get child domain (sub-block) names under `path`.
    pub fn get_domain(&self, path: &str) -> Vec<String> {
        let inner = self.inner.read();
        inner.root.get_domain(path).unwrap_or_default()
    }

    /// Get leaf key names directly under `path`.
    pub fn get_domain_key(&self, path: &str) -> Vec<String> {
        let inner = self.inner.read();
        inner.root.get_domain_key(path).unwrap_or_default()
    }

    /// Get non-empty, non-comment raw lines directly under `path`.
    pub fn get_domain_line(&self, path: &str) -> Vec<String> {
        let inner = self.inner.read();
        inner.root.get_domain_line(path).unwrap_or_default()
    }

    /// Get key-value map of all leaf entries directly under `path`.
    pub fn get_map(&self, path: &str) -> HashMap<String, String> {
        let inner = self.inner.read();
        inner.root.get_map(path).unwrap_or_default()
    }

    /// Check whether a domain/path exists in the parsed config tree.
    pub fn has_path(&self, path: &str) -> bool {
        let inner = self.inner.read();
        let path_vec = Elem::analysis_path(path);
        inner.root.get_elem(&path_vec).is_some()
    }

    /// Format the parsed config tree as an indented string (matches TarsGo `Conf.ToString()`).
    pub fn to_string_tree(&self) -> String {
        self.inner.read().root.to_string_indented(0)
    }
}

/// Parse a boolean matching Go's `strconv.ParseBool`:
/// accepts `1`, `t`, `T`, `TRUE`, `true`, `True`, `0`, `f`, `F`, `FALSE`, `false`, `False`.
pub fn parse_go_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "true" | "TRUE" | "True" => Some(true),
        "0" | "f" | "F" | "false" | "FALSE" | "False" => Some(false),
        _ => None,
    }
}

/// Parse a boolean string, returning `false` on empty or invalid input
/// (matches TarsGo `tools.ParseStrBool`).
pub fn parse_str_bool(val: &str) -> bool {
    if val.is_empty() {
        return false;
    }
    parse_go_bool(val).unwrap_or(false)
}

/// Parse a Tars log size string (e.g. `"15M"`, `"100MB"`, `"1G"`, `"104857600"`) into megabytes,
/// matching TarsGo `tools.ParseLogSizeMb` (`tars/util/tools/parser.go:44-83`).
///
/// Defaults to `100` (MB) when empty, invalid, or smaller than 1 MB.
pub fn parse_log_size_mb(ori_size: &str) -> u64 {
    const DEFAULT_LOG_SIZE_MB: u64 = 100;
    const B: u64 = 1;
    const K: u64 = 1 << 10;
    const M: u64 = 1 << 20;
    const G: u64 = 1 << 30;
    const T: u64 = 1 << 40;
    const P: u64 = 1 << 50;
    const E: u64 = 1 << 60;

    if ori_size.is_empty() {
        return DEFAULT_LOG_SIZE_MB;
    }

    // Pure integer treated as bytes
    if let Ok(bytes) = ori_size.parse::<u64>() {
        let mb = bytes / M;
        return if mb == 0 { DEFAULT_LOG_SIZE_MB } else { mb };
    }

    // Split leading digits and unit suffix
    let split_idx = ori_size
        .char_indices()
        .find(|&(_, c)| !c.is_ascii_digit())
        .map(|(idx, _)| idx);

    let Some(idx) = split_idx else {
        return DEFAULT_LOG_SIZE_MB;
    };

    let size_part = ori_size[..idx].trim();
    let unit_part = ori_size[idx..].trim().to_ascii_uppercase();
    if size_part.is_empty() {
        return DEFAULT_LOG_SIZE_MB;
    }

    let Ok(val) = size_part.parse::<u64>() else {
        return DEFAULT_LOG_SIZE_MB;
    };

    let unit_bytes = match unit_part.as_str() {
        "B" => B,
        "K" | "KB" => K,
        "M" | "MB" => M,
        "G" | "GB" => G,
        "T" | "TB" => T,
        "P" | "PB" => P,
        "E" | "EB" => E,
        _ => return DEFAULT_LOG_SIZE_MB,
    };

    // Use u128 to avoid overflow on large values like TB/PB/EB before dividing by MiB
    let mb = ((val as u128).saturating_mul(unit_bytes as u128) / (M as u128)) as u64;
    if mb == 0 {
        DEFAULT_LOG_SIZE_MB
    } else {
        mb
    }
}

/// Parse a Tars log rotation count string, defaulting to `10`
/// (matches TarsGo `tools.ParseLogNum`).
pub fn parse_log_num(val: &str) -> u64 {
    const DEFAULT_LOG_NUM: u64 = 10;
    val.trim().parse::<u64>().unwrap_or(DEFAULT_LOG_NUM)
}

static CACHED_LOCAL_IP: OnceLock<String> = OnceLock::new();

fn detect_local_ip() -> String {
    // Primary: UDP route probe over IPv4 (matches TarsGo `tools.GetLocalIP` using `10.0.0.1:80`;
    // UDP connect only queries the OS routing table and sends no packets).
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("10.0.0.1:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                let ip = addr.ip();
                if !ip.is_loopback() && !ip.is_unspecified() {
                    return ip.to_string();
                }
            }
        }
    }

    // Fallback: IPv6 route probe for IPv6-only hosts
    if let Ok(sock) = UdpSocket::bind("[::]:0") {
        if sock.connect("[2001:4860:4860::8888]:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                let ip = addr.ip();
                if !ip.is_loopback() && !ip.is_unspecified() {
                    return ip.to_string();
                }
            }
        }
    }

    // Last resort: check non-loopback IPv4/IPv6 via fallback target
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
        if sock.connect("192.0.2.1:80").is_ok() {
            if let Ok(addr) = sock.local_addr() {
                let ip = addr.ip();
                if matches!(ip, IpAddr::V4(_) | IpAddr::V6(_))
                    && !ip.is_loopback()
                    && !ip.is_unspecified()
                {
                    return ip.to_string();
                }
            }
        }
    }

    "0.0.0.0".to_string()
}

/// Return the cached local non-loopback IPv4/IPv6 address (or `"0.0.0.0"` if unavailable),
/// matching TarsGo `tools.GetLocalIP()`.
pub fn get_local_ip() -> String {
    CACHED_LOCAL_IP.get_or_init(detect_local_ip).clone()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_CONF: &str = r#"
<taf>
        <application>
                container=taf.MMGR.NetClip.P3
                isdocker=y
                enableset=N
                setdivision=..
                <server>
                        # comment line
                        node=Docker.DCNode.ServerObj@tcp -h 100.97.11.84 -p 9931 -t 180000
                        app=MMGR
                        server=NetClip
                        localip=100.97.11.84
                        netthread=2
                        basepath=/usr/local/app/taf/MMGR.NetClip/bin/
                        datapath=/usr/local/app/taf/MMGR.NetClip/data/
                        logpath=/usr/local/app/taf/app_log/
                        logsize=15M
                        config=taf.tafconfig.ConfigObj
                        notify=taf.tafnotify.NotifyObj
                        log=taf.taflog.LogObj
                        local=tcp -h 127.0.0.1 -p 10239 -t 30000
                        <MMGR.NetClip.clipServerObjAdapter>
                                allow
                                endpoint=tcp -h 100.97.11.84 -p 10240 -t 6000000
                                handlegroup=MMGR.NetClip.clipServerObjAdapter
                                maxconns=200000
                                protocol=not_taf
                                queuecap=10000
                                queuetimeout=60000
                                servant=MMGR.NetClip.clipServerObj
                                threads=1
                        </MMGR.NetClip.clipServerObjAdapter>
                        <MMGR.NetClip.clipServerObjAdapter>
                                allow
                                endpoint=tcp -h 100.97.11.84 -p 10240 -t 6000000
                                maxconns=200000
                                protocol=not_taf
                                queuecap=10000
                                queuetimeout=60000
                                servant=MMGR.NetClip.clipServerObj
                                threads=2
                        </MMGR.NetClip.clipServerObjAdapter>
                </server>
                <client>
                        isgray=N
                        locator=Docker.DockerRegistry.QueryObj@tcp -h 10.173.5.41 -p 9903 -t 50000:tcp -h 100.107.177.31 -p 9903 -t 50000
                        sync-invoke-timeout=5000
                        async-invoke-timeout=20000
                        refresh-endpoint-interval=60000
                        stat=taf.tafstat.StatObj
                        property=taf.tafproperty.PropertyObj
                        report-interval=30000
                        sample-rate=1000
                        max-sample-count=100
                        modulename=MMGR.NetClip
                </client>
        </application>
        <nodes>
            172.6.8.11
            172.6.8.12
            172.6.8.13
        </nodes>
</taf>

<taf>
        <application>
                container=taf.MMGR.NetClip.P3_test
                <client>
                        isgray=Y
                        test_add_node=xxxx
                        sample-rate=999
                </client>
        </application>
</taf>
"#;

    #[test]
    fn test_conf_parse_mmgr_style() {
        let conf = Conf::from_string(SAMPLE_CONF).unwrap();

        // Repeated root/nested blocks merge; later keys override earlier ones
        assert_eq!(
            conf.get_string("/taf/application<container>"),
            "taf.MMGR.NetClip.P3_test"
        );
        assert_eq!(conf.get_string("/taf/application/client<isgray>"), "Y");
        assert_eq!(
            conf.get_string("/taf/application/client<test_add_node>"),
            "xxxx"
        );
        assert_eq!(conf.get_int("/taf/application/client<sample-rate>"), 999);
        assert_eq!(
            conf.get_int("/taf/application/client<async-invoke-timeout>"),
            20000
        );

        // Path query supports both `/A/B/C<k>` and `/A/B/C/<k>`
        assert_eq!(
            conf.get_string("/taf/application/server<node>"),
            "Docker.DCNode.ServerObj@tcp -h 100.97.11.84 -p 9931 -t 180000"
        );
        assert_eq!(
            conf.get_string("/taf/application/client/<locator>"),
            "Docker.DockerRegistry.QueryObj@tcp -h 10.173.5.41 -p 9903 -t 50000:tcp -h 100.107.177.31 -p 9903 -t 50000"
        );

        // Repeated adapter block merges and appears once in get_domain
        let domains = conf.get_domain("/taf/application/server");
        assert_eq!(domains, vec!["MMGR.NetClip.clipServerObjAdapter"]);
        assert_eq!(
            conf.get_int("/taf/application/server/MMGR.NetClip.clipServerObjAdapter<threads>"),
            2
        );
        // Preserved from first adapter block after merge
        assert_eq!(
            conf.get_string("/taf/application/server/MMGR.NetClip.clipServerObjAdapter<handlegroup>"),
            "MMGR.NetClip.clipServerObjAdapter"
        );

        // Domain lines (e.g. IP list without '=')
        assert_eq!(
            conf.get_domain_line("/taf/nodes"),
            vec!["172.6.8.11", "172.6.8.12", "172.6.8.13"]
        );

        // get_map & get_domain_key
        let smap = conf.get_map("/taf/application/server/");
        assert_eq!(smap.get("app").map(String::as_str), Some("MMGR"));
        assert_eq!(smap.get("logsize").map(String::as_str), Some("15M"));
        let keys = conf.get_domain_key("/taf/application/server");
        assert!(keys.contains(&"node".to_string()));
        assert!(!keys.contains(&"MMGR.NetClip.clipServerObjAdapter".to_string()));
    }

    #[test]
    fn test_conf_typed_getters_and_defaults() {
        let conf = Conf::from_string(
            r#"
            <tars>
                <test>
                    flag_true=true
                    flag_one=1
                    flag_false=FALSE
                    flag_bad=notabool
                    num=42
                    neg=-7
                    ratio=0.75
                    eq_in_val=a=b=c
                </test>
            </tars>
            "#,
        )
        .unwrap();

        assert_eq!(conf.get_string_with_def("/tars/test<missing>", "def"), "def");
        assert_eq!(conf.get_string("/tars/test<eq_in_val>"), "a=b=c");
        assert_eq!(conf.get_int_with_def("/tars/test<num>", 0), 42);
        assert_eq!(conf.get_int32_with_def("/tars/test<neg>", 0), -7);
        assert_eq!(conf.get_int32_with_def("/tars/test<missing>", 99), 99);
        assert!(conf.get_bool_with_def("/tars/test<flag_true>", false));
        assert!(conf.get_bool_with_def("/tars/test<flag_one>", false));
        assert!(!conf.get_bool_with_def("/tars/test<flag_false>", true));
        assert!(conf.get_bool_with_def("/tars/test<flag_bad>", true));
        assert!((conf.get_float_with_def("/tars/test<ratio>", 0.0) - 0.75).abs() < 1e-9);
        assert!((conf.get_float_with_def("/tars/test<missing>", 1.5) - 1.5).abs() < 1e-9);
    }

    #[test]
    fn test_conf_mismatched_end_tag_errors() {
        let err = Conf::from_string("<tars><a>x=1</b></tars>").unwrap_err();
        assert!(err.to_string().contains("xml end not match"));
    }

    #[test]
    fn test_conf_init_from_file() {
        let tmp_path = std::env::temp_dir().join(format!(
            "tars_util_conf_test_{}.conf",
            std::process::id()
        ));
        std::fs::write(&tmp_path, "<tars><k>v=hello</k></tars>").unwrap();
        let conf = Conf::from_file(&tmp_path).unwrap();
        assert_eq!(conf.get_string("/tars/k<v>"), "hello");
        let _ = std::fs::remove_file(&tmp_path);
    }

    #[test]
    fn test_parse_log_size_mb() {
        assert_eq!(parse_log_size_mb(""), 100);
        assert_eq!(parse_log_size_mb("15M"), 15);
        assert_eq!(parse_log_size_mb("100MB"), 100);
        assert_eq!(parse_log_size_mb("1G"), 1024);
        assert_eq!(parse_log_size_mb("2GB"), 2048);
        assert_eq!(parse_log_size_mb("1T"), 1024 * 1024);
        assert_eq!(parse_log_size_mb("512K"), 100); // < 1MB -> default 100
        assert_eq!(parse_log_size_mb("2048KB"), 2);
        assert_eq!(parse_log_size_mb("15728640"), 15); // 15 * 1024 * 1024 bytes
        assert_eq!(parse_log_size_mb("100"), 100); // < 1MB bytes -> default 100
        assert_eq!(parse_log_size_mb("10 m"), 10);
        assert_eq!(parse_log_size_mb("invalid"), 100);
    }

    #[test]
    fn test_parse_log_num() {
        assert_eq!(parse_log_num(""), 10);
        assert_eq!(parse_log_num("20"), 20);
        assert_eq!(parse_log_num("abc"), 10);
    }

    #[test]
    fn test_get_local_ip() {
        let ip = get_local_ip();
        assert!(!ip.is_empty());
        assert!(ip.parse::<IpAddr>().is_ok(), "Invalid IP: {}", ip);
    }
}
