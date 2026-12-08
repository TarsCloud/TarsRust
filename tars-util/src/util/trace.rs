//! Distributed call-chain tracing (`TarsTrace`) aligned with TarsGo
//! (`tars/util/trace/trace.go` and `tars/util/trace/id_generator.go`).

use std::fmt::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use parking_lot::Mutex;
use rand::{rngs::StdRng, RngCore, SeedableRng};

/// Span event types matching TarsGo `trace.SpanType`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SpanType {
    /// Client Send
    Cs = 1,
    /// Client Receive
    Cr = 2,
    /// Server Receive
    Sr = 4,
    /// Server Send
    Ss = 8,
    /// Trace Start (local custom span start)
    Ts = 9,
    /// Trace End (local custom span end)
    Te = 10,
}

impl SpanType {
    pub fn as_u8(self) -> u8 {
        self as u8
    }

    pub fn annotation(self) -> &'static str {
        match self {
            SpanType::Cs => ANNOTATION_CS,
            SpanType::Cr => ANNOTATION_CR,
            SpanType::Sr => ANNOTATION_SR,
            SpanType::Ss => ANNOTATION_SS,
            SpanType::Ts => ANNOTATION_TS,
            SpanType::Te => ANNOTATION_TE,
        }
    }
}

// TarsGo-style constant aliases
pub const EST_CS: SpanType = SpanType::Cs;
pub const EST_CR: SpanType = SpanType::Cr;
pub const EST_SR: SpanType = SpanType::Sr;
pub const EST_SS: SpanType = SpanType::Ss;
pub const EST_TS: SpanType = SpanType::Ts;
pub const EST_TE: SpanType = SpanType::Te;

pub const ANNOTATION_TS: &str = "ts";
pub const ANNOTATION_TE: &str = "te";
pub const ANNOTATION_CS: &str = "cs";
pub const ANNOTATION_CR: &str = "cr";
pub const ANNOTATION_SR: &str = "sr";
pub const ANNOTATION_SS: &str = "ss";

/// Marker emitted when a serialized RPC parameter exceeds `param_max_len`.
pub const TRACE_PARAM_OVER_MAX_LEN: &str = "{\"trace_param_over_max_len\":true}";

/// Whether RPC parameters should be logged in a trace span (`trace.NeedParam`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum NeedParam {
    /// Do not output parameters
    No = 0,
    /// Output parameters normally
    Normal = 1,
    /// Parameter length exceeded limit; output `TRACE_PARAM_OVER_MAX_LEN`
    OverMaxLen = 2,
}

pub const ENP_NO: NeedParam = NeedParam::No;
pub const ENP_NORMAL: NeedParam = NeedParam::Normal;
pub const ENP_OVER_MAX_LEN: NeedParam = NeedParam::OverMaxLen;

/// Default maximum trace parameter length in KB (1 KB, matching TarsGo `traceParamMaxLen = 1`).
static TRACE_PARAM_MAX_LEN: AtomicUsize = AtomicUsize::new(1);

/// Set the global default max parameter length in KB (capped below 10 MB = 10240 KB).
pub fn set_trace_param_max_len(len_kb: usize) {
    if len_kb < 1024 * 10 {
        TRACE_PARAM_MAX_LEN.store(len_kb, Ordering::Relaxed);
    }
}

/// Get the global default max parameter length in KB.
pub fn get_trace_param_max_len() -> usize {
    TRACE_PARAM_MAX_LEN.load(Ordering::Relaxed)
}

/// Thread-safe random 128-bit TraceID / 64-bit SpanID generator matching `id_generator.go`.
pub struct RandomIdGenerator {
    rng: Mutex<StdRng>,
}

impl Default for RandomIdGenerator {
    fn default() -> Self {
        Self::new()
    }
}

impl RandomIdGenerator {
    pub fn new() -> Self {
        Self {
            rng: Mutex::new(StdRng::from_entropy()),
        }
    }

    /// Generate a non-zero 64-bit SpanID encoded as 16 lowercase hex characters.
    pub fn new_span_id(&self) -> String {
        let mut sid = [0u8; 8];
        let mut rng = self.rng.lock();
        loop {
            rng.fill_bytes(&mut sid);
            if sid.iter().any(|&b| b != 0) {
                break;
            }
        }
        encode_hex(&sid)
    }

    /// Generate a non-zero 128-bit TraceID encoded as 32 lowercase hex characters.
    pub fn new_trace_id(&self) -> String {
        let mut tid = [0u8; 16];
        let mut rng = self.rng.lock();
        loop {
            rng.fill_bytes(&mut tid);
            if tid.iter().any(|&b| b != 0) {
                break;
            }
        }
        encode_hex(&tid)
    }

    /// Generate a non-zero `(trace_id, span_id)` pair.
    pub fn new_ids(&self) -> (String, String) {
        let mut tid = [0u8; 16];
        let mut sid = [0u8; 8];
        let mut rng = self.rng.lock();
        loop {
            rng.fill_bytes(&mut tid);
            if tid.iter().any(|&b| b != 0) {
                break;
            }
        }
        loop {
            rng.fill_bytes(&mut sid);
            if sid.iter().any(|&b| b != 0) {
                break;
            }
        }
        (encode_hex(&tid), encode_hex(&sid))
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        let _ = write!(s, "{:02x}", b);
    }
    s
}

static ID_GENERATOR: std::sync::OnceLock<RandomIdGenerator> = std::sync::OnceLock::new();

fn global_id_generator() -> &'static RandomIdGenerator {
    ID_GENERATOR.get_or_init(RandomIdGenerator::new)
}

/// Generate a non-zero 128-bit TraceID (32 hex chars).
pub fn new_trace_id() -> String {
    global_id_generator().new_trace_id()
}

/// Generate a non-zero 64-bit SpanID (16 hex chars).
pub fn new_span_id() -> String {
    global_id_generator().new_span_id()
}

/// Generate a non-zero `(trace_id, span_id)` pair.
pub fn new_ids() -> (String, String) {
    global_id_generator().new_ids()
}

/// Call-chain span context matching TarsGo `trace.SpanContext`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpanContext {
    /// Bitmask in `0..=15` controlling parameter output for CS (1), CR (2), SR (4), SS (8).
    trace_type: i32,
    /// Maximum parameter length in KB before substituting `TRACE_PARAM_OVER_MAX_LEN`.
    param_max_len: usize,
    trace_id: String,
    span_id: String,
    parent_span_id: String,
}

impl Default for SpanContext {
    fn default() -> Self {
        Self::new()
    }
}

impl SpanContext {
    pub fn new() -> Self {
        Self {
            trace_type: 0,
            param_max_len: 1,
            trace_id: String::new(),
            span_id: String::new(),
            parent_span_id: String::new(),
        }
    }

    pub fn with_trace_key(trace_key: &str) -> Self {
        let mut sc = Self::new();
        sc.init(trace_key);
        sc
    }

    /// Initialize from a serialized Tars trace key:
    /// - 2-part RPC key: `<traceID>|<parentSpanID>`
    /// - 3-part async key: `<traceID>|<parentSpanID>|<spanID>`
    pub fn init(&mut self, trace_key: &str) -> bool {
        let parts: Vec<&str> = trace_key.split('|').collect();
        match parts.len() {
            2 => {
                self.trace_id = parts[0].to_string();
                self.parent_span_id = parts[1].to_string();
                self.span_id.clear();
                let (t, m) = init_type(&self.trace_id);
                self.trace_type = t;
                self.param_max_len = m;
                true
            }
            3 => {
                self.trace_id = parts[0].to_string();
                self.parent_span_id = parts[1].to_string();
                self.span_id = parts[2].to_string();
                let (t, m) = init_type(&self.trace_id);
                self.trace_type = t;
                self.param_max_len = m;
                true
            }
            _ => {
                self.reset();
                false
            }
        }
    }

    /// Open a new trace with the given `trace_id`.
    pub fn open(&mut self, trace_id: &str) -> bool {
        if !trace_id.is_empty() {
            self.trace_id = trace_id.to_string();
            self.parent_span_id.clear();
            self.span_id.clear();
            let (t, m) = init_type(&self.trace_id);
            self.trace_type = t;
            self.param_max_len = m;
            true
        } else {
            false
        }
    }

    /// Reset all span context fields.
    pub fn reset(&mut self) {
        self.trace_id.clear();
        self.span_id.clear();
        self.parent_span_id.clear();
        self.trace_type = 0;
        self.param_max_len = 1;
    }

    /// Generate a fresh `span_id` (and initialize `parent_span_id = span_id` if empty).
    pub fn new_span(&mut self) {
        self.span_id = new_span_id();
        if self.parent_span_id.is_empty() {
            self.parent_span_id = self.span_id.clone();
        }
    }

    /// Format span key for a given `SpanType`:
    /// - `Cs | Cr | Ts | Te`: `<traceID>|<spanID>|<parentSpanID>`
    /// - `Sr | Ss`: `<traceID>|<parentSpanID>|*`
    pub fn key(&self, es: SpanType) -> String {
        match es {
            SpanType::Cs | SpanType::Cr | SpanType::Ts | SpanType::Te => {
                format!("{}|{}|{}", self.trace_id, self.span_id, self.parent_span_id)
            }
            SpanType::Sr | SpanType::Ss => {
                format!("{}|{}|*", self.trace_id, self.parent_span_id)
            }
        }
    }

    /// Format full (`<traceID>|<spanID>|<parentSpanID>`) or compact (`<traceID>|<spanID>`) key.
    pub fn full_key(&self, full: bool) -> String {
        if full {
            format!("{}|{}|{}", self.trace_id, self.span_id, self.parent_span_id)
        } else {
            format!("{}|{}", self.trace_id, self.span_id)
        }
    }

    pub fn trace_id(&self) -> &str {
        &self.trace_id
    }

    pub fn span_id(&self) -> &str {
        &self.span_id
    }

    pub fn parent_span_id(&self) -> &str {
        &self.parent_span_id
    }

    pub fn trace_type(&self) -> i32 {
        self.trace_type
    }

    pub fn param_max_len(&self) -> usize {
        self.param_max_len
    }
}

/// Top-level `Trace` handle matching TarsGo `trace.Trace`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    call: bool,
    sc: SpanContext,
}

impl Default for Trace {
    fn default() -> Self {
        Self::new()
    }
}

impl Trace {
    pub fn new() -> Self {
        Self {
            call: false,
            sc: SpanContext::new(),
        }
    }

    pub fn set_call(&mut self, call: bool) {
        self.call = call;
    }

    pub fn call(&self) -> bool {
        self.call
    }

    pub fn get_trace_key(&self, es: SpanType) -> String {
        self.sc.key(es)
    }

    pub fn get_trace_full_key(&self, full: bool) -> String {
        self.sc.full_key(full)
    }

    pub fn span_context(&self) -> &SpanContext {
        &self.sc
    }

    pub fn span_context_mut(&mut self) -> &mut SpanContext {
        &mut self.sc
    }

    pub fn new_span(&mut self) {
        self.sc.new_span();
    }

    pub fn init_trace(&mut self, trace_key: &str) -> bool {
        self.sc.init(trace_key)
    }

    pub fn get_trace_type(&self) -> i32 {
        self.sc.trace_type()
    }

    pub fn need_trace_param(&self, es: SpanType, len: usize) -> NeedParam {
        get_need_param(es, self.sc.trace_type, len, self.sc.param_max_len)
    }

    /// Actively initiate a new call-chain trace matching TarsGo `Trace.OpenTrace`:
    /// - `trace_flag`: bitmask `0..=15` controlling CS/CR/SR/SS parameter logging
    /// - `max_len`: parameter size limit in KB (`0` uses global default)
    pub fn open_trace(&mut self, trace_flag: i32, max_len: usize) -> bool {
        let raw_id = new_trace_id();
        let trace_id = if max_len > 0 {
            format!("{:x}.{}-{}", trace_flag, max_len, raw_id)
        } else {
            format!("{:x}-{}", trace_flag, raw_id)
        };
        self.call = self.sc.open(&trace_id);
        self.call
    }
}

/// Evaluate whether parameters should be logged for a given `SpanType`, `trace_id`, and byte `len`.
pub fn need_trace_param(es: SpanType, trace_id: &str, len: usize) -> NeedParam {
    let (typ, max_len) = init_type(trace_id);
    get_need_param(es, typ, len, max_len)
}

/// Parse `trace_type` (hex 0..=15) and optional `max_len` (KB) from a prefixed `trace_id`
/// such as `f.2-ee824ad0...` or `5-ee824ad0...`, matching TarsGo `initType`.
fn init_type(tid: &str) -> (i32, usize) {
    let mut typ: i32 = 0;
    let mut max_len: usize = get_trace_param_max_len();

    if let Some(pos) = tid.find('-') {
        let prefix = &tid[..pos];
        let mut flags = prefix.split('.');
        if let Some(flag_hex) = flags.next() {
            if let Ok(parsed) = i32::from_str_radix(flag_hex, 16) {
                typ = parsed;
            }
        }
        if let Some(len_dec) = flags.next() {
            if let Ok(parsed_len) = len_dec.parse::<usize>() {
                if max_len < parsed_len {
                    max_len = parsed_len;
                }
            }
        }
    }

    if !(0..=15).contains(&typ) {
        typ = 0;
    }
    (typ, max_len)
}

fn get_need_param(es: SpanType, typ: i32, len: usize, max_len_kb: usize) -> NeedParam {
    let mapped = match es {
        SpanType::Ts => SpanType::Cs,
        SpanType::Te => SpanType::Cr,
        other => other,
    };
    if ((mapped as i32) & typ) == 0 {
        NeedParam::No
    } else if len > max_len_kb.saturating_mul(1024) {
        NeedParam::OverMaxLen
    } else {
        NeedParam::Normal
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_id_generator_lengths_and_hex() {
        let gen = RandomIdGenerator::new();
        let tid = gen.new_trace_id();
        let sid = gen.new_span_id();
        assert_eq!(tid.len(), 32);
        assert_eq!(sid.len(), 16);
        assert!(tid.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert!(sid.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

        let (t2, s2) = gen.new_ids();
        assert_eq!(t2.len(), 32);
        assert_eq!(s2.len(), 16);
        assert_ne!(tid, t2);
        assert_ne!(sid, s2);
    }

    #[test]
    fn test_span_context_init_two_and_three_parts() {
        // 3-part key from TarsGo trace.go comment
        let key3 = "f.2-ee824ad0eb4dacf56b29d230a229c584|030019ac00001079|030019ac00001080";
        let sc = SpanContext::with_trace_key(key3);
        assert_eq!(sc.trace_id(), "f.2-ee824ad0eb4dacf56b29d230a229c584");
        assert_eq!(sc.parent_span_id(), "030019ac00001079");
        assert_eq!(sc.span_id(), "030019ac00001080");
        assert_eq!(sc.trace_type(), 15);
        assert_eq!(sc.param_max_len(), 2);

        // CS/CR format: traceID|spanID|parentSpanID
        assert_eq!(
            sc.key(SpanType::Cs),
            "f.2-ee824ad0eb4dacf56b29d230a229c584|030019ac00001080|030019ac00001079"
        );
        assert_eq!(
            sc.key(SpanType::Cr),
            "f.2-ee824ad0eb4dacf56b29d230a229c584|030019ac00001080|030019ac00001079"
        );
        // SR/SS format: traceID|parentSpanID|*
        assert_eq!(
            sc.key(SpanType::Sr),
            "f.2-ee824ad0eb4dacf56b29d230a229c584|030019ac00001079|*"
        );
        assert_eq!(
            sc.key(SpanType::Ss),
            "f.2-ee824ad0eb4dacf56b29d230a229c584|030019ac00001079|*"
        );
        assert_eq!(
            sc.full_key(false),
            "f.2-ee824ad0eb4dacf56b29d230a229c584|030019ac00001080"
        );
        assert_eq!(
            sc.full_key(true),
            "f.2-ee824ad0eb4dacf56b29d230a229c584|030019ac00001080|030019ac00001079"
        );

        // 2-part RPC key
        let mut sc2 = SpanContext::new();
        assert!(sc2.init("5-abcdef0123456789abcdef0123456789|parent1234567890"));
        assert_eq!(sc2.trace_type(), 5); // CS (1) | SR (4)
        assert_eq!(sc2.span_id(), "");
        assert_eq!(sc2.parent_span_id(), "parent1234567890");

        // Invalid key resets context
        assert!(!sc2.init("invalid_no_pipe"));
        assert_eq!(sc2.trace_id(), "");
        assert_eq!(sc2.trace_type(), 0);
    }

    #[test]
    fn test_trace_open_and_need_param() {
        let mut trace = Trace::new();
        assert!(!trace.call());

        // Bitmask 0b0101 = 5 -> CS (1) and SR (4) enabled, CR (2) and SS (8) disabled; max 4 KB
        assert!(trace.open_trace(5, 4));
        assert!(trace.call());
        assert_eq!(trace.get_trace_type(), 5);
        assert!(trace.span_context().trace_id().starts_with("5.4-"));

        trace.new_span();
        assert_eq!(trace.span_context().span_id().len(), 16);
        assert_eq!(
            trace.span_context().parent_span_id(),
            trace.span_context().span_id()
        );

        assert_eq!(trace.need_trace_param(SpanType::Cs, 100), NeedParam::Normal);
        assert_eq!(trace.need_trace_param(SpanType::Ts, 100), NeedParam::Normal);
        assert_eq!(trace.need_trace_param(SpanType::Sr, 4096), NeedParam::Normal);
        assert_eq!(
            trace.need_trace_param(SpanType::Cs, 4097),
            NeedParam::OverMaxLen
        );
        assert_eq!(trace.need_trace_param(SpanType::Cr, 100), NeedParam::No);
        assert_eq!(trace.need_trace_param(SpanType::Te, 100), NeedParam::No);
        assert_eq!(trace.need_trace_param(SpanType::Ss, 100), NeedParam::No);

        // Standalone need_trace_param
        assert_eq!(
            need_trace_param(SpanType::Ss, "8.2-0123456789abcdef", 2048),
            NeedParam::Normal
        );
        assert_eq!(
            need_trace_param(SpanType::Ss, "8.2-0123456789abcdef", 2049),
            NeedParam::OverMaxLen
        );
        // Out-of-range flag (>15) treated as 0
        assert_eq!(
            need_trace_param(SpanType::Cs, "ff-0123456789abcdef", 10),
            NeedParam::No
        );
    }

    #[test]
    fn test_trace_full_key_and_annotations() {
        assert_eq!(SpanType::Cs.annotation(), "cs");
        assert_eq!(SpanType::Cr.annotation(), "cr");
        assert_eq!(SpanType::Sr.annotation(), "sr");
        assert_eq!(SpanType::Ss.annotation(), "ss");
        assert_eq!(SpanType::Ts.annotation(), "ts");
        assert_eq!(SpanType::Te.annotation(), "te");

        let mut trace = Trace::new();
        assert!(trace.open_trace(0, 0));
        assert!(trace.span_context().trace_id().starts_with("0-"));
        trace.new_span();
        let fk_short = trace.get_trace_full_key(false);
        let fk_full = trace.get_trace_full_key(true);
        assert_eq!(fk_short.split('|').count(), 2);
        assert_eq!(fk_full.split('|').count(), 3);
    }
}
