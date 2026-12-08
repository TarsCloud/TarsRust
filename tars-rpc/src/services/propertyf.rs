//! PropertyF custom metrics aggregation and periodic batch reporting,
//! aligned with `TarsGo/tars/propertyf.go`.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use parking_lot::{Mutex, RwLock};
use tokio::sync::watch;
use tokio::task::JoinHandle;
use tracing::error;

use crate::communicator::Communicator;
use crate::servant::ServantProxy;
use tars_core::codec::{Buffer, Reader};
use tars_core::{Context, Result};
use tars_protocol::protocol::propertyf::{
    encode_prop_map, StatPropInfo, StatPropMsgBody, StatPropMsgHead, PROPERTY_REPORT_PROP_MSG,
};
use tars_util::util::conf::get_local_ip;
use tars_util::ServerConfig;

/// Maximum number of property entries per `reportPropMsg` RPC batch
/// (matching `TarsGo/tars/propertyf.go:427`).
pub const PROPERTY_REPORT_BATCH_SIZE: usize = 20;

/// Sentinel initial value for [`Max`] policy (matching `TarsGo/tars/propertyf.go:151`).
pub const MAX_INIT_VALUE: i64 = -9_999_999;

/// Property aggregation policy kind (matching `TarsGo/tars/propertyf.go:17-46`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReportPolicy {
    Sum,
    Avg,
    Distr,
    Max,
    Min,
    Count,
}

impl ReportPolicy {
    /// Wire policy string expected by `tarsproperty`.
    pub fn as_str(self) -> &'static str {
        match self {
            ReportPolicy::Sum => "Sum",
            ReportPolicy::Avg => "Avg",
            ReportPolicy::Distr => "Distr",
            ReportPolicy::Max => "Max",
            ReportPolicy::Min => "Min",
            ReportPolicy::Count => "Count",
        }
    }
}

/// Trait implemented by all property aggregation policies (`Sum`, `Avg`, `Max`, `Min`, `Count`, `Distr`).
pub trait PropertyPolicy: Send + Sync {
    /// Policy kind.
    fn policy(&self) -> ReportPolicy;

    /// Wire policy name sent in `StatPropInfo::policy`.
    fn name(&self) -> &'static str {
        self.policy().as_str()
    }

    /// Record a new sample value.
    fn set(&self, val: i64);

    /// Read the aggregated result as a string and reset internal state for the next window.
    fn get(&self) -> String;

    /// Whether `val` represents the empty/default state that should be omitted from reporting.
    fn is_default(&self, val: &str) -> bool;
}

/// Sum aggregation policy.
pub struct Sum {
    data: Mutex<i64>,
}

impl Default for Sum {
    fn default() -> Self {
        Self::new()
    }
}

impl Sum {
    pub fn new() -> Self {
        Self {
            data: Mutex::new(0),
        }
    }
}

impl PropertyPolicy for Sum {
    fn policy(&self) -> ReportPolicy {
        ReportPolicy::Sum
    }

    fn set(&self, val: i64) {
        *self.data.lock() += val;
    }

    fn get(&self) -> String {
        let mut guard = self.data.lock();
        let out = guard.to_string();
        *guard = 0;
        out
    }

    fn is_default(&self, val: &str) -> bool {
        val == "0"
    }
}

/// Average aggregation policy.
pub struct Avg {
    state: Mutex<(i64, i64)>, // (sum, count)
}

impl Default for Avg {
    fn default() -> Self {
        Self::new()
    }
}

impl Avg {
    pub fn new() -> Self {
        Self {
            state: Mutex::new((0, 0)),
        }
    }
}

impl PropertyPolicy for Avg {
    fn policy(&self) -> ReportPolicy {
        ReportPolicy::Avg
    }

    fn set(&self, val: i64) {
        let mut guard = self.state.lock();
        guard.0 += val;
        guard.1 += 1;
    }

    fn get(&self) -> String {
        let mut guard = self.state.lock();
        let (sum, count) = *guard;
        *guard = (0, 0);
        if count == 0 {
            return "0".to_string();
        }
        let avg = (sum as f64) / (count as f64);
        if (avg.fract()).abs() < f64::EPSILON {
            format!("{}", avg as i64)
        } else {
            format!("{}", avg)
        }
    }

    fn is_default(&self, val: &str) -> bool {
        val == "0"
    }
}

/// Maximum aggregation policy.
pub struct Max {
    data: Mutex<i64>,
}

impl Default for Max {
    fn default() -> Self {
        Self::new()
    }
}

impl Max {
    pub fn new() -> Self {
        Self {
            data: Mutex::new(MAX_INIT_VALUE),
        }
    }
}

impl PropertyPolicy for Max {
    fn policy(&self) -> ReportPolicy {
        ReportPolicy::Max
    }

    fn set(&self, val: i64) {
        let mut guard = self.data.lock();
        if val > *guard {
            *guard = val;
        }
    }

    fn get(&self) -> String {
        let mut guard = self.data.lock();
        let out = guard.to_string();
        *guard = MAX_INIT_VALUE;
        out
    }

    fn is_default(&self, val: &str) -> bool {
        val == "-9999999"
    }
}

/// Minimum aggregation policy (matches `TarsGo/tars/propertyf.go:183-221`).
pub struct Min {
    data: Mutex<i64>,
}

impl Default for Min {
    fn default() -> Self {
        Self::new()
    }
}

impl Min {
    pub fn new() -> Self {
        Self {
            data: Mutex::new(0),
        }
    }
}

impl PropertyPolicy for Min {
    fn policy(&self) -> ReportPolicy {
        ReportPolicy::Min
    }

    fn set(&self, val: i64) {
        let mut guard = self.data.lock();
        if *guard == 0 || (*guard > val && val != 0) {
            *guard = val;
        }
    }

    fn get(&self) -> String {
        let mut guard = self.data.lock();
        let out = guard.to_string();
        *guard = 0;
        out
    }

    fn is_default(&self, val: &str) -> bool {
        val == "0"
    }
}

/// Count aggregation policy (counts number of reported samples).
pub struct Count {
    data: Mutex<i64>,
}

impl Default for Count {
    fn default() -> Self {
        Self::new()
    }
}

impl Count {
    pub fn new() -> Self {
        Self {
            data: Mutex::new(0),
        }
    }
}

impl PropertyPolicy for Count {
    fn policy(&self) -> ReportPolicy {
        ReportPolicy::Count
    }

    fn set(&self, _val: i64) {
        *self.data.lock() += 1;
    }

    fn get(&self) -> String {
        let mut guard = self.data.lock();
        let out = guard.to_string();
        *guard = 0;
        out
    }

    fn is_default(&self, val: &str) -> bool {
        val == "0"
    }
}

/// Distribution (histogram bucket) aggregation policy (matches `TarsGo/tars/propertyf.go:224-273`).
pub struct Distr {
    data_range: Vec<i64>,
    result: Mutex<Vec<i64>>,
}

impl Distr {
    /// Create a new `Distr` policy from bucket boundaries (automatically deduplicated and sorted).
    pub fn new(mut ranges: Vec<i64>) -> Self {
        ranges.sort_unstable();
        ranges.dedup();
        let len = ranges.len();
        Self {
            data_range: ranges,
            result: Mutex::new(vec![0; len]),
        }
    }

    /// Bucket boundaries (sorted, unique).
    pub fn ranges(&self) -> &[i64] {
        &self.data_range
    }

    /// Find upper-bound bucket index matching `TarsGo/tars/util/tools/upperbound.go`.
    fn upper_bound(&self, val: i64) -> Option<usize> {
        if self.data_range.is_empty() {
            return None;
        }
        for (i, &boundary) in self.data_range.iter().enumerate() {
            if val <= boundary {
                return Some(i);
            }
        }
        Some(self.data_range.len() - 1)
    }
}

impl PropertyPolicy for Distr {
    fn policy(&self) -> ReportPolicy {
        ReportPolicy::Distr
    }

    fn set(&self, val: i64) {
        if let Some(idx) = self.upper_bound(val) {
            let mut counts = self.result.lock();
            counts[idx] += 1;
        }
    }

    fn get(&self) -> String {
        let mut counts = self.result.lock();
        if self.data_range.is_empty() {
            return String::new();
        }
        let mut out = String::new();
        for (i, (&boundary, count)) in self.data_range.iter().zip(counts.iter_mut()).enumerate() {
            if i != 0 {
                out.push(',');
            }
            out.push_str(&boundary.to_string());
            out.push('|');
            out.push_str(&count.to_string());
            *count = 0;
        }
        out
    }

    fn is_default(&self, val: &str) -> bool {
        val.is_empty()
    }
}

/// Named property metric holding one or more aggregation policies.
pub struct PropertyReport {
    key: String,
    policies: RwLock<Vec<Arc<dyn PropertyPolicy>>>,
}

impl PropertyReport {
    /// Create a new `PropertyReport` for `key` with the given policies.
    pub fn new(key: impl Into<String>, policies: Vec<Arc<dyn PropertyPolicy>>) -> Self {
        let report = Self {
            key: key.into(),
            policies: RwLock::new(Vec::new()),
        };
        for p in policies {
            report.add_policy(p);
        }
        report
    }

    /// Property name.
    pub fn key(&self) -> &str {
        &self.key
    }

    /// Register or replace a policy of the same [`ReportPolicy`] kind.
    pub fn add_policy(&self, policy: Arc<dyn PropertyPolicy>) {
        let kind = policy.policy();
        let mut guard = self.policies.write();
        if let Some(slot) = guard.iter_mut().find(|p| p.policy() == kind) {
            *slot = policy;
        } else {
            guard.push(policy);
        }
    }

    /// Ensure a policy of kind `kind` exists (initializing via `factory` if absent) and apply `val`.
    fn set_policy_value<F>(&self, kind: ReportPolicy, factory: F, val: i64)
    where
        F: FnOnce() -> Arc<dyn PropertyPolicy>,
    {
        if let Some(existing) = self
            .policies
            .read()
            .iter()
            .find(|p| p.policy() == kind)
            .cloned()
        {
            existing.set(val);
            return;
        }
        let policy = {
            let mut guard = self.policies.write();
            if let Some(existing) = guard.iter().find(|p| p.policy() == kind).cloned() {
                existing
            } else {
                let created = factory();
                guard.push(Arc::clone(&created));
                created
            }
        };
        policy.set(val);
    }

    /// Report a sample value to all policies attached to this property.
    pub fn report(&self, val: i64) {
        let snapshot: Vec<Arc<dyn PropertyPolicy>> = self.policies.read().clone();
        for p in snapshot {
            p.set(val);
        }
    }

    /// Drain all policies and produce a `StatPropMsgBody` containing non-default entries.
    pub fn collect(&self) -> StatPropMsgBody {
        let snapshot: Vec<Arc<dyn PropertyPolicy>> = self.policies.read().clone();
        let mut v_info = Vec::with_capacity(snapshot.len());
        for p in snapshot {
            let value = p.get();
            if p.is_default(&value) {
                continue;
            }
            v_info.push(StatPropInfo {
                policy: p.name().to_string(),
                value,
            });
        }
        StatPropMsgBody { v_info }
    }
}

/// Encode `PropertyF::reportPropMsg(map<StatPropMsgHead, StatPropMsgBody> statmsg)`
/// request arguments (tag 1 = map).
pub fn encode_report_prop_msg_req(
    stats: &HashMap<StatPropMsgHead, StatPropMsgBody>,
) -> Result<Vec<u8>> {
    let mut buf = Buffer::new();
    encode_prop_map(&mut buf, stats, 1)?;
    Ok(buf.to_bytes())
}

/// Decode `PropertyF::reportPropMsg` return value (tag 0 = `i32`).
pub fn decode_report_prop_msg_rsp(data: &[u8]) -> Result<i32> {
    if data.is_empty() {
        return Ok(0);
    }
    let mut reader = Reader::new(data);
    reader.read_int32(0, true)
}

/// Manages [`PropertyReport`] metrics and periodically reports them in batches of 20
/// to `tars.tarsproperty.PropertyObj`.
pub struct PropertyReportHelper {
    comm: Option<Arc<Communicator>>,
    property_obj: String,
    proxy: RwLock<Option<Arc<ServantProxy>>>,
    reports: RwLock<HashMap<String, Arc<PropertyReport>>>,
    module_name: String,
    local_ip: String,
    enable_set: bool,
    set_division: String,
    container: String,
    report_interval: Duration,
}

impl PropertyReportHelper {
    /// Create a new `PropertyReportHelper` using `comm` and `property_obj`.
    pub fn new(comm: Arc<Communicator>, property_obj: impl Into<String>) -> Self {
        let property_obj = property_obj.into();
        let module_name = comm.config().module_name;
        let initial_proxy = if property_obj.is_empty() {
            None
        } else {
            comm.string_to_proxy(&property_obj).ok()
        };
        Self {
            comm: Some(comm),
            property_obj,
            proxy: RwLock::new(initial_proxy),
            reports: RwLock::new(HashMap::new()),
            module_name,
            local_ip: get_local_ip(),
            enable_set: false,
            set_division: String::new(),
            container: String::new(),
            report_interval: Duration::from_secs(10),
        }
    }

    /// Create a `PropertyReportHelper` initialized from a [`ServerConfig`].
    pub fn with_server_config(
        comm: Arc<Communicator>,
        property_obj: impl Into<String>,
        cfg: &ServerConfig,
    ) -> Self {
        let mut helper = Self::new(comm, property_obj);
        if !cfg.app.is_empty() && !cfg.server.is_empty() {
            helper.module_name = format!("{}.{}", cfg.app, cfg.server);
        }
        if !cfg.local_ip.is_empty() {
            helper.local_ip = cfg.local_ip.clone();
        }
        helper.enable_set = cfg.enable_set;
        helper.set_division = cfg.set_division.clone();
        helper.container = cfg.container.clone();
        helper.report_interval = cfg.property_report_interval_duration().max(Duration::from_millis(50));
        helper
    }

    /// Create a `PropertyReportHelper` directly bound to an existing `ServantProxy`.
    pub fn with_proxy(
        proxy: Arc<ServantProxy>,
        module_name: impl Into<String>,
        local_ip: impl Into<String>,
    ) -> Self {
        Self {
            comm: None,
            property_obj: proxy.name().to_string(),
            proxy: RwLock::new(Some(proxy)),
            reports: RwLock::new(HashMap::new()),
            module_name: module_name.into(),
            local_ip: local_ip.into(),
            enable_set: false,
            set_division: String::new(),
            container: String::new(),
            report_interval: Duration::from_secs(10),
        }
    }

    /// Configure periodic reporting interval.
    pub fn with_report_interval(mut self, interval: Duration) -> Self {
        self.report_interval = interval.max(Duration::from_millis(10));
        self
    }

    /// Configure SET routing metadata for reported property headers.
    pub fn with_set(mut self, set_division: impl Into<String>) -> Self {
        let s = set_division.into();
        self.enable_set = !s.is_empty();
        self.set_division = s;
        self
    }

    /// Get or create a [`PropertyReport`] for `key` and attach the given `policies`.
    pub fn create_property_report(
        &self,
        key: &str,
        policies: Vec<Arc<dyn PropertyPolicy>>,
    ) -> Arc<PropertyReport> {
        let report = self.get_property_report(key);
        for p in policies {
            report.add_policy(p);
        }
        report
    }

    /// Get an existing [`PropertyReport`] for `key`, or create and register a new one.
    pub fn get_property_report(&self, key: &str) -> Arc<PropertyReport> {
        if let Some(existing) = self.reports.read().get(key).cloned() {
            return existing;
        }
        let mut guard = self.reports.write();
        guard
            .entry(key.to_string())
            .or_insert_with(|| Arc::new(PropertyReport::new(key, Vec::new())))
            .clone()
    }

    /// Add or replace an existing [`PropertyReport`].
    pub fn add_to_report(&self, report: Arc<PropertyReport>) {
        self.reports.write().insert(report.key.clone(), report);
    }

    /// Convenience helper matching TarsGo `ReportSum`.
    pub fn report_sum(&self, key: &str, val: i64) {
        self.get_property_report(key)
            .set_policy_value(ReportPolicy::Sum, || Arc::new(Sum::new()), val);
    }

    /// Convenience helper matching TarsGo `ReportAvg`.
    pub fn report_avg(&self, key: &str, val: i64) {
        self.get_property_report(key)
            .set_policy_value(ReportPolicy::Avg, || Arc::new(Avg::new()), val);
    }

    /// Convenience helper matching TarsGo `ReportMax`.
    pub fn report_max(&self, key: &str, val: i64) {
        self.get_property_report(key)
            .set_policy_value(ReportPolicy::Max, || Arc::new(Max::new()), val);
    }

    /// Convenience helper matching TarsGo `ReportMin`.
    pub fn report_min(&self, key: &str, val: i64) {
        self.get_property_report(key)
            .set_policy_value(ReportPolicy::Min, || Arc::new(Min::new()), val);
    }

    /// Convenience helper matching TarsGo `ReportCount`.
    pub fn report_count(&self, key: &str, val: i64) {
        self.get_property_report(key)
            .set_policy_value(ReportPolicy::Count, || Arc::new(Count::new()), val);
    }

    /// Convenience helper matching TarsGo `ReportDistr`.
    pub fn report_distr(&self, key: &str, ranges: Vec<i64>, val: i64) {
        self.get_property_report(key).set_policy_value(
            ReportPolicy::Distr,
            move || Arc::new(Distr::new(ranges)),
            val,
        );
    }

    /// Build the base `StatPropMsgHead` template (matching `TarsGo/tars/propertyf.go:349-363`).
    fn build_base_head(&self) -> StatPropMsgHead {
        let mut head = StatPropMsgHead {
            module_name: self.module_name.clone(),
            ip: self.local_ip.clone(),
            property_name: String::new(),
            set_name: String::new(),
            set_area: String::new(),
            set_id: String::new(),
            s_container: self.container.clone(),
            i_property_ver: 2,
        };
        if self.enable_set && !self.set_division.is_empty() {
            let parts: Vec<&str> = self.set_division.split('.').collect();
            if parts.len() == 3 {
                head.module_name = format!("{}.{}{}{}", head.module_name, parts[0], parts[1], parts[2]);
                head.set_name = parts[0].to_string();
                head.set_area = parts[1].to_string();
                head.set_id = parts[2].to_string();
            }
        }
        head
    }

    /// Drain all registered properties and partition non-empty entries into batches of at most
    /// [`PROPERTY_REPORT_BATCH_SIZE`] (20) entries.
    pub fn build_report_batches(&self) -> Vec<HashMap<StatPropMsgHead, StatPropMsgBody>> {
        let base_head = self.build_base_head();
        let reports: Vec<Arc<PropertyReport>> = self.reports.read().values().cloned().collect();

        let mut batches = Vec::new();
        let mut current: HashMap<StatPropMsgHead, StatPropMsgBody> = HashMap::new();

        for report in reports {
            let body = report.collect();
            if body.v_info.is_empty() {
                continue;
            }
            let mut head = base_head.clone();
            head.property_name = report.key.clone();
            current.insert(head, body);

            if current.len() >= PROPERTY_REPORT_BATCH_SIZE {
                batches.push(std::mem::take(&mut current));
            }
        }

        if !current.is_empty() {
            batches.push(current);
        }

        batches
    }

    async fn resolve_proxy(&self) -> Result<Option<Arc<ServantProxy>>> {
        if let Some(proxy) = self.proxy.read().clone() {
            return Ok(Some(proxy));
        }
        if self.property_obj.is_empty() {
            return Ok(None);
        }
        let Some(ref comm) = self.comm else {
            return Ok(None);
        };
        let proxy = comm.string_to_proxy_async(&self.property_obj).await?;
        *self.proxy.write() = Some(Arc::clone(&proxy));
        Ok(Some(proxy))
    }

    fn client_context(&self) -> HashMap<String, String> {
        self.comm
            .as_ref()
            .map(|c| c.config().context)
            .unwrap_or_default()
    }

    /// Collect all accumulated property metrics and send them in batches of 20 via `reportPropMsg`.
    /// Returns the number of batches sent.
    pub async fn report_to_server(&self) -> Result<usize> {
        let batches = self.build_report_batches();
        if batches.is_empty() {
            return Ok(0);
        }

        let Some(proxy) = self.resolve_proxy().await? else {
            return Ok(0);
        };

        let context = self.client_context();
        let mut sent = 0;
        for batch in batches {
            let payload = encode_report_prop_msg_req(&batch)?;
            match proxy
                .invoke(
                    Context::new(),
                    PROPERTY_REPORT_PROP_MSG,
                    payload,
                    HashMap::new(),
                    context.clone(),
                )
                .await
            {
                Ok(rsp) => {
                    let _ = decode_report_prop_msg_rsp(&rsp.s_buffer)?;
                    sent += 1;
                }
                Err(e) => {
                    error!(err = %e, "Send to property server failed");
                    return Err(e);
                }
            }
        }
        Ok(sent)
    }

    /// Spawn a periodic background reporting task that flushes every `report_interval`
    /// and performs a final flush when `shutdown` signals `true` or closes.
    pub fn spawn_background_reporter(
        self: &Arc<Self>,
        mut shutdown: watch::Receiver<bool>,
    ) -> JoinHandle<()> {
        let helper = Arc::clone(self);
        let interval = self.report_interval;
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            // Skip immediate first tick at t=0.
            ticker.tick().await;
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        if let Err(e) = helper.report_to_server().await {
                            error!(err = %e, "Periodic property report failed");
                        }
                    }
                    res = shutdown.changed() => {
                        if res.is_err() || *shutdown.borrow() {
                            let _ = helper.report_to_server().await;
                            break;
                        }
                    }
                }
            }
        })
    }
}
