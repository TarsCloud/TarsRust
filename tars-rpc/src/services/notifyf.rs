//! NotifyF alerting and event reporting helper, aligned with `TarsGo/tars/notifyf.go`.

use std::collections::HashMap;
use std::sync::Arc;

use parking_lot::RwLock;
use tracing::{debug, error};

use crate::communicator::Communicator;
use crate::servant::ServantProxy;
use tars_core::codec::{Buffer, TarsEncode};
use tars_core::{Context, Result};
use tars_protocol::protocol::notifyf::{
    NotifyLevel as ProtoNotifyLevel, ReportInfo, ReportType, NOTIFY_REPORT_NOTIFY_INFO,
};

/// Notification severity level aligned with `TarsGo/tars/notifyf.go`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum NotifyLevel {
    Normal = 0,
    Warn = 1,
    Error = 2,
}

impl NotifyLevel {
    pub fn as_i32(self) -> i32 {
        self as i32
    }

    pub fn from_i32(val: i32) -> Self {
        match val {
            1 => NotifyLevel::Warn,
            2 => NotifyLevel::Error,
            _ => NotifyLevel::Normal,
        }
    }
}

impl From<NotifyLevel> for ProtoNotifyLevel {
    fn from(level: NotifyLevel) -> Self {
        match level {
            NotifyLevel::Normal => ProtoNotifyLevel::NotifyNormal,
            NotifyLevel::Warn => ProtoNotifyLevel::NotifyWarn,
            NotifyLevel::Error => ProtoNotifyLevel::NotifyError,
        }
    }
}

impl From<ProtoNotifyLevel> for NotifyLevel {
    fn from(level: ProtoNotifyLevel) -> Self {
        match level {
            ProtoNotifyLevel::NotifyWarn => NotifyLevel::Warn,
            ProtoNotifyLevel::NotifyError => NotifyLevel::Error,
            _ => NotifyLevel::Normal,
        }
    }
}

/// Encode `Notify::reportNotifyInfo(ReportInfo info)` request arguments (tag 1 = `ReportInfo`).
pub fn encode_report_notify_info_req(info: &ReportInfo) -> Result<Vec<u8>> {
    let mut buf = Buffer::new();
    <ReportInfo as TarsEncode>::encode(info, &mut buf, 1)?;
    Ok(buf.to_bytes())
}

/// Helper for sending operational alerts and lifecycle notifications to `tars.tarsnotify.NotifyObj`.
pub struct NotifyHelper {
    comm: RwLock<Option<Arc<Communicator>>>,
    notify_obj: RwLock<String>,
    proxy: RwLock<Option<Arc<ServantProxy>>>,
    template: RwLock<ReportInfo>,
}

impl Default for NotifyHelper {
    fn default() -> Self {
        Self::new()
    }
}

impl NotifyHelper {
    /// Create a new unconfigured `NotifyHelper`.
    pub fn new() -> Self {
        Self {
            comm: RwLock::new(None),
            notify_obj: RwLock::new(String::new()),
            proxy: RwLock::new(None),
            template: RwLock::new(ReportInfo::default()),
        }
    }

    /// Create a `NotifyHelper` directly bound to an existing `ServantProxy`.
    pub fn with_proxy(
        proxy: Arc<ServantProxy>,
        app: impl Into<String>,
        server: impl Into<String>,
        container: impl Into<String>,
        set_division: impl Into<String>,
    ) -> Self {
        Self {
            comm: RwLock::new(None),
            notify_obj: RwLock::new(proxy.name().to_string()),
            proxy: RwLock::new(Some(proxy)),
            template: RwLock::new(ReportInfo {
                e_type: ReportType::Report,
                s_app: app.into(),
                s_set: set_division.into(),
                s_container: container.into(),
                s_server: server.into(),
                s_message: String::new(),
                s_thread_id: String::new(),
                e_level: ProtoNotifyLevel::NotifyNormal,
                s_node_name: String::new(),
            }),
        }
    }

    /// Configure the notify service object and server metadata (matching TarsGo `SetNotifyInfo`).
    pub fn set_notify_info(
        &self,
        comm: Arc<Communicator>,
        notify: &str,
        app: &str,
        server: &str,
        container: &str,
    ) {
        if notify.is_empty() {
            return;
        }
        let set_division = comm.get_property("setdivision").unwrap_or_default();
        *self.comm.write() = Some(Arc::clone(&comm));
        *self.notify_obj.write() = notify.to_string();
        if let Ok(p) = comm.string_to_proxy(notify) {
            *self.proxy.write() = Some(p);
        } else {
            *self.proxy.write() = None;
        }
        *self.template.write() = ReportInfo {
            e_type: ReportType::Report,
            s_app: app.to_string(),
            s_set: set_division,
            s_container: container.to_string(),
            s_server: server.to_string(),
            s_message: String::new(),
            s_thread_id: String::new(),
            e_level: ProtoNotifyLevel::NotifyNormal,
            s_node_name: String::new(),
        };
    }

    /// Set node name included in reported notifications.
    pub fn set_node_name(&self, node_name: impl Into<String>) {
        self.template.write().s_node_name = node_name.into();
    }

    /// Return a copy of the base `ReportInfo` template.
    pub fn template(&self) -> ReportInfo {
        self.template.read().clone()
    }

    async fn resolve_proxy(&self) -> Result<Option<Arc<ServantProxy>>> {
        if let Some(proxy) = self.proxy.read().clone() {
            return Ok(Some(proxy));
        }
        let obj = self.notify_obj.read().clone();
        if obj.is_empty() {
            return Ok(None);
        }
        let comm = match self.comm.read().clone() {
            Some(c) => c,
            None => return Ok(None),
        };
        let proxy = comm.string_to_proxy_async(&obj).await?;
        *self.proxy.write() = Some(Arc::clone(&proxy));
        Ok(Some(proxy))
    }

    fn client_context(&self) -> HashMap<String, String> {
        self.comm
            .read()
            .as_ref()
            .map(|c| c.config().context)
            .unwrap_or_default()
    }

    /// Report a notification message with the given severity level to `NotifyF::reportNotifyInfo`.
    pub async fn report_notify_info(&self, level: NotifyLevel, info: &str) -> Result<()> {
        let Some(proxy) = self.resolve_proxy().await? else {
            return Ok(());
        };

        let mut report = self.template.read().clone();
        report.e_level = level.into();
        report.s_message = info.to_string();

        debug!(?report, "Reporting notify info");
        let body = encode_report_notify_info_req(&report)?;
        let context = self.client_context();
        match proxy
            .invoke(
                Context::new(),
                NOTIFY_REPORT_NOTIFY_INFO,
                body,
                HashMap::new(),
                context,
            )
            .await
        {
            Ok(_) => Ok(()),
            Err(e) => {
                error!(err = %e, "ReportNotifyInfo failed");
                Err(e)
            }
        }
    }
}
