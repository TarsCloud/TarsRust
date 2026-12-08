//! NodeF (`ServerF`) heartbeat and version reporting helper, aligned with `TarsGo/tars/nodef.go`.

use std::collections::HashMap;
use std::sync::Arc;

use parking_lot::RwLock;
use tracing::error;

use crate::communicator::Communicator;
use crate::servant::ServantProxy;
use tars_core::codec::{Buffer, Reader, TarsEncode};
use tars_core::{Context, Result};
use tars_protocol::protocol::nodef::{ServerInfo, NODE_KEEP_ALIVE, NODE_REPORT_VERSION};

/// Encode `ServerF::keepAlive(ServerInfo serverInfo)` request arguments (tag 1 = `ServerInfo`).
pub fn encode_keep_alive_req(info: &ServerInfo) -> Result<Vec<u8>> {
    let mut buf = Buffer::new();
    <ServerInfo as TarsEncode>::encode(info, &mut buf, 1)?;
    Ok(buf.to_bytes())
}

/// Decode `ServerF::keepAlive` return value (tag 0 = `i32`).
pub fn decode_keep_alive_rsp(data: &[u8]) -> Result<i32> {
    if data.is_empty() {
        return Ok(0);
    }
    let mut reader = Reader::new(data);
    reader.read_int32(0, true)
}

/// Encode `ServerF::reportVersion(string app, string serverName, string version)` request arguments
/// (tag 1 = `app`, tag 2 = `serverName`, tag 3 = `version`).
pub fn encode_report_version_req(app: &str, server_name: &str, version: &str) -> Result<Vec<u8>> {
    let mut buf = Buffer::new();
    buf.write_string(app, 1)?;
    buf.write_string(server_name, 2)?;
    buf.write_string(version, 3)?;
    Ok(buf.to_bytes())
}

/// Decode `ServerF::reportVersion` return value (tag 0 = `i32`).
pub fn decode_report_version_rsp(data: &[u8]) -> Result<i32> {
    if data.is_empty() {
        return Ok(0);
    }
    let mut reader = Reader::new(data);
    reader.read_int32(0, true)
}

/// Helper for reporting server keep-alive heartbeats and version to `tarsnode` (`ServerF`).
pub struct NodeFHelper {
    comm: RwLock<Option<Arc<Communicator>>>,
    node: RwLock<String>,
    proxy: RwLock<Option<Arc<ServantProxy>>>,
    server_info: RwLock<ServerInfo>,
    container: RwLock<String>,
}

impl Default for NodeFHelper {
    fn default() -> Self {
        Self::new()
    }
}

impl NodeFHelper {
    /// Create an unconfigured `NodeFHelper`. Call [`set_node_info`](Self::set_node_info) before use.
    pub fn new() -> Self {
        Self {
            comm: RwLock::new(None),
            node: RwLock::new(String::new()),
            proxy: RwLock::new(None),
            server_info: RwLock::new(ServerInfo::default()),
            container: RwLock::new(String::new()),
        }
    }

    /// Create a `NodeFHelper` directly bound to an existing `ServantProxy`.
    pub fn with_proxy(
        proxy: Arc<ServantProxy>,
        app: impl Into<String>,
        server: impl Into<String>,
        container: impl Into<String>,
    ) -> Self {
        Self {
            comm: RwLock::new(None),
            node: RwLock::new(proxy.name().to_string()),
            proxy: RwLock::new(Some(proxy)),
            server_info: RwLock::new(ServerInfo {
                application: app.into(),
                server_name: server.into(),
                pid: std::process::id() as i32,
                adapter: String::new(),
            }),
            container: RwLock::new(container.into()),
        }
    }

    /// Configure the node locator and server metadata (matching TarsGo `SetNodeInfo`).
    ///
    /// If `node` is empty, this is a no-op (keep-alive and version reports will quietly succeed).
    pub fn set_node_info(
        &self,
        comm: Arc<Communicator>,
        node: &str,
        app: &str,
        server: &str,
        container: &str,
    ) {
        if node.is_empty() {
            return;
        }
        *self.comm.write() = Some(Arc::clone(&comm));
        *self.node.write() = node.to_string();
        // Eagerly resolve if direct endpoint string is provided; registry-based locators
        // resolve lazily via `string_to_proxy_async` on first call.
        if let Ok(p) = comm.string_to_proxy(node) {
            *self.proxy.write() = Some(p);
        } else {
            *self.proxy.write() = None;
        }
        *self.server_info.write() = ServerInfo {
            application: app.to_string(),
            server_name: server.to_string(),
            pid: std::process::id() as i32,
            adapter: String::new(),
        };
        *self.container.write() = container.to_string();
    }

    /// Current `ServerInfo` snapshot.
    pub fn server_info(&self) -> ServerInfo {
        self.server_info.read().clone()
    }

    /// Configured container name.
    pub fn container(&self) -> String {
        self.container.read().clone()
    }

    async fn resolve_proxy(&self) -> Result<Option<Arc<ServantProxy>>> {
        if let Some(proxy) = self.proxy.read().clone() {
            return Ok(Some(proxy));
        }
        let node = self.node.read().clone();
        if node.is_empty() {
            return Ok(None);
        }
        let comm = match self.comm.read().clone() {
            Some(c) => c,
            None => return Ok(None),
        };
        let proxy = comm.string_to_proxy_async(&node).await?;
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

    /// Send a keep-alive heartbeat for `adapter` (`"AdminAdapter"` or a servant adapter name).
    pub async fn keep_alive(&self, adapter: &str) -> Result<i32> {
        let Some(proxy) = self.resolve_proxy().await? else {
            return Ok(0);
        };

        let info = {
            let mut si = self.server_info.write();
            si.pid = std::process::id() as i32;
            si.adapter = adapter.to_string();
            si.clone()
        };

        let body = encode_keep_alive_req(&info)?;
        let context = self.client_context();
        match proxy
            .invoke(Context::new(), NODE_KEEP_ALIVE, body, HashMap::new(), context)
            .await
        {
            Ok(rsp) => decode_keep_alive_rsp(&rsp.s_buffer),
            Err(e) => {
                error!(adapter = %adapter, err = %e, "keepAlive failed");
                Err(e)
            }
        }
    }

    /// Report the framework/server version string to `tarsnode`.
    pub async fn report_version(&self, version: &str) -> Result<i32> {
        let Some(proxy) = self.resolve_proxy().await? else {
            return Ok(0);
        };

        let (app, server_name) = {
            let si = self.server_info.read();
            (si.application.clone(), si.server_name.clone())
        };

        let body = encode_report_version_req(&app, &server_name, version)?;
        let context = self.client_context();
        match proxy
            .invoke(
                Context::new(),
                NODE_REPORT_VERSION,
                body,
                HashMap::new(),
                context,
            )
            .await
        {
            Ok(rsp) => decode_report_version_rsp(&rsp.s_buffer),
            Err(e) => {
                error!(version = %version, err = %e, "reportVersion failed");
                Err(e)
            }
        }
    }
}
