//! Remote configuration client (`RConf`), aligned with `TarsGo/tars/rconfig.go`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use parking_lot::RwLock;

use crate::communicator::Communicator;
use crate::servant::ServantProxy;
use tars_core::codec::{Buffer, Reader, TarsEncode};
use tars_core::{Context, Result, TarsError};
use tars_protocol::protocol::configf::{
    ConfigInfo, GetConfigListInfo, CONFIG_LIST_ALL_CONFIG_BY_INFO, CONFIG_LOAD_CONFIG_BY_INFO,
};
use tars_util::ServerConfig;

/// Encode `Config::ListAllConfigByInfo(GetConfigListInfo configInfo, out vector<string> vf)`
/// request arguments (tag 1 = `GetConfigListInfo`, tag 2 = empty `vector<string>`).
pub fn encode_list_all_config_req(info: &GetConfigListInfo) -> Result<Vec<u8>> {
    let mut buf = Buffer::new();
    <GetConfigListInfo as TarsEncode>::encode(info, &mut buf, 1)?;
    buf.write_list(0, 2)?;
    Ok(buf.to_bytes())
}

/// Decode `Config::ListAllConfigByInfo` response (tag 0 = `i32 ret`, tag 2 = `vector<string> vf`).
pub fn decode_list_all_config_rsp(data: &[u8]) -> Result<(i32, Vec<String>)> {
    let mut reader = Reader::new(data);
    let ret = reader.read_int32(0, true)?;
    let len = reader.read_list_begin(2, true)?;
    let cap = (len as usize).min(reader.remaining());
    let mut files = Vec::with_capacity(cap);
    for _ in 0..len {
        files.push(reader.read_string(0, true)?);
    }
    Ok((ret, files))
}

/// Encode `Config::loadConfigByInfo(ConfigInfo configInfo, out string config)`
/// request arguments (tag 1 = `ConfigInfo`, tag 2 = empty `string`).
pub fn encode_load_config_req(info: &ConfigInfo) -> Result<Vec<u8>> {
    let mut buf = Buffer::new();
    <ConfigInfo as TarsEncode>::encode(info, &mut buf, 1)?;
    buf.write_string("", 2)?;
    Ok(buf.to_bytes())
}

/// Decode `Config::loadConfigByInfo` response (tag 0 = `i32 ret`, tag 2 = `string config`).
pub fn decode_load_config_rsp(data: &[u8]) -> Result<(i32, String)> {
    let mut reader = Reader::new(data);
    let ret = reader.read_int32(0, true)?;
    let config = reader.read_string(2, true)?;
    Ok((ret, config))
}

/// Remote configuration client (`ConfigF`) that fetches configuration lists and files from
/// `tars.tarsconfig.ConfigObj` and saves fetched files to `base_path`.
pub struct RConf {
    app: String,
    server: String,
    base_path: PathBuf,
    config_obj: String,
    host: String,
    container: String,
    comm: Option<Arc<Communicator>>,
    proxy: RwLock<Option<Arc<ServantProxy>>>,
}

impl RConf {
    /// Create a new `RConf` backed by `comm` targeting `config_obj` (e.g. `"tars.tarsconfig.ConfigObj"`).
    pub fn new(
        comm: Arc<Communicator>,
        config_obj: impl Into<String>,
        app: impl Into<String>,
        server: impl Into<String>,
        base_path: impl Into<PathBuf>,
    ) -> Self {
        let config_obj = config_obj.into();
        let initial_proxy = if config_obj.is_empty() {
            None
        } else {
            comm.string_to_proxy(&config_obj).ok()
        };
        Self {
            app: app.into(),
            server: server.into(),
            base_path: base_path.into(),
            config_obj,
            host: String::new(),
            container: String::new(),
            comm: Some(comm),
            proxy: RwLock::new(initial_proxy),
        }
    }

    /// Create an `RConf` initialized from a [`ServerConfig`].
    pub fn from_server_config(comm: Arc<Communicator>, cfg: &ServerConfig) -> Self {
        let mut rconf = Self::new(
            comm,
            cfg.config.clone(),
            cfg.app.clone(),
            cfg.server.clone(),
            cfg.base_path.clone(),
        );
        rconf.host = cfg.local_ip.clone();
        rconf.container = cfg.container.clone();
        rconf
    }

    /// Create an `RConf` directly bound to a pre-built `ServantProxy`.
    pub fn with_proxy(
        proxy: Arc<ServantProxy>,
        app: impl Into<String>,
        server: impl Into<String>,
        base_path: impl Into<PathBuf>,
    ) -> Self {
        Self {
            app: app.into(),
            server: server.into(),
            base_path: base_path.into(),
            config_obj: proxy.name().to_string(),
            host: String::new(),
            container: String::new(),
            comm: None,
            proxy: RwLock::new(Some(proxy)),
        }
    }

    /// Optionally attach a `Communicator` (used to read `"setdivision"` property & client context).
    pub fn with_communicator(mut self, comm: Arc<Communicator>) -> Self {
        self.comm = Some(comm);
        self
    }

    /// Set the host IP sent in `ConfigInfo` / `GetConfigListInfo`.
    pub fn with_host(mut self, host: impl Into<String>) -> Self {
        self.host = host.into();
        self
    }

    /// Set the container name sent in `GetConfigListInfo`.
    pub fn with_container(mut self, container: impl Into<String>) -> Self {
        self.container = container.into();
        self
    }

    /// Local directory where fetched config files are written.
    pub fn base_path(&self) -> &Path {
        &self.base_path
    }

    async fn resolve_proxy(&self) -> Result<Arc<ServantProxy>> {
        if let Some(proxy) = self.proxy.read().clone() {
            return Ok(proxy);
        }
        if self.config_obj.is_empty() {
            return Err(TarsError::Config(
                "ConfigF object name is not configured".into(),
            ));
        }
        let comm = self
            .comm
            .as_ref()
            .ok_or_else(|| TarsError::Config("Communicator not configured for RConf".into()))?;
        let proxy = comm.string_to_proxy_async(&self.config_obj).await?;
        *self.proxy.write() = Some(Arc::clone(&proxy));
        Ok(proxy)
    }

    fn set_division(&self) -> String {
        self.comm
            .as_ref()
            .and_then(|c| c.get_property("setdivision"))
            .unwrap_or_default()
    }

    fn client_context(&self) -> HashMap<String, String> {
        self.comm
            .as_ref()
            .map(|c| c.config().context)
            .unwrap_or_default()
    }

    /// List all server-level configuration filenames via `Config::ListAllConfigByInfo`.
    pub async fn get_config_list(&self) -> Result<Vec<String>> {
        let proxy = self.resolve_proxy().await?;
        let info = GetConfigListInfo {
            appname: self.app.clone(),
            servername: self.server.clone(),
            b_app_only: false,
            host: self.host.clone(),
            setdivision: self.set_division(),
            containername: self.container.clone(),
        };
        let body = encode_list_all_config_req(&info)?;
        let rsp = proxy
            .invoke(
                Context::new(),
                CONFIG_LIST_ALL_CONFIG_BY_INFO,
                body,
                HashMap::new(),
                self.client_context(),
            )
            .await?;
        let (ret, list) = decode_list_all_config_rsp(&rsp.s_buffer)?;
        if ret != 0 {
            return Err(TarsError::server(
                ret,
                format!("ListAllConfigByInfo returned non-zero ret: {}", ret),
            ));
        }
        Ok(list)
    }

    /// Fetch an application-level configuration file (`servername = ""`), save it under `base_path`,
    /// and return its content.
    pub async fn get_app_config(&self, filename: &str) -> Result<String> {
        let info = ConfigInfo {
            appname: self.app.clone(),
            servername: String::new(),
            filename: filename.to_string(),
            b_app_only: true,
            host: self.host.clone(),
            setdivision: self.set_division(),
        };
        self.load_and_save_config(info).await
    }

    /// Fetch a server-level configuration file, save it under `base_path`, and return its content.
    pub async fn get_config(&self, filename: &str) -> Result<String> {
        let info = ConfigInfo {
            appname: self.app.clone(),
            servername: self.server.clone(),
            filename: filename.to_string(),
            b_app_only: false,
            host: self.host.clone(),
            setdivision: self.set_division(),
        };
        self.load_and_save_config(info).await
    }

    /// Fetch a configuration described by an explicit [`ConfigInfo`], saving to `base_path`.
    pub async fn load_and_save_config(&self, mut info: ConfigInfo) -> Result<String> {
        let proxy = self.resolve_proxy().await?;
        if info.setdivision.is_empty() {
            info.setdivision = self.set_division();
        }
        let body = encode_load_config_req(&info)?;
        let rsp = proxy
            .invoke(
                Context::new(),
                CONFIG_LOAD_CONFIG_BY_INFO,
                body,
                HashMap::new(),
                self.client_context(),
            )
            .await?;
        let (ret, content) = decode_load_config_rsp(&rsp.s_buffer)?;
        if ret != 0 {
            return Err(TarsError::server(
                ret,
                format!("loadConfigByInfo returned non-zero ret: {}", ret),
            ));
        }

        if !self.base_path.as_os_str().is_empty() {
            save_file(&self.base_path, &info.filename, &content)?;
        }
        Ok(content)
    }
}

/// Write `content` to `base_path/filename` (creating `base_path` if needed).
fn save_file(base_path: &Path, filename: &str, content: &str) -> Result<()> {
    if !base_path.exists() {
        std::fs::create_dir_all(base_path)?;
    }
    let target = base_path.join(filename);
    if let Some(parent) = target.parent() {
        if !parent.exists() {
            std::fs::create_dir_all(parent)?;
        }
    }
    std::fs::write(&target, content.as_bytes())?;
    Ok(())
}
