//! # Communicator Module
//!
//! Communicator is the client-side communication manager.

use std::sync::Arc;
use std::collections::HashMap;
use parking_lot::RwLock;
use once_cell::sync::OnceCell;
use tracing::warn;

use crate::servant::ServantProxy;
use tars_core::{Result, TarsError};
use tars_protocol::endpoint::parse_obj_name;
use tars_protocol::Endpoint;
use tars_registry::registry::{EndpointManager, Registrar, TarsRegistry};
use tars_registry::stat::StatReporter;
use tars_transport::filter::Filters;
use tars_transport::transport::TarsClientConfig;
use tars_util::ClientConfig;

/// Global communicator instance
static GLOBAL_COMMUNICATOR: OnceCell<Arc<Communicator>> = OnceCell::new();

/// Communicator manages client-side communication
pub struct Communicator {
    /// Client configuration
    config: RwLock<ClientConfig>,
    /// Servant proxies cache
    proxies: RwLock<HashMap<String, Arc<ServantProxy>>>,
    /// Properties
    properties: RwLock<HashMap<String, String>>,
    /// Registry client for service discovery
    registrar: RwLock<Option<Arc<dyn Registrar>>>,
    /// Optional stat reporter propagated to created proxies
    stat_reporter: RwLock<Option<Arc<StatReporter>>>,
    /// Optional client filters propagated to created proxies
    filters: RwLock<Option<Arc<Filters>>>,
}

impl Default for Communicator {
    fn default() -> Self {
        Self::new()
    }
}

impl Communicator {
    /// Create a new Communicator
    pub fn new() -> Self {
        Self {
            config: RwLock::new(ClientConfig::default()),
            proxies: RwLock::new(HashMap::new()),
            properties: RwLock::new(HashMap::new()),
            registrar: RwLock::new(None),
            stat_reporter: RwLock::new(None),
            filters: RwLock::new(None),
        }
    }

    /// Create with configuration
    pub fn with_config(config: ClientConfig) -> Self {
        let comm = Self::new();
        let locator = config.locator.clone();
        *comm.config.write() = config;
        if !locator.is_empty() {
            *comm.registrar.write() = Some(Arc::new(TarsRegistry::new(&locator)));
        }
        comm
    }

    /// Get the global communicator instance
    pub fn global() -> Arc<Communicator> {
        GLOBAL_COMMUNICATOR
            .get_or_init(|| Arc::new(Communicator::new()))
            .clone()
    }

    /// Get client configuration
    pub fn config(&self) -> ClientConfig {
        self.config.read().clone()
    }

    /// Set locator (initializes TarsRegistry for service discovery)
    pub fn set_locator(&self, locator: &str) {
        self.config.write().locator = locator.to_string();
        self.set_property("locator", locator);
        if !locator.is_empty() {
            *self.registrar.write() = Some(Arc::new(TarsRegistry::new(locator)));
        }
    }

    /// Set a custom Registrar implementation (e.g., for testing or custom discovery backends)
    pub fn set_registrar(&self, registrar: Arc<dyn Registrar>) {
        *self.registrar.write() = Some(registrar);
    }

    /// Attach a StatReporter to be wired into newly created and existing ServantProxies
    pub fn set_stat_reporter(&self, reporter: Arc<StatReporter>) {
        *self.stat_reporter.write() = Some(Arc::clone(&reporter));
        for proxy in self.proxies.read().values() {
            proxy.set_stat_reporter(Arc::clone(&reporter));
        }
    }

    /// Attach client Filters to be wired into newly created and existing ServantProxies
    pub fn set_filters(&self, filters: Arc<Filters>) {
        *self.filters.write() = Some(Arc::clone(&filters));
        for proxy in self.proxies.read().values() {
            proxy.set_filters(Arc::clone(&filters));
        }
    }

    /// Get locator
    pub fn locator(&self) -> String {
        self.config.read().locator.clone()
    }

    /// Set a property
    pub fn set_property(&self, key: &str, value: &str) {
        self.properties
            .write()
            .insert(key.to_string(), value.to_string());
    }

    /// Get a property
    pub fn get_property(&self, key: &str) -> Option<String> {
        self.properties.read().get(key).cloned()
    }

    /// Build a ServantProxy and insert it into the cache under write-lock (race-free, fixes A7)
    fn create_and_cache_proxy(
        &self,
        cache_key: &str,
        name: &str,
        endpoints: Vec<Endpoint>,
    ) -> Arc<ServantProxy> {
        let mut proxies = self.proxies.write();
        if let Some(existing) = proxies.get(cache_key) {
            return Arc::clone(existing);
        }

        let config = self.config.read();
        let client_config = TarsClientConfig::tcp()
            .with_queue_len(config.queue_len)
            .with_idle_timeout(config.idle_timeout_duration())
            .with_read_timeout(config.read_timeout_duration())
            .with_write_timeout(config.write_timeout_duration())
            .with_dial_timeout(config.dial_timeout_duration());

        let proxy = Arc::new(ServantProxy::new(name, endpoints, client_config));
        proxy.set_timeout(config.async_invoke_timeout);

        if let Some(ref reporter) = *self.stat_reporter.read() {
            proxy.set_stat_reporter(Arc::clone(reporter));
        }
        if let Some(ref filters) = *self.filters.read() {
            proxy.set_filters(Arc::clone(filters));
        }

        proxies.insert(cache_key.to_string(), Arc::clone(&proxy));
        proxy
    }

    /// Create servant proxy from object name string (direct endpoint mode)
    ///
    /// For registry-based service discovery ("App.Server.Obj" without `@endpoints`),
    /// use [`string_to_proxy_async`](Self::string_to_proxy_async).
    pub fn string_to_proxy(&self, obj_name: &str) -> Result<Arc<ServantProxy>> {
        if obj_name.is_empty() {
            return Err(TarsError::InvalidArgument("empty object name".into()));
        }

        // Fast-path read cache check
        if let Some(proxy) = self.proxies.read().get(obj_name) {
            return Ok(Arc::clone(proxy));
        }

        // Parse object name
        let (name, endpoints) = parse_obj_name(obj_name);

        if endpoints.is_empty() {
            return Err(TarsError::ServiceNotFound(name));
        }

        Ok(self.create_and_cache_proxy(obj_name, &name, endpoints))
    }

    /// Create servant proxy with automatic TARS registry service discovery and periodic refresh
    ///
    /// Supports both direct endpoints (`App.Server.Obj@tcp -h ...`) and registry lookup
    /// (`App.Server.Obj` when a locator or registrar is configured).
    pub async fn string_to_proxy_async(&self, obj_name: &str) -> Result<Arc<ServantProxy>> {
        if obj_name.is_empty() {
            return Err(TarsError::InvalidArgument("empty object name".into()));
        }

        if let Some(proxy) = self.proxies.read().get(obj_name) {
            return Ok(Arc::clone(proxy));
        }

        let (name, endpoints) = parse_obj_name(obj_name);
        if !endpoints.is_empty() {
            return Ok(self.create_and_cache_proxy(obj_name, &name, endpoints));
        }

        let registrar = self
            .registrar
            .read()
            .clone()
            .ok_or_else(|| TarsError::ServiceNotFound(name.clone()))?;

        let refresh_interval_ms = self.config.read().refresh_endpoint_interval.max(1000);
        let manager = Arc::new(
            EndpointManager::new(&name, registrar).with_refresh_interval(refresh_interval_ms),
        );
        manager.refresh().await?;

        let active = manager.get_active().await;
        if active.is_empty() {
            return Err(TarsError::ServiceNotFound(name));
        }

        let proxy = self.create_and_cache_proxy(obj_name, &name, active);

        // Background endpoint refresh task keeps ServantProxy endpoints synced with registry
        let weak_proxy = Arc::downgrade(&proxy);
        let interval = std::time::Duration::from_millis(refresh_interval_ms);
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            // Skip immediate first tick since we just refreshed above
            ticker.tick().await;
            loop {
                ticker.tick().await;
                let Some(p) = weak_proxy.upgrade() else {
                    break;
                };
                match manager.refresh().await {
                    Ok(()) => {
                        let eps = manager.get_active().await;
                        if !eps.is_empty() {
                            p.refresh_endpoints(eps);
                        }
                    }
                    Err(e) => {
                        warn!("Failed to refresh endpoints for {}: {}", p.name(), e);
                    }
                }
            }
        });

        Ok(proxy)
    }

    /// Get or create servant proxy
    pub fn get_servant_proxy(&self, obj_name: &str) -> Result<Arc<ServantProxy>> {
        self.string_to_proxy(obj_name)
    }

    /// Refresh servant endpoints
    pub fn refresh_servant(&self, obj_name: &str, endpoints: Vec<Endpoint>) -> Result<()> {
        let proxies = self.proxies.read();
        if let Some(proxy) = proxies.get(obj_name) {
            proxy.refresh_endpoints(endpoints);
        }
        Ok(())
    }

    /// Calculate hash key for this communicator (for endpoint manager)
    pub fn hash_key(&self) -> String {
        use md5::{Digest, Md5};

        let mut hasher = Md5::new();
        let props = self.properties.read();

        for key in &["locator", "enableset", "setdivision"] {
            if let Some(value) = props.get(*key) {
                hasher.update(format!("{}:{}", key, value).as_bytes());
            }
        }

        hex::encode(hasher.finalize())
    }
}

/// Get the global communicator
pub fn get_communicator() -> Arc<Communicator> {
    Communicator::global()
}

/// Create a new communicator
pub fn new_communicator() -> Communicator {
    Communicator::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_communicator_creation() {
        let comm = Communicator::new();
        assert!(comm.locator().is_empty());
    }

    #[test]
    fn test_communicator_properties() {
        let comm = Communicator::new();
        comm.set_property("key", "value");
        assert_eq!(comm.get_property("key"), Some("value".to_string()));
        assert_eq!(comm.get_property("nonexistent"), None);
    }

    #[test]
    fn test_communicator_locator() {
        let comm = Communicator::new();
        comm.set_locator("tars.tarsregistry.QueryObj@tcp -h 127.0.0.1 -p 17890");
        assert!(comm.locator().contains("QueryObj"));
    }

    #[tokio::test]
    async fn test_string_to_proxy_direct() {
        let comm = Communicator::new();
        let result = comm.string_to_proxy("Test.HelloServer.HelloObj@tcp -h 127.0.0.1 -p 10000");
        assert!(result.is_ok());

        let proxy = result.unwrap();
        assert_eq!(proxy.name(), "Test.HelloServer.HelloObj");
    }

    #[test]
    fn test_string_to_proxy_empty() {
        let comm = Communicator::new();
        let result = comm.string_to_proxy("");
        assert!(result.is_err());
    }

    #[test]
    fn test_hash_key() {
        let comm = Communicator::new();
        comm.set_property("locator", "test");
        let key1 = comm.hash_key();

        comm.set_property("locator", "test2");
        let key2 = comm.hash_key();

        assert_ne!(key1, key2);
    }
}
