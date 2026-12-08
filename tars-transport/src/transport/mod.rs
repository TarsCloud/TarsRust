//! # Transport Module
//!
//! This module handles low-level network communication for TCP/UDP/SSL connections.
//!
//! ## Components
//!
//! - **TarsClient**: Client-side connection management
//! - **TarsServer**: Server-side listener management
//! - **Connection**: Single TCP/UDP connection handling
//! - **TLS**: TLS utilities for secure connections

mod client;
mod server;
mod config;
mod simple_client;
mod pem_decrypt;
pub mod grace;
pub mod tls;

pub use client::TarsClient;
pub use server::TarsServer;
pub use config::{TarsClientConfig, TarsServerConfig};
pub use simple_client::{SimpleTarsClient, AsyncSimpleTarsClient};
pub use grace::{
    create_tcp_listener, create_udp_socket, get_all_listen_fds, grace_restart,
    grace_signal_handler, inherit_fd_key, inherit_fds, is_grace_restart, notify_parent_shutdown,
    register_listen_fd, signal_usr2, unregister_listen_fd, GRACE_RESTART_ENV, INHERIT_FD_PREFIX,
};
pub use tls::{
    load_certs, load_certs_from_pem, load_private_key, load_private_key_from_pem,
    load_private_key_with_password, decrypt_pem_data,
    create_client_config, create_client_config_with_native_roots,
    create_client_tls_config, create_server_tls_config,
    create_mtls_client_config, create_server_config, create_mtls_server_config,
    create_tls_connector, create_tls_acceptor, parse_server_name,
};
#[cfg(any(test, feature = "insecure-tls"))]
pub use tls::create_insecure_client_config;

use tars_core::codec::PackageStatus;
use tars_protocol::{RequestPacket, ResponsePacket};

/// Client protocol interface for handling incoming data
pub trait ClientProtocol: Send + Sync {
    /// Parse package boundary
    /// Returns (package_length, status)
    fn parse_package(&self, buff: &[u8]) -> (usize, PackageStatus);

    /// Handle received package
    fn recv(&self, pkg: Vec<u8>);

    /// Notify handler that the underlying connection dropped so in-flight requests can fail fast
    fn on_disconnect(&self) {}
}

/// Server protocol interface for request handling
#[async_trait::async_trait]
pub trait ServerProtocolHandler: Send + Sync {
    /// Parse package boundary
    fn parse_package(&self, buff: &[u8]) -> (usize, PackageStatus);

    /// Handle request and return response
    async fn invoke(&self, ctx: &mut tars_core::Context, pkg: &[u8]) -> Vec<u8>;

    /// Handle timeout
    fn invoke_timeout(&self, pkg: &[u8]) -> Vec<u8>;

    /// Handle overload when max_invoke is reached (returns TARS_SERVER_OVERLOAD -9 by default)
    fn invoke_overload(&self, pkg: &[u8]) -> Vec<u8> {
        let req_id = RequestPacket::decode(pkg)
            .map(|r| r.i_request_id)
            .unwrap_or(0);
        ResponsePacket::overload(req_id)
            .encode()
            .unwrap_or_default()
    }

    /// Get close message (for graceful shutdown)
    fn get_close_msg(&self) -> Vec<u8>;

    /// Handle connection close
    fn do_close(&self, ctx: &tars_core::Context);
}

/// Connection status
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionStatus {
    /// Connection is active
    Active,
    /// Connection is idle
    Idle,
    /// Connection is closed
    Closed,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_connection_status() {
        let status = ConnectionStatus::Active;
        assert_eq!(status, ConnectionStatus::Active);
    }
}
