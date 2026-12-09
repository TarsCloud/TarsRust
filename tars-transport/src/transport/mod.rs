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

use bytes::Bytes;
use std::io::IoSlice;
use tars_core::codec::{PackageStatus, PacketBuf};
use tars_protocol::{RequestPacket, ResponsePacket};
use tokio::io::{AsyncWrite, AsyncWriteExt};

/// Maximum number of `IoSlice` segments passed to a single `write_vectored` (`writev`) syscall.
pub(crate) const MAX_IOV_BATCH: usize = 64;

/// Maximum number of ready packets coalesced per `write_vectored` batch.
pub(crate) const MAX_PACKET_BATCH: usize = 32;

/// Write a batch of [`PacketBuf`]s using scatter-gather `write_vectored` (`writev`),
/// handling partial writes cleanly across segment and packet boundaries.
pub(crate) async fn write_packet_batch<W: AsyncWrite + Unpin>(
    writer: &mut W,
    batch: &mut [PacketBuf],
) -> std::io::Result<()> {
    let mut idx = 0;
    while idx < batch.len() {
        while idx < batch.len() && batch[idx].is_empty() {
            idx += 1;
        }
        if idx >= batch.len() {
            break;
        }

        // Fast path: single contiguous packet remaining
        if idx + 1 == batch.len() {
            if let PacketBuf::Single(ref b) = batch[idx] {
                writer.write_all(b).await?;
                batch[idx].advance(b.len());
                break;
            }
        }

        let mut slices: Vec<IoSlice<'_>> = Vec::with_capacity(MAX_IOV_BATCH);
        for pkt in &batch[idx..] {
            let needed = pkt.segment_count();
            if needed == 0 {
                continue;
            }
            if slices.len() + needed > MAX_IOV_BATCH && !slices.is_empty() {
                break;
            }
            pkt.push_io_slices(&mut slices);
        }

        if slices.is_empty() {
            break;
        }

        let written = writer.write_vectored(&slices).await?;
        if written == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "failed to write packet batch to transport",
            ));
        }

        let mut remaining = written;
        while remaining > 0 && idx < batch.len() {
            let avail = batch[idx].len();
            if remaining >= avail {
                batch[idx].advance(avail);
                remaining -= avail;
                idx += 1;
            } else {
                batch[idx].advance(remaining);
                remaining = 0;
            }
        }
    }
    Ok(())
}

/// Client protocol interface for handling incoming data
pub trait ClientProtocol: Send + Sync {
    /// Parse package boundary
    /// Returns (package_length, status)
    fn parse_package(&self, buff: &[u8]) -> (usize, PackageStatus);

    /// Handle received package
    fn recv(&self, pkg: Vec<u8>);

    /// Zero-copy receive hook using `Bytes` sliced directly from the connection read buffer.
    /// Defaults to delegating to [`recv`](Self::recv).
    fn recv_bytes(&self, pkg: Bytes) {
        self.recv(pkg.to_vec());
    }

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

    /// Handle request and return a zero-copy [`PacketBuf`] response (single `Bytes` for small
    /// payloads, 3-segment scatter-gather `Composite` for large payloads).
    /// Defaults to wrapping [`invoke`](Self::invoke) for backwards compatibility.
    async fn invoke_packet(&self, ctx: &mut tars_core::Context, pkg: &[u8]) -> PacketBuf {
        PacketBuf::from(self.invoke(ctx, pkg).await)
    }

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
