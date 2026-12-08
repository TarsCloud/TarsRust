//! Simple synchronous-style RPC client for framework services
//!
//! This is a simplified client for registry, logging, and statistics services.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use tars_core::{Result, TarsError};
use tars_protocol::{RequestPacket, ResponsePacket};

/// Simple Tars client for framework services
#[derive(Debug)]
pub struct SimpleTarsClient {
    address: String,
    stream: Option<TcpStream>,
    connect_timeout: Duration,
    read_timeout: Duration,
    write_timeout: Duration,
}

impl Clone for SimpleTarsClient {
    fn clone(&self) -> Self {
        Self {
            address: self.address.clone(),
            stream: None,  // Don't clone the connection
            connect_timeout: self.connect_timeout,
            read_timeout: self.read_timeout,
            write_timeout: self.write_timeout,
        }
    }
}

impl SimpleTarsClient {
    /// Create a new client and connect
    pub fn connect(address: &str) -> Result<Self> {
        Self::connect_with_timeout(address, Duration::from_secs(5))
    }

    /// Create a new client with custom timeout
    pub fn connect_with_timeout(address: &str, timeout: Duration) -> Result<Self> {
        let stream = TcpStream::connect_timeout(
            &address.parse().map_err(|e| TarsError::Config(format!("Invalid address: {}", e)))?,
            timeout,
        )?;

        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        stream.set_write_timeout(Some(Duration::from_secs(30)))?;

        Ok(Self {
            address: address.to_string(),
            stream: Some(stream),
            connect_timeout: timeout,
            read_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(30),
        })
    }

    /// Ensure connection is established
    fn ensure_connected(&mut self) -> Result<&mut TcpStream> {
        if self.stream.is_none() {
            let stream = TcpStream::connect_timeout(
                &self.address.parse().map_err(|e| TarsError::Config(format!("Invalid address: {}", e)))?,
                self.connect_timeout,
            )?;
            stream.set_nodelay(true)?;
            stream.set_read_timeout(Some(self.read_timeout))?;
            stream.set_write_timeout(Some(self.write_timeout))?;
            self.stream = Some(stream);
        }
        Ok(self.stream.as_mut().unwrap())
    }

    /// Invoke a remote method
    pub fn invoke(&mut self, req: &RequestPacket) -> Result<ResponsePacket> {
        self.ensure_connected()?;

        // Encode request
        let data = req.encode()?;

        // Send
        let send_result = self.stream.as_mut().unwrap().write_all(&data);
        if let Err(e) = send_result {
            self.stream = None;
            return Err(TarsError::Transport(e));
        }

        // Receive response header
        let mut header = [0u8; 4];
        let read_result = self.stream.as_mut().unwrap().read_exact(&mut header);
        if let Err(e) = read_result {
            self.stream = None;
            return Err(TarsError::Transport(e));
        }

        let pkg_len = u32::from_be_bytes(header) as usize;
        if pkg_len < 4 || pkg_len > tars_core::consts::MAX_PACKAGE_LENGTH as usize {
            self.stream = None;
            return Err(TarsError::Protocol(format!("Invalid package length: {}", pkg_len)));
        }

        // Receive response body
        let mut body = vec![0u8; pkg_len - 4];
        let read_result = self.stream.as_mut().unwrap().read_exact(&mut body);
        if let Err(e) = read_result {
            self.stream = None;
            return Err(TarsError::Transport(e));
        }

        // Combine header and body
        let mut full_packet = Vec::with_capacity(pkg_len);
        full_packet.extend_from_slice(&header);
        full_packet.extend_from_slice(&body);

        // Decode response
        ResponsePacket::decode(&full_packet)
    }

    /// Send a one-way request (no response expected)
    pub fn send_oneway(&mut self, req: &RequestPacket) -> Result<()> {
        self.ensure_connected()?;

        // Encode request
        let data = req.encode()?;

        // Send
        let send_result = self.stream.as_mut().unwrap().write_all(&data);
        if let Err(e) = send_result {
            self.stream = None;
            return Err(TarsError::Transport(e));
        }

        Ok(())
    }

    /// Close the connection
    pub fn close(&mut self) {
        self.stream = None;
    }

    /// Check if connected
    pub fn is_connected(&self) -> bool {
        self.stream.is_some()
    }

    /// Get the server address
    pub fn address(&self) -> &str {
        &self.address
    }
}

/// Native async, cancel-safe Tars client for framework services (registry, stat, log)
pub struct AsyncSimpleTarsClient {
    address: String,
    connect_timeout: Duration,
    io_timeout: Duration,
    stream: tokio::sync::Mutex<Option<tokio::net::TcpStream>>,
}

impl AsyncSimpleTarsClient {
    /// Connect to address
    pub async fn connect(address: &str) -> Result<Self> {
        Self::connect_with_timeout(address, Duration::from_secs(5)).await
    }

    /// Connect to address with custom connect timeout
    pub async fn connect_with_timeout(address: &str, timeout: Duration) -> Result<Self> {
        let stream = Self::dial(address, timeout).await?;
        Ok(Self {
            address: address.to_string(),
            connect_timeout: timeout,
            io_timeout: Duration::from_secs(30),
            stream: tokio::sync::Mutex::new(Some(stream)),
        })
    }

    /// Create a lazy client without connecting immediately
    pub fn new_lazy(address: &str) -> Self {
        Self {
            address: address.to_string(),
            connect_timeout: Duration::from_secs(5),
            io_timeout: Duration::from_secs(30),
            stream: tokio::sync::Mutex::new(None),
        }
    }

    async fn dial(address: &str, timeout: Duration) -> Result<tokio::net::TcpStream> {
        let stream = tokio::time::timeout(timeout, tokio::net::TcpStream::connect(address))
            .await
            .map_err(|_| TarsError::Timeout(timeout.as_millis() as u64))??;
        stream.set_nodelay(true)?;
        Ok(stream)
    }

    /// Get server address
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Invoke a remote method (cancel-safe: never corrupts internal state if dropped mid-await)
    pub async fn invoke(&self, req: &RequestPacket) -> Result<ResponsePacket> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let data = req.encode()?;
        let mut guard = self.stream.lock().await;

        // Take ownership of the stream while doing I/O. If this future is cancelled mid-flight,
        // `guard` stays `None` (rather than a half-read stream or corrupted dummy address) and
        // the next call cleanly reconnects to `self.address`.
        let mut stream = match guard.take() {
            Some(s) => s,
            None => Self::dial(&self.address, self.connect_timeout).await?,
        };

        let io_timeout = self.io_timeout;
        let io_res: Result<Vec<u8>> = tokio::time::timeout(io_timeout, async {
            stream.write_all(&data).await?;

            let mut header = [0u8; 4];
            stream.read_exact(&mut header).await?;

            let pkg_len = u32::from_be_bytes(header) as usize;
            if pkg_len < 4 || pkg_len > tars_core::consts::MAX_PACKAGE_LENGTH as usize {
                return Err(TarsError::Protocol(format!(
                    "Invalid package length: {}",
                    pkg_len
                )));
            }

            let mut full_packet = vec![0u8; pkg_len];
            full_packet[..4].copy_from_slice(&header);
            stream.read_exact(&mut full_packet[4..]).await?;
            Ok(full_packet)
        })
        .await
        .map_err(|_| TarsError::Timeout(io_timeout.as_millis() as u64))?;

        match io_res {
            Ok(full_packet) => {
                *guard = Some(stream);
                ResponsePacket::decode(&full_packet)
            }
            Err(e) => Err(e),
        }
    }

    /// Send a one-way request (cancel-safe)
    pub async fn send_oneway(&self, req: &RequestPacket) -> Result<()> {
        use tokio::io::AsyncWriteExt;

        let data = req.encode()?;
        let mut guard = self.stream.lock().await;

        let mut stream = match guard.take() {
            Some(s) => s,
            None => Self::dial(&self.address, self.connect_timeout).await?,
        };

        let io_timeout = self.io_timeout;
        let write_res = tokio::time::timeout(io_timeout, stream.write_all(&data))
            .await
            .map_err(|_| TarsError::Timeout(io_timeout.as_millis() as u64))?;

        match write_res {
            Ok(()) => {
                *guard = Some(stream);
                Ok(())
            }
            Err(e) => Err(TarsError::Transport(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_client_clone() {
        let client = SimpleTarsClient {
            address: "127.0.0.1:10000".to_string(),
            stream: None,
            connect_timeout: Duration::from_secs(5),
            read_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(30),
        };
        let _cloned = client.clone();
    }
}
