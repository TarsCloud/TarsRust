//! TLS utilities for secure connections
//!
//! This module provides helper functions for creating TLS configurations
//! and loading certificates/private keys (including password-encrypted PEM keys)
//! for both client and server, matching `TarsGo/tars/util/ssl/ssl.go`.

use std::fs::File;
use std::io::{BufReader, Cursor};
use std::path::Path;
use std::sync::Arc;

use rustls_pemfile::{certs, private_key};
use tokio_rustls::rustls::{
    self,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    ClientConfig, RootCertStore, ServerConfig,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

use tars_core::{Result, TarsError};

pub use super::pem_decrypt::decrypt_pem_data;

/// Standard system CA bundle locations checked when loading native roots.
const NATIVE_CERT_FILE_CANDIDATES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",                  // Debian/Ubuntu/Gentoo
    "/etc/pki/tls/certs/ca-bundle.crt",                    // Fedora/RHEL 6
    "/etc/ssl/ca-bundle.pem",                              // OpenSUSE
    "/etc/pki/tls/cacert.pem",                             // OpenELEC
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",   // CentOS/RHEL 7+
    "/etc/ssl/cert.pem",                                   // macOS / Alpine / OpenBSD
    "/usr/local/etc/openssl/cert.pem",                     // macOS Homebrew OpenSSL
    "/usr/local/etc/openssl@3/cert.pem",                   // macOS Homebrew OpenSSL 3
    "/opt/homebrew/etc/openssl@3/cert.pem",                // macOS Apple Silicon Homebrew
];

/// Load certificates from a PEM file
pub fn load_certs(path: impl AsRef<Path>) -> Result<Vec<CertificateDer<'static>>> {
    let file = File::open(path.as_ref()).map_err(|e| {
        TarsError::Config(format!("Failed to open cert file '{}': {}", path.as_ref().display(), e))
    })?;
    let mut reader = BufReader::new(file);

    let certs_result: std::result::Result<Vec<_>, _> = certs(&mut reader).collect();
    certs_result.map_err(|e| TarsError::Config(format!("Failed to parse certificates: {}", e)))
}

/// Load certificates from PEM bytes (decrypting if encrypted and `password` is provided).
pub fn load_certs_from_pem(pem_bytes: &[u8], password: &str) -> Result<Vec<CertificateDer<'static>>> {
    let data = if password.is_empty() {
        pem_bytes.to_vec()
    } else {
        decrypt_pem_data(pem_bytes, password.as_bytes())?
    };
    let mut reader = Cursor::new(data);
    let certs_result: std::result::Result<Vec<_>, _> = certs(&mut reader).collect();
    certs_result.map_err(|e| TarsError::Config(format!("Failed to parse certificates: {}", e)))
}

/// Load private key from a PEM file
pub fn load_private_key(path: impl AsRef<Path>) -> Result<PrivateKeyDer<'static>> {
    load_private_key_with_password(path, "")
}

/// Load a private key from a PEM file, decrypting with `password` if the PEM is encrypted.
///
/// Supports both legacy OpenSSL PEM encryption (`Proc-Type: 4,ENCRYPTED` + `DEK-Info`,
/// matching `TarsGo/tars/util/ssl/ssl.go:99-129`) and PKCS#8 `ENCRYPTED PRIVATE KEY`.
/// If the PEM is not encrypted, `password` is ignored.
pub fn load_private_key_with_password(
    path: impl AsRef<Path>,
    password: &str,
) -> Result<PrivateKeyDer<'static>> {
    let raw = std::fs::read(path.as_ref()).map_err(|e| {
        TarsError::Config(format!(
            "Failed to open key file '{}': {}",
            path.as_ref().display(),
            e
        ))
    })?;
    load_private_key_from_pem(&raw, password)
}

/// Load a private key from PEM bytes, decrypting with `password` if encrypted.
pub fn load_private_key_from_pem(
    pem_bytes: &[u8],
    password: &str,
) -> Result<PrivateKeyDer<'static>> {
    let decrypted = decrypt_pem_data(pem_bytes, password.as_bytes())?;
    let mut reader = Cursor::new(decrypted);

    private_key(&mut reader)
        .map_err(|e| TarsError::Config(format!("Failed to parse private key: {}", e)))?
        .ok_or_else(|| TarsError::Config("No private key found in file".into()))
}

/// Build a `RootCertStore` from a PEM CA file.
fn load_root_store(ca_cert_path: impl AsRef<Path>) -> Result<RootCertStore> {
    let ca_certs = load_certs(ca_cert_path)?;
    let mut root_store = RootCertStore::empty();
    for cert in ca_certs {
        root_store
            .add(cert)
            .map_err(|e| TarsError::Config(format!("Failed to add CA cert to store: {}", e)))?;
    }
    Ok(root_store)
}

/// Create a TarsGo-compatible server TLS configuration
/// (matching `TarsGo/tars/util/ssl/ssl.go:15-39` `NewServerTlsConfig`).
///
/// # Arguments
/// * `ca` - Optional path to CA certificate PEM file for client verification (may be empty when `!verify_client`)
/// * `cert` - Path to server certificate PEM file
/// * `key` - Path to server private key PEM file (may be password-encrypted)
/// * `verify_client` - When `true`, require and verify client certificates against `ca`
/// * `ciphers` - Optional password to decrypt encrypted PEM key (and cert if encrypted); empty if unencrypted
pub fn create_server_tls_config(
    ca: &str,
    cert: &str,
    key: &str,
    verify_client: bool,
    ciphers: &str,
) -> Result<ServerConfig> {
    let cert_bytes = std::fs::read(cert).map_err(|e| {
        TarsError::Config(format!("Failed to open server cert file '{}': {}", cert, e))
    })?;
    let server_certs = load_certs_from_pem(&cert_bytes, ciphers)?;
    let server_key = load_private_key_with_password(key, ciphers)?;

    let builder = if verify_client {
        if ca.is_empty() {
            return Err(TarsError::Config(
                "CA certificate path must be set when verify_client is enabled".into(),
            ));
        }
        let root_store = load_root_store(ca)?;
        let client_verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(root_store))
            .build()
            .map_err(|e| TarsError::Config(format!("Failed to create client verifier: {}", e)))?;
        ServerConfig::builder().with_client_cert_verifier(client_verifier)
    } else {
        ServerConfig::builder().with_no_client_auth()
    };

    builder
        .with_single_cert(server_certs, server_key)
        .map_err(|e| TarsError::Config(format!("Failed to create server TLS config: {}", e)))
}

/// Create a TarsGo-compatible client TLS configuration
/// (matching `TarsGo/tars/util/ssl/ssl.go:41-65` `NewClientTlsConfig`).
///
/// # Arguments
/// * `ca` - Optional path to CA certificate PEM file. When empty, server certificate verification
///          is skipped (matching TarsGo's `insecureSkipVerify = true` when `ca == ""`).
/// * `cert` - Optional path to client certificate PEM file (for mTLS; empty to disable client auth)
/// * `key` - Optional path to client private key PEM file (required when `cert` is non-empty)
/// * `ciphers` - Optional password to decrypt encrypted client PEM key; empty if unencrypted
pub fn create_client_tls_config(
    ca: &str,
    cert: &str,
    key: &str,
    ciphers: &str,
) -> Result<ClientConfig> {
    let client_auth = if !cert.is_empty() {
        let cert_bytes = std::fs::read(cert).map_err(|e| {
            TarsError::Config(format!("Failed to open client cert file '{}': {}", cert, e))
        })?;
        let client_certs = load_certs_from_pem(&cert_bytes, ciphers)?;
        let client_key = load_private_key_with_password(key, ciphers)?;
        Some((client_certs, client_key))
    } else {
        None
    };

    if ca.is_empty() {
        let builder = ClientConfig::builder()
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerifier));
        match client_auth {
            Some((client_certs, client_key)) => builder
                .with_client_auth_cert(client_certs, client_key)
                .map_err(|e| TarsError::Config(format!("Failed to set client auth: {}", e))),
            None => Ok(builder.with_no_client_auth()),
        }
    } else {
        let root_store = load_root_store(ca)?;
        let builder = ClientConfig::builder().with_root_certificates(root_store);
        match client_auth {
            Some((client_certs, client_key)) => builder
                .with_client_auth_cert(client_certs, client_key)
                .map_err(|e| TarsError::Config(format!("Failed to set client auth: {}", e))),
            None => Ok(builder.with_no_client_auth()),
        }
    }
}

/// Create a client TLS configuration with custom CA certificate
///
/// # Arguments
/// * `ca_cert_path` - Path to the CA certificate PEM file
///
/// # Example
/// ```ignore
/// let tls_config = create_client_config("ca.pem")?;
/// let client_config = TarsClientConfig::ssl(Arc::new(tls_config));
/// ```
pub fn create_client_config(ca_cert_path: impl AsRef<Path>) -> Result<ClientConfig> {
    let root_store = load_root_store(ca_cert_path)?;

    let config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    Ok(config)
}

/// Attempt to load native system root certificates from `SSL_CERT_FILE`, `SSL_CERT_DIR`,
/// or well-known OS CA bundle paths.
fn load_native_root_store() -> RootCertStore {
    fn try_load_file(store: &mut RootCertStore, path: &Path) {
        if let Ok(file) = File::open(path) {
            let mut reader = BufReader::new(file);
            for cert in certs(&mut reader).flatten() {
                let _ = store.add(cert);
            }
        }
    }

    let mut store = RootCertStore::empty();

    if let Ok(env_file) = std::env::var("SSL_CERT_FILE") {
        if !env_file.is_empty() {
            try_load_file(&mut store, Path::new(&env_file));
        }
    }

    if let Ok(env_dir) = std::env::var("SSL_CERT_DIR") {
        if let Ok(entries) = std::fs::read_dir(&env_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    try_load_file(&mut store, &path);
                }
            }
        }
    }

    if store.is_empty() {
        for candidate in NATIVE_CERT_FILE_CANDIDATES {
            let path = Path::new(candidate);
            if path.is_file() {
                try_load_file(&mut store, path);
                if !store.is_empty() {
                    break;
                }
            }
        }
    }

    store
}

/// Create a client TLS configuration with system root certificates.
///
/// Loads native system root certificates from `SSL_CERT_FILE` / `SSL_CERT_DIR` or
/// standard OS CA bundle paths, falling back to Mozilla `webpki-roots` when no
/// system CA bundle is found.
pub fn create_client_config_with_native_roots() -> Result<ClientConfig> {
    let mut root_store = load_native_root_store();
    if root_store.is_empty() {
        root_store = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
    }

    let config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();

    Ok(config)
}

/// Create a client TLS configuration that skips certificate verification
///
/// **WARNING**: This is insecure and should only be used for testing!
/// Enabled only in test builds or when the `insecure-tls` crate feature is enabled.
#[cfg(any(test, feature = "insecure-tls"))]
pub fn create_insecure_client_config() -> Result<ClientConfig> {
    let config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerifier))
        .with_no_client_auth();

    Ok(config)
}

/// Create a client TLS configuration with client certificate (mTLS)
///
/// # Arguments
/// * `ca_cert_path` - Path to the CA certificate PEM file
/// * `client_cert_path` - Path to the client certificate PEM file
/// * `client_key_path` - Path to the client private key PEM file
pub fn create_mtls_client_config(
    ca_cert_path: impl AsRef<Path>,
    client_cert_path: impl AsRef<Path>,
    client_key_path: impl AsRef<Path>,
) -> Result<ClientConfig> {
    let root_store = load_root_store(ca_cert_path)?;
    let client_certs = load_certs(client_cert_path)?;
    let client_key = load_private_key(client_key_path)?;

    let config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_client_auth_cert(client_certs, client_key)
        .map_err(|e| TarsError::Config(format!("Failed to set client auth: {}", e)))?;

    Ok(config)
}

/// Create a server TLS configuration
///
/// # Arguments
/// * `cert_path` - Path to the server certificate PEM file
/// * `key_path` - Path to the server private key PEM file
///
/// # Example
/// ```ignore
/// let tls_config = create_server_config("server.pem", "server.key")?;
/// let server_config = TarsServerConfig::ssl("0.0.0.0:10000", Arc::new(tls_config));
/// ```
pub fn create_server_config(
    cert_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
) -> Result<ServerConfig> {
    let certs = load_certs(cert_path)?;
    let key = load_private_key(key_path)?;

    let config = ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|e| TarsError::Config(format!("Failed to create server config: {}", e)))?;

    Ok(config)
}

/// Create a server TLS configuration with client certificate verification (mTLS)
///
/// # Arguments
/// * `cert_path` - Path to the server certificate PEM file
/// * `key_path` - Path to the server private key PEM file
/// * `ca_cert_path` - Path to the CA certificate PEM file for client verification
pub fn create_mtls_server_config(
    cert_path: impl AsRef<Path>,
    key_path: impl AsRef<Path>,
    ca_cert_path: impl AsRef<Path>,
) -> Result<ServerConfig> {
    let certs = load_certs(cert_path)?;
    let key = load_private_key(key_path)?;
    let root_store = load_root_store(ca_cert_path)?;

    let client_verifier = rustls::server::WebPkiClientVerifier::builder(Arc::new(root_store))
        .build()
        .map_err(|e| TarsError::Config(format!("Failed to create client verifier: {}", e)))?;

    let config = ServerConfig::builder()
        .with_client_cert_verifier(client_verifier)
        .with_single_cert(certs, key)
        .map_err(|e| TarsError::Config(format!("Failed to create server config: {}", e)))?;

    Ok(config)
}

/// Create a TLS connector from client config
pub fn create_tls_connector(config: Arc<ClientConfig>) -> TlsConnector {
    TlsConnector::from(config)
}

/// Create a TLS acceptor from server config
pub fn create_tls_acceptor(config: Arc<ServerConfig>) -> TlsAcceptor {
    TlsAcceptor::from(config)
}

/// Parse server name from address string (supports IPv4, IPv6 "[::1]:443"/"::1", and DNS hostnames)
pub fn parse_server_name(addr: &str) -> Result<ServerName<'static>> {
    let trimmed = addr.trim();

    // 1. Direct SocketAddr (handles "127.0.0.1:443" and "[::1]:443")
    if let Ok(sock_addr) = trimmed.parse::<std::net::SocketAddr>() {
        return Ok(ServerName::IpAddress(sock_addr.ip().into()));
    }

    // 2. Direct IP address without port (handles "127.0.0.1" and "::1")
    if let Ok(ip) = trimmed.parse::<std::net::IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }

    // 3. Bracketed host without/with port (e.g., "[::1]" or "[host]:port")
    let host = if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            &rest[..end]
        } else {
            rest
        }
    } else if let Some((h, port_part)) = trimmed.rsplit_once(':') {
        if port_part.chars().all(|c| c.is_ascii_digit()) && !port_part.is_empty() {
            h
        } else {
            trimmed
        }
    } else {
        trimmed
    };

    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        return Ok(ServerName::IpAddress(ip.into()));
    }

    ServerName::try_from(host.to_string())
        .map_err(|e| TarsError::Config(format!("Invalid server name '{}': {}", host, e)))
}

/// Certificate verifier that accepts any certificate (used when `ca == ""` in
/// `create_client_tls_config` to match TarsGo's `InsecureSkipVerify: true`, and in tests).
#[derive(Debug)]
struct NoVerifier;

impl rustls::client::danger::ServerCertVerifier for NoVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        vec![
            rustls::SignatureScheme::RSA_PKCS1_SHA256,
            rustls::SignatureScheme::RSA_PKCS1_SHA384,
            rustls::SignatureScheme::RSA_PKCS1_SHA512,
            rustls::SignatureScheme::ECDSA_NISTP256_SHA256,
            rustls::SignatureScheme::ECDSA_NISTP384_SHA384,
            rustls::SignatureScheme::ECDSA_NISTP521_SHA512,
            rustls::SignatureScheme::RSA_PSS_SHA256,
            rustls::SignatureScheme::RSA_PSS_SHA384,
            rustls::SignatureScheme::RSA_PSS_SHA512,
            rustls::SignatureScheme::ED25519,
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_server_name() {
        let name = parse_server_name("example.com:443").unwrap();
        assert!(matches!(name, ServerName::DnsName(_)));

        let name = parse_server_name("localhost").unwrap();
        assert!(matches!(name, ServerName::DnsName(_)));

        let name = parse_server_name("[::1]:443").unwrap();
        assert!(matches!(name, ServerName::IpAddress(_)));

        let name = parse_server_name("::1").unwrap();
        assert!(matches!(name, ServerName::IpAddress(_)));

        let name = parse_server_name("127.0.0.1:443").unwrap();
        assert!(matches!(name, ServerName::IpAddress(_)));
    }

    #[test]
    fn test_create_insecure_client_config() {
        let config = create_insecure_client_config();
        assert!(config.is_ok());
    }

    #[test]
    fn test_create_client_tls_config_empty_ca_skips_verify() {
        let config = create_client_tls_config("", "", "", "");
        assert!(config.is_ok());
    }

    #[test]
    fn test_create_client_config_with_native_roots() {
        let config = create_client_config_with_native_roots();
        assert!(config.is_ok());
    }
}
