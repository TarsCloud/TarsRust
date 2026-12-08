//! Pure Tokio HTTP/1.1 servant (`TarsHttpMux` and `TarsHttpServer`),
//! aligned with `TarsGo/tars/httpserver.go`.
//!
//! Features:
//! - Plain TCP and TLS (`tars_util::TlsConfig`) serving with zero external HTTP crates
//! - Real client IP extraction (`X-Real-IP`, `X-Forwarded-For-Pound`, `X-Forwarded-For`, peer addr)
//! - Longest-prefix route matching compatible with Go's `http.ServeMux`
//! - Automatic StatF reporting hook with `master_name = "http_client"` and configurable
//!   [`ExceptionStatusChecker`] (default: `status >= 400`)
//! - Graceful shutdown draining active connections

use std::collections::HashMap;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::RwLock;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tracing::{debug, info, warn};

use tars_core::{Result, TarsError};
use tars_protocol::protocol::statf::{StatMicMsgBody, StatMicMsgHead};
use tars_transport::transport::{
    create_server_tls_config, create_tcp_listener, create_tls_acceptor, unregister_listen_fd,
};
use tars_util::TlsConfig;

/// Default maximum HTTP header section size (64 KiB).
const DEFAULT_MAX_HEADER_BYTES: usize = 64 * 1024;
/// Default maximum HTTP request body size (10 MiB).
const DEFAULT_MAX_BODY_BYTES: usize = 10 * 1024 * 1024;

/// Header priority order for client real-IP extraction (matching `TarsGo/tars/httpserver.go:22-26`).
const REAL_IP_HEADERS: &[&str] = &[
    "x-real-ip",
    "x-forwarded-for-pound",
    "x-forwarded-for",
];

/// Predicate deciding whether an HTTP status code counts as an exception in StatF metrics.
pub type ExceptionStatusChecker = Arc<dyn Fn(u16) -> bool + Send + Sync>;

/// Default exception status checker: `status >= 400` (matching `TarsGo/tars/httpserver.go:143`).
pub fn default_exception_status_checker(status_code: u16) -> bool {
    status_code >= 400
}

/// Callback receiving synthesized HTTP StatF metrics (`StatMicMsgHead`, `StatMicMsgBody`).
pub type HttpStatCallback = Arc<dyn Fn(StatMicMsgHead, StatMicMsgBody) + Send + Sync>;

/// Boxed future returned by [`HttpHandler::handle`].
pub type HttpFuture<'a> = Pin<Box<dyn Future<Output = HttpResponse> + Send + 'a>>;

/// Configuration for [`TarsHttpMux`] / [`TarsHttpServer`], aligned with `TarsGo/tars/httpserver.go:30-38`.
#[derive(Clone)]
pub struct TarsHttpConf {
    pub container: String,
    pub app_name: String,
    pub ip: String,
    pub port: i32,
    pub version: String,
    pub set_id: String,
    pub exception_status_checker: Option<ExceptionStatusChecker>,
    pub stat_callback: Option<HttpStatCallback>,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub max_header_bytes: usize,
    pub max_body_bytes: usize,
}

impl Default for TarsHttpConf {
    fn default() -> Self {
        Self {
            container: String::new(),
            app_name: String::new(),
            ip: String::new(),
            port: 0,
            version: tars_util::util::DEFAULT_VERSION.to_string(),
            set_id: String::new(),
            exception_status_checker: None,
            stat_callback: None,
            read_timeout: Duration::from_secs(30),
            write_timeout: Duration::from_secs(30),
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
        }
    }
}

/// Parsed HTTP/1.x request.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    pub method: String,
    pub uri: String,
    pub path: String,
    pub query: String,
    pub version: String,
    /// Lowercased header names mapped to their values.
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
    pub remote_addr: Option<SocketAddr>,
}

impl HttpRequest {
    /// Create a minimal HTTP/1.1 request (useful in unit tests and synthetic calls).
    pub fn new(method: impl Into<String>, uri: impl Into<String>) -> Self {
        let uri = uri.into();
        let (path, query) = split_uri(&uri);
        Self {
            method: method.into(),
            uri,
            path,
            query,
            version: "HTTP/1.1".to_string(),
            headers: HashMap::new(),
            body: Vec::new(),
            remote_addr: None,
        }
    }

    /// Case-insensitive header lookup.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(&name.to_ascii_lowercase()).map(String::as_str)
    }

    /// Insert a header (stored under its lowercased name).
    pub fn set_header(&mut self, name: impl AsRef<str>, value: impl Into<String>) {
        self.headers
            .insert(name.as_ref().to_ascii_lowercase(), value.into());
    }

    /// Extract the client real IP checking `X-Real-IP`, `X-Forwarded-For-Pound`,
    /// `X-Forwarded-For`, and finally falling back to `remote_addr`
    /// (matching `TarsGo/tars/httpserver.go:129-140`).
    pub fn real_ip(&self) -> String {
        for &header_name in REAL_IP_HEADERS {
            if let Some(val) = self.headers.get(header_name) {
                let candidate = val
                    .split(',')
                    .next()
                    .map(str::trim)
                    .unwrap_or("")
                    .trim();
                if !candidate.is_empty() {
                    return candidate.to_string();
                }
            }
        }
        self.remote_addr
            .map(|a| a.ip().to_string())
            .unwrap_or_default()
    }

    /// True if the request uses HTTP/1.1 or newer.
    pub fn is_http11(&self) -> bool {
        self.version.eq_ignore_ascii_case("HTTP/1.1")
    }

    /// Determine whether the connection should be kept alive after this request.
    fn should_keep_alive(&self) -> bool {
        if let Some(conn) = self.header("connection") {
            if conn.eq_ignore_ascii_case("close") {
                return false;
            }
            if conn.eq_ignore_ascii_case("keep-alive") {
                return true;
            }
        }
        self.is_http11()
    }
}

/// HTTP/1.x response.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Default for HttpResponse {
    fn default() -> Self {
        Self::ok(Vec::new())
    }
}

impl HttpResponse {
    /// Create a `200 OK` response with raw bytes.
    pub fn ok(body: impl Into<Vec<u8>>) -> Self {
        Self {
            status: 200,
            headers: Vec::new(),
            body: body.into(),
        }
    }

    /// Create a plain-text response with explicit status code.
    pub fn text(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".to_string(), "text/plain; charset=utf-8".to_string())],
            body: body.into().into_bytes(),
        }
    }

    /// Create a JSON response with explicit status code.
    pub fn json(status: u16, body: impl Into<String>) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".to_string(), "application/json".to_string())],
            body: body.into().into_bytes(),
        }
    }

    /// Create a `400 Bad Request` response.
    pub fn bad_request() -> Self {
        Self::text(400, "Bad Request")
    }

    /// Create a `404 Not Found` response.
    pub fn not_found() -> Self {
        Self::text(404, "Not Found")
    }

    /// Create a `500 Internal Server Error` response.
    pub fn internal_error(msg: impl Into<String>) -> Self {
        Self::text(500, msg)
    }

    /// Set HTTP status code.
    pub fn with_status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }

    /// Append a response header.
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Set response body bytes.
    pub fn with_body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    /// Standard HTTP reason phrase for common status codes.
    pub fn reason_phrase(status: u16) -> &'static str {
        match status {
            200 => "OK",
            201 => "Created",
            204 => "No Content",
            301 => "Moved Permanently",
            302 => "Found",
            304 => "Not Modified",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            408 => "Request Timeout",
            413 => "Payload Too Large",
            429 => "Too Many Requests",
            500 => "Internal Server Error",
            502 => "Bad Gateway",
            503 => "Service Unavailable",
            504 => "Gateway Timeout",
            _ => "Unknown",
        }
    }

    /// Serialize response to HTTP/1.1 wire bytes.
    pub fn to_http1_bytes(&self, keep_alive: bool) -> Vec<u8> {
        let mut has_content_length = false;
        let mut has_connection = false;
        for (k, _) in &self.headers {
            if k.eq_ignore_ascii_case("content-length") {
                has_content_length = true;
            } else if k.eq_ignore_ascii_case("connection") {
                has_connection = true;
            }
        }

        let mut out = Vec::with_capacity(128 + self.body.len());
        let status_line = format!(
            "HTTP/1.1 {} {}\r\n",
            self.status,
            Self::reason_phrase(self.status)
        );
        out.extend_from_slice(status_line.as_bytes());

        for (k, v) in &self.headers {
            out.extend_from_slice(k.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(v.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        if !has_content_length {
            out.extend_from_slice(format!("Content-Length: {}\r\n", self.body.len()).as_bytes());
        }
        if !has_connection {
            let conn = if keep_alive { "keep-alive" } else { "close" };
            out.extend_from_slice(format!("Connection: {}\r\n", conn).as_bytes());
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(&self.body);
        out
    }
}

/// Trait implemented by HTTP request handlers (matching `TarsGo/tars/httpserver.go:15-18`).
pub trait HttpHandler: Send + Sync {
    /// Handle an incoming [`HttpRequest`] and produce an [`HttpResponse`].
    fn handle<'a>(&'a self, req: HttpRequest) -> HttpFuture<'a>;

    /// Configure the handler with Tars HTTP server metadata.
    fn set_config(&self, _cfg: TarsHttpConf) {}
}

/// Sync closure adapter implementing [`HttpHandler`].
struct SyncHandlerFn<F>(F);

impl<F> HttpHandler for SyncHandlerFn<F>
where
    F: Fn(HttpRequest) -> HttpResponse + Send + Sync,
{
    fn handle<'a>(&'a self, req: HttpRequest) -> HttpFuture<'a> {
        let resp = (self.0)(req);
        Box::pin(async move { resp })
    }
}

/// Route entry inside [`TarsHttpMux`].
struct RouteEntry {
    pattern: String,
    handler: Arc<dyn HttpHandler>,
}

/// HTTP multiplexer with longest-prefix routing and automatic StatF reporting
/// (matching `TarsGo/tars/httpserver.go:40-127`).
pub struct TarsHttpMux {
    routes: RwLock<Vec<RouteEntry>>,
    cfg: RwLock<Option<TarsHttpConf>>,
}

impl Default for TarsHttpMux {
    fn default() -> Self {
        Self::new()
    }
}

impl TarsHttpMux {
    /// Create a new empty `TarsHttpMux`.
    pub fn new() -> Self {
        Self {
            routes: RwLock::new(Vec::new()),
            cfg: RwLock::new(None),
        }
    }

    /// Register a synchronous handler closure for `pattern`.
    pub fn handle_func<F>(&self, pattern: impl Into<String>, handler: F)
    where
        F: Fn(HttpRequest) -> HttpResponse + Send + Sync + 'static,
    {
        self.handle_async(pattern, Arc::new(SyncHandlerFn(handler)));
    }

    /// Register an async [`HttpHandler`] for `pattern`.
    pub fn handle_async(&self, pattern: impl Into<String>, handler: Arc<dyn HttpHandler>) {
        let pattern = pattern.into();
        let mut routes = self.routes.write();
        if let Some(existing) = routes.iter_mut().find(|r| r.pattern == pattern) {
            existing.handler = handler;
        } else {
            routes.push(RouteEntry { pattern, handler });
        }
    }

    /// Match the longest route pattern for `path` (exact match or trailing-`/` prefix match).
    fn match_route(&self, path: &str) -> Option<(String, Arc<dyn HttpHandler>)> {
        let routes = self.routes.read();
        let mut best: Option<(&str, &Arc<dyn HttpHandler>)> = None;

        for entry in routes.iter() {
            let pat = entry.pattern.as_str();
            let matched = if pat == path {
                true
            } else if pat.ends_with('/') {
                path.starts_with(pat)
            } else {
                false
            };

            if matched {
                let is_better = match best {
                    None => true,
                    Some((best_pat, _)) => pat.len() > best_pat.len(),
                };
                if is_better {
                    best = Some((pat, &entry.handler));
                }
            }
        }

        best.map(|(p, h)| (p.to_string(), Arc::clone(h)))
    }

    /// Report HTTP request metrics through `cfg.stat_callback`
    /// (matching `TarsGo/tars/httpserver.go:83-122`).
    fn report_http_stat(&self, client_ip: String, pattern: String, status_code: u16, cost_ms: i64) {
        let Some(cfg) = self.cfg.read().clone() else {
            return;
        };
        let Some(ref cb) = cfg.stat_callback else {
            return;
        };

        let mut head = StatMicMsgHead {
            master_name: "http_client".to_string(),
            slave_name: cfg.app_name.clone(),
            interface_name: pattern,
            master_ip: client_ip,
            slave_ip: cfg.ip.clone(),
            slave_port: cfg.port,
            return_value: status_code as i32,
            slave_set_name: String::new(),
            slave_set_area: String::new(),
            slave_set_id: String::new(),
            tars_version: cfg.version.clone(),
        };

        if !cfg.set_id.is_empty() {
            let parts: Vec<&str> = cfg.set_id.split('.').collect();
            if parts.len() == 3 {
                head.slave_set_name = parts[0].to_string();
                head.slave_set_area = parts[1].to_string();
                head.slave_set_id = parts[2].to_string();
                head.slave_name = format!(
                    "{}.{}{}{}",
                    head.slave_name, parts[0], parts[1], parts[2]
                );
            }
        }

        let mut body = StatMicMsgBody::new();
        let is_exception = match cfg.exception_status_checker {
            Some(ref checker) => checker(status_code),
            None => default_exception_status_checker(status_code),
        };
        if is_exception {
            body.exec_count = 1;
        } else {
            body.count = 1;
            body.add_response_time(cost_ms);
        }

        cb(head, body);
    }

    /// Dispatch an [`HttpRequest`] through matched route and emit StatF metrics.
    pub async fn serve_http(&self, req: HttpRequest) -> HttpResponse {
        if req.uri == "*" {
            let mut resp = HttpResponse::bad_request();
            if req.is_http11() {
                resp = resp.with_header("Connection", "close");
            }
            return resp;
        }

        let client_ip = req.real_ip();
        let matched = self.match_route(&req.path);
        let start = Instant::now();
        let (pattern, resp) = match matched {
            Some((pat, handler)) => {
                let r = handler.handle(req).await;
                (pat, r)
            }
            None => ("/".to_string(), HttpResponse::not_found()),
        };
        let cost_ms = start.elapsed().as_millis() as i64;
        let report_pattern = if pattern.is_empty() {
            "/".to_string()
        } else {
            pattern
        };

        self.report_http_stat(client_ip, report_pattern, resp.status, cost_ms);
        resp
    }
}

impl HttpHandler for TarsHttpMux {
    fn handle<'a>(&'a self, req: HttpRequest) -> HttpFuture<'a> {
        Box::pin(self.serve_http(req))
    }

    fn set_config(&self, cfg: TarsHttpConf) {
        *self.cfg.write() = Some(cfg);
    }
}

/// Pure Tokio HTTP/1.1 server supporting TCP and TLS with graceful shutdown.
pub struct TarsHttpServer {
    address: String,
    handler: Arc<dyn HttpHandler>,
    http_conf: RwLock<TarsHttpConf>,
    tls_config: Option<TlsConfig>,
    closed: AtomicBool,
    active_conns: AtomicI32,
    shutdown_notify: Notify,
    gracedown_timeout: Duration,
}

impl TarsHttpServer {
    /// Create a new plain-TCP HTTP/1.1 server bound to `address`.
    pub fn new(address: impl Into<String>, handler: Arc<dyn HttpHandler>) -> Arc<Self> {
        Arc::new(Self {
            address: address.into(),
            handler,
            http_conf: RwLock::new(TarsHttpConf::default()),
            tls_config: None,
            closed: AtomicBool::new(false),
            active_conns: AtomicI32::new(0),
            shutdown_notify: Notify::new(),
            gracedown_timeout: Duration::from_secs(30),
        })
    }

    /// Create a new TLS-enabled HTTPS/1.1 server bound to `address`.
    pub fn with_tls(
        address: impl Into<String>,
        handler: Arc<dyn HttpHandler>,
        tls_config: TlsConfig,
    ) -> Arc<Self> {
        Arc::new(Self {
            address: address.into(),
            handler,
            http_conf: RwLock::new(TarsHttpConf::default()),
            tls_config: Some(tls_config),
            closed: AtomicBool::new(false),
            active_conns: AtomicI32::new(0),
            shutdown_notify: Notify::new(),
            gracedown_timeout: Duration::from_secs(30),
        })
    }

    /// Apply [`TarsHttpConf`] to both the server and its underlying [`HttpHandler`].
    pub fn set_config(&self, cfg: TarsHttpConf) {
        self.handler.set_config(cfg.clone());
        *self.http_conf.write() = cfg;
    }

    /// Configured bind address.
    pub fn address(&self) -> &str {
        &self.address
    }

    /// Number of currently active client connections.
    pub fn active_connections(&self) -> i32 {
        self.active_conns.load(Ordering::Acquire)
    }

    /// Whether shutdown has been initiated.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Bind and serve HTTP/1.1 connections (integrating with `grace::create_tcp_listener`).
    pub async fn serve(self: Arc<Self>) -> Result<()> {
        let listener = create_tcp_listener(&self.address).await?;
        let res = Arc::clone(&self).serve_listener(listener).await;
        unregister_listen_fd("tcp", &self.address);
        res
    }

    /// Serve HTTP/1.1 connections on an already-bound [`TcpListener`] (handy for `:0` tests).
    pub async fn serve_listener(self: Arc<Self>, listener: TcpListener) -> Result<()> {
        let local_addr = listener.local_addr()?;

        let tls_acceptor = match &self.tls_config {
            Some(tls) if tls.is_server_enabled() => {
                let server_cfg = create_server_tls_config(
                    &tls.ca,
                    &tls.cert,
                    &tls.key,
                    tls.verify_client,
                    &tls.ciphers,
                )?;
                info!("HTTPS server listening on {}", local_addr);
                Some(create_tls_acceptor(Arc::new(server_cfg)))
            }
            _ => {
                info!("HTTP server listening on {}", local_addr);
                None
            }
        };

        loop {
            if self.closed.load(Ordering::Acquire) {
                break;
            }

            let accept_res = tokio::select! {
                _ = self.shutdown_notify.notified() => break,
                res = listener.accept() => res,
            };

            match accept_res {
                Ok((stream, peer_addr)) => {
                    let _ = stream.set_nodelay(true);
                    let server = Arc::clone(&self);
                    let acceptor = tls_acceptor.clone();
                    server.active_conns.fetch_add(1, Ordering::AcqRel);

                    tokio::spawn(async move {
                        struct ConnGuard(Arc<TarsHttpServer>);
                        impl Drop for ConnGuard {
                            fn drop(&mut self) {
                                self.0.active_conns.fetch_sub(1, Ordering::AcqRel);
                            }
                        }
                        let _guard = ConnGuard(Arc::clone(&server));

                        if let Some(acc) = acceptor {
                            match tokio::time::timeout(Duration::from_secs(10), acc.accept(stream))
                                .await
                            {
                                Ok(Ok(tls_stream)) => {
                                    server.handle_stream(tls_stream, peer_addr).await;
                                }
                                Ok(Err(e)) => {
                                    warn!(peer = %peer_addr, err = %e, "HTTP TLS handshake failed");
                                }
                                Err(_) => {
                                    warn!(peer = %peer_addr, "HTTP TLS handshake timed out");
                                }
                            }
                        } else {
                            server.handle_stream(stream, peer_addr).await;
                        }
                    });
                }
                Err(e) => {
                    if self.closed.load(Ordering::Acquire) {
                        break;
                    }
                    warn!(err = %e, "HTTP accept error");
                }
            }
        }

        Ok(())
    }

    /// Gracefully stop accepting new connections and wait for active connections to drain.
    pub async fn shutdown(&self) {
        self.shutdown_with_timeout(self.gracedown_timeout).await;
    }

    /// Gracefully shutdown with an explicit drain timeout.
    pub async fn shutdown_with_timeout(&self, timeout: Duration) {
        self.closed.store(true, Ordering::Release);
        self.shutdown_notify.notify_waiters();

        let start = Instant::now();
        while self.active_conns.load(Ordering::Acquire) > 0 {
            if !timeout.is_zero() && start.elapsed() >= timeout {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Handle one or more HTTP/1.1 requests on a stream (TCP or TLS).
    async fn handle_stream<S>(&self, stream: S, peer_addr: SocketAddr)
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let (read_half, mut write_half) = tokio::io::split(stream);
        let mut reader = BufReader::new(read_half);

        loop {
            if self.closed.load(Ordering::Acquire) {
                break;
            }

            let (read_timeout, write_timeout, max_header_bytes, max_body_bytes) = {
                let c = self.http_conf.read();
                (
                    c.read_timeout,
                    c.write_timeout,
                    c.max_header_bytes,
                    c.max_body_bytes,
                )
            };

            let read_fut = read_http_request(&mut reader, peer_addr, max_header_bytes, max_body_bytes);
            let req_res = tokio::select! {
                _ = self.shutdown_notify.notified() => break,
                res = optional_timeout(read_timeout, read_fut) => res,
            };

            let req = match req_res {
                Ok(Ok(Some(req))) => req,
                Ok(Ok(None)) => break, // clean EOF
                Ok(Err(e)) => {
                    debug!(peer = %peer_addr, err = %e, "Malformed HTTP request");
                    let bad = HttpResponse::bad_request().to_http1_bytes(false);
                    let _ = optional_timeout(write_timeout, write_half.write_all(&bad)).await;
                    break;
                }
                Err(_) => {
                    debug!(peer = %peer_addr, "HTTP read timeout");
                    break;
                }
            };

            let mut keep_alive = req.should_keep_alive() && !self.closed.load(Ordering::Acquire);
            let resp = self.handler.handle(req).await;

            // Respect explicit Connection: close header set by handler
            if resp
                .headers
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case("connection") && v.eq_ignore_ascii_case("close"))
            {
                keep_alive = false;
            }

            let raw = resp.to_http1_bytes(keep_alive);
            match optional_timeout(write_timeout, write_half.write_all(&raw)).await {
                Ok(Ok(())) => {
                    let _ = optional_timeout(write_timeout, write_half.flush()).await;
                }
                _ => break,
            }

            if !keep_alive {
                break;
            }
        }

        let _ = write_half.shutdown().await;
    }
}

async fn optional_timeout<F: Future>(
    dur: Duration,
    fut: F,
) -> std::result::Result<F::Output, tokio::time::error::Elapsed> {
    if dur.is_zero() {
        Ok(fut.await)
    } else {
        tokio::time::timeout(dur, fut).await
    }
}

fn split_uri(uri: &str) -> (String, String) {
    match uri.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (uri.to_string(), String::new()),
    }
}

/// Read a single HTTP/1.x request from a buffered reader.
/// Returns `Ok(None)` on clean EOF before the request line.
async fn read_http_request<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    peer_addr: SocketAddr,
    max_header_bytes: usize,
    max_body_bytes: usize,
) -> Result<Option<HttpRequest>> {
    let mut request_line = String::new();
    let n = reader
        .read_line(&mut request_line)
        .await
        .map_err(TarsError::Transport)?;
    if n == 0 {
        return Ok(None);
    }
    if n > max_header_bytes {
        return Err(TarsError::Protocol("HTTP request line too large".into()));
    }

    let trimmed_line = request_line.trim_end_matches(&['\r', '\n'][..]);
    let mut parts = trimmed_line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| TarsError::Protocol("missing HTTP method".into()))?
        .to_string();
    let uri = parts
        .next()
        .ok_or_else(|| TarsError::Protocol("missing HTTP URI".into()))?
        .to_string();
    let version = parts
        .next()
        .ok_or_else(|| TarsError::Protocol("missing HTTP version".into()))?
        .to_string();

    if !version.starts_with("HTTP/") {
        return Err(TarsError::Protocol(format!(
            "invalid HTTP version: {}",
            version
        )));
    }

    let mut headers = HashMap::new();
    let mut header_bytes = n;
    loop {
        let mut line = String::new();
        let read = reader
            .read_line(&mut line)
            .await
            .map_err(TarsError::Transport)?;
        if read == 0 {
            return Err(TarsError::Protocol("unexpected EOF reading HTTP headers".into()));
        }
        header_bytes += read;
        if header_bytes > max_header_bytes {
            return Err(TarsError::Protocol("HTTP headers exceed size limit".into()));
        }
        let trimmed = line.trim_end_matches(&['\r', '\n'][..]);
        if trimmed.is_empty() {
            break;
        }
        let Some((name, value)) = trimmed.split_once(':') else {
            return Err(TarsError::Protocol(format!(
                "malformed HTTP header line: {}",
                trimmed
            )));
        };
        let key = name.trim().to_ascii_lowercase();
        let val = value.trim().to_string();
        headers
            .entry(key)
            .and_modify(|existing: &mut String| {
                existing.push_str(", ");
                existing.push_str(&val);
            })
            .or_insert(val);
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);

    let body = if is_chunked {
        read_chunked_body(reader, max_body_bytes).await?
    } else if let Some(cl) = headers.get("content-length") {
        let len: usize = cl
            .trim()
            .parse()
            .map_err(|_| TarsError::Protocol(format!("invalid Content-Length: {}", cl)))?;
        if len > max_body_bytes {
            return Err(TarsError::Protocol("HTTP body exceeds max_body_bytes".into()));
        }
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .await
            .map_err(TarsError::Transport)?;
        buf
    } else {
        Vec::new()
    };

    let (path, query) = split_uri(&uri);
    Ok(Some(HttpRequest {
        method,
        uri,
        path,
        query,
        version,
        headers,
        body,
        remote_addr: Some(peer_addr),
    }))
}

async fn read_chunked_body<R: AsyncRead + Unpin>(
    reader: &mut BufReader<R>,
    max_body_bytes: usize,
) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let mut size_line = String::new();
        let n = reader
            .read_line(&mut size_line)
            .await
            .map_err(TarsError::Transport)?;
        if n == 0 {
            return Err(TarsError::Protocol("unexpected EOF in chunked body".into()));
        }
        let size_hex = size_line
            .trim()
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| TarsError::Protocol(format!("invalid chunk size: {}", size_hex)))?;
        if chunk_size == 0 {
            // Read trailing CRLF / optional trailer lines until empty line
            loop {
                let mut trailer = String::new();
                let tn = reader
                    .read_line(&mut trailer)
                    .await
                    .map_err(TarsError::Transport)?;
                if tn == 0 || trailer.trim_end_matches(&['\r', '\n'][..]).is_empty() {
                    break;
                }
            }
            break;
        }
        if out.len() + chunk_size > max_body_bytes {
            return Err(TarsError::Protocol("chunked HTTP body exceeds max_body_bytes".into()));
        }
        let start = out.len();
        out.resize(start + chunk_size, 0);
        reader
            .read_exact(&mut out[start..])
            .await
            .map_err(TarsError::Transport)?;
        // Consume CRLF after chunk payload
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .await
            .map_err(TarsError::Transport)?;
    }
    Ok(out)
}
