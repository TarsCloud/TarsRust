//! # Filter Module
//!
//! Request filter/middleware support for client and server, aligned with `TarsGo/tars/filter.go`.

use std::any::Any;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use parking_lot::{Mutex, RwLock};
use tars_core::{Context, Result, TarsError};
use tars_protocol::{RequestPacket, ResponsePacket};

/// Return current Unix epoch timestamp in milliseconds.
#[inline]
pub(crate) fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Message for filter chain
#[derive(Clone)]
pub struct Message {
    /// Request packet
    pub req: RequestPacket,
    /// Response packet
    pub resp: Option<ResponsePacket>,
    /// Begin instant (monotonic)
    begin_instant: Instant,
    /// End instant (monotonic)
    end_instant: Option<Instant>,
    /// Begin time (Unix epoch milliseconds)
    pub begin_time: i64,
    /// End time (Unix epoch milliseconds, 0 until `finish()` is called)
    pub end_time: i64,
    /// Status code
    pub status: i32,
    /// Hash code for hash-based routing
    pub hash_code: u32,
    /// Hash type
    pub hash_type: tars_util::selector::HashType,
    /// Is hash-based call
    pub is_hash: bool,
}

impl Default for Message {
    fn default() -> Self {
        Self::new()
    }
}

impl Message {
    pub fn new() -> Self {
        Self {
            req: RequestPacket::new(),
            resp: None,
            begin_instant: Instant::now(),
            end_instant: None,
            begin_time: now_unix_ms(),
            end_time: 0,
            status: 0,
            hash_code: 0,
            hash_type: tars_util::selector::HashType::ModHash,
            is_hash: false,
        }
    }

    pub fn with_request(req: RequestPacket) -> Self {
        Self {
            req,
            ..Self::new()
        }
    }

    /// Record completion time in both monotonic instant and Unix epoch milliseconds.
    pub fn finish(&mut self) {
        let now = Instant::now();
        self.end_instant = Some(now);
        self.end_time = now_unix_ms().max(self.begin_time);
    }

    /// Elapsed duration in milliseconds (using monotonic clock).
    pub fn elapsed_ms(&self) -> i64 {
        match self.end_instant {
            Some(end) => end.saturating_duration_since(self.begin_instant).as_millis() as i64,
            None => self.begin_instant.elapsed().as_millis() as i64,
        }
    }

    /// Alias for `elapsed_ms()` matching TarsGo `Message.Cost()`.
    pub fn cost(&self) -> i64 {
        self.elapsed_ms()
    }
}

impl tars_util::selector::Message for Message {
    fn hash_code(&self) -> u32 {
        self.hash_code
    }

    fn hash_type(&self) -> tars_util::selector::HashType {
        self.hash_type
    }

    fn is_hash(&self) -> bool {
        self.is_hash
    }
}

/// Client invoke function type
pub type InvokeFn = Arc<
    dyn Fn(Context, Message, Duration) -> Pin<Box<dyn Future<Output = Result<Message>> + Send>>
        + Send
        + Sync,
>;

/// Client filter function
pub type ClientFilter = Arc<
    dyn Fn(
            Context,
            Message,
            InvokeFn,
            Duration,
        ) -> Pin<Box<dyn Future<Output = Result<Message>> + Send>>
        + Send
        + Sync,
>;

/// Client filter middleware
pub type ClientFilterMiddleware = Arc<dyn Fn(ClientFilter) -> ClientFilter + Send + Sync>;

/// Server dispatch reporter for logging/observing decoded request args, response args,
/// and return values (matching `TarsGo/tars/filter.go:14`).
pub type DispatchReporter = Arc<
    dyn Fn(
            &Context,
            &[Arc<dyn Any + Send + Sync>],
            &[Arc<dyn Any + Send + Sync>],
            &[Arc<dyn Any + Send + Sync>],
        ) + Send
        + Sync,
>;

static GLOBAL_DISPATCH_REPORTER: OnceLock<RwLock<Option<DispatchReporter>>> = OnceLock::new();

fn global_dispatch_reporter() -> &'static RwLock<Option<DispatchReporter>> {
    GLOBAL_DISPATCH_REPORTER.get_or_init(|| RwLock::new(None))
}

/// Register the global server dispatch reporter (matching `TarsGo/tars/filter.go:116`).
pub fn register_dispatch_reporter(reporter: DispatchReporter) {
    *global_dispatch_reporter().write() = Some(reporter);
}

/// Get the global server dispatch reporter (matching `TarsGo/tars/filter.go:121`).
pub fn get_dispatch_reporter() -> Option<DispatchReporter> {
    global_dispatch_reporter().read().clone()
}

/// Clear the global server dispatch reporter.
pub fn clear_dispatch_reporter() {
    *global_dispatch_reporter().write() = None;
}

/// Server dispatch function type
pub type DispatchFn = Arc<
    dyn Fn(
            Context,
            Arc<dyn Any + Send + Sync>,
            RequestPacket,
            bool,
        ) -> Pin<Box<dyn Future<Output = Result<ResponsePacket>> + Send>>
        + Send
        + Sync,
>;

/// Server filter function
pub type ServerFilter = Arc<
    dyn Fn(
            Context,
            DispatchFn,
            Arc<dyn Any + Send + Sync>,
            RequestPacket,
            bool,
        ) -> Pin<Box<dyn Future<Output = Result<ResponsePacket>> + Send>>
        + Send
        + Sync,
>;

/// Server filter middleware
pub type ServerFilterMiddleware = Arc<dyn Fn(ServerFilter) -> ServerFilter + Send + Sync>;

/// Extract an error code suitable for `ResponsePacket::i_ret` / `Message::status`.
fn status_from_error(err: &TarsError) -> i32 {
    match err {
        TarsError::ServerError { code, .. } => *code,
        TarsError::Timeout(_) => tars_core::consts::TARS_INVOKE_TIMEOUT,
        TarsError::Codec(_) => tars_core::consts::TARS_SERVER_DECODE_ERR,
        _ => 1,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct FilterCacheKey {
    version: u64,
    has_legacy: bool,
    pre_len: usize,
    post_len: usize,
    mw_len: usize,
}

/// Filter chain management
#[derive(Default)]
pub struct Filters {
    /// Client filter (legacy)
    pub client_filter: Option<ClientFilter>,
    /// Pre-invoke client filters
    pub pre_client_filters: Vec<ClientFilter>,
    /// Post-invoke client filters
    pub post_client_filters: Vec<ClientFilter>,
    /// Client filter middlewares
    pub client_middlewares: Vec<ClientFilterMiddleware>,
    /// Server filter (legacy)
    pub server_filter: Option<ServerFilter>,
    /// Pre-invoke server filters
    pub pre_server_filters: Vec<ServerFilter>,
    /// Post-invoke server filters
    pub post_server_filters: Vec<ServerFilter>,
    /// Server filter middlewares
    pub server_middlewares: Vec<ServerFilterMiddleware>,
    /// Optional server dispatch reporter
    pub dispatch_reporter: Option<DispatchReporter>,
    /// Monotonic version bumped whenever client filters are registered
    client_version: u64,
    /// Monotonic version bumped whenever server filters are registered
    server_version: u64,
    /// Cached compiled client filter chain (calls its `invoke_fn` argument at leaf)
    cached_client: Mutex<Option<(FilterCacheKey, ClientFilter)>>,
    /// Cached compiled server filter chain (calls its `dispatch` argument at leaf)
    cached_server: Mutex<Option<(FilterCacheKey, ServerFilter)>>,
}

impl Filters {
    pub fn new() -> Self {
        Self::default()
    }

    /// Check whether any client filter or middleware is registered
    pub fn has_client_filters(&self) -> bool {
        self.client_filter.is_some()
            || !self.pre_client_filters.is_empty()
            || !self.post_client_filters.is_empty()
            || !self.client_middlewares.is_empty()
    }

    /// Check whether any server filter or middleware is registered
    pub fn has_server_filters(&self) -> bool {
        self.server_filter.is_some()
            || !self.pre_server_filters.is_empty()
            || !self.post_server_filters.is_empty()
            || !self.server_middlewares.is_empty()
    }

    /// Register server dispatch reporter on this `Filters` instance.
    pub fn register_dispatch_reporter(&mut self, reporter: DispatchReporter) {
        self.dispatch_reporter = Some(reporter);
    }

    /// Get server dispatch reporter from this `Filters` instance (or global fallback).
    pub fn dispatch_reporter(&self) -> Option<DispatchReporter> {
        self.dispatch_reporter
            .clone()
            .or_else(get_dispatch_reporter)
    }

    /// Register client filter (legacy)
    pub fn register_client_filter(&mut self, filter: ClientFilter) {
        self.client_filter = Some(filter);
        self.client_version = self.client_version.wrapping_add(1);
        *self.cached_client.lock() = None;
    }

    /// Register pre-invoke client filter
    pub fn register_pre_client_filter(&mut self, filter: ClientFilter) {
        self.pre_client_filters.push(filter);
        self.client_version = self.client_version.wrapping_add(1);
        *self.cached_client.lock() = None;
    }

    /// Register post-invoke client filter
    pub fn register_post_client_filter(&mut self, filter: ClientFilter) {
        self.post_client_filters.push(filter);
        self.client_version = self.client_version.wrapping_add(1);
        *self.cached_client.lock() = None;
    }

    /// Use client filter middleware (recommended)
    pub fn use_client_middleware(&mut self, middleware: ClientFilterMiddleware) {
        self.client_middlewares.push(middleware);
        self.client_version = self.client_version.wrapping_add(1);
        *self.cached_client.lock() = None;
    }

    /// Register server filter (legacy)
    pub fn register_server_filter(&mut self, filter: ServerFilter) {
        self.server_filter = Some(filter);
        self.server_version = self.server_version.wrapping_add(1);
        *self.cached_server.lock() = None;
    }

    /// Register pre-invoke server filter
    pub fn register_pre_server_filter(&mut self, filter: ServerFilter) {
        self.pre_server_filters.push(filter);
        self.server_version = self.server_version.wrapping_add(1);
        *self.cached_server.lock() = None;
    }

    /// Register post-invoke server filter
    pub fn register_post_server_filter(&mut self, filter: ServerFilter) {
        self.post_server_filters.push(filter);
        self.server_version = self.server_version.wrapping_add(1);
        *self.cached_server.lock() = None;
    }

    /// Use server filter middleware (recommended)
    pub fn use_server_middleware(&mut self, middleware: ServerFilterMiddleware) {
        self.server_middlewares.push(middleware);
        self.server_version = self.server_version.wrapping_add(1);
        *self.cached_server.lock() = None;
    }

    #[inline]
    fn client_cache_key(&self) -> FilterCacheKey {
        FilterCacheKey {
            version: self.client_version,
            has_legacy: self.client_filter.is_some(),
            pre_len: self.pre_client_filters.len(),
            post_len: self.post_client_filters.len(),
            mw_len: self.client_middlewares.len(),
        }
    }

    #[inline]
    fn server_cache_key(&self) -> FilterCacheKey {
        FilterCacheKey {
            version: self.server_version,
            has_legacy: self.server_filter.is_some(),
            pre_len: self.pre_server_filters.len(),
            post_len: self.post_server_filters.len(),
            mw_len: self.server_middlewares.len(),
        }
    }

    /// Return the cached compiled client filter chain (or `None` if no client filters are installed).
    ///
    /// Unlike `build_client_filter(invoke)`, the cached chain delegates its innermost leaf to the
    /// `invoke_fn` argument passed on each call, eliminating per-RPC middleware closure rebuilds.
    pub fn cached_client_filter(&self) -> Option<ClientFilter> {
        if !self.has_client_filters() {
            return None;
        }
        let key = self.client_cache_key();
        let mut cache = self.cached_client.lock();
        if let Some((cached_key, ref chain)) = *cache {
            if cached_key == key {
                return Some(Arc::clone(chain));
            }
        }
        let leaf: ClientFilter =
            Arc::new(|ctx, msg, invoke_fn, timeout| invoke_fn(ctx, msg, timeout));
        let chain = self.compose_client_filter(leaf);
        *cache = Some((key, Arc::clone(&chain)));
        Some(chain)
    }

    /// Return the cached compiled server filter chain (or `None` if no server filters are installed).
    ///
    /// Unlike `build_server_filter(dispatch)`, the cached chain delegates its innermost leaf to the
    /// `dispatch` argument passed on each call, eliminating per-RPC middleware closure rebuilds.
    pub fn cached_server_filter(&self) -> Option<ServerFilter> {
        if !self.has_server_filters() {
            return None;
        }
        let key = self.server_cache_key();
        let mut cache = self.cached_server.lock();
        if let Some((cached_key, ref chain)) = *cache {
            if cached_key == key {
                return Some(Arc::clone(chain));
            }
        }
        let leaf: ServerFilter = Arc::new(|ctx, dispatch, imp, req, with_ctx| {
            dispatch(ctx, imp, req, with_ctx)
        });
        let chain = self.compose_server_filter(leaf);
        *cache = Some((key, Arc::clone(&chain)));
        Some(chain)
    }

    /// Build middleware chain for client (composes `pre -> middlewares -> legacy -> invoke -> post`).
    ///
    /// Post-invoke filters execute in **registration order** (`post[0] -> post[1] -> ... -> post[n-1]`)
    /// and still run even if the underlying `invoke` returns an error (preserving the original error),
    /// matching `TarsGo/tars/servant.go:200-205`.
    pub fn build_client_filter(&self, invoke: InvokeFn) -> ClientFilter {
        let leaf: ClientFilter = Arc::new(move |ctx, msg, _invoke, timeout| {
            let invoke = Arc::clone(&invoke);
            Box::pin(async move { invoke(ctx, msg, timeout).await })
        });
        self.compose_client_filter(leaf)
    }

    fn compose_client_filter(&self, mut current: ClientFilter) -> ClientFilter {

        // Wrap post-invoke filters to execute in registration order (post[0] -> post[1] -> ...),
        // even when the inner invoke returns an error.
        if !self.post_client_filters.is_empty() {
            let post_filters: Arc<Vec<ClientFilter>> = Arc::new(self.post_client_filters.clone());
            let next = Arc::clone(&current);
            current = Arc::new(move |ctx, msg, invoke_fn, timeout| {
                let post_filters = Arc::clone(&post_filters);
                let next = Arc::clone(&next);
                Box::pin(async move {
                    let msg_snapshot = msg.clone();
                    match next(ctx.clone(), msg, invoke_fn, timeout).await {
                        Ok(mut out_msg) => {
                            for (idx, post) in post_filters.iter().enumerate() {
                                let saved = out_msg.clone();
                                let passthrough: InvokeFn =
                                    Arc::new(|_c, m, _t| Box::pin(async move { Ok(m) }));
                                match post(ctx.clone(), out_msg, passthrough, timeout).await {
                                    Ok(updated) => out_msg = updated,
                                    Err(e) => {
                                        tracing::error!(
                                            "Post client filter error, no: {}, err: {}",
                                            idx,
                                            e
                                        );
                                        out_msg = saved;
                                    }
                                }
                            }
                            Ok(out_msg)
                        }
                        Err(orig_err) => {
                            let mut err_msg = msg_snapshot;
                            err_msg.status = status_from_error(&orig_err);
                            err_msg.finish();
                            for (idx, post) in post_filters.iter().enumerate() {
                                let saved = err_msg.clone();
                                let passthrough: InvokeFn =
                                    Arc::new(|_c, m, _t| Box::pin(async move { Ok(m) }));
                                match post(ctx.clone(), err_msg, passthrough, timeout).await {
                                    Ok(updated) => err_msg = updated,
                                    Err(e) => {
                                        tracing::error!(
                                            "Post client filter error, no: {}, err: {}",
                                            idx,
                                            e
                                        );
                                        err_msg = saved;
                                    }
                                }
                            }
                            Err(orig_err)
                        }
                    }
                })
            });
        }

        // Wrap legacy client filter if present
        if let Some(ref legacy) = self.client_filter {
            let legacy = Arc::clone(legacy);
            let next = Arc::clone(&current);
            current = Arc::new(move |ctx, msg, invoke_fn, timeout| {
                let legacy = Arc::clone(&legacy);
                let next = Arc::clone(&next);
                let next_invoke: InvokeFn = Arc::new(move |c, m, t| {
                    let next = Arc::clone(&next);
                    let invoke_fn = Arc::clone(&invoke_fn);
                    Box::pin(async move { next(c, m, invoke_fn, t).await })
                });
                Box::pin(async move { legacy(ctx, msg, next_invoke, timeout).await })
            });
        }

        // Apply middlewares from last to first so mw[0] is outermost
        for middleware in self.client_middlewares.iter().rev() {
            current = middleware(current);
        }

        // Wrap pre-invoke filters from last to first so pre[0] runs first
        for pre in self.pre_client_filters.iter().rev() {
            let pre = Arc::clone(pre);
            let next = Arc::clone(&current);
            current = Arc::new(move |ctx, msg, invoke_fn, timeout| {
                let pre = Arc::clone(&pre);
                let next = Arc::clone(&next);
                let next_invoke: InvokeFn = Arc::new(move |c, m, t| {
                    let next = Arc::clone(&next);
                    let invoke_fn = Arc::clone(&invoke_fn);
                    Box::pin(async move { next(c, m, invoke_fn, t).await })
                });
                Box::pin(async move { pre(ctx, msg, next_invoke, timeout).await })
            });
        }

        current
    }

    /// Build middleware chain for server (composes `pre -> middlewares -> legacy -> dispatch -> post`).
    ///
    /// Post-invoke filters execute in **registration order** (`post[0] -> post[1] -> ... -> post[n-1]`)
    /// and still run even if `dispatch` returns an error (preserving the original error),
    /// matching `TarsGo/tars/tarsprotocol.go:129-134`.
    pub fn build_server_filter(&self, dispatch: DispatchFn) -> ServerFilter {
        let leaf: ServerFilter = Arc::new(move |ctx, _dispatch, imp, req, with_ctx| {
            let dispatch = Arc::clone(&dispatch);
            Box::pin(async move { dispatch(ctx, imp, req, with_ctx).await })
        });
        self.compose_server_filter(leaf)
    }

    fn compose_server_filter(&self, mut current: ServerFilter) -> ServerFilter {

        // Wrap post-invoke filters to execute in registration order (post[0] -> post[1] -> ...),
        // even when dispatch returns an error.
        if !self.post_server_filters.is_empty() {
            let post_filters: Arc<Vec<ServerFilter>> = Arc::new(self.post_server_filters.clone());
            let next = Arc::clone(&current);
            current = Arc::new(move |ctx, disp, imp, req, with_ctx| {
                let post_filters = Arc::clone(&post_filters);
                let next = Arc::clone(&next);
                Box::pin(async move {
                    match next(ctx.clone(), disp, Arc::clone(&imp), req.clone(), with_ctx).await {
                        Ok(mut resp) => {
                            for (idx, post) in post_filters.iter().enumerate() {
                                let saved = resp.clone();
                                let resp_for_pass = resp.clone();
                                let passthrough: DispatchFn = Arc::new(move |_c, _i, _r, _w| {
                                    let r = resp_for_pass.clone();
                                    Box::pin(async move { Ok(r) })
                                });
                                match post(
                                    ctx.clone(),
                                    passthrough,
                                    Arc::clone(&imp),
                                    req.clone(),
                                    with_ctx,
                                )
                                .await
                                {
                                    Ok(updated) => resp = updated,
                                    Err(e) => {
                                        tracing::error!(
                                            "Post server filter error, no: {}, err: {}",
                                            idx,
                                            e
                                        );
                                        resp = saved;
                                    }
                                }
                            }
                            Ok(resp)
                        }
                        Err(orig_err) => {
                            let mut err_resp = ResponsePacket::error(
                                req.i_request_id,
                                status_from_error(&orig_err),
                                &orig_err.to_string(),
                            );
                            for (idx, post) in post_filters.iter().enumerate() {
                                let saved = err_resp.clone();
                                let resp_for_pass = err_resp.clone();
                                let passthrough: DispatchFn = Arc::new(move |_c, _i, _r, _w| {
                                    let r = resp_for_pass.clone();
                                    Box::pin(async move { Ok(r) })
                                });
                                match post(
                                    ctx.clone(),
                                    passthrough,
                                    Arc::clone(&imp),
                                    req.clone(),
                                    with_ctx,
                                )
                                .await
                                {
                                    Ok(updated) => err_resp = updated,
                                    Err(e) => {
                                        tracing::error!(
                                            "Post server filter error, no: {}, err: {}",
                                            idx,
                                            e
                                        );
                                        err_resp = saved;
                                    }
                                }
                            }
                            Err(orig_err)
                        }
                    }
                })
            });
        }

        if let Some(ref legacy) = self.server_filter {
            let legacy = Arc::clone(legacy);
            let next = Arc::clone(&current);
            current = Arc::new(move |ctx, disp, imp, req, with_ctx| {
                let legacy = Arc::clone(&legacy);
                let next = Arc::clone(&next);
                let next_disp: DispatchFn = Arc::new(move |c, i, r, w| {
                    let next = Arc::clone(&next);
                    let disp = Arc::clone(&disp);
                    Box::pin(async move { next(c, disp, i, r, w).await })
                });
                Box::pin(async move { legacy(ctx, next_disp, imp, req, with_ctx).await })
            });
        }

        for middleware in self.server_middlewares.iter().rev() {
            current = middleware(current);
        }

        for pre in self.pre_server_filters.iter().rev() {
            let pre = Arc::clone(pre);
            let next = Arc::clone(&current);
            current = Arc::new(move |ctx, disp, imp, req, with_ctx| {
                let pre = Arc::clone(&pre);
                let next = Arc::clone(&next);
                let next_disp: DispatchFn = Arc::new(move |c, i, r, w| {
                    let next = Arc::clone(&next);
                    let disp = Arc::clone(&disp);
                    Box::pin(async move { next(c, disp, i, r, w).await })
                });
                Box::pin(async move { pre(ctx, next_disp, imp, req, with_ctx).await })
            });
        }

        current
    }
}

/// Create a logging middleware for client
pub fn logging_middleware() -> ClientFilterMiddleware {
    Arc::new(|next| {
        Arc::new(move |ctx, msg, invoke, timeout| {
            let next = Arc::clone(&next);
            Box::pin(async move {
                let servant = msg.req.s_servant_name.clone();
                let func = msg.req.s_func_name.clone();
                tracing::debug!("Request: {}.{}", servant, func);

                let result = next(ctx, msg, invoke, timeout).await;

                match &result {
                    Ok(msg) => {
                        tracing::debug!(
                            "Response: {}.{} cost={}ms",
                            servant,
                            func,
                            msg.elapsed_ms()
                        );
                    }
                    Err(e) => {
                        tracing::error!("Error: {}.{} err={}", servant, func, e);
                    }
                }

                result
            })
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use parking_lot::Mutex;

    #[test]
    fn test_message_unix_epoch_timestamps() {
        let before = now_unix_ms();
        let mut msg = Message::new();
        assert!(msg.begin_time >= before && msg.begin_time > 1_500_000_000_000);
        assert_eq!(msg.end_time, 0);

        std::thread::sleep(Duration::from_millis(5));
        msg.finish();
        assert!(msg.end_time >= msg.begin_time);
        assert!(msg.end_time > 1_500_000_000_000);
        assert!(msg.elapsed_ms() >= 4);
    }

    #[test]
    fn test_filters() {
        let mut filters = Filters::new();
        filters.use_client_middleware(logging_middleware());
        assert_eq!(filters.client_middlewares.len(), 1);
    }

    #[tokio::test]
    async fn test_post_client_filter_registration_order_and_on_error() {
        let log: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        let mut filters = Filters::new();

        for label in ["pre0", "pre1"] {
            let log = Arc::clone(&log);
            filters.register_pre_client_filter(Arc::new(move |ctx, msg, invoke, timeout| {
                let log = Arc::clone(&log);
                Box::pin(async move {
                    log.lock().push(label);
                    invoke(ctx, msg, timeout).await
                })
            }));
        }
        for label in ["post0", "post1", "post2"] {
            let log = Arc::clone(&log);
            filters.register_post_client_filter(Arc::new(move |ctx, msg, invoke, timeout| {
                let log = Arc::clone(&log);
                Box::pin(async move {
                    log.lock().push(label);
                    invoke(ctx, msg, timeout).await
                })
            }));
        }

        // Success path
        let log_ok = Arc::clone(&log);
        let invoke_ok: InvokeFn = Arc::new(move |_ctx, mut msg, _t| {
            let log_ok = Arc::clone(&log_ok);
            Box::pin(async move {
                log_ok.lock().push("invoke");
                msg.finish();
                Ok(msg)
            })
        });
        let chain = filters.build_client_filter(Arc::clone(&invoke_ok));
        let _ = chain(Context::new(), Message::new(), invoke_ok, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(
            *log.lock(),
            vec!["pre0", "pre1", "invoke", "post0", "post1", "post2"]
        );

        // Error path: post filters must still execute in registration order and preserve original error
        log.lock().clear();
        let log_err = Arc::clone(&log);
        let invoke_err: InvokeFn = Arc::new(move |_ctx, _msg, _t| {
            let log_err = Arc::clone(&log_err);
            Box::pin(async move {
                log_err.lock().push("invoke_err");
                Err(TarsError::Timeout(100))
            })
        });
        let chain = filters.build_client_filter(Arc::clone(&invoke_err));
        let err = chain(Context::new(), Message::new(), invoke_err, Duration::from_secs(1))
            .await
            .err()
            .expect("expected error");
        assert!(matches!(err, TarsError::Timeout(100)));
        assert_eq!(
            *log.lock(),
            vec!["pre0", "pre1", "invoke_err", "post0", "post1", "post2"]
        );
    }

    #[tokio::test]
    async fn test_post_server_filter_registration_order_and_on_error() {
        let log: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
        let mut filters = Filters::new();

        for label in ["pre0", "pre1"] {
            let log = Arc::clone(&log);
            filters.register_pre_server_filter(Arc::new(move |ctx, disp, imp, req, wc| {
                let log = Arc::clone(&log);
                Box::pin(async move {
                    log.lock().push(label);
                    disp(ctx, imp, req, wc).await
                })
            }));
        }
        for label in ["post0", "post1", "post2"] {
            let log = Arc::clone(&log);
            filters.register_post_server_filter(Arc::new(move |ctx, disp, imp, req, wc| {
                let log = Arc::clone(&log);
                Box::pin(async move {
                    log.lock().push(label);
                    disp(ctx, imp, req, wc).await
                })
            }));
        }

        // Success path
        let log_ok = Arc::clone(&log);
        let dispatch_ok: DispatchFn = Arc::new(move |_ctx, _imp, req, _wc| {
            let log_ok = Arc::clone(&log_ok);
            Box::pin(async move {
                log_ok.lock().push("dispatch");
                Ok(ResponsePacket::success(req.i_request_id, vec![1, 2]))
            })
        });
        let chain = filters.build_server_filter(Arc::clone(&dispatch_ok));
        let resp = chain(
            Context::new(),
            dispatch_ok,
            Arc::new(()),
            RequestPacket::new(),
            true,
        )
        .await
        .unwrap();
        assert_eq!(resp.s_buffer, vec![1, 2]);
        assert_eq!(
            *log.lock(),
            vec!["pre0", "pre1", "dispatch", "post0", "post1", "post2"]
        );

        // Error path
        log.lock().clear();
        let log_err = Arc::clone(&log);
        let dispatch_err: DispatchFn = Arc::new(move |_ctx, _imp, _req, _wc| {
            let log_err = Arc::clone(&log_err);
            Box::pin(async move {
                log_err.lock().push("dispatch_err");
                Err(TarsError::Protocol("boom".into()))
            })
        });
        let chain = filters.build_server_filter(Arc::clone(&dispatch_err));
        let err = chain(
            Context::new(),
            dispatch_err,
            Arc::new(()),
            RequestPacket::new(),
            true,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, TarsError::Protocol(_)));
        assert_eq!(
            *log.lock(),
            vec!["pre0", "pre1", "dispatch_err", "post0", "post1", "post2"]
        );
    }

    #[test]
    fn test_dispatch_reporter() {
        let called = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let c = Arc::clone(&called);
        let reporter: DispatchReporter = Arc::new(move |_ctx, req, rsp, ret| {
            assert_eq!(req.len(), 1);
            assert_eq!(rsp.len(), 1);
            assert_eq!(ret.len(), 1);
            c.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        });

        let mut filters = Filters::new();
        filters.register_dispatch_reporter(reporter);
        let rep = filters.dispatch_reporter().unwrap();
        let ctx = Context::new();
        let a: Vec<Arc<dyn Any + Send + Sync>> = vec![Arc::new(42i32)];
        rep(&ctx, &a, &a, &a);
        assert_eq!(called.load(std::sync::atomic::Ordering::SeqCst), 1);
    }
}
