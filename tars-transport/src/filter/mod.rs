//! # Filter Module
//!
//! Request filter/middleware support for client and server.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tars_core::{Context, Result};
use tars_protocol::{RequestPacket, ResponsePacket};

/// Message for filter chain
pub struct Message {
    /// Request packet
    pub req: RequestPacket,
    /// Response packet
    pub resp: Option<ResponsePacket>,
    /// Begin instant (monotonic)
    begin_instant: Instant,
    /// End instant (monotonic)
    end_instant: Option<Instant>,
    /// Begin time (unix ms, populated lazily or on demand)
    pub begin_time: i64,
    /// End time (unix ms)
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
            begin_time: 0,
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

    pub fn finish(&mut self) {
        let now = Instant::now();
        self.end_instant = Some(now);
        self.end_time = self.elapsed_ms();
    }

    pub fn elapsed_ms(&self) -> i64 {
        match self.end_instant {
            Some(end) => end.saturating_duration_since(self.begin_instant).as_millis() as i64,
            None => self.begin_instant.elapsed().as_millis() as i64,
        }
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

/// Server dispatch function type
pub type DispatchFn = Arc<
    dyn Fn(Context, Arc<dyn std::any::Any + Send + Sync>, RequestPacket, bool) -> Pin<Box<dyn Future<Output = Result<ResponsePacket>> + Send>>
        + Send
        + Sync,
>;

/// Server filter function
pub type ServerFilter = Arc<
    dyn Fn(
            Context,
            DispatchFn,
            Arc<dyn std::any::Any + Send + Sync>,
            RequestPacket,
            bool,
        ) -> Pin<Box<dyn Future<Output = Result<ResponsePacket>> + Send>>
        + Send
        + Sync,
>;

/// Server filter middleware
pub type ServerFilterMiddleware = Arc<dyn Fn(ServerFilter) -> ServerFilter + Send + Sync>;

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

    /// Register client filter (legacy)
    pub fn register_client_filter(&mut self, filter: ClientFilter) {
        self.client_filter = Some(filter);
    }

    /// Register pre-invoke client filter
    pub fn register_pre_client_filter(&mut self, filter: ClientFilter) {
        self.pre_client_filters.push(filter);
    }

    /// Register post-invoke client filter
    pub fn register_post_client_filter(&mut self, filter: ClientFilter) {
        self.post_client_filters.push(filter);
    }

    /// Use client filter middleware (recommended)
    pub fn use_client_middleware(&mut self, middleware: ClientFilterMiddleware) {
        self.client_middlewares.push(middleware);
    }

    /// Register server filter (legacy)
    pub fn register_server_filter(&mut self, filter: ServerFilter) {
        self.server_filter = Some(filter);
    }

    /// Register pre-invoke server filter
    pub fn register_pre_server_filter(&mut self, filter: ServerFilter) {
        self.pre_server_filters.push(filter);
    }

    /// Register post-invoke server filter
    pub fn register_post_server_filter(&mut self, filter: ServerFilter) {
        self.post_server_filters.push(filter);
    }

    /// Use server filter middleware (recommended)
    pub fn use_server_middleware(&mut self, middleware: ServerFilterMiddleware) {
        self.server_middlewares.push(middleware);
    }

    /// Build middleware chain for client (composes pre -> middlewares -> legacy -> invoke -> post)
    pub fn build_client_filter(&self, invoke: InvokeFn) -> ClientFilter {
        let mut current: ClientFilter = Arc::new(move |ctx, msg, _invoke, timeout| {
            let invoke = Arc::clone(&invoke);
            Box::pin(async move { invoke(ctx, msg, timeout).await })
        });

        // Wrap post-invoke filters (run after inner invoke returns)
        for post in self.post_client_filters.iter().rev() {
            let post = Arc::clone(post);
            let next = Arc::clone(&current);
            current = Arc::new(move |ctx, msg, invoke_fn, timeout| {
                let post = Arc::clone(&post);
                let next = Arc::clone(&next);
                Box::pin(async move {
                    let msg = next(ctx.clone(), msg, Arc::clone(&invoke_fn), timeout).await?;
                    let passthrough: InvokeFn = Arc::new(|_c, m, _t| Box::pin(async move { Ok(m) }));
                    post(ctx, msg, passthrough, timeout).await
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

        // Apply middlewares from last to first
        for middleware in self.client_middlewares.iter().rev() {
            current = middleware(current);
        }

        // Wrap pre-invoke filters (run before middlewares/invoke)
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

    /// Build middleware chain for server (composes pre -> middlewares -> legacy -> dispatch -> post)
    pub fn build_server_filter(&self, dispatch: DispatchFn) -> ServerFilter {
        let mut current: ServerFilter = Arc::new(move |ctx, _dispatch, imp, req, with_ctx| {
            let dispatch = Arc::clone(&dispatch);
            Box::pin(async move { dispatch(ctx, imp, req, with_ctx).await })
        });

        for post in self.post_server_filters.iter().rev() {
            let post = Arc::clone(post);
            let next = Arc::clone(&current);
            current = Arc::new(move |ctx, disp, imp, req, with_ctx| {
                let post = Arc::clone(&post);
                let next = Arc::clone(&next);
                Box::pin(async move {
                    let resp = next(ctx.clone(), disp, Arc::clone(&imp), req.clone(), with_ctx).await?;
                    let passthrough: DispatchFn = Arc::new(move |_c, _i, _r, _w| {
                        let resp = resp.clone();
                        Box::pin(async move { Ok(resp) })
                    });
                    post(ctx, passthrough, imp, req, with_ctx).await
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

    #[test]
    fn test_message() {
        let mut msg = Message::new();
        assert_eq!(msg.end_time, 0);

        msg.finish();
        assert!(msg.elapsed_ms() >= 0);
        assert_eq!(msg.end_time, msg.elapsed_ms());
    }

    #[test]
    fn test_filters() {
        let mut filters = Filters::new();
        filters.use_client_middleware(logging_middleware());
        assert_eq!(filters.client_middlewares.len(), 1);
    }
}
