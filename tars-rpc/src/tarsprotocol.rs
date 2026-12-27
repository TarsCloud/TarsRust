//! Unified Tars server protocol layer aligned with `TarsGo/tars/tarsprotocol.go`.
//!
//! Bridges `tars_transport::transport::ServerProtocolHandler` to typed servant dispatchers
//! (`TarsDispatch`), providing:
//! - Zero-copy framed `RequestPacket` decoding (`RequestPacket::decode_framed_bytes`)
//! - Queue timeout enforcement (`now_ms - ctx.recv_pkg_ts()`) returning `TARS_SERVER_QUEUE_TIMEOUT (-6)`
//! - Built-in `tars_ping` short-circuit
//! - Dyeing & trace context propagation gated by `TARS_MESSAGE_TYPE_DYED` / `TARS_MESSAGE_TYPE_TRACE`
//! - Server filter chain execution (`Filters::build_server_filter`) with zero-overhead no-filter fast path
//! - Panic catching (`AssertUnwindSafe` poll wrapper) so panicking handlers return error responses
//! - Automatic TARS v1 and TUP v3 zero-copy response encoding (`ResponsePacket::encode_auto_packet`)
//! - One-way reply suppression (`TARS_ONEWAY`)
//! - Optional server-side stat reporting callback (including one-way calls)
//! - Graceful disconnect `_reconnect_` notification (`ResponsePacket::close_msg`)

use std::any::Any;
use std::collections::HashMap;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Poll;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use tracing::{debug, error, warn};

use tars_core::codec::{PackageStatus, PacketBuf};
use tars_core::{consts, Context, Result};
use tars_protocol::{RequestPacket, ResponsePacket};
use tars_transport::filter::{DispatchFn, Filters};
use tars_transport::transport::ServerProtocolHandler;

/// Boxed future returned by [`TarsDispatch::dispatch`].
pub type DispatchFuture<'a> = Pin<Box<dyn Future<Output = Result<ResponsePacket>> + Send + 'a>>;

/// Async trait implemented by Tars servant dispatchers.
pub trait TarsDispatch: Send + Sync {
    /// Dispatch a decoded `RequestPacket` with the populated request `Context`.
    fn dispatch<'a>(&'a self, ctx: &'a Context, req: &'a RequestPacket) -> DispatchFuture<'a>;
}

/// Lifecycle cleanup hook for servants, aligned with TarsGo `destroyableImp`.
pub trait Destroyable: Send + Sync {
    /// Release resources held by the servant during graceful shutdown.
    fn destroy(&self);
}

/// Optional server-side invocation statistics callback matching `TarsGo/tars/tarsprotocol.go:80-90`.
///
/// Arguments: `(func_name, master_name, ret_code, cost_ms)` where `master_name` is
/// `"one_way_client"` for `TARS_ONEWAY` requests and `"stat_from_server"` for `TARS_NORMAL`.
pub type ServerStatCallback = Arc<dyn Fn(&str, &str, i32, i64) + Send + Sync>;

/// Current Unix epoch time in milliseconds.
#[inline]
fn now_unix_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Extract a human-readable message from a caught panic payload.
fn panic_payload_to_string(payload: Box<dyn Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic".to_string()
    }
}

/// Zero-dependency future wrapper equivalent to `futures::FutureExt::catch_unwind`.
struct CatchUnwind<F>(AssertUnwindSafe<F>);

impl<F: Future> Future for CatchUnwind<F> {
    type Output = std::thread::Result<F::Output>;

    fn poll(self: Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> Poll<Self::Output> {
        // SAFETY: We project Pin directly to the inner future and never move it.
        let inner = unsafe { self.map_unchecked_mut(|s| &mut (s.0).0) };
        match std::panic::catch_unwind(AssertUnwindSafe(|| inner.poll(cx))) {
            Ok(Poll::Ready(val)) => Poll::Ready(Ok(val)),
            Ok(Poll::Pending) => Poll::Pending,
            Err(payload) => Poll::Ready(Err(payload)),
        }
    }
}

/// Unified Tars server protocol handler wrapping a [`TarsDispatch`] implementation.
pub struct TarsProtocol<D: TarsDispatch + 'static> {
    dispatcher: Arc<D>,
    imp: Arc<dyn Any + Send + Sync>,
    with_context: bool,
    filters: Option<Arc<Filters>>,
    stat_callback: Option<ServerStatCallback>,
}

impl<D: TarsDispatch + 'static> TarsProtocol<D> {
    /// Create a new `TarsProtocol` wrapping `dispatcher` with context propagation enabled.
    pub fn new(dispatcher: D) -> Self {
        Self::from_arc(Arc::new(dispatcher))
    }

    /// Create a new `TarsProtocol` from an `Arc<D>`.
    pub fn from_arc(dispatcher: Arc<D>) -> Self {
        let imp: Arc<dyn Any + Send + Sync> = dispatcher.clone();
        Self {
            dispatcher,
            imp,
            with_context: true,
            filters: None,
            stat_callback: None,
        }
    }

    /// Enable or disable copying `req.status` and `req.context` into `Context`.
    pub fn with_context(mut self, with_context: bool) -> Self {
        self.with_context = with_context;
        self
    }

    /// Attach server-side [`Filters`] executed around `dispatch`.
    pub fn with_filters(mut self, filters: Arc<Filters>) -> Self {
        self.filters = Some(filters);
        self
    }

    /// Attach a server-side stat reporting callback invoked for every request (including one-way).
    pub fn with_stat_callback(mut self, callback: ServerStatCallback) -> Self {
        self.stat_callback = Some(callback);
        self
    }

    /// Provide a custom `imp` object passed through to `ServerFilter` chains.
    pub fn with_imp(mut self, imp: Arc<dyn Any + Send + Sync>) -> Self {
        self.imp = imp;
        self
    }

    /// Access the underlying dispatcher.
    pub fn dispatcher(&self) -> &Arc<D> {
        &self.dispatcher
    }

    /// Report invocation metrics through the optional stat callback.
    #[inline]
    fn report_stat(&self, req: &RequestPacket, ret: i32, recv_pkg_ts: i64) {
        let Some(ref cb) = self.stat_callback else {
            return;
        };
        let cost_ms = (now_unix_ms() - recv_pkg_ts).max(0);
        if req.c_packet_type == consts::TARS_ONEWAY {
            cb(&req.s_func_name, "one_way_client", ret, cost_ms);
        } else if req.c_packet_type == consts::TARS_NORMAL {
            cb(&req.s_func_name, "stat_from_server", ret, cost_ms);
        }
    }

    /// Execute the dispatcher (through configured server filters when present),
    /// catching any unwind panics safely without redundant `Arc::clone`s on the no-filter fast path.
    async fn execute_dispatch(&self, ctx: &Context, req: &RequestPacket) -> ResponsePacket {
        let has_filters = self
            .filters
            .as_ref()
            .is_some_and(|f| f.has_server_filters());

        let result = if has_filters {
            let filters = self.filters.as_ref().unwrap();
            let disp_for_fn = Arc::clone(&self.dispatcher);
            let dispatch_fn: DispatchFn = Arc::new(move |c, _imp, r, _wc| {
                let d = Arc::clone(&disp_for_fn);
                Box::pin(async move { d.dispatch(&c, &r).await })
            });
            let chain = filters.build_server_filter(Arc::clone(&dispatch_fn));
            let imp = Arc::clone(&self.imp);
            let fut = chain(
                ctx.clone(),
                dispatch_fn,
                imp,
                req.clone(),
                self.with_context,
            );
            CatchUnwind(AssertUnwindSafe(fut)).await
        } else {
            CatchUnwind(AssertUnwindSafe(self.dispatcher.dispatch(ctx, req))).await
        };

        match result {
            Ok(Ok(mut rsp)) => {
                rsp.i_request_id = req.i_request_id;
                rsp
            }
            Ok(Err(err)) => {
                error!(
                    request_id = req.i_request_id,
                    servant = %req.s_servant_name,
                    func = %req.s_func_name,
                    err = %err,
                    "Tars dispatch error"
                );
                ResponsePacket::error(req.i_request_id, err.error_code(), &err.to_string())
            }
            Err(payload) => {
                let panic_msg = panic_payload_to_string(payload);
                error!(
                    request_id = req.i_request_id,
                    servant = %req.s_servant_name,
                    func = %req.s_func_name,
                    panic = %panic_msg,
                    "Panic caught in Tars handler"
                );
                ResponsePacket::error(
                    req.i_request_id,
                    consts::TARS_SERVER_UNKNOWN_ERR,
                    &format!("server panic: {}", panic_msg),
                )
            }
        }
    }

    /// Core async invocation logic operating on a zero-copy framed `Bytes` buffer.
    async fn handle_invoke_packet_bytes(&self, ctx: &mut Context, pkg: Bytes) -> PacketBuf {
        let req = match RequestPacket::decode_framed_bytes(pkg) {
            Ok(req) => req,
            Err(err) => {
                error!(err = %err, "Failed to decode framed RequestPacket");
                return ResponsePacket::error(
                    0,
                    consts::TARS_SERVER_DECODE_ERR,
                    &err.to_string(),
                )
                .encode_into_packet()
                .unwrap_or_default();
            }
        };

        let mut recv_pkg_ts = ctx.recv_pkg_ts_mut();
        let mut now_ms = 0i64;
        let fresh = ctx.has_fresh_recv_ts();
        if recv_pkg_ts <= 0 {
            now_ms = now_unix_ms();
            ctx.set_recv_pkg_ts_mut(now_ms);
            recv_pkg_ts = now_ms;
        }

        // Subtract queueing/scheduling delay from req.i_timeout and apply deadline to Context.
        let mut expired = false;
        if req.i_timeout > 0 {
            if fresh && recv_pkg_ts > 0 {
                // Inline batch path: server.rs just stamped `recv_pkg_ts` and `start_time`
                // for this TCP read batch, so queue delay is 0ms — skip both clock reads.
                let dur = Duration::from_millis(req.i_timeout as u64);
                let batch_now = ctx.start_time();
                let new_dl = batch_now + dur;
                if ctx.deadline().map(|d| new_dl < d).unwrap_or(true) {
                    ctx.set_timeout_at(batch_now, dur);
                }
            } else {
                if now_ms == 0 {
                    now_ms = now_unix_ms();
                }
                let queue_delay_ms = now_ms.saturating_sub(recv_pkg_ts).max(0);
                let remaining_ms = (req.i_timeout as i64) - queue_delay_ms;
                if remaining_ms <= 0 {
                    ctx.set_timeout_at(Instant::now(), Duration::ZERO);
                    expired = true;
                } else {
                    let dur = Duration::from_millis(remaining_ms as u64);
                    if ctx.remaining().map(|r| dur < r).unwrap_or(true) {
                        ctx.set_timeout_at(Instant::now(), dur);
                    }
                }
            }
        } else if ctx.is_expired() {
            expired = true;
        }

        // Populate packet type only when non-default (`TARS_NORMAL == 0`)
        if req.c_packet_type != consts::TARS_NORMAL {
            ctx.set_packet_type_mut(req.c_packet_type);
        }

        // Propagate dyeing & trace strictly when their bitflags are set
        let has_msg_flags = req.i_message_type != 0;
        if has_msg_flags {
            if req.has_message_type(consts::TARS_MESSAGE_TYPE_DYED) {
                if let Some(dye_key) = req.status.get(consts::STATUS_DYED_KEY) {
                    ctx.set_dyeing_key(dye_key.clone());
                }
            }
            if req.has_message_type(consts::TARS_MESSAGE_TYPE_TRACE) {
                if let Some(trace_key) = req.status.get(consts::STATUS_TRACE_KEY) {
                    debug!(trace_key = %trace_key, "[TARS] servant got a trace request");
                    ctx.set_trace_key(trace_key.clone());
                }
            }
        }

        // Check queue / deadline expiration BEFORE dispatch.
        if expired {
            if now_ms == 0 {
                now_ms = now_unix_ms();
            }
            warn!(
                obj = %req.s_servant_name,
                func = %req.s_func_name,
                recv_ts = recv_pkg_ts,
                now_ms = now_ms,
                timeout = req.i_timeout,
                cost_ms = now_ms - recv_pkg_ts,
                client_ip = ?ctx.client_ip(),
                client_port = ?ctx.client_port(),
                req_id = req.i_request_id,
                "Handle queue timeout"
            );
            let rsp = ResponsePacket::error(
                req.i_request_id,
                consts::TARS_SERVER_QUEUE_TIMEOUT,
                "server invoke timeout",
            )
            .with_meta(
                req.i_version,
                req.c_packet_type,
                0,
                HashMap::new(),
                HashMap::new(),
            );
            self.report_stat(&req, rsp.i_ret, recv_pkg_ts);
            if req.c_packet_type == consts::TARS_ONEWAY {
                return PacketBuf::empty();
            }
            return rsp.encode_auto_packet().unwrap_or_default();
        }

        // Short-circuit built-in health probe `tars_ping` without running business filters/dispatch.
        if req.i_version == 2 || req.s_func_name == "tars_ping" {
            let rsp = if req.i_version == 2 {
                ResponsePacket::error(
                    req.i_request_id,
                    consts::TARS_SERVER_DECODE_ERR,
                    "unsupported TUP v2",
                )
            } else {
                ResponsePacket::success(req.i_request_id, Bytes::new())
            }
            .with_meta(
                req.i_version,
                req.c_packet_type,
                0,
                HashMap::new(),
                HashMap::new(),
            );
            self.report_stat(&req, rsp.i_ret, recv_pkg_ts);
            if req.c_packet_type == consts::TARS_ONEWAY {
                return PacketBuf::empty();
            }
            return rsp.encode_auto_packet().unwrap_or_default();
        }

        // Populate request status & context only when non-empty (zero clones on normal RPCs)
        if self.with_context {
            if !req.status.is_empty() {
                let mut req_status = req.status.clone();
                if !req.has_message_type(consts::TARS_MESSAGE_TYPE_DYED) {
                    req_status.remove(consts::STATUS_DYED_KEY);
                }
                if !req.has_message_type(consts::TARS_MESSAGE_TYPE_TRACE) {
                    req_status.remove(consts::STATUS_TRACE_KEY);
                }
                if !req_status.is_empty() {
                    ctx.set_req_status_mut(req_status);
                }
            }
            if !req.context.is_empty() {
                ctx.set_req_context_mut(req.context.clone());
            }
        }

        // Run filter chain + dispatcher under panic guard.
        let mut rsp = self.execute_dispatch(ctx, &req).await;

        // Merge any non-empty response status/context written via Context into outgoing ResponsePacket.
        ctx.merge_response_meta_mut(&mut rsp.status, &mut rsp.context);
        rsp.i_version = req.i_version;
        rsp.c_packet_type = req.c_packet_type;

        self.report_stat(&req, rsp.i_ret, recv_pkg_ts);

        if req.c_packet_type == consts::TARS_ONEWAY {
            return PacketBuf::empty();
        }

        rsp.encode_auto_packet().unwrap_or_default()
    }
}

impl<D: TarsDispatch + 'static> ServerProtocolHandler for TarsProtocol<D> {
    fn parse_package(&self, buff: &[u8]) -> (usize, PackageStatus) {
        tars_core::codec::parse_package(buff)
    }

    fn invoke<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        ctx: &'life1 mut Context,
        pkg: &'life2 [u8],
    ) -> Pin<Box<dyn Future<Output = Vec<u8>> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        let owned = Bytes::copy_from_slice(pkg);
        Box::pin(async move {
            self.handle_invoke_packet_bytes(ctx, owned)
                .await
                .to_vec()
        })
    }

    fn invoke_packet<'life0, 'life1, 'life2, 'async_trait>(
        &'life0 self,
        ctx: &'life1 mut Context,
        pkg: &'life2 [u8],
    ) -> Pin<Box<dyn Future<Output = PacketBuf> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        'life2: 'async_trait,
        Self: 'async_trait,
    {
        let owned = Bytes::copy_from_slice(pkg);
        Box::pin(self.handle_invoke_packet_bytes(ctx, owned))
    }

    fn invoke_packet_bytes<'life0, 'life1, 'async_trait>(
        &'life0 self,
        ctx: &'life1 mut Context,
        pkg: Bytes,
    ) -> Pin<Box<dyn Future<Output = PacketBuf> + Send + 'async_trait>>
    where
        'life0: 'async_trait,
        'life1: 'async_trait,
        Self: 'async_trait,
    {
        Box::pin(self.handle_invoke_packet_bytes(ctx, pkg))
    }

    fn invoke_packet_owned(
        self: Arc<Self>,
        mut ctx: Context,
        pkg: Bytes,
    ) -> Pin<Box<dyn Future<Output = (Context, PacketBuf)> + Send>> {
        Box::pin(async move {
            let resp = self.handle_invoke_packet_bytes(&mut ctx, pkg).await;
            (ctx, resp)
        })
    }

    /// Build timeout response matching `TarsGo/tars/tarsprotocol.go:199-209`
    /// (`i_ret = 1`, `s_result_desc = "server invoke timeout"`).
    fn invoke_timeout(&self, pkg: &[u8]) -> Vec<u8> {
        let req = RequestPacket::decode_framed(pkg)
            .or_else(|_| RequestPacket::decode(pkg))
            .ok();
        let req_id = req.as_ref().map(|r| r.i_request_id).unwrap_or(0);
        let version = req
            .as_ref()
            .map(|r| r.i_version)
            .unwrap_or(consts::TARS_VERSION);
        let packet_type = req
            .as_ref()
            .map(|r| r.c_packet_type)
            .unwrap_or(consts::TARS_NORMAL);

        ResponsePacket::error(req_id, 1, "server invoke timeout")
            .with_meta(version, packet_type, 0, HashMap::new(), HashMap::new())
            .encode_auto()
            .unwrap_or_default()
    }

    /// Build overload response (`TARS_SERVER_OVERLOAD = -9`), preserving request version.
    fn invoke_overload(&self, pkg: &[u8]) -> Vec<u8> {
        let req = RequestPacket::decode_framed(pkg)
            .or_else(|_| RequestPacket::decode(pkg))
            .ok();
        let req_id = req.as_ref().map(|r| r.i_request_id).unwrap_or(0);
        let version = req
            .as_ref()
            .map(|r| r.i_version)
            .unwrap_or(consts::TARS_VERSION);
        let packet_type = req
            .as_ref()
            .map(|r| r.c_packet_type)
            .unwrap_or(consts::TARS_NORMAL);

        ResponsePacket::overload(req_id)
            .with_meta(version, packet_type, 0, HashMap::new(), HashMap::new())
            .encode_auto()
            .unwrap_or_default()
    }

    /// Return graceful disconnect `_reconnect_` packet matching `TarsGo/tars/tarsprotocol.go:212-218`.
    fn get_close_msg(&self) -> Vec<u8> {
        ResponsePacket::close_msg().encode().unwrap_or_default()
    }

    fn do_close(&self, ctx: &Context) {
        debug!(
            client_ip = ?ctx.client_ip(),
            client_port = ?ctx.client_port(),
            "DoClose!"
        );
    }
}
