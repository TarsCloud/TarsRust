//! # Tars RPC Framework for Rust
//!
//! Tars is a high-performance RPC framework that supports multiple programming languages.
//! This is the Rust implementation; the crate is a facade that re-exports the public API
//! from the underlying workspace members (`tars-core`, `tars-protocol`, `tars-util`,
//! `tars-transport`, `tars-registry`, `tars-rpc`).
//!
//! ## Quick Start
//!
//! ```rust,ignore
//! use tars::{Application, Communicator};
//!
//! #[tokio::main]
//! async fn main() {
//!     let comm = Communicator::new();
//!     // ...
//! }
//! ```

// Sub-module re-exports — preserve `tars::<module>::...` paths and expose new framework modules.
pub use tars_core::{codec, consts, context, error};
#[cfg(feature = "mimalloc")]
pub use mimalloc::MiMalloc;
pub use tars_protocol::{endpoint, protocol};
pub use tars_registry::{adapter, logger, registry, stat};
pub use tars_rpc::{application, communicator, servant, services, tarsprotocol};
pub use tars_transport::{filter, transport};
pub use tars_util::{selector, util};

// Flat re-exports — `tars-core`
pub use tars_core::codec::{
    max_package_length, parse_package, set_max_package_length, Buffer, PackageStatus, Reader,
    TarsDecode, TarsEncode, TarsStruct, TarsType,
};
pub use tars_core::context::{ClientHash, Context, CurrentState};
pub use tars_core::error::{Result, TarsError};

// Flat re-exports — `tars-protocol`
pub use tars_protocol::endpoint::{
    from_endpoint_f, is_equal, parse_endpoint_string, parse_obj_name, to_endpoint_f, AuthType,
    Endpoint, ServantInstance, WeightType,
};
pub use tars_protocol::protocol::{
    EndpointF, LogInfo, PacketType, ProxyInfo, RequestPacket, ResponsePacket, StatInfo,
    StatMicMsgBody, StatMicMsgHead, StatSampleMsg, TarsVersion, TransportProtocol, UniAttribute,
};

// Flat re-exports — `tars-util`
pub use tars_util::selector::{
    create_selector, hash, hash_new, hash_string, magic_string_hash, ConsistentHash,
    ConsistentHashAlg, HashType, ModHash, Random, RoundRobin, Selector,
};
pub use tars_util::util::{
    bytes_to_int8_slice, gen_request_id, get_local_ip, int8_slice_to_bytes, parse_log_num,
    parse_log_size_mb, AdapterConfig, AppCache, ClientConfig, Conf, ObjCache, ServerConfig, Set,
    SpanContext, SpanType, TlsConfig, Trace,
};

// Flat re-exports — `tars-transport`
pub use tars_transport::filter::{
    clear_dispatch_reporter, get_dispatch_reporter, register_dispatch_reporter, ClientFilter,
    ClientFilterMiddleware, DispatchFn, DispatchReporter, Filters, InvokeFn, Message, ServerFilter,
    ServerFilterMiddleware,
};
pub use tars_transport::transport::{
    create_client_config, create_client_config_with_native_roots, create_client_tls_config,
    create_mtls_client_config, create_mtls_server_config, create_server_config,
    create_server_tls_config, create_tcp_listener, create_tls_acceptor, create_tls_connector,
    create_udp_socket, grace_restart, grace_signal_handler, is_grace_restart,
    notify_parent_shutdown, AsyncSimpleTarsClient, ClientProtocol, ServerProtocolHandler,
    SimpleTarsClient, TarsClient, TarsClientConfig, TarsServer, TarsServerConfig,
};

// Flat re-exports — `tars-registry`
pub use tars_registry::adapter::{AdapterProxy, PushCallback as AdapterPushCallback};
pub use tars_registry::logger::{
    add_dyeing_user, drain_dyeing_logs, dye_user_manage, flush_logger, format_trace_log,
    get_day_logger, get_dyeing_users, get_hour_logger, get_log_config, get_log_format,
    get_log_level, get_logger, get_remote_logger, init_log_config, is_dyeing_user,
    remove_dyeing_user, set_dyeing_user, set_dyeing_writer, set_log_format, set_log_level,
    set_remote_log_invoker, tlog, trace_log, ConsoleWriter, DateType, DateWriter, DyeingLogValue,
    LogConfig, LogFormat, LogInvoker, LogLevel, LogMonitorCallback, LogWriter, RemoteLogConfig,
    RemoteLogHandle, RemoteTimeWriter, RollFileWriter, TarsLogger,
};
pub use tars_registry::registry::{
    crc32_ieee, sort_endpoints_by_crc32, DirectRegistrar, EndpointManager, NodeCircuitBreaker,
    Registrar, RegistryCircuitBreaker, TarsRegistry,
};
pub use tars_registry::stat::{
    CallTimer, GlobalStatReporter, StatConfig, StatInvoker, StatReportHandle, StatReporter,
};

// Flat re-exports — `tars-rpc`
pub use tars_rpc::application::{
    parse_config_path_from_args, AppState, Application, ApplicationBuilder,
};
pub use tars_rpc::communicator::{
    get_communicator, new_communicator, with_set, Communicator, EndpointManagerOption,
};
pub use tars_rpc::servant::{ServantProxy, SharedEndpointPool};
pub use tars_rpc::services::{
    default_exception_status_checker, Admin, AdminCommandFn, AdminHooks, Avg, Count, Distr,
    ExceptionStatusChecker, HttpFuture, HttpHandler, HttpRequest, HttpResponse, HttpStatCallback,
    Max, Min, NodeFHelper, NotifyHelper, NotifyLevel, PropertyPolicy, PropertyReport,
    PropertyReportHelper, PushCallback, PushClient, PushFuture, PushServer, PushServerHandler,
    RConf, ReportPolicy, Sum, TarsHttpConf, TarsHttpMux, TarsHttpServer,
    PROPERTY_REPORT_BATCH_SIZE,
};
pub use tars_rpc::tarsprotocol::{
    Destroyable, DispatchFuture, ServerStatCallback, TarsDispatch, TarsProtocol,
};
