//! # tars-rpc
//!
//! Top-level RPC abstractions: servant proxy, communicator, application lifecycle,
//! unified server `TarsProtocol`, and Tars platform framework services (`NodeF`, `AdminF`,
//! `ConfigF`/`RConf`, `PropertyF`, `NotifyF`, `TarsHttpServer`, `Push`).

pub mod application;
pub mod communicator;
pub mod servant;
pub mod services;
pub mod tarsprotocol;

pub use application::{parse_config_path_from_args, AppState, Application, ApplicationBuilder};
pub use communicator::{
    get_communicator, new_communicator, with_set, Communicator, EndpointManagerOption,
};
pub use servant::{ServantProxy, SharedEndpointPool};
pub use services::{
    default_exception_status_checker, Admin, AdminCommandFn, AdminHooks, Avg, Count, Distr,
    ExceptionStatusChecker, HttpFuture, HttpHandler, HttpRequest, HttpResponse, HttpStatCallback,
    Max, Min, NodeFHelper, NotifyHelper, NotifyLevel, PropertyPolicy, PropertyReport,
    PropertyReportHelper, PushCallback, PushClient, PushFuture, PushServer, PushServerHandler,
    RConf, ReportPolicy, Sum, TarsHttpConf, TarsHttpMux, TarsHttpServer,
    PROPERTY_REPORT_BATCH_SIZE,
};
pub use tarsprotocol::{Destroyable, DispatchFuture, ServerStatCallback, TarsDispatch, TarsProtocol};
