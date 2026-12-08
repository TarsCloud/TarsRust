//! Tars platform framework services aligned with TarsGo:
//!
//! - [`nodef`] — `NodeFHelper` (`ServerF` keep-alive and version reporting)
//! - [`admin`] — `Admin` (`AdminF` servant, built-in & custom management commands, dyeing manager)
//! - [`rconfig`] — `RConf` (`ConfigF` remote configuration client)
//! - [`propertyf`] — `PropertyPolicy`, `PropertyReport`, `PropertyReportHelper` (`PropertyF` metrics)
//! - [`notifyf`] — `NotifyLevel`, `NotifyHelper` (`NotifyF` alerting)
//! - [`httpserver`] — `TarsHttpMux`, `TarsHttpServer` (HTTP/1.1 TCP & TLS servant with StatF hook)
//! - [`push`] — `PushServer`, `PushClient` (bidirectional server-to-client push protocol)

pub mod admin;
pub mod httpserver;
pub mod nodef;
pub mod notifyf;
pub mod propertyf;
pub mod push;
pub mod rconfig;

pub use admin::{Admin, AdminCommandFn, AdminHooks};
pub use httpserver::{
    default_exception_status_checker, ExceptionStatusChecker, HttpFuture, HttpHandler,
    HttpRequest, HttpResponse, HttpStatCallback, TarsHttpConf, TarsHttpMux, TarsHttpServer,
};
pub use nodef::NodeFHelper;
pub use notifyf::{NotifyHelper, NotifyLevel};
pub use propertyf::{
    Avg, Count, Distr, Max, Min, PropertyPolicy, PropertyReport, PropertyReportHelper,
    ReportPolicy, Sum, PROPERTY_REPORT_BATCH_SIZE,
};
pub use push::{PushCallback, PushClient, PushFuture, PushServer, PushServerHandler};
pub use rconfig::RConf;
