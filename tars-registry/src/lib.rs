//! # tars-registry
//!
//! Service registry/adapter and local/remote logging & stat reporting.

pub mod adapter;
pub mod logger;
pub mod registry;
pub mod stat;

pub use adapter::{AdapterProxy, PushCallback, ResponseWaiter};
pub use logger::{
    add_dyeing_user, drain_dyeing_logs, dye_user_manage, flush_logger, format_trace_log,
    get_day_logger, get_dyeing_users, get_hour_logger, get_log_config, get_log_format,
    get_log_level, get_logger, get_remote_logger, init_log_config, is_dyeing_user,
    remove_dyeing_user, set_dyeing_user, set_dyeing_writer, set_log_format, set_log_level,
    set_remote_log_invoker, tlog, trace_log, ConsoleWriter, DateType, DateWriter, DyeingLogValue,
    LogConfig, LogFormat, LogInvoker, LogLevel, LogMonitorCallback, LogWriter, RemoteLogConfig,
    RemoteLogHandle, RemoteTimeWriter, RollFileWriter, TarsLogger,
};
pub use registry::{
    crc32_ieee, sort_endpoints_by_crc32, DirectRegistrar, EndpointManager, NodeCircuitBreaker,
    Registrar, RegistryCircuitBreaker, TarsRegistry,
};
pub use stat::{
    CallTimer, GlobalStatReporter, StatConfig, StatInvoker, StatReportHandle, StatReporter,
};
