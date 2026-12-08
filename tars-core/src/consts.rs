//! Constants used throughout the framework

/// Protocol versions (aligned with official BaseF.tars)
pub const TARS_VERSION: i16 = 1;
pub const TUP_VERSION: i16 = 3;
pub const XML_VERSION: i16 = 4;
pub const JSON_VERSION: i16 = 5;

/// Packet types
pub const TARS_NORMAL: i8 = 0;
pub const TARS_ONEWAY: i8 = 1;

/// Message types (bitmask, aligned with official BaseF.tars)
pub const TARS_MESSAGE_TYPE_NULL: i32 = 0x00;
pub const TARS_MESSAGE_TYPE_HASH: i32 = 0x01;
pub const TARS_MESSAGE_TYPE_GRID: i32 = 0x02;
pub const TARS_MESSAGE_TYPE_DYED: i32 = 0x04;
pub const TARS_MESSAGE_TYPE_SAMPLE: i32 = 0x08;
pub const TARS_MESSAGE_TYPE_ASYNC: i32 = 0x10;
pub const TARS_MESSAGE_TYPE_SET_NAME: i32 = 0x80;
pub const TARS_MESSAGE_TYPE_TRACE: i32 = 0x100;

/// Return codes (aligned with official BaseF.tars)
pub const TARS_SERVER_SUCCESS: i32 = 0;
pub const TARS_SERVER_DECODE_ERR: i32 = -1;
pub const TARS_SERVER_ENCODE_ERR: i32 = -2;
pub const TARS_SERVER_NO_FUNC_ERR: i32 = -3;
pub const TARS_SERVER_NO_SERVANT_ERR: i32 = -4;
pub const TARS_SERVER_RESET_GRID: i32 = -5;
pub const TARS_SERVER_QUEUE_TIMEOUT: i32 = -6;
pub const TARS_ASYNC_CALL_TIMEOUT: i32 = -7;
pub const TARS_INVOKE_TIMEOUT: i32 = -7;
pub const TARS_PROXY_CONNECT_ERR: i32 = -8;
pub const TARS_SERVER_OVERLOAD: i32 = -9;
pub const TARS_ADAPTER_NULL: i32 = -10;
pub const TARS_INVOKE_BY_INVALID_ESET: i32 = -11;
pub const TARS_CLIENT_DECODE_ERR: i32 = -12;
pub const TARS_SEND_REQUEST_ERR: i32 = -13;
pub const TARS_SERVER_UNKNOWN_ERR: i32 = -99;

/// Transport protocols
pub const PROTO_TCP: i32 = 1;
pub const PROTO_UDP: i32 = 0;
pub const PROTO_SSL: i32 = 2;

/// Health check parameters
pub const FAIL_INTERVAL: u64 = 5;
pub const FAIL_N: i32 = 5;
pub const CHECK_TIME: u64 = 60;
pub const OVER_N: i32 = 2;
pub const FAIL_RATIO: f32 = 0.5;
pub const TRY_TIME_INTERVAL: u64 = 30;

/// Default timeouts (milliseconds)
pub const DEFAULT_ASYNC_TIMEOUT: u64 = 3000;
pub const DEFAULT_SYNC_TIMEOUT: u64 = 3000;
pub const DEFAULT_CONNECT_TIMEOUT: u64 = 3000;
pub const DEFAULT_IDLE_TIMEOUT: u64 = 600000;

/// Queue limits
pub const DEFAULT_QUEUE_LEN: usize = 10000;
pub const DEFAULT_MAX_INVOKE: i32 = 200000;

/// Default max package length (10 MiB, aligned with TarsGo `setting.go:122`)
pub const DEFAULT_MAX_PACKAGE_LENGTH: usize = 10 * 1024 * 1024;

/// Max package length constant (10 MiB default; runtime limit is configurable via `codec::set_max_package_length`)
pub const MAX_PACKAGE_LENGTH: u32 = DEFAULT_MAX_PACKAGE_LENGTH as u32;

/// Reconnect message
pub const RECONNECT_MSG: &str = "_reconnect_";

/// Status keys
pub const STATUS_DYED_KEY: &str = "STATUS_DYED_KEY";
pub const STATUS_TRACE_KEY: &str = "STATUS_TRACE_KEY";

/// Consistent hash virtual nodes
pub const CON_HASH_VIRTUAL_NODES: usize = 100;
