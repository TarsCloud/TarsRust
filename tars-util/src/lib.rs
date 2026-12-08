//! # tars-util
//!
//! Configs, `.conf` parser, `.tarsdat` cache, distributed tracing, concurrent set,
//! request-id generator, byte helpers, string hashes, and load-balancing selectors.

pub mod selector;
pub mod util;

pub use selector::{
    create_selector, hash, hash_new, hash_string, magic_string_hash, HashType, Selector,
};
pub use util::{
    bytes_to_int8_slice, gen_request_id, get_local_ip, int8_slice_to_bytes, parse_log_num,
    parse_log_size_mb, AdapterConfig, AppCache, ClientConfig, Conf, ObjCache, ServerConfig, Set,
    SpanContext, SpanType, TlsConfig, Trace,
};
