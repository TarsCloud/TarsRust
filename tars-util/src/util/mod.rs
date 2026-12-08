//! # Utility Module
//!
//! Common utilities used across the framework: configuration structs & `.conf` parser,
//! request-id generator, concurrent `Set`, `.tarsdat` `AppCache`, `TarsTrace`, and byte helpers.

pub mod appcache;
pub mod conf;
mod config;
pub mod set;
pub mod trace;

pub use appcache::{AppCache, ObjCache};
pub use conf::{get_local_ip, parse_go_bool, parse_log_num, parse_log_size_mb, parse_str_bool, Conf};
pub use config::*;
pub use set::Set;
pub use trace::{NeedParam, RandomIdGenerator, SpanContext, SpanType, Trace};

use std::sync::atomic::{AtomicI32, Ordering};

/// Global request ID generator
static REQUEST_ID: AtomicI32 = AtomicI32::new(0);

/// Generate a unique request ID
pub fn gen_request_id() -> i32 {
    loop {
        let current = REQUEST_ID.load(Ordering::Relaxed);
        let next = if current >= i32::MAX - 1 { 1 } else { current + 1 };

        if REQUEST_ID
            .compare_exchange(current, next, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
            && next != 0
        {
            return next;
        }
    }
}

/// Convert bytes to i8 slice (for compatibility with Go version)
pub fn bytes_to_int8_slice(data: &[u8]) -> Vec<i8> {
    data.iter().map(|&b| b as i8).collect()
}

/// Convert i8 slice to bytes
pub fn int8_slice_to_bytes(data: &[i8]) -> Vec<u8> {
    data.iter().map(|&b| b as u8).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_gen_request_id() {
        let id1 = gen_request_id();
        let id2 = gen_request_id();
        assert_ne!(id1, id2);
        assert_ne!(id1, 0);
        assert_ne!(id2, 0);
    }

    #[test]
    fn test_bytes_conversion() {
        let bytes: Vec<u8> = vec![1, 2, 128, 255];
        let int8s = bytes_to_int8_slice(&bytes);
        let back = int8_slice_to_bytes(&int8s);
        assert_eq!(bytes, back);
    }
}
