//! # tars-core
//!
//! Core types (error / Result / consts), request Context, and the Tars binary codec.

pub mod codec;
pub mod consts;
pub mod context;
pub mod error;

pub use bytes::Bytes;
pub use context::{ClientHash, Context, CurrentState};
pub use error::{Result, TarsError};
