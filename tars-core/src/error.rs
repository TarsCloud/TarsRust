//! Error types for the Tars framework

use thiserror::Error;

#[derive(Error, Debug)]
pub enum TarsError {
    #[error("Codec error: {0}")]
    Codec(String),

    #[error("Protocol error: {0}")]
    Protocol(String),

    #[error("Transport error: {0}")]
    Transport(#[from] std::io::Error),

    #[error("Timeout error: operation timed out after {0}ms")]
    Timeout(u64),

    #[error("No available endpoint")]
    NoEndpoint,

    #[error("Service not found: {0}")]
    ServiceNotFound(String),

    #[error("Server error: code={code}, message={message}")]
    ServerError { code: i32, message: String },

    #[error("Configuration error: {0}")]
    Config(String),

    #[error("Queue full")]
    QueueFull,

    #[error("Connection closed")]
    ConnectionClosed,

    #[error("Invalid argument: {0}")]
    InvalidArgument(String),
}

impl TarsError {
    /// Create a [`TarsError::ServerError`] with an explicit Tars error code and message.
    pub fn server(code: i32, message: impl Into<String>) -> Self {
        Self::ServerError {
            code,
            message: message.into(),
        }
    }

    /// Map this error to a Tars protocol return code (aligned with TarsGo `GetErrorCode`).
    ///
    /// - `ServerError { code, .. }` => `code`
    /// - `Codec(_)` => `TARS_SERVER_DECODE_ERR` (`-1`)
    /// - all other errors => `1`
    pub fn error_code(&self) -> i32 {
        match self {
            TarsError::ServerError { code, .. } => *code,
            TarsError::Codec(_) => crate::consts::TARS_SERVER_DECODE_ERR,
            _ => 1,
        }
    }
}

pub type Result<T> = std::result::Result<T, TarsError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_error_code_mapping() {
        assert_eq!(
            TarsError::server(-3, "no func").error_code(),
            crate::consts::TARS_SERVER_NO_FUNC_ERR
        );
        assert_eq!(
            TarsError::Codec("bad tag".into()).error_code(),
            crate::consts::TARS_SERVER_DECODE_ERR
        );
        assert_eq!(TarsError::Timeout(1000).error_code(), 1);
        assert_eq!(TarsError::Protocol("err".into()).error_code(), 1);
        assert_eq!(TarsError::InvalidArgument("bad".into()).error_code(), 1);
    }
}
