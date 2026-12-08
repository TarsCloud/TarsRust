//! AdminF protocol definitions (`AdminF.tars`)

use tars_core::codec::{Buffer, Reader};
use tars_core::Result;

/// AdminF interface methods
pub const ADMIN_SHUTDOWN: &str = "shutdown";
pub const ADMIN_NOTIFY: &str = "notify";

/// Encode `AdminF::notify(string command)` request arguments (tag 1 = command).
pub fn encode_notify_req(command: &str) -> Result<Vec<u8>> {
    let mut buf = Buffer::new();
    buf.write_string(command, 1)?;
    Ok(buf.to_bytes())
}

/// Decode `AdminF::notify(string command)` request arguments (tag 1 = command).
pub fn decode_notify_req(data: &[u8]) -> Result<String> {
    let mut reader = Reader::new(data);
    reader.read_string(1, true)
}

/// Encode `AdminF::notify` return value (tag 0 = string result).
pub fn encode_notify_rsp(result: &str) -> Result<Vec<u8>> {
    let mut buf = Buffer::new();
    buf.write_string(result, 0)?;
    Ok(buf.to_bytes())
}

/// Decode `AdminF::notify` return value (tag 0 = string result).
pub fn decode_notify_rsp(data: &[u8]) -> Result<String> {
    let mut reader = Reader::new(data);
    reader.read_string(0, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_admin_notify_roundtrip() {
        let req = encode_notify_req("tars.viewversion").unwrap();
        assert_eq!(decode_notify_req(&req).unwrap(), "tars.viewversion");

        let rsp = encode_notify_rsp("TarsRust 0.1.0").unwrap();
        assert_eq!(decode_notify_rsp(&rsp).unwrap(), "TarsRust 0.1.0");
    }
}
