//! TUP (Tars UniProtocol) v3 attribute container
//!
//! Aligns with `TarsGo/tars/protocol/tup/tup.go`.
//! Encodes/decodes a `map<string, vector<byte>>` at tag 0, where each entry holds
//! a single Tars-encoded parameter or return value written at tag 0.

use std::collections::HashMap;
use tars_core::codec::{Buffer, Reader, TarsDecode, TarsEncode};
use tars_core::{Result, TarsError};

/// TUP v3 attribute bag (`UniAttribute` in TarsGo `tars/protocol/tup/tup.go`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UniAttribute {
    data: HashMap<String, Vec<u8>>,
}

impl UniAttribute {
    /// Create an empty `UniAttribute`.
    pub fn new() -> Self {
        Self {
            data: HashMap::new(),
        }
    }

    /// Store raw Tars-encoded bytes for `key`.
    pub fn put_buffer(&mut self, key: impl Into<String>, buf: impl Into<Vec<u8>>) {
        self.data.insert(key.into(), buf.into());
    }

    /// Retrieve raw Tars-encoded bytes for `key`.
    pub fn get_buffer(&self, key: &str) -> Result<&[u8]> {
        self.data
            .get(key)
            .map(Vec::as_slice)
            .ok_or_else(|| TarsError::Codec(format!("tup get error: key '{}' not found", key)))
    }

    /// Check if `key` exists in this attribute bag.
    pub fn contains_key(&self, key: &str) -> bool {
        self.data.contains_key(key)
    }

    /// Access the underlying key-buffer map.
    pub fn data(&self) -> &HashMap<String, Vec<u8>> {
        &self.data
    }

    /// Encode a typed value at tag 0 and store it under `key`.
    pub fn put<T: TarsEncode>(&mut self, key: impl Into<String>, val: &T) -> Result<()> {
        let mut buf = Buffer::new();
        val.encode(&mut buf, 0)?;
        self.data.insert(key.into(), buf.to_bytes());
        Ok(())
    }

    /// Decode a typed value stored at tag 0 under `key`.
    pub fn get<T: TarsDecode>(&self, key: &str) -> Result<T> {
        let raw = self.get_buffer(key)?;
        let mut reader = Reader::new(raw);
        T::decode(&mut reader, 0, true)
    }

    /// Encode this `UniAttribute` as a Tars `map<string, vector<byte>>` at tag 0
    /// (matching `TarsGo/tars/protocol/tup/tup.go:42-76`).
    pub fn encode(&self, buf: &mut Buffer) -> Result<()> {
        buf.write_map(self.data.len(), 0)?;
        for (k, v) in &self.data {
            buf.write_string(k, 0)?;
            buf.write_bytes(v, 1)?;
        }
        Ok(())
    }

    /// Decode a `UniAttribute` from `reader`, populating `self.data`.
    pub fn decode_from(&mut self, reader: &mut Reader) -> Result<()> {
        let len = reader.read_map_begin(0, false)?;
        for _ in 0..len {
            let k = reader.read_string(0, false)?;
            let mut v = Vec::new();
            if reader.read_bytes_into(&mut v, 1, false)? {
                self.data.insert(k, v);
            }
        }
        Ok(())
    }

    /// Decode a new `UniAttribute` from `reader`.
    pub fn decode(reader: &mut Reader) -> Result<Self> {
        let mut attr = Self::new();
        attr.decode_from(reader)?;
        Ok(attr)
    }

    /// Convenience helper to encode directly into a `Vec<u8>`.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut buf = Buffer::new();
        self.encode(&mut buf)?;
        Ok(buf.to_bytes())
    }

    /// Convenience helper to decode directly from a byte slice.
    pub fn from_bytes(data: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(data);
        Self::decode(&mut reader)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_uni_attribute_put_get_roundtrip() {
        let mut attr = UniAttribute::new();
        attr.put("no", &42i32).unwrap();
        attr.put("name", &"tars".to_string()).unwrap();
        attr.put_buffer("raw", vec![1u8, 2, 3]);

        let bytes = attr.to_bytes().unwrap();
        let decoded = UniAttribute::from_bytes(&bytes).unwrap();

        assert_eq!(decoded.get::<i32>("no").unwrap(), 42);
        assert_eq!(decoded.get::<String>("name").unwrap(), "tars");
        assert_eq!(decoded.get_buffer("raw").unwrap(), &[1u8, 2, 3]);
        assert!(decoded.get_buffer("missing").is_err());
    }

    #[test]
    fn test_uni_attribute_empty_roundtrip() {
        let attr = UniAttribute::new();
        let bytes = attr.to_bytes().unwrap();
        let decoded = UniAttribute::from_bytes(&bytes).unwrap();
        assert!(decoded.data().is_empty());
    }
}
