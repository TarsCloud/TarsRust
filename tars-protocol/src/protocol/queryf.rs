//! QueryF protocol types for service discovery
//!
//! Corresponds to `EndpointF.tars` and `QueryF.tars` in TarsGo.

use tars_core::codec::{Buffer, Reader, TarsDecode, TarsEncode, TarsStruct};
use tars_core::Result;

/// EndpointF structure for service endpoint (`EndpointF.tars`)
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct EndpointF {
    pub host: String,     // tag 0, require
    pub port: i32,        // tag 1, require
    pub timeout: i32,     // tag 2, require
    pub istcp: i32,       // tag 3, require (0=UDP, 1=TCP, 2=SSL)
    pub grid: i32,        // tag 4, require
    pub groupworkid: i32, // tag 5, optional
    pub grouprealid: i32, // tag 6, optional
    pub set_id: String,   // tag 7, optional
    pub qos: i32,         // tag 8, optional
    pub bak_flag: i32,    // tag 9, optional
    pub weight: i32,      // tag 11, optional
    pub weight_type: i32, // tag 12, optional (0=round-robin, 1=static weight)
    pub auth_type: i32,   // tag 13, optional
}

impl EndpointF {
    /// Encode struct fields, omitting default optional fields (aligned with TarsGo `EndpointF.go`).
    pub fn encode(&self, buf: &mut Buffer) -> Result<()> {
        buf.write_string(&self.host, 0)?;
        buf.write_int32(self.port, 1)?;
        buf.write_int32(self.timeout, 2)?;
        buf.write_int32(self.istcp, 3)?;
        buf.write_int32(self.grid, 4)?;
        if self.groupworkid != 0 {
            buf.write_int32(self.groupworkid, 5)?;
        }
        if self.grouprealid != 0 {
            buf.write_int32(self.grouprealid, 6)?;
        }
        if !self.set_id.is_empty() {
            buf.write_string(&self.set_id, 7)?;
        }
        if self.qos != 0 {
            buf.write_int32(self.qos, 8)?;
        }
        if self.bak_flag != 0 {
            buf.write_int32(self.bak_flag, 9)?;
        }
        if self.weight != 0 {
            buf.write_int32(self.weight, 11)?;
        }
        if self.weight_type != 0 {
            buf.write_int32(self.weight_type, 12)?;
        }
        if self.auth_type != 0 {
            buf.write_int32(self.auth_type, 13)?;
        }
        Ok(())
    }

    /// Decode struct fields, propagating codec errors on optional tags.
    pub fn decode(reader: &mut Reader) -> Result<Self> {
        let mut ep = EndpointF {
            host: reader.read_string(0, true)?,
            port: reader.read_int32(1, true)?,
            timeout: reader.read_int32(2, true)?,
            istcp: reader.read_int32(3, true)?,
            grid: reader.read_int32(4, true)?,
            ..Default::default()
        };
        reader.read_int32_into(&mut ep.groupworkid, 5, false)?;
        reader.read_int32_into(&mut ep.grouprealid, 6, false)?;
        reader.read_string_into(&mut ep.set_id, 7, false)?;
        reader.read_int32_into(&mut ep.qos, 8, false)?;
        reader.read_int32_into(&mut ep.bak_flag, 9, false)?;
        reader.read_int32_into(&mut ep.weight, 11, false)?;
        reader.read_int32_into(&mut ep.weight_type, 12, false)?;
        reader.read_int32_into(&mut ep.auth_type, 13, false)?;
        Ok(ep)
    }

    pub fn decode_from_struct(reader: &mut Reader, tag: u8, require: bool) -> Result<Self> {
        if !reader.skip_to_struct_begin(tag, require)? {
            return Ok(EndpointF::default());
        }
        let ep = Self::decode(reader)?;
        reader.skip_to_struct_end()?;
        Ok(ep)
    }
}

impl TarsEncode for EndpointF {
    fn encode(&self, buf: &mut Buffer, tag: u8) -> Result<()> {
        buf.write_struct_begin(tag)?;
        self.write_to(buf)?;
        buf.write_struct_end()
    }
}

impl TarsDecode for EndpointF {
    fn decode(reader: &mut Reader, tag: u8, require: bool) -> Result<Self> {
        EndpointF::decode_from_struct(reader, tag, require)
    }
}

impl TarsStruct for EndpointF {
    fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        EndpointF::encode(self, buf)
    }

    fn read_from(reader: &mut Reader) -> Result<Self> {
        EndpointF::decode(reader)
    }
}

/// Decode a vector of EndpointF from reader
pub fn decode_endpoint_list(reader: &mut Reader, tag: u8, require: bool) -> Result<Vec<EndpointF>> {
    let count = reader.read_list_begin(tag, require)?;
    let mut result = Vec::with_capacity((count as usize).min(reader.remaining()));

    for _ in 0..count {
        if reader.skip_to_struct_begin(0, true)? {
            let ep = EndpointF::decode(reader)?;
            reader.skip_to_struct_end()?;
            result.push(ep);
        }
    }

    Ok(result)
}

/// QueryF interface methods
pub const QUERY_FIND_OBJECT_BY_ID: &str = "findObjectById";
pub const QUERY_FIND_OBJECT_BY_ID_4_ANY: &str = "findObjectById4Any";
pub const QUERY_FIND_OBJECT_BY_ID_4_ALL: &str = "findObjectById4All";
pub const QUERY_FIND_OBJECT_BY_ID_IN_SAME_GROUP: &str = "findObjectByIdInSameGroup";
pub const QUERY_FIND_OBJECT_BY_ID_IN_SAME_STATION: &str = "findObjectByIdInSameStation";
pub const QUERY_FIND_OBJECT_BY_ID_IN_SAME_SET: &str = "findObjectByIdInSameSet";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_endpoint_encode_decode() {
        let ep = EndpointF {
            host: "127.0.0.1".to_string(),
            port: 10000,
            timeout: 3000,
            istcp: 1,
            grid: 0,
            groupworkid: 0,
            grouprealid: 0,
            set_id: "".to_string(),
            qos: 0,
            bak_flag: 0,
            weight: 100,
            weight_type: 0,
            auth_type: 0,
        };

        let mut buf = Buffer::new();
        ep.encode(&mut buf).unwrap();

        let bytes = buf.to_bytes();
        let mut reader = Reader::new(&bytes);
        let decoded = EndpointF::decode(&mut reader).unwrap();

        assert_eq!(ep, decoded);
    }

    #[test]
    fn test_endpoint_decode_propagates_optional_error() {
        let mut buf = Buffer::new();
        buf.write_string("127.0.0.1", 0).unwrap();
        buf.write_int32(10000, 1).unwrap();
        buf.write_int32(3000, 2).unwrap();
        buf.write_int32(1, 3).unwrap();
        buf.write_int32(0, 4).unwrap();
        // Invalid type for optional tag 11 (weight expects int32, not string)
        buf.write_string("bad", 11).unwrap();

        let mut reader = Reader::new(buf.as_bytes());
        assert!(EndpointF::decode(&mut reader).is_err());
    }
}
