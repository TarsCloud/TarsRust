//! NodeF (ServerF) protocol definitions (`NodeF.tars`)

use tars_core::codec::{Buffer, Reader, TarsDecode, TarsEncode, TarsStruct};
use tars_core::Result;

/// Server keep-alive descriptor (`ServerInfo` in `NodeF.tars`)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ServerInfo {
    pub application: String, // tag 0, require
    pub server_name: String, // tag 1, require
    pub pid: i32,            // tag 2, require
    pub adapter: String,     // tag 3, optional
}

impl ServerInfo {
    pub fn encode(&self, buf: &mut Buffer) -> Result<()> {
        buf.write_string(&self.application, 0)?;
        buf.write_string(&self.server_name, 1)?;
        buf.write_int32(self.pid, 2)?;
        if !self.adapter.is_empty() {
            buf.write_string(&self.adapter, 3)?;
        }
        Ok(())
    }

    pub fn decode(reader: &mut Reader) -> Result<Self> {
        let mut info = Self {
            application: reader.read_string(0, true)?,
            server_name: reader.read_string(1, true)?,
            pid: reader.read_int32(2, true)?,
            ..Default::default()
        };
        reader.read_string_into(&mut info.adapter, 3, false)?;
        Ok(info)
    }
}

impl TarsEncode for ServerInfo {
    fn encode(&self, buf: &mut Buffer, tag: u8) -> Result<()> {
        buf.write_struct_begin(tag)?;
        self.write_to(buf)?;
        buf.write_struct_end()
    }
}

impl TarsDecode for ServerInfo {
    fn decode(reader: &mut Reader, tag: u8, require: bool) -> Result<Self> {
        if !reader.read_struct_begin(tag, require)? {
            return Ok(Self::default());
        }
        let val = Self::read_from(reader)?;
        reader.read_struct_end()?;
        Ok(val)
    }
}

impl TarsStruct for ServerInfo {
    fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        ServerInfo::encode(self, buf)
    }

    fn read_from(reader: &mut Reader) -> Result<Self> {
        ServerInfo::decode(reader)
    }
}

/// ServerF interface methods (`NodeF.tars`)
pub const NODE_KEEP_ALIVE: &str = "keepAlive";
pub const NODE_KEEP_ACTIVING: &str = "keepActiving";
pub const NODE_REPORT_VERSION: &str = "reportVersion";
pub const NODE_GET_LATEST_KEEP_ALIVE_TIME: &str = "getLatestKeepAliveTime";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_server_info_roundtrip() {
        let info = ServerInfo {
            application: "Test".into(),
            server_name: "HelloServer".into(),
            pid: 4242,
            adapter: "Test.HelloServer.HelloObjAdapter".into(),
        };
        let mut buf = Buffer::new();
        info.encode(&mut buf).unwrap();
        let decoded = ServerInfo::decode(&mut Reader::new(buf.as_bytes())).unwrap();
        assert_eq!(decoded, info);

        let minimal = ServerInfo {
            application: "Test".into(),
            server_name: "HelloServer".into(),
            pid: 1,
            adapter: String::new(),
        };
        let mut buf = Buffer::new();
        minimal.encode(&mut buf).unwrap();
        let decoded = ServerInfo::decode(&mut Reader::new(buf.as_bytes())).unwrap();
        assert_eq!(decoded, minimal);
    }
}
