//! ConfigF protocol definitions (`ConfigF.tars`)

use tars_core::codec::{Buffer, Reader, TarsDecode, TarsEncode, TarsStruct};
use tars_core::Result;

/// Configuration request descriptor (`ConfigInfo` in `ConfigF.tars`)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfigInfo {
    pub appname: String,     // tag 0, require
    pub servername: String,  // tag 1, require
    pub filename: String,    // tag 2, require
    pub b_app_only: bool,    // tag 3, require = false
    pub host: String,        // tag 4, optional
    pub setdivision: String, // tag 5, optional
}

impl ConfigInfo {
    pub fn encode(&self, buf: &mut Buffer) -> Result<()> {
        buf.write_string(&self.appname, 0)?;
        buf.write_string(&self.servername, 1)?;
        buf.write_string(&self.filename, 2)?;
        buf.write_bool(self.b_app_only, 3)?;
        if !self.host.is_empty() {
            buf.write_string(&self.host, 4)?;
        }
        if !self.setdivision.is_empty() {
            buf.write_string(&self.setdivision, 5)?;
        }
        Ok(())
    }

    pub fn decode(reader: &mut Reader) -> Result<Self> {
        let mut info = Self {
            appname: reader.read_string(0, true)?,
            servername: reader.read_string(1, true)?,
            filename: reader.read_string(2, true)?,
            b_app_only: reader.read_bool(3, true)?,
            ..Default::default()
        };
        reader.read_string_into(&mut info.host, 4, false)?;
        reader.read_string_into(&mut info.setdivision, 5, false)?;
        Ok(info)
    }
}

impl TarsEncode for ConfigInfo {
    fn encode(&self, buf: &mut Buffer, tag: u8) -> Result<()> {
        buf.write_struct_begin(tag)?;
        self.write_to(buf)?;
        buf.write_struct_end()
    }
}

impl TarsDecode for ConfigInfo {
    fn decode(reader: &mut Reader, tag: u8, require: bool) -> Result<Self> {
        if !reader.read_struct_begin(tag, require)? {
            return Ok(Self::default());
        }
        let val = Self::read_from(reader)?;
        reader.read_struct_end()?;
        Ok(val)
    }
}

impl TarsStruct for ConfigInfo {
    fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        ConfigInfo::encode(self, buf)
    }

    fn read_from(reader: &mut Reader) -> Result<Self> {
        ConfigInfo::decode(reader)
    }
}

/// Config list query descriptor (`GetConfigListInfo` in `ConfigF.tars`)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GetConfigListInfo {
    pub appname: String,       // tag 0, require
    pub servername: String,    // tag 1, optional
    pub b_app_only: bool,      // tag 2, optional = false
    pub host: String,          // tag 3, optional = ""
    pub setdivision: String,   // tag 4, optional = ""
    pub containername: String, // tag 5, optional = ""
}

impl GetConfigListInfo {
    pub fn encode(&self, buf: &mut Buffer) -> Result<()> {
        buf.write_string(&self.appname, 0)?;
        if !self.servername.is_empty() {
            buf.write_string(&self.servername, 1)?;
        }
        if self.b_app_only {
            buf.write_bool(self.b_app_only, 2)?;
        }
        if !self.host.is_empty() {
            buf.write_string(&self.host, 3)?;
        }
        if !self.setdivision.is_empty() {
            buf.write_string(&self.setdivision, 4)?;
        }
        if !self.containername.is_empty() {
            buf.write_string(&self.containername, 5)?;
        }
        Ok(())
    }

    pub fn decode(reader: &mut Reader) -> Result<Self> {
        let mut info = Self {
            appname: reader.read_string(0, true)?,
            ..Default::default()
        };
        reader.read_string_into(&mut info.servername, 1, false)?;
        reader.read_bool_into(&mut info.b_app_only, 2, false)?;
        reader.read_string_into(&mut info.host, 3, false)?;
        reader.read_string_into(&mut info.setdivision, 4, false)?;
        reader.read_string_into(&mut info.containername, 5, false)?;
        Ok(info)
    }
}

impl TarsEncode for GetConfigListInfo {
    fn encode(&self, buf: &mut Buffer, tag: u8) -> Result<()> {
        buf.write_struct_begin(tag)?;
        self.write_to(buf)?;
        buf.write_struct_end()
    }
}

impl TarsDecode for GetConfigListInfo {
    fn decode(reader: &mut Reader, tag: u8, require: bool) -> Result<Self> {
        if !reader.read_struct_begin(tag, require)? {
            return Ok(Self::default());
        }
        let val = Self::read_from(reader)?;
        reader.read_struct_end()?;
        Ok(val)
    }
}

impl TarsStruct for GetConfigListInfo {
    fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        GetConfigListInfo::encode(self, buf)
    }

    fn read_from(reader: &mut Reader) -> Result<Self> {
        GetConfigListInfo::decode(reader)
    }
}

/// Config interface methods (`ConfigF.tars`)
pub const CONFIG_LIST_CONFIG: &str = "ListConfig";
pub const CONFIG_LOAD_CONFIG: &str = "loadConfig";
pub const CONFIG_LOAD_CONFIG_BY_HOST: &str = "loadConfigByHost";
pub const CONFIG_CHECK_CONFIG: &str = "checkConfig";
pub const CONFIG_LIST_CONFIG_BY_INFO: &str = "ListConfigByInfo";
pub const CONFIG_LOAD_CONFIG_BY_INFO: &str = "loadConfigByInfo";
pub const CONFIG_CHECK_CONFIG_BY_INFO: &str = "checkConfigByInfo";
pub const CONFIG_LIST_ALL_CONFIG_BY_INFO: &str = "ListAllConfigByInfo";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_config_info_roundtrip() {
        let info = ConfigInfo {
            appname: "Test".into(),
            servername: "HelloServer".into(),
            filename: "app.conf".into(),
            b_app_only: false,
            host: "10.0.0.1".into(),
            setdivision: "sz.a.1".into(),
        };
        let mut buf = Buffer::new();
        info.encode(&mut buf).unwrap();
        let decoded = ConfigInfo::decode(&mut Reader::new(buf.as_bytes())).unwrap();
        assert_eq!(decoded, info);

        let list_info = GetConfigListInfo {
            appname: "Test".into(),
            servername: "HelloServer".into(),
            b_app_only: true,
            host: "10.0.0.1".into(),
            setdivision: "sz.a.1".into(),
            containername: "pod-1".into(),
        };
        let mut buf = Buffer::new();
        list_info.encode(&mut buf).unwrap();
        let decoded = GetConfigListInfo::decode(&mut Reader::new(buf.as_bytes())).unwrap();
        assert_eq!(decoded, list_info);
    }
}
