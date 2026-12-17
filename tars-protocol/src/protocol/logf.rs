//! LogF protocol types for remote logging
//!
//! Corresponds to `LogF.tars` in TarsGo.

use tars_core::codec::{Buffer, Reader, TarsDecode, TarsEncode, TarsStruct};
use tars_core::Result;

/// LogInfo structure for log configuration (`LogF.tars`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogInfo {
    pub appname: String,          // tag 0, require
    pub servername: String,       // tag 1, require
    pub filename: String,         // tag 2, require
    pub format: String,           // tag 3, require
    pub setdivision: String,      // tag 4, optional
    pub has_suffix: bool,         // tag 5, optional = true
    pub has_app_prefix: bool,     // tag 6, optional = true
    pub has_square_bracket: bool, // tag 7, optional = false
    pub concat_str: String,       // tag 8, optional = "_"
    pub separator: String,        // tag 9, optional = "|"
    pub log_type: String,         // tag 10, optional = ""
}

impl Default for LogInfo {
    fn default() -> Self {
        Self::new("", "", "")
    }
}

impl LogInfo {
    pub fn new(app: &str, server: &str, filename: &str) -> Self {
        Self {
            appname: app.to_string(),
            servername: server.to_string(),
            filename: filename.to_string(),
            format: "%Y%m%d".to_string(),
            setdivision: String::new(),
            has_suffix: true,
            has_app_prefix: true,
            has_square_bracket: false,
            concat_str: "_".to_string(),
            separator: "|".to_string(),
            log_type: String::new(),
        }
    }

    pub fn encode(&self, buf: &mut Buffer) -> Result<()> {
        buf.write_string(&self.appname, 0)?;
        buf.write_string(&self.servername, 1)?;
        buf.write_string(&self.filename, 2)?;
        buf.write_string(&self.format, 3)?;
        if !self.setdivision.is_empty() {
            buf.write_string(&self.setdivision, 4)?;
        }
        if !self.has_suffix {
            buf.write_bool(self.has_suffix, 5)?;
        }
        if !self.has_app_prefix {
            buf.write_bool(self.has_app_prefix, 6)?;
        }
        if self.has_square_bracket {
            buf.write_bool(self.has_square_bracket, 7)?;
        }
        if self.concat_str != "_" {
            buf.write_string(&self.concat_str, 8)?;
        }
        if self.separator != "|" {
            buf.write_string(&self.separator, 9)?;
        }
        if !self.log_type.is_empty() {
            buf.write_string(&self.log_type, 10)?;
        }
        Ok(())
    }

    pub fn decode(reader: &mut Reader) -> Result<Self> {
        let mut info = LogInfo {
            appname: reader.read_string(0, true)?,
            servername: reader.read_string(1, true)?,
            filename: reader.read_string(2, true)?,
            format: reader.read_string(3, true)?,
            ..Default::default()
        };
        reader.read_string_into(&mut info.setdivision, 4, false)?;
        reader.read_bool_into(&mut info.has_suffix, 5, false)?;
        reader.read_bool_into(&mut info.has_app_prefix, 6, false)?;
        reader.read_bool_into(&mut info.has_square_bracket, 7, false)?;
        reader.read_string_into(&mut info.concat_str, 8, false)?;
        reader.read_string_into(&mut info.separator, 9, false)?;
        reader.read_string_into(&mut info.log_type, 10, false)?;
        Ok(info)
    }
}

impl TarsEncode for LogInfo {
    fn encode(&self, buf: &mut Buffer, tag: u8) -> Result<()> {
        buf.write_struct_begin(tag)?;
        self.write_to(buf)?;
        buf.write_struct_end()
    }
}

impl TarsDecode for LogInfo {
    fn decode(reader: &mut Reader, tag: u8, require: bool) -> Result<Self> {
        if !reader.read_struct_begin(tag, require)? {
            return Ok(Self::default());
        }
        let val = Self::read_from(reader)?;
        reader.read_struct_end()?;
        Ok(val)
    }
}

impl TarsStruct for LogInfo {
    fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        LogInfo::encode(self, buf)
    }

    fn read_from(reader: &mut Reader) -> Result<Self> {
        LogInfo::decode(reader)
    }
}

/// Log interface methods
pub const LOG_LOGGER: &str = "logger";
pub const LOG_LOGGER_BY_INFO: &str = "loggerbyInfo";

/// Encode log buffer (vector<string>)
pub fn encode_log_buffer(buf: &mut Buffer, logs: &[String], tag: u8) -> Result<()> {
    buf.write_list(logs.len(), tag)?;
    for log in logs {
        buf.write_string(log, 0)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_log_info_encode_decode_preserves_nonzero_defaults() {
        let info = LogInfo::new("TestApp", "TestServer", "test_log");

        let mut buf = Buffer::new();
        info.encode(&mut buf).unwrap();

        let bytes = buf.to_bytes();
        let mut reader = Reader::new(&bytes);
        let decoded = LogInfo::decode(&mut reader).unwrap();

        assert_eq!(info, decoded);
        assert!(decoded.has_suffix);
        assert!(decoded.has_app_prefix);
        assert!(!decoded.has_square_bracket);
        assert_eq!(decoded.concat_str, "_");
        assert_eq!(decoded.separator, "|");
    }

    #[test]
    fn test_log_info_decode_explicit_false_and_empty_overrides_defaults() {
        let mut info = LogInfo::new("A", "S", "f");
        info.has_suffix = false;
        info.has_app_prefix = false;
        info.has_square_bracket = true;
        info.concat_str = "-".to_string();
        info.separator = ",".to_string();
        info.log_type = "1day".to_string();

        let mut buf = Buffer::new();
        info.encode(&mut buf).unwrap();
        let bytes = buf.to_bytes();
        let mut reader = Reader::new(&bytes);
        let decoded = LogInfo::decode(&mut reader).unwrap();
        assert_eq!(decoded, info);
    }

    #[test]
    fn test_log_info_decode_propagates_type_error_on_optional_field() {
        let mut buf = Buffer::new();
        buf.write_string("A", 0).unwrap();
        buf.write_string("S", 1).unwrap();
        buf.write_string("f", 2).unwrap();
        buf.write_string("%Y%m%d", 3).unwrap();
        // Write int32 at tag 8 (concat_str expects string)
        buf.write_int32(123, 8).unwrap();

        let bytes = buf.to_bytes();
        let mut reader = Reader::new(&bytes);
        assert!(LogInfo::decode(&mut reader).is_err());
    }
}
