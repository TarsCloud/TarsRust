//! NotifyF protocol definitions (`NotifyF.tars`)

use tars_core::codec::{Buffer, Reader, TarsDecode, TarsEncode, TarsStruct};
use tars_core::Result;

/// Notification severity level (`enum NOTIFYLEVEL` in `NotifyF.tars`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotifyLevel {
    NotifyNormal,
    NotifyWarn,
    NotifyError,
    Other(i32),
}

impl Default for NotifyLevel {
    fn default() -> Self {
        NotifyLevel::NotifyNormal
    }
}

impl NotifyLevel {
    pub fn from_i32(value: i32) -> Self {
        match value {
            0 => NotifyLevel::NotifyNormal,
            1 => NotifyLevel::NotifyWarn,
            2 => NotifyLevel::NotifyError,
            other => NotifyLevel::Other(other),
        }
    }

    pub fn as_i32(self) -> i32 {
        match self {
            NotifyLevel::NotifyNormal => 0,
            NotifyLevel::NotifyWarn => 1,
            NotifyLevel::NotifyError => 2,
            NotifyLevel::Other(v) => v,
        }
    }
}

/// Report type (`enum ReportType` in `NotifyF.tars`)
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReportType {
    Report,
    Notify,
    Other(i32),
}

impl Default for ReportType {
    fn default() -> Self {
        ReportType::Report
    }
}

impl ReportType {
    pub fn from_i32(value: i32) -> Self {
        match value {
            0 => ReportType::Report,
            1 => ReportType::Notify,
            other => ReportType::Other(other),
        }
    }

    pub fn as_i32(self) -> i32 {
        match self {
            ReportType::Report => 0,
            ReportType::Notify => 1,
            ReportType::Other(v) => v,
        }
    }
}

/// Notification/report payload (`ReportInfo` in `NotifyF.tars`, tags 1..=9)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReportInfo {
    pub e_type: ReportType,   // tag 1, require
    pub s_app: String,        // tag 2, require
    pub s_set: String,        // tag 3, require
    pub s_container: String,  // tag 4, require
    pub s_server: String,     // tag 5, require
    pub s_message: String,    // tag 6, require
    pub s_thread_id: String,  // tag 7, optional
    pub e_level: NotifyLevel, // tag 8, optional
    pub s_node_name: String,  // tag 9, optional
}

impl ReportInfo {
    pub fn encode(&self, buf: &mut Buffer) -> Result<()> {
        buf.write_int32(self.e_type.as_i32(), 1)?;
        buf.write_string(&self.s_app, 2)?;
        buf.write_string(&self.s_set, 3)?;
        buf.write_string(&self.s_container, 4)?;
        buf.write_string(&self.s_server, 5)?;
        buf.write_string(&self.s_message, 6)?;
        if !self.s_thread_id.is_empty() {
            buf.write_string(&self.s_thread_id, 7)?;
        }
        if self.e_level.as_i32() != 0 {
            buf.write_int32(self.e_level.as_i32(), 8)?;
        }
        if !self.s_node_name.is_empty() {
            buf.write_string(&self.s_node_name, 9)?;
        }
        Ok(())
    }

    pub fn decode(reader: &mut Reader) -> Result<Self> {
        let mut info = Self::default();
        info.e_type = ReportType::from_i32(reader.read_int32(1, true)?);
        info.s_app = reader.read_string(2, true)?;
        info.s_set = reader.read_string(3, true)?;
        info.s_container = reader.read_string(4, true)?;
        info.s_server = reader.read_string(5, true)?;
        info.s_message = reader.read_string(6, true)?;
        reader.read_string_into(&mut info.s_thread_id, 7, false)?;
        let mut level_raw = info.e_level.as_i32();
        if reader.read_int32_into(&mut level_raw, 8, false)? {
            info.e_level = NotifyLevel::from_i32(level_raw);
        }
        reader.read_string_into(&mut info.s_node_name, 9, false)?;
        Ok(info)
    }
}

impl TarsEncode for ReportInfo {
    fn encode(&self, buf: &mut Buffer, tag: u8) -> Result<()> {
        buf.write_struct_begin(tag)?;
        self.write_to(buf)?;
        buf.write_struct_end()
    }
}

impl TarsDecode for ReportInfo {
    fn decode(reader: &mut Reader, tag: u8, require: bool) -> Result<Self> {
        if !reader.read_struct_begin(tag, require)? {
            return Ok(Self::default());
        }
        let val = Self::read_from(reader)?;
        reader.read_struct_end()?;
        Ok(val)
    }
}

impl TarsStruct for ReportInfo {
    fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        ReportInfo::encode(self, buf)
    }

    fn read_from(reader: &mut Reader) -> Result<Self> {
        ReportInfo::decode(reader)
    }
}

/// Notify interface methods (`NotifyF.tars`)
pub const NOTIFY_REPORT_NOTIFY_INFO: &str = "reportNotifyInfo";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_report_info_roundtrip() {
        let info = ReportInfo {
            e_type: ReportType::Notify,
            s_app: "Test".into(),
            s_set: "sz.a.1".into(),
            s_container: "c1".into(),
            s_server: "HelloServer".into(),
            s_message: "[restart]".into(),
            s_thread_id: "1".into(),
            e_level: NotifyLevel::NotifyWarn,
            s_node_name: "10.0.0.1".into(),
        };
        let mut buf = Buffer::new();
        info.encode(&mut buf).unwrap();
        let decoded = ReportInfo::decode(&mut Reader::new(buf.as_bytes())).unwrap();
        assert_eq!(decoded, info);
    }
}
