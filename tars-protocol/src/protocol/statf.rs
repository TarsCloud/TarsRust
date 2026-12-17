//! StatF protocol types for statistics reporting
//!
//! Corresponds to `StatF.tars` in TarsGo.

use std::collections::HashMap;
use tars_core::codec::{Buffer, Reader, TarsDecode, TarsEncode, TarsStruct};
use tars_core::Result;

/// Time point distribution (milliseconds)
pub const TIME_POINTS: [i32; 9] = [5, 10, 50, 100, 200, 500, 1000, 2000, 3000];

/// Statistics message header - identifies a unique call chain (`StatF.tars`)
#[derive(Debug, Clone, Default, Hash, Eq, PartialEq)]
pub struct StatMicMsgHead {
    pub master_name: String,    // tag 0, require
    pub slave_name: String,     // tag 1, require
    pub interface_name: String, // tag 2, require
    pub master_ip: String,      // tag 3, require
    pub slave_ip: String,       // tag 4, require
    pub slave_port: i32,        // tag 5, require
    pub return_value: i32,      // tag 6, require
    pub slave_set_name: String, // tag 7, optional
    pub slave_set_area: String, // tag 8, optional
    pub slave_set_id: String,   // tag 9, optional
    pub tars_version: String,   // tag 10, optional
}

impl StatMicMsgHead {
    pub fn encode(&self, buf: &mut Buffer) -> Result<()> {
        buf.write_string(&self.master_name, 0)?;
        buf.write_string(&self.slave_name, 1)?;
        buf.write_string(&self.interface_name, 2)?;
        buf.write_string(&self.master_ip, 3)?;
        buf.write_string(&self.slave_ip, 4)?;
        buf.write_int32(self.slave_port, 5)?;
        buf.write_int32(self.return_value, 6)?;
        if !self.slave_set_name.is_empty() {
            buf.write_string(&self.slave_set_name, 7)?;
        }
        if !self.slave_set_area.is_empty() {
            buf.write_string(&self.slave_set_area, 8)?;
        }
        if !self.slave_set_id.is_empty() {
            buf.write_string(&self.slave_set_id, 9)?;
        }
        if !self.tars_version.is_empty() {
            buf.write_string(&self.tars_version, 10)?;
        }
        Ok(())
    }

    pub fn decode(reader: &mut Reader) -> Result<Self> {
        let mut head = StatMicMsgHead {
            master_name: reader.read_string(0, true)?,
            slave_name: reader.read_string(1, true)?,
            interface_name: reader.read_string(2, true)?,
            master_ip: reader.read_string(3, true)?,
            slave_ip: reader.read_string(4, true)?,
            slave_port: reader.read_int32(5, true)?,
            return_value: reader.read_int32(6, true)?,
            ..Default::default()
        };
        reader.read_string_into(&mut head.slave_set_name, 7, false)?;
        reader.read_string_into(&mut head.slave_set_area, 8, false)?;
        reader.read_string_into(&mut head.slave_set_id, 9, false)?;
        reader.read_string_into(&mut head.tars_version, 10, false)?;
        Ok(head)
    }
}

impl TarsEncode for StatMicMsgHead {
    fn encode(&self, buf: &mut Buffer, tag: u8) -> Result<()> {
        buf.write_struct_begin(tag)?;
        self.write_to(buf)?;
        buf.write_struct_end()
    }
}

impl TarsDecode for StatMicMsgHead {
    fn decode(reader: &mut Reader, tag: u8, require: bool) -> Result<Self> {
        if !reader.read_struct_begin(tag, require)? {
            return Ok(Self::default());
        }
        let val = Self::read_from(reader)?;
        reader.read_struct_end()?;
        Ok(val)
    }
}

impl TarsStruct for StatMicMsgHead {
    fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        StatMicMsgHead::encode(self, buf)
    }

    fn read_from(reader: &mut Reader) -> Result<Self> {
        StatMicMsgHead::decode(reader)
    }
}

/// Statistics message body - aggregated metrics (`StatF.tars`)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatMicMsgBody {
    pub count: i32,                        // tag 0, require
    pub timeout_count: i32,                // tag 1, require
    pub exec_count: i32,                   // tag 2, require
    pub interval_count: HashMap<i32, i32>, // tag 3, require
    pub total_rsp_time: i64,               // tag 4, require
    pub max_rsp_time: i32,                 // tag 5, require
    pub min_rsp_time: i32,                 // tag 6, require
}

impl StatMicMsgBody {
    pub fn new() -> Self {
        Self {
            count: 0,
            timeout_count: 0,
            exec_count: 0,
            interval_count: HashMap::new(),
            total_rsp_time: 0,
            max_rsp_time: 0,
            min_rsp_time: i32::MAX,
        }
    }

    /// Merge another body into this one
    pub fn merge(&mut self, other: &StatMicMsgBody) {
        self.count += other.count;
        self.timeout_count += other.timeout_count;
        self.exec_count += other.exec_count;
        self.total_rsp_time += other.total_rsp_time;
        if other.max_rsp_time > self.max_rsp_time {
            self.max_rsp_time = other.max_rsp_time;
        }
        if other.min_rsp_time < self.min_rsp_time {
            self.min_rsp_time = other.min_rsp_time;
        }
        for (k, v) in &other.interval_count {
            *self.interval_count.entry(*k).or_insert(0) += v;
        }
    }

    /// Add a response time to the distribution.
    /// On the first sample, initializes all 9 `TIME_POINTS` buckets to `0`
    /// (aligned with TarsGo `tars/statf.go:91-113`).
    pub fn add_response_time(&mut self, rsp_time: i64) {
        let rsp_time_i32 = rsp_time as i32;

        self.total_rsp_time += rsp_time;

        if rsp_time_i32 > self.max_rsp_time {
            self.max_rsp_time = rsp_time_i32;
        }
        if rsp_time_i32 < self.min_rsp_time {
            self.min_rsp_time = rsp_time_i32;
        }

        let need_init = self.interval_count.is_empty();
        let mut matched = false;
        for &point in &TIME_POINTS {
            if !matched && rsp_time_i32 < point {
                matched = true;
                *self.interval_count.entry(point).or_insert(0) += 1;
                if !need_init {
                    break;
                }
            } else if need_init {
                self.interval_count.entry(point).or_insert(0);
            }
        }
    }

    pub fn encode(&self, buf: &mut Buffer) -> Result<()> {
        buf.write_int32(self.count, 0)?;
        buf.write_int32(self.timeout_count, 1)?;
        buf.write_int32(self.exec_count, 2)?;

        // Encode interval_count map<int32, int32> at tag 3
        buf.write_map(self.interval_count.len(), 3)?;
        for (k, v) in &self.interval_count {
            buf.write_int32(*k, 0)?;
            buf.write_int32(*v, 1)?;
        }

        buf.write_int64(self.total_rsp_time, 4)?;
        buf.write_int32(self.max_rsp_time, 5)?;
        buf.write_int32(self.min_rsp_time, 6)?;
        Ok(())
    }

    pub fn decode(reader: &mut Reader) -> Result<Self> {
        let mut body = StatMicMsgBody::new();
        body.count = reader.read_int32(0, true)?;
        body.timeout_count = reader.read_int32(1, true)?;
        body.exec_count = reader.read_int32(2, true)?;

        let map_len = reader.read_map_begin(3, true)?;
        let cap = (map_len as usize).min(reader.remaining() / 2);
        let mut interval_count = HashMap::with_capacity(cap);
        for _ in 0..map_len {
            let k = reader.read_int32(0, true)?;
            let v = reader.read_int32(1, true)?;
            interval_count.insert(k, v);
        }
        body.interval_count = interval_count;

        body.total_rsp_time = reader.read_int64(4, true)?;
        body.max_rsp_time = reader.read_int32(5, true)?;
        body.min_rsp_time = reader.read_int32(6, true)?;
        Ok(body)
    }
}

impl TarsEncode for StatMicMsgBody {
    fn encode(&self, buf: &mut Buffer, tag: u8) -> Result<()> {
        buf.write_struct_begin(tag)?;
        self.write_to(buf)?;
        buf.write_struct_end()
    }
}

impl TarsDecode for StatMicMsgBody {
    fn decode(reader: &mut Reader, tag: u8, require: bool) -> Result<Self> {
        if !reader.read_struct_begin(tag, require)? {
            return Ok(Self::default());
        }
        let val = Self::read_from(reader)?;
        reader.read_struct_end()?;
        Ok(val)
    }
}

impl TarsStruct for StatMicMsgBody {
    fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        StatMicMsgBody::encode(self, buf)
    }

    fn read_from(reader: &mut Reader) -> Result<Self> {
        StatMicMsgBody::decode(reader)
    }
}

/// Sampled call statistics message (`StatF.tars`)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatSampleMsg {
    pub unid: String,           // tag 0, require
    pub master_name: String,    // tag 1, require
    pub slave_name: String,     // tag 2, require
    pub interface_name: String, // tag 3, require
    pub master_ip: String,      // tag 4, require
    pub slave_ip: String,       // tag 5, require
    pub depth: i32,             // tag 6, require
    pub width: i32,             // tag 7, require
    pub parent_width: i32,      // tag 8, require
}

impl StatSampleMsg {
    pub fn encode(&self, buf: &mut Buffer) -> Result<()> {
        buf.write_string(&self.unid, 0)?;
        buf.write_string(&self.master_name, 1)?;
        buf.write_string(&self.slave_name, 2)?;
        buf.write_string(&self.interface_name, 3)?;
        buf.write_string(&self.master_ip, 4)?;
        buf.write_string(&self.slave_ip, 5)?;
        buf.write_int32(self.depth, 6)?;
        buf.write_int32(self.width, 7)?;
        buf.write_int32(self.parent_width, 8)?;
        Ok(())
    }

    pub fn decode(reader: &mut Reader) -> Result<Self> {
        Ok(Self {
            unid: reader.read_string(0, true)?,
            master_name: reader.read_string(1, true)?,
            slave_name: reader.read_string(2, true)?,
            interface_name: reader.read_string(3, true)?,
            master_ip: reader.read_string(4, true)?,
            slave_ip: reader.read_string(5, true)?,
            depth: reader.read_int32(6, true)?,
            width: reader.read_int32(7, true)?,
            parent_width: reader.read_int32(8, true)?,
        })
    }
}

impl TarsEncode for StatSampleMsg {
    fn encode(&self, buf: &mut Buffer, tag: u8) -> Result<()> {
        buf.write_struct_begin(tag)?;
        self.write_to(buf)?;
        buf.write_struct_end()
    }
}

impl TarsDecode for StatSampleMsg {
    fn decode(reader: &mut Reader, tag: u8, require: bool) -> Result<Self> {
        if !reader.read_struct_begin(tag, require)? {
            return Ok(Self::default());
        }
        let val = Self::read_from(reader)?;
        reader.read_struct_end()?;
        Ok(val)
    }
}

impl TarsStruct for StatSampleMsg {
    fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        StatSampleMsg::encode(self, buf)
    }

    fn read_from(reader: &mut Reader) -> Result<Self> {
        StatSampleMsg::decode(reader)
    }
}

/// Proxy origin indicator (`StatF.tars`)
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProxyInfo {
    pub b_from_client: bool, // tag 0, require
}

impl ProxyInfo {
    pub fn encode(&self, buf: &mut Buffer) -> Result<()> {
        buf.write_bool(self.b_from_client, 0)
    }

    pub fn decode(reader: &mut Reader) -> Result<Self> {
        Ok(Self {
            b_from_client: reader.read_bool(0, true)?,
        })
    }
}

impl TarsEncode for ProxyInfo {
    fn encode(&self, buf: &mut Buffer, tag: u8) -> Result<()> {
        buf.write_struct_begin(tag)?;
        self.write_to(buf)?;
        buf.write_struct_end()
    }
}

impl TarsDecode for ProxyInfo {
    fn decode(reader: &mut Reader, tag: u8, require: bool) -> Result<Self> {
        if !reader.read_struct_begin(tag, require)? {
            return Ok(Self::default());
        }
        let val = Self::read_from(reader)?;
        reader.read_struct_end()?;
        Ok(val)
    }
}

impl TarsStruct for ProxyInfo {
    fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        ProxyInfo::encode(self, buf)
    }

    fn read_from(reader: &mut Reader) -> Result<Self> {
        ProxyInfo::decode(reader)
    }
}

/// Full statistics message
#[derive(Debug, Clone)]
pub struct StatInfo {
    pub head: StatMicMsgHead,
    pub body: StatMicMsgBody,
}

impl StatInfo {
    pub fn new(head: StatMicMsgHead, body: StatMicMsgBody) -> Self {
        Self { head, body }
    }
}

/// StatF interface methods
pub const STAT_REPORT_MIC_MSG: &str = "reportMicMsg";
pub const STAT_REPORT_SAMPLE_MSG: &str = "reportSampleMsg";

/// Encode stat map for reporting
pub fn encode_stat_map(
    buf: &mut Buffer,
    stats: &HashMap<StatMicMsgHead, StatMicMsgBody>,
    tag: u8,
) -> Result<()> {
    buf.write_map(stats.len(), tag)?;
    for (head, body) in stats {
        buf.write_struct_begin(0)?;
        head.encode(buf)?;
        buf.write_struct_end()?;

        buf.write_struct_begin(1)?;
        body.encode(buf)?;
        buf.write_struct_end()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_stat_body_response_time_initializes_all_9_buckets() {
        let mut body = StatMicMsgBody::new();
        body.count = 1;
        body.add_response_time(35); // Should go into 50ms bucket

        assert_eq!(body.total_rsp_time, 35);
        assert_eq!(body.max_rsp_time, 35);
        assert_eq!(body.min_rsp_time, 35);
        assert_eq!(body.interval_count.len(), TIME_POINTS.len());
        for &pt in &TIME_POINTS {
            let expected = if pt == 50 { 1 } else { 0 };
            assert_eq!(body.interval_count.get(&pt), Some(&expected));
        }
    }

    #[test]
    fn test_stat_body_roundtrip_with_interval_count() {
        let mut body = StatMicMsgBody::new();
        body.count = 2;
        body.add_response_time(8);
        body.add_response_time(150);

        let mut buf = Buffer::new();
        body.encode(&mut buf).unwrap();

        let bytes = buf.to_bytes();
        let mut reader = Reader::new(&bytes);
        let decoded = StatMicMsgBody::decode(&mut reader).unwrap();
        assert_eq!(decoded, body);
        assert_eq!(decoded.interval_count.get(&10), Some(&1));
        assert_eq!(decoded.interval_count.get(&200), Some(&1));
        assert_eq!(decoded.interval_count.len(), 9);
    }

    #[test]
    fn test_stat_body_merge() {
        let mut body1 = StatMicMsgBody::new();
        body1.count = 5;
        body1.timeout_count = 1;
        body1.total_rsp_time = 100;
        body1.max_rsp_time = 50;
        body1.min_rsp_time = 10;

        let mut body2 = StatMicMsgBody::new();
        body2.count = 3;
        body2.exec_count = 1;
        body2.total_rsp_time = 60;
        body2.max_rsp_time = 80;
        body2.min_rsp_time = 5;

        body1.merge(&body2);

        assert_eq!(body1.count, 8);
        assert_eq!(body1.timeout_count, 1);
        assert_eq!(body1.exec_count, 1);
        assert_eq!(body1.total_rsp_time, 160);
        assert_eq!(body1.max_rsp_time, 80);
        assert_eq!(body1.min_rsp_time, 5);
    }

    #[test]
    fn test_stat_sample_msg_and_proxy_info_roundtrip() {
        let sample = StatSampleMsg {
            unid: "u1".into(),
            master_name: "App.Client".into(),
            slave_name: "App.Server".into(),
            interface_name: "hello".into(),
            master_ip: "10.0.0.1".into(),
            slave_ip: "10.0.0.2".into(),
            depth: 1,
            width: 2,
            parent_width: 3,
        };
        let mut buf = Buffer::new();
        sample.encode(&mut buf).unwrap();
        let decoded = StatSampleMsg::decode(&mut Reader::new(buf.as_bytes())).unwrap();
        assert_eq!(decoded, sample);

        let pi = ProxyInfo { b_from_client: true };
        let mut buf = Buffer::new();
        pi.encode(&mut buf).unwrap();
        let decoded_pi = ProxyInfo::decode(&mut Reader::new(buf.as_bytes())).unwrap();
        assert_eq!(decoded_pi, pi);
    }
}
