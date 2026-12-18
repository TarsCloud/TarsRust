//! PropertyF protocol definitions (`PropertyF.tars`)

use std::collections::HashMap;
use tars_core::codec::{Buffer, Reader, TarsDecode, TarsEncode, TarsStruct};
use tars_core::Result;

/// Property statistics header (`StatPropMsgHead` in `PropertyF.tars`)
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct StatPropMsgHead {
    pub module_name: String,    // tag 0, require
    pub ip: String,             // tag 1, require
    pub property_name: String,  // tag 2, require
    pub set_name: String,       // tag 3, optional
    pub set_area: String,       // tag 4, optional
    pub set_id: String,         // tag 5, optional
    pub s_container: String,    // tag 6, optional
    pub i_property_ver: i32,    // tag 7, optional = 1
}

impl Default for StatPropMsgHead {
    fn default() -> Self {
        Self {
            module_name: String::new(),
            ip: String::new(),
            property_name: String::new(),
            set_name: String::new(),
            set_area: String::new(),
            set_id: String::new(),
            s_container: String::new(),
            i_property_ver: 1,
        }
    }
}

impl StatPropMsgHead {
    pub fn encode(&self, buf: &mut Buffer) -> Result<()> {
        buf.write_string(&self.module_name, 0)?;
        buf.write_string(&self.ip, 1)?;
        buf.write_string(&self.property_name, 2)?;
        if !self.set_name.is_empty() {
            buf.write_string(&self.set_name, 3)?;
        }
        if !self.set_area.is_empty() {
            buf.write_string(&self.set_area, 4)?;
        }
        if !self.set_id.is_empty() {
            buf.write_string(&self.set_id, 5)?;
        }
        if !self.s_container.is_empty() {
            buf.write_string(&self.s_container, 6)?;
        }
        if self.i_property_ver != 1 {
            buf.write_int32(self.i_property_ver, 7)?;
        }
        Ok(())
    }

    pub fn decode(reader: &mut Reader) -> Result<Self> {
        let mut head = Self {
            module_name: reader.read_string(0, true)?,
            ip: reader.read_string(1, true)?,
            property_name: reader.read_string(2, true)?,
            ..Default::default()
        };
        reader.read_string_into(&mut head.set_name, 3, false)?;
        reader.read_string_into(&mut head.set_area, 4, false)?;
        reader.read_string_into(&mut head.set_id, 5, false)?;
        reader.read_string_into(&mut head.s_container, 6, false)?;
        reader.read_int32_into(&mut head.i_property_ver, 7, false)?;
        Ok(head)
    }
}

impl TarsEncode for StatPropMsgHead {
    fn encode(&self, buf: &mut Buffer, tag: u8) -> Result<()> {
        buf.write_struct_begin(tag)?;
        self.write_to(buf)?;
        buf.write_struct_end()
    }
}

impl TarsDecode for StatPropMsgHead {
    fn decode(reader: &mut Reader, tag: u8, require: bool) -> Result<Self> {
        if !reader.read_struct_begin(tag, require)? {
            return Ok(Self::default());
        }
        let val = Self::read_from(reader)?;
        reader.read_struct_end()?;
        Ok(val)
    }
}

impl TarsStruct for StatPropMsgHead {
    fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        StatPropMsgHead::encode(self, buf)
    }

    fn read_from(reader: &mut Reader) -> Result<Self> {
        StatPropMsgHead::decode(reader)
    }
}

/// Property policy/value pair (`StatPropInfo` in `PropertyF.tars`)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatPropInfo {
    pub policy: String, // tag 0, require (Sum/Avg/Distr/Count/Max/Min)
    pub value: String,  // tag 1, require
}

impl StatPropInfo {
    pub fn encode(&self, buf: &mut Buffer) -> Result<()> {
        buf.write_string(&self.policy, 0)?;
        buf.write_string(&self.value, 1)?;
        Ok(())
    }

    pub fn decode(reader: &mut Reader) -> Result<Self> {
        Ok(Self {
            policy: reader.read_string(0, true)?,
            value: reader.read_string(1, true)?,
        })
    }
}

impl TarsEncode for StatPropInfo {
    fn encode(&self, buf: &mut Buffer, tag: u8) -> Result<()> {
        buf.write_struct_begin(tag)?;
        self.write_to(buf)?;
        buf.write_struct_end()
    }
}

impl TarsDecode for StatPropInfo {
    fn decode(reader: &mut Reader, tag: u8, require: bool) -> Result<Self> {
        if !reader.read_struct_begin(tag, require)? {
            return Ok(Self::default());
        }
        let val = Self::read_from(reader)?;
        reader.read_struct_end()?;
        Ok(val)
    }
}

impl TarsStruct for StatPropInfo {
    fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        StatPropInfo::encode(self, buf)
    }

    fn read_from(reader: &mut Reader) -> Result<Self> {
        StatPropInfo::decode(reader)
    }
}

/// Property statistics body (`StatPropMsgBody` in `PropertyF.tars`)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatPropMsgBody {
    pub v_info: Vec<StatPropInfo>, // tag 0, require
}

impl StatPropMsgBody {
    pub fn encode(&self, buf: &mut Buffer) -> Result<()> {
        buf.write_list(self.v_info.len(), 0)?;
        for info in &self.v_info {
            <StatPropInfo as TarsEncode>::encode(info, buf, 0)?;
        }
        Ok(())
    }

    pub fn decode(reader: &mut Reader) -> Result<Self> {
        let len = reader.read_list_begin(0, true)?;
        let cap = (len as usize).min(reader.remaining());
        let mut v_info = Vec::with_capacity(cap);
        for _ in 0..len {
            v_info.push(<StatPropInfo as TarsDecode>::decode(reader, 0, true)?);
        }
        Ok(Self { v_info })
    }
}

impl TarsEncode for StatPropMsgBody {
    fn encode(&self, buf: &mut Buffer, tag: u8) -> Result<()> {
        buf.write_struct_begin(tag)?;
        self.write_to(buf)?;
        buf.write_struct_end()
    }
}

impl TarsDecode for StatPropMsgBody {
    fn decode(reader: &mut Reader, tag: u8, require: bool) -> Result<Self> {
        if !reader.read_struct_begin(tag, require)? {
            return Ok(Self::default());
        }
        let val = Self::read_from(reader)?;
        reader.read_struct_end()?;
        Ok(val)
    }
}

impl TarsStruct for StatPropMsgBody {
    fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        StatPropMsgBody::encode(self, buf)
    }

    fn read_from(reader: &mut Reader) -> Result<Self> {
        StatPropMsgBody::decode(reader)
    }
}

/// PropertyF interface methods (`PropertyF.tars`)
pub const PROPERTY_REPORT_PROP_MSG: &str = "reportPropMsg";

/// Encode a `map<StatPropMsgHead, StatPropMsgBody>` at `tag` (e.g. tag 1 for `reportPropMsg`).
pub fn encode_prop_map(
    buf: &mut Buffer,
    props: &HashMap<StatPropMsgHead, StatPropMsgBody>,
    tag: u8,
) -> Result<()> {
    buf.write_map(props.len(), tag)?;
    for (head, body) in props {
        <StatPropMsgHead as TarsEncode>::encode(head, buf, 0)?;
        <StatPropMsgBody as TarsEncode>::encode(body, buf, 1)?;
    }
    Ok(())
}

/// Decode a `map<StatPropMsgHead, StatPropMsgBody>` from `tag`.
pub fn decode_prop_map(
    reader: &mut Reader,
    tag: u8,
    require: bool,
) -> Result<HashMap<StatPropMsgHead, StatPropMsgBody>> {
    let size = reader.read_map_begin(tag, require)?;
    let cap = (size as usize).min(reader.remaining() / 2);
    let mut map = HashMap::with_capacity(cap);
    for _ in 0..size {
        let head = <StatPropMsgHead as TarsDecode>::decode(reader, 0, true)?;
        let body = <StatPropMsgBody as TarsDecode>::decode(reader, 1, true)?;
        map.insert(head, body);
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_property_msg_roundtrip_preserves_default_ver() {
        let head = StatPropMsgHead {
            module_name: "Test.HelloServer".into(),
            ip: "127.0.0.1".into(),
            property_name: "req_count".into(),
            ..Default::default()
        };
        assert_eq!(head.i_property_ver, 1);

        let body = StatPropMsgBody {
            v_info: vec![
                StatPropInfo {
                    policy: "Sum".into(),
                    value: "42".into(),
                },
                StatPropInfo {
                    policy: "Max".into(),
                    value: "10".into(),
                },
            ],
        };

        let mut props = HashMap::new();
        props.insert(head.clone(), body.clone());

        let mut buf = Buffer::new();
        encode_prop_map(&mut buf, &props, 1).unwrap();
        let decoded = decode_prop_map(&mut Reader::new(buf.as_bytes()), 1, true).unwrap();
        assert_eq!(decoded.len(), 1);
        let decoded_body = decoded.get(&head).unwrap();
        assert_eq!(decoded_body, &body);
    }
}
