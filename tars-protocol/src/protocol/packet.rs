//! Request and Response packet definitions

use bytes::Bytes;
use std::collections::HashMap;
use tars_core::codec::{max_package_length, Buffer, PacketBuf, Reader, ZERO_COPY_BODY_THRESHOLD};
use tars_core::{Result, TarsError};

/// Request packet structure (aligned with `RequestF.tars`)
#[derive(Debug, Clone, Default)]
pub struct RequestPacket {
    /// Protocol version (tag 1, required)
    pub i_version: i16,
    /// Packet type: 0=normal, 1=oneway (tag 2, required)
    pub c_packet_type: i8,
    /// Message type flags (tag 3, required)
    pub i_message_type: i32,
    /// Request ID (tag 4, required)
    pub i_request_id: i32,
    /// Servant name (tag 5, required)
    pub s_servant_name: String,
    /// Function name (tag 6, required)
    pub s_func_name: String,
    /// Request buffer (tag 7, required)
    pub s_buffer: Vec<u8>,
    /// Timeout in milliseconds (tag 8, required)
    pub i_timeout: i32,
    /// Context map (tag 9, required)
    pub context: HashMap<String, String>,
    /// Status map (tag 10, required)
    pub status: HashMap<String, String>,
}

/// Validate and strip the 4-byte big-endian total length prefix of a framed Tars packet.
fn strip_framed_header(data: &[u8]) -> Result<&[u8]> {
    if data.len() < 4 {
        return Err(TarsError::Codec(format!(
            "framed packet too short: {} bytes",
            data.len()
        )));
    }
    let header_len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
    if header_len < 4 || header_len > max_package_length() {
        return Err(TarsError::Codec(format!(
            "invalid framed packet length: {} (max {})",
            header_len,
            max_package_length()
        )));
    }
    if header_len != data.len() {
        return Err(TarsError::Codec(format!(
            "framed packet length mismatch: header declares {} bytes, got {} bytes",
            header_len,
            data.len()
        )));
    }
    Ok(&data[4..])
}

/// Inspect whether `data` has a 4-byte length prefix or is raw TLV body.
/// Rejects obviously truncated/oversized framed packets rather than silently mis-decoding them.
fn unwrap_maybe_framed(data: &[u8]) -> Result<&[u8]> {
    if data.len() >= 4 {
        let header_len = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
        if header_len == data.len() {
            return strip_framed_header(data);
        }
        // Raw RequestPacket/ResponsePacket TLV always begins at tag 1 (high nibble 0x1_).
        // If byte 0 is 0x00 and header_len looks like a packet length prefix, this is a truncated
        // or extra-trailing framed buffer rather than a valid raw packet.
        if data[0] == 0 && (header_len < 4 || header_len > data.len() || header_len > max_package_length()) {
            return Err(TarsError::Codec(format!(
                "invalid or truncated framed packet: header_len={}, actual_len={}",
                header_len,
                data.len()
            )));
        }
    }
    Ok(data)
}

impl RequestPacket {
    /// Create a new empty request packet
    pub fn new() -> Self {
        Self {
            i_version: tars_core::consts::TARS_VERSION,
            c_packet_type: tars_core::consts::TARS_NORMAL,
            i_message_type: 0,
            i_request_id: 0,
            s_servant_name: String::new(),
            s_func_name: String::new(),
            s_buffer: Vec::new(),
            i_timeout: tars_core::consts::DEFAULT_ASYNC_TIMEOUT as i32,
            context: HashMap::new(),
            status: HashMap::new(),
        }
    }

    /// Check if packet has a specific message type flag
    pub fn has_message_type(&self, msg_type: i32) -> bool {
        (self.i_message_type & msg_type) != 0
    }

    /// Add a message type flag
    pub fn add_message_type(&mut self, msg_type: i32) {
        self.i_message_type |= msg_type;
    }

    /// Check if this is a oneway request
    pub fn is_oneway(&self) -> bool {
        self.c_packet_type == tars_core::consts::TARS_ONEWAY
    }

    /// Encode to bytes with 4-byte length prefix
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut buf = Buffer::with_length_prefix(256);
        self.write_to(&mut buf)?;
        Ok(buf.finish_with_length())
    }

    /// Encode to a zero-copy [`PacketBuf`] with 4-byte length prefix.
    ///
    /// Small packets (`s_buffer.len() < ZERO_COPY_BODY_THRESHOLD`) are packed into a single
    /// contiguous `Bytes`; large packets use 3-segment scatter-gather (`head + body + tail`).
    pub fn encode_packet(&self) -> Result<PacketBuf> {
        if self.s_buffer.len() < ZERO_COPY_BODY_THRESHOLD {
            let mut buf = Buffer::with_length_prefix(128 + self.s_buffer.len());
            self.write_to(&mut buf)?;
            Ok(PacketBuf::Single(buf.finish_with_length_bytes()))
        } else {
            self.encode_composite_with_body(Bytes::copy_from_slice(&self.s_buffer))
        }
    }

    /// Consume `self` and encode to a zero-copy [`PacketBuf`] without copying `s_buffer`
    /// when `s_buffer.len() >= ZERO_COPY_BODY_THRESHOLD`.
    pub fn encode_into_packet(self) -> Result<PacketBuf> {
        if self.s_buffer.len() < ZERO_COPY_BODY_THRESHOLD {
            let mut buf = Buffer::with_length_prefix(128 + self.s_buffer.len());
            self.write_to(&mut buf)?;
            Ok(PacketBuf::Single(buf.finish_with_length_bytes()))
        } else {
            let body = Bytes::from(self.s_buffer);
            let mut head_buf = Buffer::with_length_prefix(128);
            head_buf.write_int16(self.i_version, 1)?;
            head_buf.write_int8(self.c_packet_type, 2)?;
            head_buf.write_int32(self.i_message_type, 3)?;
            head_buf.write_int32(self.i_request_id, 4)?;
            head_buf.write_string(&self.s_servant_name, 5)?;
            head_buf.write_string(&self.s_func_name, 6)?;
            head_buf.write_bytes_header(body.len(), 7)?;

            let mut tail_buf = Buffer::with_capacity(64);
            tail_buf.write_int32(self.i_timeout, 8)?;
            tail_buf.write_string_map(&self.context, 9)?;
            tail_buf.write_string_map(&self.status, 10)?;
            let tail = tail_buf.into_bytes();

            let total_len = head_buf.len() + body.len() + tail.len();
            let head = head_buf.finish_with_explicit_length_bytes(total_len);
            Ok(PacketBuf::composite(head, body, tail))
        }
    }

    /// Encode to a zero-copy [`PacketBuf`] with 4-byte length prefix, moving `self.s_buffer`
    /// out without copying when `s_buffer.len() >= ZERO_COPY_BODY_THRESHOLD` (keeping all header
    /// metadata fields intact on `self`).
    pub fn encode_take_body(&mut self) -> Result<PacketBuf> {
        if self.s_buffer.len() < ZERO_COPY_BODY_THRESHOLD {
            let mut buf = Buffer::with_length_prefix(128 + self.s_buffer.len());
            self.write_to(&mut buf)?;
            Ok(PacketBuf::Single(buf.finish_with_length_bytes()))
        } else {
            let body = Bytes::from(std::mem::take(&mut self.s_buffer));
            self.encode_composite_with_body(body)
        }
    }

    fn encode_composite_with_body(&self, body: Bytes) -> Result<PacketBuf> {
        let mut head_buf = Buffer::with_length_prefix(128);
        head_buf.write_int16(self.i_version, 1)?;
        head_buf.write_int8(self.c_packet_type, 2)?;
        head_buf.write_int32(self.i_message_type, 3)?;
        head_buf.write_int32(self.i_request_id, 4)?;
        head_buf.write_string(&self.s_servant_name, 5)?;
        head_buf.write_string(&self.s_func_name, 6)?;
        head_buf.write_bytes_header(body.len(), 7)?;

        let mut tail_buf = Buffer::with_capacity(64);
        tail_buf.write_int32(self.i_timeout, 8)?;
        tail_buf.write_string_map(&self.context, 9)?;
        tail_buf.write_string_map(&self.status, 10)?;
        let tail = tail_buf.into_bytes();

        let total_len = head_buf.len() + body.len() + tail.len();
        let head = head_buf.finish_with_explicit_length_bytes(total_len);
        Ok(PacketBuf::composite(head, body, tail))
    }

    /// Write packet to buffer (without length prefix)
    pub fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        buf.write_int16(self.i_version, 1)?;
        buf.write_int8(self.c_packet_type, 2)?;
        buf.write_int32(self.i_message_type, 3)?;
        buf.write_int32(self.i_request_id, 4)?;
        buf.write_string(&self.s_servant_name, 5)?;
        buf.write_string(&self.s_func_name, 6)?;
        buf.write_bytes_as_int8_vec(&self.s_buffer, 7)?;
        buf.write_int32(self.i_timeout, 8)?;
        buf.write_string_map(&self.context, 9)?;
        buf.write_string_map(&self.status, 10)?;
        Ok(())
    }

    /// Decode a framed packet (validates and strips the 4-byte length prefix)
    pub fn decode_framed(data: &[u8]) -> Result<Self> {
        let body = strip_framed_header(data)?;
        let mut reader = Reader::new(body);
        Self::read_from(&mut reader)
    }

    /// Decode from bytes (framed with 4-byte length prefix, or raw unframed TLV body)
    pub fn decode(data: &[u8]) -> Result<Self> {
        let body = unwrap_maybe_framed(data)?;
        let mut reader = Reader::new(body);
        Self::read_from(&mut reader)
    }

    /// Read packet from reader (strictly enforces `require = true` on tags 1..=10 per `RequestF.tars`)
    pub fn read_from(reader: &mut Reader) -> Result<Self> {
        let mut packet = Self::new();
        packet.i_version = reader.read_int16(1, true)?;
        packet.c_packet_type = reader.read_int8(2, true)?;
        packet.i_message_type = reader.read_int32(3, true)?;
        packet.i_request_id = reader.read_int32(4, true)?;
        packet.s_servant_name = reader.read_string(5, true)?;
        packet.s_func_name = reader.read_string(6, true)?;
        packet.s_buffer = reader.read_bytes(7, true)?;
        packet.i_timeout = reader.read_int32(8, true)?;
        packet.context = reader.read_string_map(9, true)?;
        packet.status = reader.read_string_map(10, true)?;
        Ok(packet)
    }
}

/// Response packet structure (aligned with `RequestF.tars`)
#[derive(Debug, Clone, Default)]
pub struct ResponsePacket {
    /// Protocol version (tag 1, required)
    pub i_version: i16,
    /// Packet type (tag 2, required)
    pub c_packet_type: i8,
    /// Request ID (tag 3, required)
    pub i_request_id: i32,
    /// Message type flags (tag 4, required)
    pub i_message_type: i32,
    /// Return code: 0=success (tag 5, required)
    pub i_ret: i32,
    /// Response buffer (tag 6, required)
    pub s_buffer: Vec<u8>,
    /// Status map (tag 7, required)
    pub status: HashMap<String, String>,
    /// Result description (tag 8, optional)
    pub s_result_desc: String,
    /// Context map (tag 9, optional)
    pub context: HashMap<String, String>,
}

impl ResponsePacket {
    /// Create a new empty response packet
    pub fn new() -> Self {
        Self {
            i_version: tars_core::consts::TARS_VERSION,
            c_packet_type: tars_core::consts::TARS_NORMAL,
            i_request_id: 0,
            i_message_type: 0,
            i_ret: 0,
            s_buffer: Vec::new(),
            status: HashMap::new(),
            s_result_desc: String::new(),
            context: HashMap::new(),
        }
    }

    /// Create a success response
    pub fn success(request_id: i32, buffer: Vec<u8>) -> Self {
        Self {
            i_version: tars_core::consts::TARS_VERSION,
            c_packet_type: tars_core::consts::TARS_NORMAL,
            i_request_id: request_id,
            i_message_type: 0,
            i_ret: tars_core::consts::TARS_SERVER_SUCCESS,
            s_buffer: buffer,
            status: HashMap::new(),
            s_result_desc: String::new(),
            context: HashMap::new(),
        }
    }

    /// Create an error response
    pub fn error(request_id: i32, ret: i32, desc: &str) -> Self {
        Self {
            i_version: tars_core::consts::TARS_VERSION,
            c_packet_type: tars_core::consts::TARS_NORMAL,
            i_request_id: request_id,
            i_message_type: 0,
            i_ret: ret,
            s_buffer: Vec::new(),
            status: HashMap::new(),
            s_result_desc: desc.to_string(),
            context: HashMap::new(),
        }
    }

    /// Create a timeout response
    pub fn timeout(request_id: i32) -> Self {
        Self::error(
            request_id,
            tars_core::consts::TARS_SERVER_QUEUE_TIMEOUT,
            "server invoke timeout",
        )
    }

    /// Create an overload response
    pub fn overload(request_id: i32) -> Self {
        Self::error(
            request_id,
            tars_core::consts::TARS_SERVER_OVERLOAD,
            "server overload",
        )
    }

    /// Create a graceful-disconnect reconnect notification packet
    /// (aligned with TarsGo `tars/tarsprotocol.go:212-218`: `IVersion=1, IRequestId=0, SResultDesc="_reconnect_"`).
    pub fn close_msg() -> Self {
        Self {
            i_version: tars_core::consts::TARS_VERSION,
            c_packet_type: tars_core::consts::TARS_NORMAL,
            i_request_id: 0,
            i_message_type: 0,
            i_ret: 0,
            s_buffer: Vec::new(),
            status: HashMap::new(),
            s_result_desc: tars_core::consts::RECONNECT_MSG.to_string(),
            context: HashMap::new(),
        }
    }

    /// Preserve protocol metadata (`i_version`, `c_packet_type`, `i_message_type`, `status`, `context`)
    /// on this response packet.
    pub fn with_meta(
        mut self,
        i_version: i16,
        c_packet_type: i8,
        i_message_type: i32,
        status: HashMap<String, String>,
        context: HashMap<String, String>,
    ) -> Self {
        self.i_version = i_version;
        self.c_packet_type = c_packet_type;
        self.i_message_type = i_message_type;
        self.status = status;
        self.context = context;
        self
    }

    /// Check if response is successful
    pub fn is_success(&self) -> bool {
        self.i_ret == tars_core::consts::TARS_SERVER_SUCCESS
    }

    /// Encode to bytes with 4-byte length prefix
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut buf = Buffer::with_length_prefix(256);
        self.write_to(&mut buf)?;
        Ok(buf.finish_with_length())
    }

    /// Encode to a zero-copy [`PacketBuf`] with 4-byte length prefix.
    pub fn encode_packet(&self) -> Result<PacketBuf> {
        if self.s_buffer.len() < ZERO_COPY_BODY_THRESHOLD {
            let mut buf = Buffer::with_length_prefix(128 + self.s_buffer.len());
            self.write_to(&mut buf)?;
            Ok(PacketBuf::Single(buf.finish_with_length_bytes()))
        } else {
            let body = Bytes::copy_from_slice(&self.s_buffer);
            self.encode_composite_with_body(body)
        }
    }

    /// Consume `self` and encode to a zero-copy [`PacketBuf`] without copying `s_buffer`
    /// when `s_buffer.len() >= ZERO_COPY_BODY_THRESHOLD`.
    pub fn encode_into_packet(self) -> Result<PacketBuf> {
        if self.s_buffer.len() < ZERO_COPY_BODY_THRESHOLD {
            let mut buf = Buffer::with_length_prefix(128 + self.s_buffer.len());
            self.write_to(&mut buf)?;
            Ok(PacketBuf::Single(buf.finish_with_length_bytes()))
        } else {
            let body = Bytes::from(self.s_buffer);
            let mut head_buf = Buffer::with_length_prefix(64);
            head_buf.write_int16(self.i_version, 1)?;
            head_buf.write_int8(self.c_packet_type, 2)?;
            head_buf.write_int32(self.i_request_id, 3)?;
            head_buf.write_int32(self.i_message_type, 4)?;
            head_buf.write_int32(self.i_ret, 5)?;
            head_buf.write_bytes_header(body.len(), 6)?;

            let mut tail_buf = Buffer::with_capacity(64);
            tail_buf.write_string_map(&self.status, 7)?;
            if !self.s_result_desc.is_empty() {
                tail_buf.write_string(&self.s_result_desc, 8)?;
            }
            if !self.context.is_empty() {
                tail_buf.write_string_map(&self.context, 9)?;
            }
            let tail = tail_buf.into_bytes();

            let total_len = head_buf.len() + body.len() + tail.len();
            let head = head_buf.finish_with_explicit_length_bytes(total_len);
            Ok(PacketBuf::composite(head, body, tail))
        }
    }

    /// Encode to a zero-copy [`PacketBuf`] with 4-byte length prefix, moving `self.s_buffer`
    /// out without copying when `s_buffer.len() >= ZERO_COPY_BODY_THRESHOLD` (keeping all header
    /// metadata fields intact on `self`).
    pub fn encode_take_body(&mut self) -> Result<PacketBuf> {
        if self.s_buffer.len() < ZERO_COPY_BODY_THRESHOLD {
            let mut buf = Buffer::with_length_prefix(128 + self.s_buffer.len());
            self.write_to(&mut buf)?;
            Ok(PacketBuf::Single(buf.finish_with_length_bytes()))
        } else {
            let body = Bytes::from(std::mem::take(&mut self.s_buffer));
            self.encode_composite_with_body(body)
        }
    }

    fn encode_composite_with_body(&self, body: Bytes) -> Result<PacketBuf> {
        let mut head_buf = Buffer::with_length_prefix(64);
        head_buf.write_int16(self.i_version, 1)?;
        head_buf.write_int8(self.c_packet_type, 2)?;
        head_buf.write_int32(self.i_request_id, 3)?;
        head_buf.write_int32(self.i_message_type, 4)?;
        head_buf.write_int32(self.i_ret, 5)?;
        head_buf.write_bytes_header(body.len(), 6)?;

        let mut tail_buf = Buffer::with_capacity(64);
        tail_buf.write_string_map(&self.status, 7)?;
        if !self.s_result_desc.is_empty() {
            tail_buf.write_string(&self.s_result_desc, 8)?;
        }
        if !self.context.is_empty() {
            tail_buf.write_string_map(&self.context, 9)?;
        }
        let tail = tail_buf.into_bytes();

        let total_len = head_buf.len() + body.len() + tail.len();
        let head = head_buf.finish_with_explicit_length_bytes(total_len);
        Ok(PacketBuf::composite(head, body, tail))
    }

    /// Encode automatically into a zero-copy [`PacketBuf`], choosing TUP v3 layout when
    /// `i_version == TUP_VERSION` (3) and standard `ResponsePacket` layout otherwise.
    pub fn encode_auto_packet(self) -> Result<PacketBuf> {
        if self.i_version == tars_core::consts::TUP_VERSION {
            let req = RequestPacket {
                i_version: self.i_version,
                c_packet_type: self.c_packet_type,
                i_message_type: self.i_message_type,
                i_request_id: self.i_request_id,
                s_servant_name: String::new(),
                s_func_name: String::new(),
                s_buffer: self.s_buffer,
                i_timeout: 0,
                context: self.context,
                status: self.status,
            };
            req.encode_into_packet()
        } else {
            self.encode_into_packet()
        }
    }

    /// Encode a TUP v3 response using the `RequestPacket` wire layout
    /// (matching TarsGo `tars/tarsprotocol.go:156-180`).
    pub fn encode_tup(&self) -> Result<Vec<u8>> {
        let req = RequestPacket {
            i_version: self.i_version,
            c_packet_type: self.c_packet_type,
            i_message_type: self.i_message_type,
            i_request_id: self.i_request_id,
            s_servant_name: String::new(),
            s_func_name: String::new(),
            s_buffer: self.s_buffer.clone(),
            i_timeout: 0,
            context: self.context.clone(),
            status: self.status.clone(),
        };
        req.encode()
    }

    /// Encode automatically choosing `encode_tup()` when `i_version == TUP_VERSION` (3),
    /// otherwise standard `encode()`.
    pub fn encode_auto(&self) -> Result<Vec<u8>> {
        if self.i_version == tars_core::consts::TUP_VERSION {
            self.encode_tup()
        } else {
            self.encode()
        }
    }

    /// Write packet to buffer (without length prefix)
    pub fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        buf.write_int16(self.i_version, 1)?;
        buf.write_int8(self.c_packet_type, 2)?;
        buf.write_int32(self.i_request_id, 3)?;
        buf.write_int32(self.i_message_type, 4)?;
        buf.write_int32(self.i_ret, 5)?;
        buf.write_bytes_as_int8_vec(&self.s_buffer, 6)?;
        buf.write_string_map(&self.status, 7)?;
        if !self.s_result_desc.is_empty() {
            buf.write_string(&self.s_result_desc, 8)?;
        }
        if !self.context.is_empty() {
            buf.write_string_map(&self.context, 9)?;
        }
        Ok(())
    }

    /// Decode a framed packet (validates and strips the 4-byte length prefix)
    pub fn decode_framed(data: &[u8]) -> Result<Self> {
        let body = strip_framed_header(data)?;
        let mut reader = Reader::new(body);
        Self::read_from(&mut reader)
    }

    /// Decode from bytes (framed with 4-byte length prefix, or raw unframed TLV body)
    pub fn decode(data: &[u8]) -> Result<Self> {
        let body = unwrap_maybe_framed(data)?;
        let mut reader = Reader::new(body);
        Self::read_from(&mut reader)
    }

    /// Read packet from reader (strictly enforces `require = true` on tags 1..=7 per `RequestF.tars`;
    /// only tags 8 and 9 are optional).
    pub fn read_from(reader: &mut Reader) -> Result<Self> {
        let mut packet = Self::new();
        packet.i_version = reader.read_int16(1, true)?;
        packet.c_packet_type = reader.read_int8(2, true)?;
        packet.i_request_id = reader.read_int32(3, true)?;
        packet.i_message_type = reader.read_int32(4, true)?;
        packet.i_ret = reader.read_int32(5, true)?;
        packet.s_buffer = reader.read_bytes(6, true)?;
        packet.status = reader.read_string_map(7, true)?;
        reader.read_string_into(&mut packet.s_result_desc, 8, false)?;
        reader.read_string_map_into(&mut packet.context, 9, false)?;
        Ok(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_request_packet_oneway() {
        let mut req = RequestPacket::new();
        assert!(!req.is_oneway());

        req.c_packet_type = tars_core::consts::TARS_ONEWAY;
        assert!(req.is_oneway());
    }

    #[test]
    fn test_request_packet_message_type() {
        let mut req = RequestPacket::new();
        assert!(!req.has_message_type(tars_core::consts::TARS_MESSAGE_TYPE_DYED));

        req.add_message_type(tars_core::consts::TARS_MESSAGE_TYPE_DYED);
        assert!(req.has_message_type(tars_core::consts::TARS_MESSAGE_TYPE_DYED));
        assert!(!req.has_message_type(tars_core::consts::TARS_MESSAGE_TYPE_TRACE));

        req.add_message_type(tars_core::consts::TARS_MESSAGE_TYPE_TRACE);
        assert!(req.has_message_type(tars_core::consts::TARS_MESSAGE_TYPE_DYED));
        assert!(req.has_message_type(tars_core::consts::TARS_MESSAGE_TYPE_TRACE));
    }

    #[test]
    fn test_response_packet_success() {
        let rsp = ResponsePacket::success(123, vec![1, 2, 3]);
        assert!(rsp.is_success());
        assert_eq!(rsp.i_request_id, 123);
        assert_eq!(rsp.s_buffer, vec![1, 2, 3]);
    }

    #[test]
    fn test_response_packet_error() {
        let rsp = ResponsePacket::error(123, -1, "error message");
        assert!(!rsp.is_success());
        assert_eq!(rsp.i_ret, -1);
        assert_eq!(rsp.s_result_desc, "error message");
    }

    #[test]
    fn test_response_packet_timeout() {
        let rsp = ResponsePacket::timeout(123);
        assert!(!rsp.is_success());
        assert_eq!(rsp.i_ret, tars_core::consts::TARS_SERVER_QUEUE_TIMEOUT);
    }

    #[test]
    fn test_close_msg_and_with_meta() {
        let close = ResponsePacket::close_msg();
        assert_eq!(close.i_version, 1);
        assert_eq!(close.i_request_id, 0);
        assert_eq!(close.s_result_desc, "_reconnect_");
        let encoded = close.encode().unwrap();
        let decoded = ResponsePacket::decode_framed(&encoded).unwrap();
        assert_eq!(decoded.s_result_desc, "_reconnect_");
        assert_eq!(decoded.i_request_id, 0);

        let mut status = HashMap::new();
        status.insert("k".into(), "v".into());
        let mut context = HashMap::new();
        context.insert("ck".into(), "cv".into());
        let rsp = ResponsePacket::success(9, vec![42]).with_meta(
            tars_core::consts::TARS_VERSION,
            tars_core::consts::TARS_NORMAL,
            tars_core::consts::TARS_MESSAGE_TYPE_DYED,
            status,
            context,
        );
        let decoded = ResponsePacket::decode_framed(&rsp.encode().unwrap()).unwrap();
        assert_eq!(decoded.i_message_type, tars_core::consts::TARS_MESSAGE_TYPE_DYED);
        assert_eq!(decoded.status.get("k").map(String::as_str), Some("v"));
        assert_eq!(decoded.context.get("ck").map(String::as_str), Some("cv"));
    }

    #[test]
    fn test_encode_tup_uses_request_packet_layout() {
        let mut status = HashMap::new();
        status.insert("st".into(), "1".into());
        let rsp = ResponsePacket::success(77, vec![9, 8, 7]).with_meta(
            tars_core::consts::TUP_VERSION,
            0,
            0,
            status,
            HashMap::new(),
        );
        let bytes = rsp.encode_auto().unwrap();
        let as_req = RequestPacket::decode_framed(&bytes).unwrap();
        assert_eq!(as_req.i_version, tars_core::consts::TUP_VERSION);
        assert_eq!(as_req.i_request_id, 77);
        assert_eq!(as_req.s_buffer, vec![9, 8, 7]);
        assert_eq!(as_req.status.get("st").map(String::as_str), Some("1"));
    }

    #[test]
    fn test_strict_require_and_truncated_framed_rejected() {
        assert!(RequestPacket::decode(&[]).is_err());
        assert!(ResponsePacket::decode(&[]).is_err());
        assert!(RequestPacket::decode_framed(&[0, 0, 0, 4]).is_err());

        let req = RequestPacket::new();
        let encoded = req.encode().unwrap();
        // Truncate framed packet by 1 byte
        let truncated = &encoded[..encoded.len() - 1];
        assert!(RequestPacket::decode_framed(truncated).is_err());
        assert!(RequestPacket::decode(truncated).is_err());
    }

    #[test]
    fn test_packet_buf_zero_copy_composite_matches_contiguous_wire_bytes() {
        // Small payload -> Single
        let mut small_req = RequestPacket::new();
        small_req.i_request_id = 11;
        small_req.s_servant_name = "Test.App.Obj".into();
        small_req.s_func_name = "ping".into();
        small_req.s_buffer = vec![1, 2, 3, 4];
        let small_pkt = small_req.encode_packet().unwrap();
        assert!(matches!(small_pkt, PacketBuf::Single(_)));
        assert_eq!(small_pkt.to_vec(), small_req.encode().unwrap());

        // Large payload (>= 4096) -> 3-segment Composite, byte-for-byte identical to encode()
        let mut large_req = RequestPacket::new();
        large_req.i_request_id = 22;
        large_req.s_servant_name = "Test.App.Obj".into();
        large_req.s_func_name = "echo".into();
        large_req.s_buffer = vec![0xAB; ZERO_COPY_BODY_THRESHOLD + 512];
        large_req.i_timeout = 5000;
        large_req.context.insert("k".into(), "v".into());
        large_req.status.insert("s".into(), "1".into());
        let expected_req = large_req.encode().unwrap();
        let composite_req = large_req.clone().encode_into_packet().unwrap();
        assert!(matches!(composite_req, PacketBuf::Composite { .. }));
        assert_eq!(composite_req.len(), expected_req.len());
        assert_eq!(composite_req.to_vec(), expected_req);
        let decoded_req = RequestPacket::decode_framed(&composite_req.to_vec()).unwrap();
        assert_eq!(decoded_req.i_request_id, 22);
        assert_eq!(decoded_req.s_buffer.len(), ZERO_COPY_BODY_THRESHOLD + 512);
        assert_eq!(decoded_req.context.get("k").map(String::as_str), Some("v"));

        // Large response (>= 4096) -> 3-segment Composite, byte-for-byte identical to encode()
        let mut status = HashMap::new();
        status.insert("st".into(), "ok".into());
        let mut context = HashMap::new();
        context.insert("ck".into(), "cv".into());
        let large_rsp = ResponsePacket::success(22, vec![0xCD; ZERO_COPY_BODY_THRESHOLD + 1024])
            .with_meta(tars_core::consts::TARS_VERSION, 0, 0, status, context);
        let expected_rsp = large_rsp.encode().unwrap();
        let composite_rsp = large_rsp.clone().encode_auto_packet().unwrap();
        assert!(matches!(composite_rsp, PacketBuf::Composite { .. }));
        assert_eq!(composite_rsp.len(), expected_rsp.len());
        assert_eq!(composite_rsp.to_vec(), expected_rsp);
        let decoded_rsp = ResponsePacket::decode_framed(&composite_rsp.to_vec()).unwrap();
        assert_eq!(decoded_rsp.i_request_id, 22);
        assert_eq!(decoded_rsp.s_buffer.len(), ZERO_COPY_BODY_THRESHOLD + 1024);
        assert_eq!(decoded_rsp.status.get("st").map(String::as_str), Some("ok"));
        assert_eq!(decoded_rsp.context.get("ck").map(String::as_str), Some("cv"));
    }
}
