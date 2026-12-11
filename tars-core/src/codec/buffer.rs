//! Buffer for writing Tars encoded data

use bytes::{BufMut, Bytes, BytesMut};
use std::cell::RefCell;
use std::fmt;
use std::io::IoSlice;
use crate::Result;
use super::types::TarsType;

/// Maximum wire packet length stored inline on the stack inside [`PacketBuf::Inline`]
/// with zero heap allocation (inspired by gRPC `grpc_slice` inlining).
pub const INLINE_PACKET_MAX: usize = 128;

/// Payload size threshold (in bytes) above which `RequestPacket` / `ResponsePacket`
/// switch from single contiguous buffer encoding to 3-segment zero-copy scatter-gather
/// (`PacketBuf::Composite { head, body, tail }` + `writev`), inspired by Google's
/// `grpc_slice_buffer` / `absl::Cord` and Netty's `CompositeByteBuf`.
pub const ZERO_COPY_BODY_THRESHOLD: usize = 4096;

thread_local! {
    static TLS_ENCODE_BUF: RefCell<BytesMut> = RefCell::new(BytesMut::with_capacity(1024));
}

/// Zero-copy packet buffer supporting inline stack-allocated small frames (≤ 128 B),
/// single contiguous frames, and 3-segment scatter-gather large frames (`head + body + tail`)
/// without copying large payload buffers.
#[derive(Clone)]
pub enum PacketBuf {
    /// Small packet stored inline without any heap allocation.
    Inline {
        buf: [u8; INLINE_PACKET_MAX],
        pos: u8,
        len: u8,
    },
    /// Medium / contiguous packet stored in a single `Bytes` buffer.
    Single(Bytes),
    /// Large packet composed logically of 3 segments (`head`, `body`, `tail`)
    /// written in a single `writev` / `write_vectored` syscall without copying `body`.
    Composite {
        /// 4-byte length prefix + fields before `s_buffer` + `SimpleList` header/length.
        head: Bytes,
        /// Zero-copy reference to the business payload (`s_buffer`).
        body: Bytes,
        /// Fields following `s_buffer` (`i_timeout`/`context`/`status` or `status`/`s_result_desc`/`context`).
        tail: Bytes,
    },
}

impl fmt::Debug for PacketBuf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Inline { buf, pos, len } => f
                .debug_tuple("PacketBuf::Inline")
                .field(&&buf[*pos as usize..*len as usize])
                .finish(),
            Self::Single(b) => f.debug_tuple("PacketBuf::Single").field(b).finish(),
            Self::Composite { head, body, tail } => f
                .debug_struct("PacketBuf::Composite")
                .field("head_len", &head.len())
                .field("body_len", &body.len())
                .field("tail_len", &tail.len())
                .finish(),
        }
    }
}

impl PartialEq for PacketBuf {
    fn eq(&self, other: &Self) -> bool {
        if self.len() != other.len() {
            return false;
        }
        match (self, other) {
            (
                Self::Inline {
                    buf: a,
                    pos: ap,
                    len: al,
                },
                Self::Inline {
                    buf: b,
                    pos: bp,
                    len: bl,
                },
            ) => a[*ap as usize..*al as usize] == b[*bp as usize..*bl as usize],
            (Self::Single(a), Self::Single(b)) => a == b,
            (
                Self::Inline {
                    buf: a,
                    pos: ap,
                    len: al,
                },
                Self::Single(b),
            ) => a[*ap as usize..*al as usize] == b[..],
            (
                Self::Single(a),
                Self::Inline {
                    buf: b,
                    pos: bp,
                    len: bl,
                },
            ) => a[..] == b[*bp as usize..*bl as usize],
            _ => self.to_bytes() == other.to_bytes(),
        }
    }
}

impl Eq for PacketBuf {}

impl Default for PacketBuf {
    fn default() -> Self {
        Self::Single(Bytes::new())
    }
}

impl PacketBuf {
    /// Create an empty `PacketBuf`.
    #[inline]
    pub fn empty() -> Self {
        Self::Single(Bytes::new())
    }

    /// Create an inline `PacketBuf` with zero heap allocation if `data.len() <= INLINE_PACKET_MAX`,
    /// otherwise copy into a `Single(Bytes)` buffer.
    #[inline]
    pub fn from_slice(data: &[u8]) -> Self {
        if data.is_empty() {
            Self::Single(Bytes::new())
        } else if data.len() <= INLINE_PACKET_MAX {
            let mut buf = [0u8; INLINE_PACKET_MAX];
            buf[..data.len()].copy_from_slice(data);
            Self::Inline {
                buf,
                pos: 0,
                len: data.len() as u8,
            }
        } else {
            Self::Single(Bytes::copy_from_slice(data))
        }
    }

    /// Create a single-segment `PacketBuf` from `Bytes`.
    #[inline]
    pub fn from_bytes(bytes: Bytes) -> Self {
        Self::Single(bytes)
    }

    /// Create a 3-segment zero-copy composite `PacketBuf`.
    #[inline]
    pub fn composite(head: Bytes, body: Bytes, tail: Bytes) -> Self {
        if body.is_empty() && tail.is_empty() {
            Self::Single(head)
        } else {
            Self::Composite { head, body, tail }
        }
    }

    /// Total wire length in bytes across all segments.
    #[inline]
    pub fn len(&self) -> usize {
        match self {
            Self::Inline { pos, len, .. } => (*len as usize).saturating_sub(*pos as usize),
            Self::Single(b) => b.len(),
            Self::Composite { head, body, tail } => head.len() + body.len() + tail.len(),
        }
    }

    /// Whether the total length is zero.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Number of non-empty byte segments.
    #[inline]
    pub fn segment_count(&self) -> usize {
        match self {
            Self::Inline { pos, len, .. } => usize::from(*pos < *len),
            Self::Single(b) => usize::from(!b.is_empty()),
            Self::Composite { head, body, tail } => {
                usize::from(!head.is_empty())
                    + usize::from(!body.is_empty())
                    + usize::from(!tail.is_empty())
            }
        }
    }

    /// Append all non-empty segments as `IoSlice`s for vectored I/O (`writev`).
    #[inline]
    pub fn push_io_slices<'a>(&'a self, out: &mut Vec<IoSlice<'a>>) {
        match self {
            Self::Inline { buf, pos, len } => {
                let slice = &buf[*pos as usize..*len as usize];
                if !slice.is_empty() {
                    out.push(IoSlice::new(slice));
                }
            }
            Self::Single(b) => {
                if !b.is_empty() {
                    out.push(IoSlice::new(b));
                }
            }
            Self::Composite { head, body, tail } => {
                if !head.is_empty() {
                    out.push(IoSlice::new(head));
                }
                if !body.is_empty() {
                    out.push(IoSlice::new(body));
                }
                if !tail.is_empty() {
                    out.push(IoSlice::new(tail));
                }
            }
        }
    }

    /// Advance the buffer cursor by `n` bytes (used when `write_vectored` performs a partial write).
    #[inline]
    pub fn advance(&mut self, mut n: usize) {
        if n == 0 {
            return;
        }
        match self {
            Self::Inline { pos, len, .. } => {
                let rem = (*len as usize).saturating_sub(*pos as usize);
                let take = n.min(rem);
                *pos += take as u8;
            }
            Self::Single(b) => {
                let take = n.min(b.len());
                let _ = b.split_to(take);
            }
            Self::Composite { head, body, tail } => {
                if !head.is_empty() {
                    let take = n.min(head.len());
                    let _ = head.split_to(take);
                    n -= take;
                }
                if n > 0 && !body.is_empty() {
                    let take = n.min(body.len());
                    let _ = body.split_to(take);
                    n -= take;
                }
                if n > 0 && !tail.is_empty() {
                    let take = n.min(tail.len());
                    let _ = tail.split_to(take);
                }
            }
        }
    }

    /// Flatten into a contiguous `Bytes` (zero-copy for `Single`).
    pub fn to_bytes(&self) -> Bytes {
        match self {
            Self::Inline { buf, pos, len } => {
                Bytes::copy_from_slice(&buf[*pos as usize..*len as usize])
            }
            Self::Single(b) => b.clone(),
            Self::Composite { head, body, tail } => {
                let mut out = BytesMut::with_capacity(head.len() + body.len() + tail.len());
                out.extend_from_slice(head);
                out.extend_from_slice(body);
                out.extend_from_slice(tail);
                out.freeze()
            }
        }
    }

    /// Flatten into a contiguous `Vec<u8>`.
    pub fn to_vec(&self) -> Vec<u8> {
        match self {
            Self::Inline { buf, pos, len } => buf[*pos as usize..*len as usize].to_vec(),
            Self::Single(b) => b.to_vec(),
            Self::Composite { head, body, tail } => {
                let mut out = Vec::with_capacity(head.len() + body.len() + tail.len());
                out.extend_from_slice(head);
                out.extend_from_slice(body);
                out.extend_from_slice(tail);
                out
            }
        }
    }
}

impl From<Vec<u8>> for PacketBuf {
    #[inline]
    fn from(v: Vec<u8>) -> Self {
        Self::Single(Bytes::from(v))
    }
}

impl From<Bytes> for PacketBuf {
    #[inline]
    fn from(b: Bytes) -> Self {
        Self::Single(b)
    }
}

/// Buffer for writing Tars encoded data
#[derive(Debug)]
pub struct Buffer {
    buf: BytesMut,
}

impl Default for Buffer {
    fn default() -> Self {
        Self::new()
    }
}

impl Buffer {
    /// Create a new empty buffer
    pub fn new() -> Self {
        Self {
            buf: BytesMut::new(),
        }
    }

    /// Create a new buffer with specified capacity
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: BytesMut::with_capacity(capacity),
        }
    }

    /// Create a new buffer with a reserved 4-byte length prefix header
    ///
    /// Use [`finish_with_length`](Self::finish_with_length) after writing payload bytes
    /// to backfill the total big-endian packet length in-place without extra copying.
    pub fn with_length_prefix(capacity: usize) -> Self {
        let mut buf = BytesMut::with_capacity(capacity.saturating_add(4));
        buf.put_u32(0);
        Self { buf }
    }

    /// Backfill the 4-byte length header reserved by [`with_length_prefix`](Self::with_length_prefix)
    /// and return the finished packet as zero-copy `Bytes`.
    pub fn finish_with_length_bytes(mut self) -> Bytes {
        let total_len = self.buf.len() as u32;
        self.buf[..4].copy_from_slice(&total_len.to_be_bytes());
        self.buf.freeze()
    }

    /// Backfill the 4-byte length header with an explicit total length (used when composing
    /// multi-segment `PacketBuf::Composite` packets) and return zero-copy `Bytes`.
    pub fn finish_with_explicit_length_bytes(mut self, total_len: usize) -> Bytes {
        let total_len = total_len as u32;
        self.buf[..4].copy_from_slice(&total_len.to_be_bytes());
        self.buf.freeze()
    }

    /// Consume the buffer and return zero-copy `Bytes`.
    #[inline]
    pub fn into_bytes(self) -> Bytes {
        self.buf.freeze()
    }

    /// Consume the buffer and return a `Vec<u8>` without copying when uniquely owned.
    #[inline]
    pub fn into_vec(self) -> Vec<u8> {
        Vec::from(self.buf)
    }

    /// Encode a length-prefixed packet using a reusable thread-local scratch buffer.
    ///
    /// - When the encoded wire frame is `<= INLINE_PACKET_MAX` (256 B), the result is copied
    ///   into [`PacketBuf::Inline`] and the scratch buffer is immediately recycled (0 heap allocs).
    /// - When larger, the scratch buffer is frozen zero-copy into [`PacketBuf::Single`].
    pub fn encode_tls_packet<F>(estimated_cap: usize, write_fn: F) -> Result<PacketBuf>
    where
        F: FnOnce(&mut Buffer) -> Result<()>,
    {
        TLS_ENCODE_BUF.with(|cell| {
            let mut scratch = cell
                .try_borrow_mut()
                .ok()
                .map(|mut slot| std::mem::take(&mut *slot))
                .unwrap_or_default();
            scratch.clear();
            let want = estimated_cap.saturating_add(4);
            if scratch.capacity() < want {
                scratch.reserve(want - scratch.len());
            }
            scratch.put_u32(0);

            let mut buf = Buffer { buf: scratch };
            let res = write_fn(&mut buf);
            match res {
                Ok(()) => {
                    let total_len = buf.buf.len();
                    buf.buf[..4].copy_from_slice(&(total_len as u32).to_be_bytes());
                    if total_len <= INLINE_PACKET_MAX {
                        let pkt = PacketBuf::from_slice(&buf.buf);
                        if buf.buf.capacity() <= 4096 {
                            if let Ok(mut slot) = cell.try_borrow_mut() {
                                if slot.capacity() < buf.buf.capacity() {
                                    *slot = buf.buf;
                                }
                            }
                        }
                        Ok(pkt)
                    } else {
                        Ok(PacketBuf::Single(buf.buf.freeze()))
                    }
                }
                Err(e) => {
                    if buf.buf.capacity() <= 4096 {
                        if let Ok(mut slot) = cell.try_borrow_mut() {
                            if slot.capacity() < buf.buf.capacity() {
                                *slot = buf.buf;
                            }
                        }
                    }
                    Err(e)
                }
            }
        })
    }

    /// Backfill the 4-byte length header reserved by [`with_length_prefix`](Self::with_length_prefix)
    /// and return the finished packet bytes.
    pub fn finish_with_length(mut self) -> Vec<u8> {
        let total_len = self.buf.len() as u32;
        self.buf[..4].copy_from_slice(&total_len.to_be_bytes());
        Vec::from(self.buf)
    }

    /// Reserve additional capacity
    pub fn reserve(&mut self, additional: usize) {
        self.buf.reserve(additional);
    }

    /// Get the current length
    pub fn len(&self) -> usize {
        self.buf.len()
    }

    /// Check if buffer is empty
    pub fn is_empty(&self) -> bool {
        self.buf.is_empty()
    }

    /// Clear the buffer
    pub fn clear(&mut self) {
        self.buf.clear();
    }

    /// Convert to bytes
    pub fn to_bytes(&self) -> Vec<u8> {
        self.buf.to_vec()
    }

    /// Get a reference to the underlying bytes
    pub fn as_bytes(&self) -> &[u8] {
        &self.buf
    }

    /// Write raw bytes
    pub fn write_raw(&mut self, data: &[u8]) -> Result<()> {
        self.buf.extend_from_slice(data);
        Ok(())
    }

    /// Write TLV head
    /// IMPORTANT: The Tars protocol uses (tag << 4) | type, NOT (type << 4) | tag
    pub fn write_head(&mut self, ty: TarsType, tag: u8) -> Result<()> {
        if tag < 15 {
            // Single byte head: high 4 bits = tag, low 4 bits = type
            self.buf.put_u8((tag << 4) | ty.as_u8());
        } else {
            // Two byte head: first byte = 15 << 4 | type, second byte = tag
            self.buf.put_u8((15 << 4) | ty.as_u8());
            self.buf.put_u8(tag);
        }
        Ok(())
    }

    /// Write int8 value
    pub fn write_int8(&mut self, data: i8, tag: u8) -> Result<()> {
        if data == 0 {
            return self.write_head(TarsType::ZeroTag, tag);
        }
        self.write_head(TarsType::Byte, tag)?;
        self.buf.put_i8(data);
        Ok(())
    }

    /// Write int16 value (optimized storage)
    pub fn write_int16(&mut self, data: i16, tag: u8) -> Result<()> {
        if data >= i8::MIN as i16 && data <= i8::MAX as i16 {
            return self.write_int8(data as i8, tag);
        }
        self.write_head(TarsType::Short, tag)?;
        self.buf.put_i16(data);
        Ok(())
    }

    /// Write int32 value (optimized storage)
    pub fn write_int32(&mut self, data: i32, tag: u8) -> Result<()> {
        if data >= i16::MIN as i32 && data <= i16::MAX as i32 {
            return self.write_int16(data as i16, tag);
        }
        self.write_head(TarsType::Int, tag)?;
        self.buf.put_i32(data);
        Ok(())
    }

    /// Write int64 value (optimized storage)
    pub fn write_int64(&mut self, data: i64, tag: u8) -> Result<()> {
        if data >= i32::MIN as i64 && data <= i32::MAX as i64 {
            return self.write_int32(data as i32, tag);
        }
        self.write_head(TarsType::Long, tag)?;
        self.buf.put_i64(data);
        Ok(())
    }

    /// Write uint8 value
    pub fn write_uint8(&mut self, data: u8, tag: u8) -> Result<()> {
        self.write_int16(data as i16, tag)
    }

    /// Write uint16 value
    pub fn write_uint16(&mut self, data: u16, tag: u8) -> Result<()> {
        self.write_int32(data as i32, tag)
    }

    /// Write uint32 value
    pub fn write_uint32(&mut self, data: u32, tag: u8) -> Result<()> {
        self.write_int64(data as i64, tag)
    }

    /// Write float value (always writes 4-byte IEEE-754 big-endian, matching TarsGo and preserving -0.0)
    pub fn write_float(&mut self, data: f32, tag: u8) -> Result<()> {
        self.write_head(TarsType::Float, tag)?;
        self.buf.put_f32(data);
        Ok(())
    }

    /// Write double value (always writes 8-byte IEEE-754 big-endian, matching TarsGo and preserving -0.0)
    pub fn write_double(&mut self, data: f64, tag: u8) -> Result<()> {
        self.write_head(TarsType::Double, tag)?;
        self.buf.put_f64(data);
        Ok(())
    }

    /// Write bool value
    pub fn write_bool(&mut self, data: bool, tag: u8) -> Result<()> {
        self.write_int8(if data { 1 } else { 0 }, tag)
    }

    /// Write raw bytes as a Tars string (`String1` / `String4`).
    pub fn write_string_bytes(&mut self, bytes: &[u8], tag: u8) -> Result<()> {
        self.buf.reserve(bytes.len() + 6);
        if bytes.len() > 255 {
            self.write_head(TarsType::String4, tag)?;
            self.buf.put_u32(bytes.len() as u32);
        } else {
            self.write_head(TarsType::String1, tag)?;
            self.buf.put_u8(bytes.len() as u8);
        }
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    /// Write string value
    pub fn write_string(&mut self, data: &str, tag: u8) -> Result<()> {
        self.write_string_bytes(data.as_bytes(), tag)
    }

    /// Write bytes value (SimpleList)
    pub fn write_bytes(&mut self, data: &[u8], tag: u8) -> Result<()> {
        self.buf.reserve(data.len() + 8);
        self.write_head(TarsType::SimpleList, tag)?;
        self.write_head(TarsType::Byte, 0)?;
        self.write_int32(data.len() as i32, 0)?;
        self.buf.extend_from_slice(data);
        Ok(())
    }

    /// Write only the `SimpleList` + `Byte(0)` + length header for a byte slice
    /// without copying the payload bytes (for zero-copy `PacketBuf::Composite` assembly).
    pub fn write_bytes_header(&mut self, len: usize, tag: u8) -> Result<()> {
        self.write_head(TarsType::SimpleList, tag)?;
        self.write_head(TarsType::Byte, 0)?;
        self.write_int32(len as i32, 0)
    }

    /// Write bytes as vector of int8 (for compatibility with Go version)
    pub fn write_bytes_as_int8_vec(&mut self, data: &[u8], tag: u8) -> Result<()> {
        self.buf.reserve(data.len() + 8);
        self.write_head(TarsType::SimpleList, tag)?;
        self.write_head(TarsType::Byte, 0)?;
        self.write_int32(data.len() as i32, 0)?;
        self.buf.extend_from_slice(data);
        Ok(())
    }

    /// Write map header
    pub fn write_map(&mut self, size: usize, tag: u8) -> Result<()> {
        self.write_head(TarsType::Map, tag)?;
        self.write_int32(size as i32, 0)
    }

    /// Write list header
    pub fn write_list(&mut self, size: usize, tag: u8) -> Result<()> {
        self.write_head(TarsType::List, tag)?;
        self.write_int32(size as i32, 0)
    }

    /// Write struct begin marker
    pub fn write_struct_begin(&mut self, tag: u8) -> Result<()> {
        self.write_head(TarsType::StructBegin, tag)
    }

    /// Write struct end marker
    pub fn write_struct_end(&mut self) -> Result<()> {
        self.write_head(TarsType::StructEnd, 0)
    }

    /// Write a string->string map
    pub fn write_string_map(&mut self, data: &std::collections::HashMap<String, String>, tag: u8) -> Result<()> {
        self.write_map(data.len(), tag)?;
        for (k, v) in data {
            self.write_string(k, 0)?;
            self.write_string(v, 1)?;
        }
        Ok(())
    }

    /// Convert buffer to bytes with 4-byte length prefix (big endian)
    pub fn to_bytes_with_length(&self) -> Vec<u8> {
        let data = self.as_bytes();
        let total_len = data.len() + 4;
        let mut result = Vec::with_capacity(total_len);
        result.extend_from_slice(&(total_len as u32).to_be_bytes());
        result.extend_from_slice(data);
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_write_head_small_tag() {
        let mut buf = Buffer::new();
        buf.write_head(TarsType::Int, 5).unwrap();
        let bytes = buf.to_bytes();
        assert_eq!(bytes.len(), 1);
        // Tars format: (tag << 4) | type
        assert_eq!(bytes[0], (5 << 4) | TarsType::Int.as_u8());
    }

    #[test]
    fn test_write_head_large_tag() {
        let mut buf = Buffer::new();
        buf.write_head(TarsType::Int, 20).unwrap();
        let bytes = buf.to_bytes();
        assert_eq!(bytes.len(), 2);
        // Tars format: (15 << 4) | type, then tag byte
        assert_eq!(bytes[0], (15 << 4) | TarsType::Int.as_u8());
        assert_eq!(bytes[1], 20);
    }

    #[test]
    fn test_write_int_optimization() {
        // Zero should use ZeroTag
        let mut buf = Buffer::new();
        buf.write_int32(0, 0).unwrap();
        let bytes = buf.to_bytes();
        // Tars format: type in low nibble
        assert_eq!(bytes[0] & 0x0F, TarsType::ZeroTag.as_u8());

        // Small value should use Byte
        let mut buf = Buffer::new();
        buf.write_int32(100, 0).unwrap();
        let bytes = buf.to_bytes();
        assert_eq!(bytes[0] & 0x0F, TarsType::Byte.as_u8());

        // Large value should use Int
        let mut buf = Buffer::new();
        buf.write_int32(100000, 0).unwrap();
        let bytes = buf.to_bytes();
        assert_eq!(bytes[0] & 0x0F, TarsType::Int.as_u8());
    }

    #[test]
    fn test_write_string() {
        // Short string (< 256)
        let mut buf = Buffer::new();
        buf.write_string("hello", 0).unwrap();
        let bytes = buf.to_bytes();
        // Tars format: type in low nibble
        assert_eq!(bytes[0] & 0x0F, TarsType::String1.as_u8());
        assert_eq!(bytes[1], 5); // length

        // Long string (>= 256)
        let long_str = "x".repeat(300);
        let mut buf = Buffer::new();
        buf.write_string(&long_str, 0).unwrap();
        let bytes = buf.to_bytes();
        assert_eq!(bytes[0] & 0x0F, TarsType::String4.as_u8());
    }

    #[test]
    fn test_to_bytes_with_length() {
        let mut buf = Buffer::new();
        buf.write_int32(123, 0).unwrap();
        let bytes = buf.to_bytes_with_length();

        let len = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
        assert_eq!(len, bytes.len());
    }
}
