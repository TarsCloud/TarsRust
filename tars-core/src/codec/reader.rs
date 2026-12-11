//! Reader for reading Tars encoded data

use std::io::Cursor;
use byteorder::{BigEndian, ReadBytesExt};
use bytes::Bytes;
use crate::{Result, TarsError};
use super::types::{TarsType, Head};

/// Maximum allowed nesting depth when skipping unknown fields/structs
pub const MAX_SKIP_DEPTH: usize = 64;

/// Reader for reading Tars encoded data
pub struct Reader<'a> {
    /// Reference to the original data
    data: &'a [u8],
    /// Cursor for reading
    cursor: Cursor<&'a [u8]>,
}

#[inline]
fn codec_eof(err: std::io::Error) -> TarsError {
    TarsError::Codec(format!("unexpected EOF: {}", err))
}

impl<'a> Reader<'a> {
    /// Create a new reader from bytes
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            cursor: Cursor::new(data),
        }
    }

    /// Get current position
    pub fn position(&self) -> usize {
        self.cursor.position() as usize
    }

    /// Get remaining bytes
    pub fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.position())
    }

    /// Check if has more data
    pub fn has_more(&self) -> bool {
        self.remaining() > 0
    }

    /// Validate a signed 32-bit length against negative values and remaining bytes.
    ///
    /// `min_bytes_per_elem` is the minimum wire size of each element (1 for bytes/list items, 2 for map entries).
    pub fn check_len(&self, len: i32, min_bytes_per_elem: usize) -> Result<usize> {
        if len < 0 {
            return Err(TarsError::Codec(format!("negative length: {}", len)));
        }
        let len_usize = len as usize;
        let required = len_usize
            .checked_mul(min_bytes_per_elem)
            .ok_or_else(|| TarsError::Codec(format!("length overflow: {}", len)))?;
        if required > self.remaining() {
            return Err(TarsError::Codec(format!(
                "length {} exceeds remaining {} bytes",
                len,
                self.remaining()
            )));
        }
        Ok(len_usize)
    }

    /// Validate an unsigned 32-bit byte length against remaining bytes.
    fn check_byte_len_u32(&self, len: u32) -> Result<usize> {
        let len_usize = len as usize;
        if len_usize > self.remaining() {
            return Err(TarsError::Codec(format!(
                "length {} exceeds remaining {} bytes",
                len,
                self.remaining()
            )));
        }
        Ok(len_usize)
    }

    /// Advance cursor by `len` bytes after checking bounds.
    fn advance(&mut self, len: usize) -> Result<()> {
        if len > self.remaining() {
            return Err(TarsError::Codec(format!(
                "skip length {} exceeds remaining {} bytes",
                len,
                self.remaining()
            )));
        }
        let new_pos = self
            .cursor
            .position()
            .checked_add(len as u64)
            .ok_or_else(|| TarsError::Codec("cursor position overflow".into()))?;
        self.cursor.set_position(new_pos);
        Ok(())
    }

    /// Peek the next head without consuming
    pub fn peek_head(&self) -> Result<Head> {
        let pos = self.cursor.position();
        let mut temp_cursor = Cursor::new(self.data);
        temp_cursor.set_position(pos);
        Self::read_head_from_cursor(&mut temp_cursor)
    }

    /// Read a head (type and tag)
    /// IMPORTANT: The Tars protocol uses (tag << 4) | type format
    /// - High nibble (bits 4-7): tag (0-14, or 15 for extended tag)
    /// - Low nibble (bits 0-3): type
    fn read_head_from_cursor(cursor: &mut Cursor<&[u8]>) -> Result<Head> {
        let byte = cursor
            .read_u8()
            .map_err(|_| TarsError::Codec("unexpected EOF reading head".into()))?;
        let ty = TarsType::try_from(byte & 0x0F)?; // Low nibble is type
        let mut tag = (byte >> 4) & 0x0F; // High nibble is tag

        if tag == 0x0F {
            // Extended tag: next byte is the actual tag value
            tag = cursor
                .read_u8()
                .map_err(|_| TarsError::Codec("unexpected EOF reading extended tag".into()))?;
        }

        Ok(Head::new(ty, tag))
    }

    /// Read a head
    pub fn read_head(&mut self) -> Result<Head> {
        Self::read_head_from_cursor(&mut self.cursor)
    }

    /// Skip to a specific tag, returning the head if found
    pub fn skip_to_tag(&mut self, target_tag: u8) -> Result<Option<Head>> {
        while self.has_more() {
            let head = self.peek_head()?;

            if head.is_struct_end() || head.tag > target_tag {
                return Ok(None);
            }

            if head.tag == target_tag {
                // Consume the head
                self.read_head()?;
                return Ok(Some(head));
            }

            // Skip this field
            self.read_head()?;
            self.skip_field_depth(&head, 0)?;
        }
        Ok(None)
    }

    /// Skip a field based on its type with recursion depth bound
    fn skip_field_depth(&mut self, head: &Head, depth: usize) -> Result<()> {
        if depth >= MAX_SKIP_DEPTH {
            return Err(TarsError::Codec(format!(
                "maximum nesting depth ({}) exceeded",
                MAX_SKIP_DEPTH
            )));
        }

        match head.ty {
            TarsType::Byte => {
                self.cursor.read_u8().map_err(codec_eof)?;
            }
            TarsType::Short => {
                self.cursor.read_i16::<BigEndian>().map_err(codec_eof)?;
            }
            TarsType::Int => {
                self.cursor.read_i32::<BigEndian>().map_err(codec_eof)?;
            }
            TarsType::Long => {
                self.cursor.read_i64::<BigEndian>().map_err(codec_eof)?;
            }
            TarsType::Float => {
                self.cursor.read_f32::<BigEndian>().map_err(codec_eof)?;
            }
            TarsType::Double => {
                self.cursor.read_f64::<BigEndian>().map_err(codec_eof)?;
            }
            TarsType::String1 => {
                let len = self.cursor.read_u8().map_err(codec_eof)? as usize;
                self.advance(len)?;
            }
            TarsType::String4 => {
                let len = self.cursor.read_u32::<BigEndian>().map_err(codec_eof)?;
                let len = self.check_byte_len_u32(len)?;
                self.advance(len)?;
            }
            TarsType::Map => {
                let size = self.read_int32(0, true)?;
                let size = self.check_len(size, 2)?;
                for _ in 0..size {
                    // Skip key
                    let key_head = self.read_head()?;
                    self.skip_field_depth(&key_head, depth + 1)?;
                    // Skip value
                    let val_head = self.read_head()?;
                    self.skip_field_depth(&val_head, depth + 1)?;
                }
            }
            TarsType::List => {
                let size = self.read_int32(0, true)?;
                let size = self.check_len(size, 1)?;
                for _ in 0..size {
                    let item_head = self.read_head()?;
                    self.skip_field_depth(&item_head, depth + 1)?;
                }
            }
            TarsType::StructBegin => {
                self.skip_to_struct_end_depth(depth + 1)?;
            }
            TarsType::StructEnd => {}
            TarsType::ZeroTag => {}
            TarsType::SimpleList => {
                let inner_head = self.read_head()?;
                if inner_head.ty != TarsType::Byte || inner_head.tag != 0 {
                    return Err(TarsError::Codec(format!(
                        "invalid simple list inner head: type={:?}, tag={}",
                        inner_head.ty, inner_head.tag
                    )));
                }
                let raw_len = self.read_int32(0, true)?;
                let len = self.check_len(raw_len, 1)?;
                self.advance(len)?;
            }
        }
        Ok(())
    }

    /// Skip to struct end marker with recursion depth bound
    fn skip_to_struct_end_depth(&mut self, depth: usize) -> Result<()> {
        if depth >= MAX_SKIP_DEPTH {
            return Err(TarsError::Codec(format!(
                "maximum nesting depth ({}) exceeded",
                MAX_SKIP_DEPTH
            )));
        }

        while self.has_more() {
            let head = self.read_head()?;
            if head.is_struct_end() {
                return Ok(());
            }
            self.skip_field_depth(&head, depth)?;
        }
        Err(TarsError::Codec("unexpected EOF before struct end".into()))
    }

    /// Skip to struct end marker
    pub fn skip_to_struct_end(&mut self) -> Result<()> {
        self.skip_to_struct_end_depth(0)
    }

    /// Read int8 value into `val`. Leaves `*val` untouched and returns `Ok(false)` when absent and `!require`.
    pub fn read_int8_into(&mut self, val: &mut i8, tag: u8, require: bool) -> Result<bool> {
        match self.skip_to_tag(tag)? {
            None => {
                if require {
                    Err(TarsError::Codec(format!("required tag {} not found", tag)))
                } else {
                    Ok(false)
                }
            }
            Some(head) => match head.ty {
                TarsType::ZeroTag => {
                    *val = 0;
                    Ok(true)
                }
                TarsType::Byte => {
                    *val = self.cursor.read_i8().map_err(codec_eof)?;
                    Ok(true)
                }
                _ => Err(TarsError::Codec(format!(
                    "type mismatch for int8: {:?}",
                    head.ty
                ))),
            },
        }
    }

    /// Read int8 value
    pub fn read_int8(&mut self, tag: u8, require: bool) -> Result<i8> {
        let mut val = 0i8;
        self.read_int8_into(&mut val, tag, require)?;
        Ok(val)
    }

    /// Read int16 value into `val`. Leaves `*val` untouched and returns `Ok(false)` when absent and `!require`.
    pub fn read_int16_into(&mut self, val: &mut i16, tag: u8, require: bool) -> Result<bool> {
        match self.skip_to_tag(tag)? {
            None => {
                if require {
                    Err(TarsError::Codec(format!("required tag {} not found", tag)))
                } else {
                    Ok(false)
                }
            }
            Some(head) => match head.ty {
                TarsType::ZeroTag => {
                    *val = 0;
                    Ok(true)
                }
                TarsType::Byte => {
                    *val = self.cursor.read_i8().map_err(codec_eof)? as i16;
                    Ok(true)
                }
                TarsType::Short => {
                    *val = self.cursor.read_i16::<BigEndian>().map_err(codec_eof)?;
                    Ok(true)
                }
                _ => Err(TarsError::Codec(format!(
                    "type mismatch for int16: {:?}",
                    head.ty
                ))),
            },
        }
    }

    /// Read int16 value
    pub fn read_int16(&mut self, tag: u8, require: bool) -> Result<i16> {
        let mut val = 0i16;
        self.read_int16_into(&mut val, tag, require)?;
        Ok(val)
    }

    /// Read int32 value into `val`. Leaves `*val` untouched and returns `Ok(false)` when absent and `!require`.
    pub fn read_int32_into(&mut self, val: &mut i32, tag: u8, require: bool) -> Result<bool> {
        match self.skip_to_tag(tag)? {
            None => {
                if require {
                    Err(TarsError::Codec(format!("required tag {} not found", tag)))
                } else {
                    Ok(false)
                }
            }
            Some(head) => match head.ty {
                TarsType::ZeroTag => {
                    *val = 0;
                    Ok(true)
                }
                TarsType::Byte => {
                    *val = self.cursor.read_i8().map_err(codec_eof)? as i32;
                    Ok(true)
                }
                TarsType::Short => {
                    *val = self.cursor.read_i16::<BigEndian>().map_err(codec_eof)? as i32;
                    Ok(true)
                }
                TarsType::Int => {
                    *val = self.cursor.read_i32::<BigEndian>().map_err(codec_eof)?;
                    Ok(true)
                }
                _ => Err(TarsError::Codec(format!(
                    "type mismatch for int32: {:?}",
                    head.ty
                ))),
            },
        }
    }

    /// Read int32 value
    pub fn read_int32(&mut self, tag: u8, require: bool) -> Result<i32> {
        let mut val = 0i32;
        self.read_int32_into(&mut val, tag, require)?;
        Ok(val)
    }

    /// Read int64 value into `val`. Leaves `*val` untouched and returns `Ok(false)` when absent and `!require`.
    pub fn read_int64_into(&mut self, val: &mut i64, tag: u8, require: bool) -> Result<bool> {
        match self.skip_to_tag(tag)? {
            None => {
                if require {
                    Err(TarsError::Codec(format!("required tag {} not found", tag)))
                } else {
                    Ok(false)
                }
            }
            Some(head) => match head.ty {
                TarsType::ZeroTag => {
                    *val = 0;
                    Ok(true)
                }
                TarsType::Byte => {
                    *val = self.cursor.read_i8().map_err(codec_eof)? as i64;
                    Ok(true)
                }
                TarsType::Short => {
                    *val = self.cursor.read_i16::<BigEndian>().map_err(codec_eof)? as i64;
                    Ok(true)
                }
                TarsType::Int => {
                    *val = self.cursor.read_i32::<BigEndian>().map_err(codec_eof)? as i64;
                    Ok(true)
                }
                TarsType::Long => {
                    *val = self.cursor.read_i64::<BigEndian>().map_err(codec_eof)?;
                    Ok(true)
                }
                _ => Err(TarsError::Codec(format!(
                    "type mismatch for int64: {:?}",
                    head.ty
                ))),
            },
        }
    }

    /// Read int64 value
    pub fn read_int64(&mut self, tag: u8, require: bool) -> Result<i64> {
        let mut val = 0i64;
        self.read_int64_into(&mut val, tag, require)?;
        Ok(val)
    }

    /// Read uint8 value into `val` (TARS wire format widens unsigned byte into int16).
    /// Leaves `*val` untouched and returns `Ok(false)` when absent and `!require`.
    pub fn read_uint8_into(&mut self, val: &mut u8, tag: u8, require: bool) -> Result<bool> {
        let mut n = *val as i16;
        if !self.read_int16_into(&mut n, tag, require)? {
            return Ok(false);
        }
        *val = u8::try_from(n).map_err(|_| TarsError::Codec(format!("uint8 out of range: {}", n)))?;
        Ok(true)
    }

    /// Read uint8 value (TARS wire format widens unsigned byte into int16)
    pub fn read_uint8(&mut self, tag: u8, require: bool) -> Result<u8> {
        let mut val = 0u8;
        self.read_uint8_into(&mut val, tag, require)?;
        Ok(val)
    }

    /// Read uint16 value into `val` (TARS wire format widens unsigned short into int32).
    /// Leaves `*val` untouched and returns `Ok(false)` when absent and `!require`.
    pub fn read_uint16_into(&mut self, val: &mut u16, tag: u8, require: bool) -> Result<bool> {
        let mut n = *val as i32;
        if !self.read_int32_into(&mut n, tag, require)? {
            return Ok(false);
        }
        *val = u16::try_from(n)
            .map_err(|_| TarsError::Codec(format!("uint16 out of range: {}", n)))?;
        Ok(true)
    }

    /// Read uint16 value (TARS wire format widens unsigned short into int32)
    pub fn read_uint16(&mut self, tag: u8, require: bool) -> Result<u16> {
        let mut val = 0u16;
        self.read_uint16_into(&mut val, tag, require)?;
        Ok(val)
    }

    /// Read uint32 value into `val` (TARS wire format widens unsigned int into int64).
    /// Leaves `*val` untouched and returns `Ok(false)` when absent and `!require`.
    pub fn read_uint32_into(&mut self, val: &mut u32, tag: u8, require: bool) -> Result<bool> {
        let mut n = *val as i64;
        if !self.read_int64_into(&mut n, tag, require)? {
            return Ok(false);
        }
        *val = u32::try_from(n)
            .map_err(|_| TarsError::Codec(format!("uint32 out of range: {}", n)))?;
        Ok(true)
    }

    /// Read uint32 value (TARS wire format widens unsigned int into int64)
    pub fn read_uint32(&mut self, tag: u8, require: bool) -> Result<u32> {
        let mut val = 0u32;
        self.read_uint32_into(&mut val, tag, require)?;
        Ok(val)
    }

    /// Read float value into `val`. Leaves `*val` untouched and returns `Ok(false)` when absent and `!require`.
    pub fn read_float_into(&mut self, val: &mut f32, tag: u8, require: bool) -> Result<bool> {
        match self.skip_to_tag(tag)? {
            None => {
                if require {
                    Err(TarsError::Codec(format!("required tag {} not found", tag)))
                } else {
                    Ok(false)
                }
            }
            Some(head) => match head.ty {
                TarsType::ZeroTag => {
                    *val = 0.0;
                    Ok(true)
                }
                TarsType::Float => {
                    *val = self.cursor.read_f32::<BigEndian>().map_err(codec_eof)?;
                    Ok(true)
                }
                _ => Err(TarsError::Codec(format!(
                    "type mismatch for float: {:?}",
                    head.ty
                ))),
            },
        }
    }

    /// Read float value
    pub fn read_float(&mut self, tag: u8, require: bool) -> Result<f32> {
        let mut val = 0.0f32;
        self.read_float_into(&mut val, tag, require)?;
        Ok(val)
    }

    /// Read double value into `val`. Leaves `*val` untouched and returns `Ok(false)` when absent and `!require`.
    pub fn read_double_into(&mut self, val: &mut f64, tag: u8, require: bool) -> Result<bool> {
        match self.skip_to_tag(tag)? {
            None => {
                if require {
                    Err(TarsError::Codec(format!("required tag {} not found", tag)))
                } else {
                    Ok(false)
                }
            }
            Some(head) => match head.ty {
                TarsType::ZeroTag => {
                    *val = 0.0;
                    Ok(true)
                }
                TarsType::Float => {
                    *val = self.cursor.read_f32::<BigEndian>().map_err(codec_eof)? as f64;
                    Ok(true)
                }
                TarsType::Double => {
                    *val = self.cursor.read_f64::<BigEndian>().map_err(codec_eof)?;
                    Ok(true)
                }
                _ => Err(TarsError::Codec(format!(
                    "type mismatch for double: {:?}",
                    head.ty
                ))),
            },
        }
    }

    /// Read double value
    pub fn read_double(&mut self, tag: u8, require: bool) -> Result<f64> {
        let mut val = 0.0f64;
        self.read_double_into(&mut val, tag, require)?;
        Ok(val)
    }

    /// Read bool value into `val`. Leaves `*val` untouched and returns `Ok(false)` when absent and `!require`.
    pub fn read_bool_into(&mut self, val: &mut bool, tag: u8, require: bool) -> Result<bool> {
        let mut tmp: i8 = if *val { 1 } else { 0 };
        if !self.read_int8_into(&mut tmp, tag, require)? {
            return Ok(false);
        }
        *val = tmp != 0;
        Ok(true)
    }

    /// Read bool value
    pub fn read_bool(&mut self, tag: u8, require: bool) -> Result<bool> {
        let mut val = false;
        self.read_bool_into(&mut val, tag, require)?;
        Ok(val)
    }

    /// Read raw string bytes (`String1` / `String4`) into `val` without UTF-8 validation.
    /// Leaves `*val` untouched and returns `Ok(false)` when absent and `!require`.
    pub fn read_string_bytes_into(
        &mut self,
        val: &mut Vec<u8>,
        tag: u8,
        require: bool,
    ) -> Result<bool> {
        match self.skip_to_tag(tag)? {
            None => {
                if require {
                    Err(TarsError::Codec(format!("required tag {} not found", tag)))
                } else {
                    Ok(false)
                }
            }
            Some(head) => {
                let len = match head.ty {
                    TarsType::String1 => {
                        let n = self.cursor.read_u8().map_err(codec_eof)? as usize;
                        if n > self.remaining() {
                            return Err(TarsError::Codec(format!(
                                "string length {} exceeds remaining {} bytes",
                                n,
                                self.remaining()
                            )));
                        }
                        n
                    }
                    TarsType::String4 => {
                        let n = self.cursor.read_u32::<BigEndian>().map_err(codec_eof)?;
                        self.check_byte_len_u32(n)?
                    }
                    _ => {
                        return Err(TarsError::Codec(format!(
                            "type mismatch for string: {:?}",
                            head.ty
                        )))
                    }
                };

                let start = self.position();
                let end = start + len;
                let slice = &self.data[start..end];
                self.cursor.set_position(end as u64);
                val.clear();
                val.extend_from_slice(slice);
                Ok(true)
            }
        }
    }

    /// Read raw string bytes without UTF-8 validation (useful for legacy GBK / non-UTF-8 peers).
    pub fn read_string_bytes(&mut self, tag: u8, require: bool) -> Result<Vec<u8>> {
        let mut val = Vec::new();
        self.read_string_bytes_into(&mut val, tag, require)?;
        Ok(val)
    }

    /// Read a borrowed UTF-8 string slice directly from the underlying buffer without copying.
    pub fn read_string_slice(&mut self, tag: u8, require: bool) -> Result<Option<&'a str>> {
        match self.skip_to_tag(tag)? {
            None => {
                if require {
                    Err(TarsError::Codec(format!("required tag {} not found", tag)))
                } else {
                    Ok(None)
                }
            }
            Some(head) => {
                let len = match head.ty {
                    TarsType::String1 => {
                        let n = self.cursor.read_u8().map_err(codec_eof)? as usize;
                        if n > self.remaining() {
                            return Err(TarsError::Codec(format!(
                                "string length {} exceeds remaining {} bytes",
                                n,
                                self.remaining()
                            )));
                        }
                        n
                    }
                    TarsType::String4 => {
                        let n = self.cursor.read_u32::<BigEndian>().map_err(codec_eof)?;
                        self.check_byte_len_u32(n)?
                    }
                    _ => {
                        return Err(TarsError::Codec(format!(
                            "type mismatch for string: {:?}",
                            head.ty
                        )))
                    }
                };
                let start = self.position();
                let end = start + len;
                let slice = &self.data[start..end];
                self.cursor.set_position(end as u64);
                let s = std::str::from_utf8(slice)
                    .map_err(|e| TarsError::Codec(format!("invalid UTF-8: {}", e)))?;
                Ok(Some(s))
            }
        }
    }

    /// Read UTF-8 string into `val`. Leaves `*val` untouched and returns `Ok(false)` when absent and `!require`.
    pub fn read_string_into(&mut self, val: &mut String, tag: u8, require: bool) -> Result<bool> {
        match self.read_string_slice(tag, require)? {
            Some(s) => {
                val.clear();
                val.push_str(s);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    /// Read string value
    pub fn read_string(&mut self, tag: u8, require: bool) -> Result<String> {
        let mut val = String::new();
        self.read_string_into(&mut val, tag, require)?;
        Ok(val)
    }

    /// Read string into `val` tolerating non-UTF-8 bytes via `String::from_utf8_lossy`.
    /// Leaves `*val` untouched and returns `Ok(false)` when absent and `!require`.
    pub fn read_string_lossy_into(
        &mut self,
        val: &mut String,
        tag: u8,
        require: bool,
    ) -> Result<bool> {
        let mut raw = Vec::new();
        if !self.read_string_bytes_into(&mut raw, tag, require)? {
            return Ok(false);
        }
        *val = String::from_utf8_lossy(&raw).into_owned();
        Ok(true)
    }

    /// Read string value tolerating non-UTF-8 bytes via `String::from_utf8_lossy`.
    pub fn read_string_lossy(&mut self, tag: u8, require: bool) -> Result<String> {
        let mut val = String::new();
        self.read_string_lossy_into(&mut val, tag, require)?;
        Ok(val)
    }

    /// Read bytes value (`SimpleList` or `List`) into `val`.
    /// Leaves `*val` untouched and returns `Ok(false)` when absent and `!require`.
    ///
    /// Validates `SimpleList` inner head (`TarsType::Byte`, `tag == 0`) and `List` element `tag == 0`.
    /// Accepts `ZeroTag`, `Byte`, and in-range `Short` (`0..=255`) elements inside `List` so both
    /// `vector<byte>` and `vector<unsigned byte>` decode cleanly.
    pub fn read_bytes_into(
        &mut self,
        val: &mut Vec<u8>,
        tag: u8,
        require: bool,
    ) -> Result<bool> {
        match self.skip_to_tag(tag)? {
            None => {
                if require {
                    Err(TarsError::Codec(format!("required tag {} not found", tag)))
                } else {
                    Ok(false)
                }
            }
            Some(head) => match head.ty {
                TarsType::SimpleList => {
                    let inner_head = self.read_head()?;
                    if inner_head.ty != TarsType::Byte || inner_head.tag != 0 {
                        return Err(TarsError::Codec(format!(
                            "invalid simple list inner head: type={:?}, tag={}",
                            inner_head.ty, inner_head.tag
                        )));
                    }
                    let raw_len = self.read_int32(0, true)?;
                    let len = self.check_len(raw_len, 1)?;
                    let start = self.position();
                    let end = start + len;
                    let slice = &self.data[start..end];
                    self.cursor.set_position(end as u64);
                    val.clear();
                    val.extend_from_slice(slice);
                    Ok(true)
                }
                TarsType::List => {
                    let raw_len = self.read_int32(0, true)?;
                    let len = self.check_len(raw_len, 1)?;
                    let mut buf = Vec::with_capacity(len);
                    for _ in 0..len {
                        let item_head = self.read_head()?;
                        if item_head.tag != 0 {
                            return Err(TarsError::Codec(format!(
                                "invalid byte array element tag: {} (expected 0)",
                                item_head.tag
                            )));
                        }
                        match item_head.ty {
                            TarsType::ZeroTag => buf.push(0),
                            TarsType::Byte => {
                                buf.push(self.cursor.read_i8().map_err(codec_eof)? as u8)
                            }
                            TarsType::Short => {
                                let v = self.cursor.read_i16::<BigEndian>().map_err(codec_eof)?;
                                let b = u8::try_from(v).map_err(|_| {
                                    TarsError::Codec(format!("uint8 list element out of range: {}", v))
                                })?;
                                buf.push(b);
                            }
                            _ => {
                                return Err(TarsError::Codec(format!(
                                    "invalid byte array element: {:?}",
                                    item_head.ty
                                )))
                            }
                        }
                    }
                    *val = buf;
                    Ok(true)
                }
                _ => Err(TarsError::Codec(format!(
                    "type mismatch for bytes: {:?}",
                    head.ty
                ))),
            },
        }
    }

    /// Read bytes value
    pub fn read_bytes(&mut self, tag: u8, require: bool) -> Result<Vec<u8>> {
        let mut val = Vec::new();
        self.read_bytes_into(&mut val, tag, require)?;
        Ok(val)
    }

    /// Read bytes value (`SimpleList` or `List`) as [`Bytes`], using zero-copy slicing into
    /// `backing` (at `backing_offset`) when the field is encoded as a `SimpleList`.
    pub fn read_bytes_from(
        &mut self,
        backing: &Bytes,
        backing_offset: usize,
        tag: u8,
        require: bool,
    ) -> Result<Bytes> {
        match self.skip_to_tag(tag)? {
            None => {
                if require {
                    Err(TarsError::Codec(format!("required tag {} not found", tag)))
                } else {
                    Ok(Bytes::new())
                }
            }
            Some(head) => match head.ty {
                TarsType::SimpleList => {
                    let inner_head = self.read_head()?;
                    if inner_head.ty != TarsType::Byte || inner_head.tag != 0 {
                        return Err(TarsError::Codec(format!(
                            "invalid simple list inner head: type={:?}, tag={}",
                            inner_head.ty, inner_head.tag
                        )));
                    }
                    let raw_len = self.read_int32(0, true)?;
                    let len = self.check_len(raw_len, 1)?;
                    let start = self.position();
                    let end = start + len;
                    self.cursor.set_position(end as u64);
                    if len == 0 {
                        Ok(Bytes::new())
                    } else {
                        Ok(backing.slice(backing_offset + start..backing_offset + end))
                    }
                }
                TarsType::List => {
                    let raw_len = self.read_int32(0, true)?;
                    let len = self.check_len(raw_len, 1)?;
                    let mut buf = Vec::with_capacity(len);
                    for _ in 0..len {
                        let item_head = self.read_head()?;
                        if item_head.tag != 0 {
                            return Err(TarsError::Codec(format!(
                                "invalid byte array element tag: {} (expected 0)",
                                item_head.tag
                            )));
                        }
                        match item_head.ty {
                            TarsType::ZeroTag => buf.push(0),
                            TarsType::Byte => {
                                buf.push(self.cursor.read_i8().map_err(codec_eof)? as u8)
                            }
                            TarsType::Short => {
                                let v = self.cursor.read_i16::<BigEndian>().map_err(codec_eof)?;
                                let b = u8::try_from(v).map_err(|_| {
                                    TarsError::Codec(format!(
                                        "uint8 list element out of range: {}",
                                        v
                                    ))
                                })?;
                                buf.push(b);
                            }
                            _ => {
                                return Err(TarsError::Codec(format!(
                                    "invalid byte array element: {:?}",
                                    item_head.ty
                                )))
                            }
                        }
                    }
                    Ok(Bytes::from(buf))
                }
                _ => Err(TarsError::Codec(format!(
                    "type mismatch for bytes: {:?}",
                    head.ty
                ))),
            },
        }
    }

    /// Read bytes value into an owned [`Bytes`] buffer.
    pub fn read_bytes_owned(&mut self, tag: u8, require: bool) -> Result<Bytes> {
        Ok(Bytes::from(self.read_bytes(tag, require)?))
    }

    /// Read a map size and prepare for reading key-value pairs
    pub fn read_map_begin(&mut self, tag: u8, require: bool) -> Result<i32> {
        match self.skip_to_tag(tag)? {
            None => {
                if require {
                    Err(TarsError::Codec(format!("required tag {} not found", tag)))
                } else {
                    Ok(0)
                }
            }
            Some(head) => {
                if head.ty != TarsType::Map {
                    return Err(TarsError::Codec(format!(
                        "type mismatch for map: {:?}",
                        head.ty
                    )));
                }
                let size = self.read_int32(0, true)?;
                self.check_len(size, 2)?;
                Ok(size)
            }
        }
    }

    /// Read a list size and prepare for reading elements
    pub fn read_list_begin(&mut self, tag: u8, require: bool) -> Result<i32> {
        match self.skip_to_tag(tag)? {
            None => {
                if require {
                    Err(TarsError::Codec(format!("required tag {} not found", tag)))
                } else {
                    Ok(0)
                }
            }
            Some(head) => {
                if head.ty != TarsType::List {
                    return Err(TarsError::Codec(format!(
                        "type mismatch for list: {:?}",
                        head.ty
                    )));
                }
                let size = self.read_int32(0, true)?;
                self.check_len(size, 1)?;
                Ok(size)
            }
        }
    }

    /// Read struct begin
    pub fn read_struct_begin(&mut self, tag: u8, require: bool) -> Result<bool> {
        match self.skip_to_tag(tag)? {
            None => {
                if require {
                    Err(TarsError::Codec(format!("required tag {} not found", tag)))
                } else {
                    Ok(false)
                }
            }
            Some(head) => {
                if head.ty != TarsType::StructBegin {
                    return Err(TarsError::Codec(format!(
                        "type mismatch for struct: {:?}",
                        head.ty
                    )));
                }
                Ok(true)
            }
        }
    }

    /// Read struct end
    pub fn read_struct_end(&mut self) -> Result<()> {
        self.skip_to_struct_end()
    }

    /// Skip to struct begin for the given tag
    pub fn skip_to_struct_begin(&mut self, tag: u8, require: bool) -> Result<bool> {
        self.read_struct_begin(tag, require)
    }

    /// Skip to list for the given tag
    pub fn skip_to_list(&mut self, tag: u8, require: bool) -> Result<bool> {
        match self.skip_to_tag(tag)? {
            None => {
                if require {
                    Err(TarsError::Codec(format!("required tag {} not found", tag)))
                } else {
                    Ok(false)
                }
            }
            Some(head) => {
                if head.ty != TarsType::List {
                    return Err(TarsError::Codec(format!(
                        "type mismatch for list: {:?}",
                        head.ty
                    )));
                }
                Ok(true)
            }
        }
    }

    /// Read a string->string map into `val`. Leaves `*val` untouched and returns `Ok(false)` when absent and `!require`.
    pub fn read_string_map_into(
        &mut self,
        val: &mut std::collections::HashMap<String, String>,
        tag: u8,
        require: bool,
    ) -> Result<bool> {
        match self.skip_to_tag(tag)? {
            None => {
                if require {
                    Err(TarsError::Codec(format!("required tag {} not found", tag)))
                } else {
                    Ok(false)
                }
            }
            Some(head) => {
                if head.ty != TarsType::Map {
                    return Err(TarsError::Codec(format!(
                        "type mismatch for map: {:?}",
                        head.ty
                    )));
                }
                let size = self.read_int32(0, true)?;
                self.check_len(size, 2)?;
                let cap = (size as usize).min(self.remaining() / 2);
                let mut map = std::collections::HashMap::with_capacity(cap);
                for _ in 0..size {
                    let key = self.read_string(0, true)?;
                    let value = self.read_string(1, true)?;
                    map.insert(key, value);
                }
                *val = map;
                Ok(true)
            }
        }
    }

    /// Read a string->string map
    pub fn read_string_map(
        &mut self,
        tag: u8,
        require: bool,
    ) -> Result<std::collections::HashMap<String, String>> {
        let mut map = std::collections::HashMap::new();
        self.read_string_map_into(&mut map, tag, require)?;
        Ok(map)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::Buffer;

    #[test]
    fn test_read_int() {
        let mut buf = Buffer::new();
        buf.write_int8(10, 0).unwrap();
        buf.write_int16(1000, 1).unwrap();
        buf.write_int32(100000, 2).unwrap();
        buf.write_int64(10000000000i64, 3).unwrap();

        let data = buf.to_bytes();
        let mut reader = Reader::new(&data);

        assert_eq!(reader.read_int8(0, true).unwrap(), 10);
        assert_eq!(reader.read_int16(1, true).unwrap(), 1000);
        assert_eq!(reader.read_int32(2, true).unwrap(), 100000);
        assert_eq!(reader.read_int64(3, true).unwrap(), 10000000000i64);
    }

    #[test]
    fn test_read_optional() {
        let mut buf = Buffer::new();
        buf.write_int32(100, 0).unwrap();

        let data = buf.to_bytes();
        let mut reader = Reader::new(&data);

        // Required tag exists
        assert_eq!(reader.read_int32(0, true).unwrap(), 100);

        // Optional tag doesn't exist
        let data = buf.to_bytes();
        let mut reader = Reader::new(&data);
        assert_eq!(reader.read_int32(0, true).unwrap(), 100);
        assert_eq!(reader.read_int32(1, false).unwrap(), 0);
    }

    #[test]
    fn test_read_string() {
        let mut buf = Buffer::new();
        buf.write_string("hello world", 0).unwrap();

        let data = buf.to_bytes();
        let mut reader = Reader::new(&data);

        assert_eq!(reader.read_string(0, true).unwrap(), "hello world");
    }

    #[test]
    fn test_read_bytes() {
        let mut buf = Buffer::new();
        buf.write_bytes(&[1, 2, 3, 4, 5], 0).unwrap();

        let data = buf.to_bytes();
        let mut reader = Reader::new(&data);

        assert_eq!(reader.read_bytes(0, true).unwrap(), vec![1, 2, 3, 4, 5]);
    }
}
