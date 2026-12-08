//! AuthF protocol definitions (`AuthF.tars`)

use std::collections::HashMap;
use tars_core::codec::{Buffer, Reader, TarsDecode, TarsEncode, TarsStruct};
use tars_core::Result;

/// Authentication state values (`enum AUTH_STATE` in `AuthF.tars`).
pub const AUTH_INIT: i32 = -127;
pub const AUTH_SUCC: i32 = 0;
pub const AUTH_PROTO_ERR: i32 = -100;
pub const AUTH_WRONG_OBJ: i32 = -101;
pub const AUTH_WRONG_AK: i32 = -102;
pub const AUTH_WRONG_TIME: i32 = -103;
pub const AUTH_NOT_SUPPORT_ENC: i32 = -104;
pub const AUTH_DEC_FAIL: i32 = -105;
pub const AUTH_ERROR: i32 = -106;

/// Authentication state enum preserving unknown/user-defined discriminants.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AuthState {
    Init,
    Succ,
    ProtoErr,
    WrongObj,
    WrongAk,
    WrongTime,
    NotSupportEnc,
    DecFail,
    Error,
    Other(i32),
}

impl Default for AuthState {
    fn default() -> Self {
        AuthState::Succ
    }
}

impl AuthState {
    pub fn from_i32(value: i32) -> Self {
        match value {
            AUTH_INIT => AuthState::Init,
            AUTH_SUCC => AuthState::Succ,
            AUTH_PROTO_ERR => AuthState::ProtoErr,
            AUTH_WRONG_OBJ => AuthState::WrongObj,
            AUTH_WRONG_AK => AuthState::WrongAk,
            AUTH_WRONG_TIME => AuthState::WrongTime,
            AUTH_NOT_SUPPORT_ENC => AuthState::NotSupportEnc,
            AUTH_DEC_FAIL => AuthState::DecFail,
            AUTH_ERROR => AuthState::Error,
            other => AuthState::Other(other),
        }
    }

    pub fn as_i32(self) -> i32 {
        match self {
            AuthState::Init => AUTH_INIT,
            AuthState::Succ => AUTH_SUCC,
            AuthState::ProtoErr => AUTH_PROTO_ERR,
            AuthState::WrongObj => AUTH_WRONG_OBJ,
            AuthState::WrongAk => AUTH_WRONG_AK,
            AuthState::WrongTime => AUTH_WRONG_TIME,
            AuthState::NotSupportEnc => AUTH_NOT_SUPPORT_ENC,
            AuthState::DecFail => AUTH_DEC_FAIL,
            AuthState::Error => AUTH_ERROR,
            AuthState::Other(v) => v,
        }
    }
}

/// Local auth credentials (`BasicAuthInfo` in `AuthF.tars`)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BasicAuthInfo {
    pub s_obj_name: String,        // tag 1, optional
    pub s_access_key: String,      // tag 2, optional
    pub s_secret_key: String,      // tag 3, optional
    pub s_hash_secret_key2: String, // tag 4, optional
}

impl BasicAuthInfo {
    pub fn encode(&self, buf: &mut Buffer) -> Result<()> {
        if !self.s_obj_name.is_empty() {
            buf.write_string(&self.s_obj_name, 1)?;
        }
        if !self.s_access_key.is_empty() {
            buf.write_string(&self.s_access_key, 2)?;
        }
        if !self.s_secret_key.is_empty() {
            buf.write_string(&self.s_secret_key, 3)?;
        }
        if !self.s_hash_secret_key2.is_empty() {
            buf.write_string(&self.s_hash_secret_key2, 4)?;
        }
        Ok(())
    }

    pub fn decode(reader: &mut Reader) -> Result<Self> {
        let mut info = Self::default();
        reader.read_string_into(&mut info.s_obj_name, 1, false)?;
        reader.read_string_into(&mut info.s_access_key, 2, false)?;
        reader.read_string_into(&mut info.s_secret_key, 3, false)?;
        reader.read_string_into(&mut info.s_hash_secret_key2, 4, false)?;
        Ok(info)
    }
}

impl TarsEncode for BasicAuthInfo {
    fn encode(&self, buf: &mut Buffer, tag: u8) -> Result<()> {
        buf.write_struct_begin(tag)?;
        self.write_to(buf)?;
        buf.write_struct_end()
    }
}

impl TarsDecode for BasicAuthInfo {
    fn decode(reader: &mut Reader, tag: u8, require: bool) -> Result<Self> {
        if !reader.read_struct_begin(tag, require)? {
            return Ok(Self::default());
        }
        let val = Self::read_from(reader)?;
        reader.read_struct_end()?;
        Ok(val)
    }
}

impl TarsStruct for BasicAuthInfo {
    fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        BasicAuthInfo::encode(self, buf)
    }

    fn read_from(reader: &mut Reader) -> Result<Self> {
        BasicAuthInfo::decode(reader)
    }
}

/// Auth handshake payload (`BasicAuthPackage` in `AuthF.tars`)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasicAuthPackage {
    pub s_obj_name: String,    // tag 1, require
    pub s_access_key: String,  // tag 2, require
    pub i_time: i64,           // tag 3, require
    pub s_hash_method: String, // tag 4, optional = "sha1"
    pub s_signature: String,   // tag 5, optional
}

impl Default for BasicAuthPackage {
    fn default() -> Self {
        Self {
            s_obj_name: String::new(),
            s_access_key: String::new(),
            i_time: 0,
            s_hash_method: "sha1".to_string(),
            s_signature: String::new(),
        }
    }
}

impl BasicAuthPackage {
    pub fn encode(&self, buf: &mut Buffer) -> Result<()> {
        buf.write_string(&self.s_obj_name, 1)?;
        buf.write_string(&self.s_access_key, 2)?;
        buf.write_int64(self.i_time, 3)?;
        if self.s_hash_method != "sha1" {
            buf.write_string(&self.s_hash_method, 4)?;
        }
        if !self.s_signature.is_empty() {
            buf.write_string(&self.s_signature, 5)?;
        }
        Ok(())
    }

    pub fn decode(reader: &mut Reader) -> Result<Self> {
        let mut pkg = Self::default();
        pkg.s_obj_name = reader.read_string(1, true)?;
        pkg.s_access_key = reader.read_string(2, true)?;
        pkg.i_time = reader.read_int64(3, true)?;
        reader.read_string_into(&mut pkg.s_hash_method, 4, false)?;
        reader.read_string_into(&mut pkg.s_signature, 5, false)?;
        Ok(pkg)
    }
}

impl TarsEncode for BasicAuthPackage {
    fn encode(&self, buf: &mut Buffer, tag: u8) -> Result<()> {
        buf.write_struct_begin(tag)?;
        self.write_to(buf)?;
        buf.write_struct_end()
    }
}

impl TarsDecode for BasicAuthPackage {
    fn decode(reader: &mut Reader, tag: u8, require: bool) -> Result<Self> {
        if !reader.read_struct_begin(tag, require)? {
            return Ok(Self::default());
        }
        let val = Self::read_from(reader)?;
        reader.read_struct_end()?;
        Ok(val)
    }
}

impl TarsStruct for BasicAuthPackage {
    fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        BasicAuthPackage::encode(self, buf)
    }

    fn read_from(reader: &mut Reader) -> Result<Self> {
        BasicAuthPackage::decode(reader)
    }
}

/// Unique token identifier (`TokenKey` in `AuthF.tars`)
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct TokenKey {
    pub s_application: String, // tag 1, require
    pub s_server: String,      // tag 2, require
    pub s_obj_name: String,    // tag 3, require
}

impl TokenKey {
    pub fn encode(&self, buf: &mut Buffer) -> Result<()> {
        buf.write_string(&self.s_application, 1)?;
        buf.write_string(&self.s_server, 2)?;
        buf.write_string(&self.s_obj_name, 3)?;
        Ok(())
    }

    pub fn decode(reader: &mut Reader) -> Result<Self> {
        Ok(Self {
            s_application: reader.read_string(1, true)?,
            s_server: reader.read_string(2, true)?,
            s_obj_name: reader.read_string(3, true)?,
        })
    }
}

impl TarsEncode for TokenKey {
    fn encode(&self, buf: &mut Buffer, tag: u8) -> Result<()> {
        buf.write_struct_begin(tag)?;
        self.write_to(buf)?;
        buf.write_struct_end()
    }
}

impl TarsDecode for TokenKey {
    fn decode(reader: &mut Reader, tag: u8, require: bool) -> Result<Self> {
        if !reader.read_struct_begin(tag, require)? {
            return Ok(Self::default());
        }
        let val = Self::read_from(reader)?;
        reader.read_struct_end()?;
        Ok(val)
    }
}

impl TarsStruct for TokenKey {
    fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        TokenKey::encode(self, buf)
    }

    fn read_from(reader: &mut Reader) -> Result<Self> {
        TokenKey::decode(reader)
    }
}

/// Remote auth request (`AuthRequest` in `AuthF.tars`)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthRequest {
    pub s_key: TokenKey, // tag 1, require
    pub s_token: String, // tag 2, require
}

impl AuthRequest {
    pub fn encode(&self, buf: &mut Buffer) -> Result<()> {
        <TokenKey as TarsEncode>::encode(&self.s_key, buf, 1)?;
        buf.write_string(&self.s_token, 2)?;
        Ok(())
    }

    pub fn decode(reader: &mut Reader) -> Result<Self> {
        Ok(Self {
            s_key: <TokenKey as TarsDecode>::decode(reader, 1, true)?,
            s_token: reader.read_string(2, true)?,
        })
    }
}

impl TarsEncode for AuthRequest {
    fn encode(&self, buf: &mut Buffer, tag: u8) -> Result<()> {
        buf.write_struct_begin(tag)?;
        self.write_to(buf)?;
        buf.write_struct_end()
    }
}

impl TarsDecode for AuthRequest {
    fn decode(reader: &mut Reader, tag: u8, require: bool) -> Result<Self> {
        if !reader.read_struct_begin(tag, require)? {
            return Ok(Self::default());
        }
        let val = Self::read_from(reader)?;
        reader.read_struct_end()?;
        Ok(val)
    }
}

impl TarsStruct for AuthRequest {
    fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        AuthRequest::encode(self, buf)
    }

    fn read_from(reader: &mut Reader) -> Result<Self> {
        AuthRequest::decode(reader)
    }
}

/// Token lookup request (`TokenRequest` in `AuthF.tars`)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenRequest {
    pub v_obj_name: Vec<String>, // tag 1, require
}

impl TokenRequest {
    pub fn encode(&self, buf: &mut Buffer) -> Result<()> {
        <Vec<String> as TarsEncode>::encode(&self.v_obj_name, buf, 1)
    }

    pub fn decode(reader: &mut Reader) -> Result<Self> {
        Ok(Self {
            v_obj_name: <Vec<String> as TarsDecode>::decode(reader, 1, true)?,
        })
    }
}

impl TarsEncode for TokenRequest {
    fn encode(&self, buf: &mut Buffer, tag: u8) -> Result<()> {
        buf.write_struct_begin(tag)?;
        self.write_to(buf)?;
        buf.write_struct_end()
    }
}

impl TarsDecode for TokenRequest {
    fn decode(reader: &mut Reader, tag: u8, require: bool) -> Result<Self> {
        if !reader.read_struct_begin(tag, require)? {
            return Ok(Self::default());
        }
        let val = Self::read_from(reader)?;
        reader.read_struct_end()?;
        Ok(val)
    }
}

impl TarsStruct for TokenRequest {
    fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        TokenRequest::encode(self, buf)
    }

    fn read_from(reader: &mut Reader) -> Result<Self> {
        TokenRequest::decode(reader)
    }
}

/// Token lookup response (`TokenResponse` in `AuthF.tars`)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TokenResponse {
    pub s_obj_name: String,                // tag 1, require
    pub m_tokens: HashMap<String, String>, // tag 2, require
}

impl TokenResponse {
    pub fn encode(&self, buf: &mut Buffer) -> Result<()> {
        buf.write_string(&self.s_obj_name, 1)?;
        buf.write_string_map(&self.m_tokens, 2)?;
        Ok(())
    }

    pub fn decode(reader: &mut Reader) -> Result<Self> {
        Ok(Self {
            s_obj_name: reader.read_string(1, true)?,
            m_tokens: reader.read_string_map(2, true)?,
        })
    }
}

impl TarsEncode for TokenResponse {
    fn encode(&self, buf: &mut Buffer, tag: u8) -> Result<()> {
        buf.write_struct_begin(tag)?;
        self.write_to(buf)?;
        buf.write_struct_end()
    }
}

impl TarsDecode for TokenResponse {
    fn decode(reader: &mut Reader, tag: u8, require: bool) -> Result<Self> {
        if !reader.read_struct_begin(tag, require)? {
            return Ok(Self::default());
        }
        let val = Self::read_from(reader)?;
        reader.read_struct_end()?;
        Ok(val)
    }
}

impl TarsStruct for TokenResponse {
    fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        TokenResponse::encode(self, buf)
    }

    fn read_from(reader: &mut Reader) -> Result<Self> {
        TokenResponse::decode(reader)
    }
}

/// Apply token request (`ApplyTokenRequest` in `AuthF.tars`)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplyTokenRequest {
    pub s_key: TokenKey, // tag 1, require
}

impl ApplyTokenRequest {
    pub fn encode(&self, buf: &mut Buffer) -> Result<()> {
        <TokenKey as TarsEncode>::encode(&self.s_key, buf, 1)
    }

    pub fn decode(reader: &mut Reader) -> Result<Self> {
        Ok(Self {
            s_key: <TokenKey as TarsDecode>::decode(reader, 1, true)?,
        })
    }
}

impl TarsEncode for ApplyTokenRequest {
    fn encode(&self, buf: &mut Buffer, tag: u8) -> Result<()> {
        buf.write_struct_begin(tag)?;
        self.write_to(buf)?;
        buf.write_struct_end()
    }
}

impl TarsDecode for ApplyTokenRequest {
    fn decode(reader: &mut Reader, tag: u8, require: bool) -> Result<Self> {
        if !reader.read_struct_begin(tag, require)? {
            return Ok(Self::default());
        }
        let val = Self::read_from(reader)?;
        reader.read_struct_end()?;
        Ok(val)
    }
}

impl TarsStruct for ApplyTokenRequest {
    fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        ApplyTokenRequest::encode(self, buf)
    }

    fn read_from(reader: &mut Reader) -> Result<Self> {
        ApplyTokenRequest::decode(reader)
    }
}

/// Apply token response (`ApplyTokenResponse` in `AuthF.tars`)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplyTokenResponse {
    pub s_key: TokenKey, // tag 1, require
    pub s_token: String, // tag 2, require
}

impl ApplyTokenResponse {
    pub fn encode(&self, buf: &mut Buffer) -> Result<()> {
        <TokenKey as TarsEncode>::encode(&self.s_key, buf, 1)?;
        buf.write_string(&self.s_token, 2)?;
        Ok(())
    }

    pub fn decode(reader: &mut Reader) -> Result<Self> {
        Ok(Self {
            s_key: <TokenKey as TarsDecode>::decode(reader, 1, true)?,
            s_token: reader.read_string(2, true)?,
        })
    }
}

impl TarsEncode for ApplyTokenResponse {
    fn encode(&self, buf: &mut Buffer, tag: u8) -> Result<()> {
        buf.write_struct_begin(tag)?;
        self.write_to(buf)?;
        buf.write_struct_end()
    }
}

impl TarsDecode for ApplyTokenResponse {
    fn decode(reader: &mut Reader, tag: u8, require: bool) -> Result<Self> {
        if !reader.read_struct_begin(tag, require)? {
            return Ok(Self::default());
        }
        let val = Self::read_from(reader)?;
        reader.read_struct_end()?;
        Ok(val)
    }
}

impl TarsStruct for ApplyTokenResponse {
    fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        ApplyTokenResponse::encode(self, buf)
    }

    fn read_from(reader: &mut Reader) -> Result<Self> {
        ApplyTokenResponse::decode(reader)
    }
}

/// Delete token request (`DeleteTokenRequest` in `AuthF.tars`)
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DeleteTokenRequest {
    pub s_key: TokenKey, // tag 1, require
}

impl DeleteTokenRequest {
    pub fn encode(&self, buf: &mut Buffer) -> Result<()> {
        <TokenKey as TarsEncode>::encode(&self.s_key, buf, 1)
    }

    pub fn decode(reader: &mut Reader) -> Result<Self> {
        Ok(Self {
            s_key: <TokenKey as TarsDecode>::decode(reader, 1, true)?,
        })
    }
}

impl TarsEncode for DeleteTokenRequest {
    fn encode(&self, buf: &mut Buffer, tag: u8) -> Result<()> {
        buf.write_struct_begin(tag)?;
        self.write_to(buf)?;
        buf.write_struct_end()
    }
}

impl TarsDecode for DeleteTokenRequest {
    fn decode(reader: &mut Reader, tag: u8, require: bool) -> Result<Self> {
        if !reader.read_struct_begin(tag, require)? {
            return Ok(Self::default());
        }
        let val = Self::read_from(reader)?;
        reader.read_struct_end()?;
        Ok(val)
    }
}

impl TarsStruct for DeleteTokenRequest {
    fn write_to(&self, buf: &mut Buffer) -> Result<()> {
        DeleteTokenRequest::encode(self, buf)
    }

    fn read_from(reader: &mut Reader) -> Result<Self> {
        DeleteTokenRequest::decode(reader)
    }
}

/// Auth interface methods (`AuthF.tars`)
pub const AUTH_PROCESS: &str = "authProcess";
pub const AUTH_GET_TOKENS: &str = "getTokens";
pub const AUTH_APPLY_TOKEN: &str = "applyToken";
pub const AUTH_DELETE_TOKEN: &str = "deleteToken";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_basic_auth_package_default_hash_method_preserved() {
        let pkg = BasicAuthPackage {
            s_obj_name: "App.Server.Obj".into(),
            s_access_key: "ak".into(),
            i_time: 1_700_000_000,
            ..Default::default()
        };
        assert_eq!(pkg.s_hash_method, "sha1");

        let mut buf = Buffer::new();
        pkg.encode(&mut buf).unwrap();
        let decoded = BasicAuthPackage::decode(&mut Reader::new(buf.as_bytes())).unwrap();
        assert_eq!(decoded, pkg);
        assert_eq!(decoded.s_hash_method, "sha1");
    }

    #[test]
    fn test_auth_request_and_token_response_roundtrip() {
        let req = AuthRequest {
            s_key: TokenKey {
                s_application: "App".into(),
                s_server: "Srv".into(),
                s_obj_name: "App.Srv.Obj".into(),
            },
            s_token: "tok-123".into(),
        };
        let mut buf = Buffer::new();
        req.encode(&mut buf).unwrap();
        let decoded = AuthRequest::decode(&mut Reader::new(buf.as_bytes())).unwrap();
        assert_eq!(decoded, req);

        let mut tokens = HashMap::new();
        tokens.insert("Caller.Srv".into(), "secret".into());
        let rsp = TokenResponse {
            s_obj_name: "App.Srv.Obj".into(),
            m_tokens: tokens,
        };
        let mut buf = Buffer::new();
        rsp.encode(&mut buf).unwrap();
        let decoded = TokenResponse::decode(&mut Reader::new(buf.as_bytes())).unwrap();
        assert_eq!(decoded, rsp);
    }
}
