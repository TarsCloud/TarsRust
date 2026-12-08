//! Pure-Rust decryption for password-protected PEM private keys
//!
//! Supports both:
//! 1. Traditional OpenSSL PEM encryption (`Proc-Type: 4,ENCRYPTED` + `DEK-Info`),
//!    matching Go's `x509.DecryptPEMBlock` used in `TarsGo/tars/util/ssl/ssl.go:99-129`:
//!    `AES-128-CBC`, `AES-192-CBC`, `AES-256-CBC`, `DES-EDE3-CBC`, `DES-CBC`.
//! 2. Modern PKCS#8 `ENCRYPTED PRIVATE KEY` (RFC 5208 / PBES2 with PBKDF2-HMAC-SHA1/SHA256
//!    and `AES-128-CBC`, `AES-192-CBC`, `AES-256-CBC`, `DES-EDE3-CBC`).

use tars_core::{Result, TarsError};

/// Decrypt PEM data if encrypted, returning unencrypted PEM bytes.
/// If the PEM is not encrypted, returns a copy of `pem_data` unchanged
/// (matching `TarsGo/tars/util/ssl/ssl.go:99-129`).
pub fn decrypt_pem_data(pem_data: &[u8], password: &[u8]) -> Result<Vec<u8>> {
    let text = std::str::from_utf8(pem_data)
        .map_err(|e| TarsError::Config(format!("PEM file is not valid UTF-8: {}", e)))?;

    let (label, headers, body_b64) = parse_first_pem_block(text)
        .ok_or_else(|| TarsError::Config("No PEM block found".into()))?;

    // Case 1: PKCS#8 ENCRYPTED PRIVATE KEY
    if label == "ENCRYPTED PRIVATE KEY" {
        if password.is_empty() {
            return Err(TarsError::Config(
                "Encrypted PKCS#8 private key requires a password".into(),
            ));
        }
        let der = base64_decode(&body_b64)?;
        let decrypted_der = decrypt_pkcs8_pbes2(&der, password)?;
        return Ok(encode_pem("PRIVATE KEY", &decrypted_der));
    }

    // Case 2: Traditional OpenSSL PEM encryption (Proc-Type: 4,ENCRYPTED + DEK-Info)
    let is_encrypted = headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case("Proc-Type") && v.to_ascii_uppercase().contains("ENCRYPTED")
    });
    if !is_encrypted {
        return Ok(pem_data.to_vec());
    }

    if password.is_empty() {
        return Err(TarsError::Config(
            "Encrypted PEM private key requires a password".into(),
        ));
    }

    let dek_info = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("DEK-Info"))
        .map(|(_, v)| v.as_str())
        .ok_or_else(|| TarsError::Config("Encrypted PEM missing DEK-Info header".into()))?;

    let (cipher_name, iv_hex) = dek_info
        .split_once(',')
        .ok_or_else(|| TarsError::Config(format!("Malformed DEK-Info header: {}", dek_info)))?;

    let cipher = Cipher::from_name(cipher_name.trim())?;
    let iv = hex_decode(iv_hex.trim())?;
    if iv.len() != cipher.block_size() {
        return Err(TarsError::Config(format!(
            "Invalid IV length {} for cipher {} (expected {})",
            iv.len(),
            cipher_name,
            cipher.block_size()
        )));
    }

    let ciphertext = base64_decode(&body_b64)?;
    let salt = &iv[..iv.len().min(8)];
    let key = evp_bytes_to_key_md5(password, salt, cipher.key_len());
    let plaintext = decrypt_cbc(cipher, &key, &iv, &ciphertext)?;

    Ok(encode_pem(&label, &plaintext))
}

#[derive(Clone, Copy, Debug)]
enum Cipher {
    Aes128Cbc,
    Aes192Cbc,
    Aes256Cbc,
    DesEde3Cbc,
    DesCbc,
}

impl Cipher {
    fn from_name(name: &str) -> Result<Self> {
        match name.to_ascii_uppercase().as_str() {
            "AES-128-CBC" => Ok(Self::Aes128Cbc),
            "AES-192-CBC" => Ok(Self::Aes192Cbc),
            "AES-256-CBC" => Ok(Self::Aes256Cbc),
            "DES-EDE3-CBC" => Ok(Self::DesEde3Cbc),
            "DES-CBC" => Ok(Self::DesCbc),
            other => Err(TarsError::Config(format!(
                "Unsupported PEM encryption cipher: {}",
                other
            ))),
        }
    }

    fn key_len(self) -> usize {
        match self {
            Self::Aes128Cbc => 16,
            Self::Aes192Cbc => 24,
            Self::Aes256Cbc => 32,
            Self::DesEde3Cbc => 24,
            Self::DesCbc => 8,
        }
    }

    fn block_size(self) -> usize {
        match self {
            Self::Aes128Cbc | Self::Aes192Cbc | Self::Aes256Cbc => 16,
            Self::DesEde3Cbc | Self::DesCbc => 8,
        }
    }
}

fn parse_first_pem_block(text: &str) -> Option<(String, Vec<(String, String)>, String)> {
    let mut lines = text.lines();
    let label = loop {
        let line = lines.next()?.trim();
        if let Some(rest) = line.strip_prefix("-----BEGIN ") {
            if let Some(lbl) = rest.strip_suffix("-----") {
                break lbl.trim().to_string();
            }
        }
    };

    let end_marker = format!("-----END {}-----", label);
    let mut headers = Vec::new();
    let mut body = String::new();
    let mut in_headers = true;

    for raw_line in lines {
        let line = raw_line.trim();
        if line == end_marker {
            return Some((label, headers, body));
        }
        if line.is_empty() {
            in_headers = false;
            continue;
        }
        if in_headers {
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
                continue;
            }
            in_headers = false;
        }
        body.push_str(line);
    }

    None
}

fn encode_pem(label: &str, der: &[u8]) -> Vec<u8> {
    let b64 = base64_encode(der);
    let mut out = String::with_capacity(b64.len() + label.len() * 2 + 64);
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out.into_bytes()
}

fn hex_decode(s: &str) -> Result<Vec<u8>> {
    if s.len() % 2 != 0 {
        return Err(TarsError::Config("Invalid hex length in DEK-Info IV".into()));
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = hex_val(bytes[i])?;
        let lo = hex_val(bytes[i + 1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

fn hex_val(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(TarsError::Config("Invalid hex character in DEK-Info IV".into())),
    }
}

fn base64_decode(s: &str) -> Result<Vec<u8>> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() % 4 != 0 {
        return Err(TarsError::Config("Invalid base64 length in PEM block".into()));
    }
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    for chunk in clean.chunks(4) {
        let v0 = b64_val(chunk[0])?;
        let v1 = b64_val(chunk[1])?;
        out.push((v0 << 2) | (v1 >> 4));
        if chunk[2] != b'=' {
            let v2 = b64_val(chunk[2])?;
            out.push((v1 << 4) | (v2 >> 2));
            if chunk[3] != b'=' {
                let v3 = b64_val(chunk[3])?;
                out.push((v2 << 6) | v3);
            }
        }
    }
    Ok(out)
}

fn b64_val(b: u8) -> Result<u8> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(TarsError::Config("Invalid base64 character in PEM block".into())),
    }
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((data.len() + 2) / 3 * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// OpenSSL legacy `EVP_BytesToKey` with MD5 (count = 1).
fn evp_bytes_to_key_md5(password: &[u8], salt: &[u8], key_len: usize) -> Vec<u8> {
    let mut derived = Vec::with_capacity(key_len + 16);
    let mut prev: Vec<u8> = Vec::new();
    while derived.len() < key_len {
        let mut input = Vec::with_capacity(prev.len() + password.len() + salt.len());
        input.extend_from_slice(&prev);
        input.extend_from_slice(password);
        input.extend_from_slice(salt);
        let digest = md5_digest(&input);
        derived.extend_from_slice(&digest);
        prev = digest.to_vec();
    }
    derived.truncate(key_len);
    derived
}

fn decrypt_cbc(cipher: Cipher, key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let bs = cipher.block_size();
    if ciphertext.is_empty() || ciphertext.len() % bs != 0 {
        return Err(TarsError::Config(
            "Invalid ciphertext length for CBC decryption".into(),
        ));
    }

    let mut out = Vec::with_capacity(ciphertext.len());
    let mut prev_block = iv.to_vec();

    match cipher {
        Cipher::Aes128Cbc | Cipher::Aes192Cbc | Cipher::Aes256Cbc => {
            let aes = AesKey::new(key)?;
            for block in ciphertext.chunks_exact(16) {
                let mut dec = [0u8; 16];
                dec.copy_from_slice(block);
                aes.decrypt_block(&mut dec);
                for i in 0..16 {
                    dec[i] ^= prev_block[i];
                }
                out.extend_from_slice(&dec);
                prev_block.copy_from_slice(block);
            }
        }
        Cipher::DesCbc => {
            let ks = des_key_schedule(&key[0..8]);
            for block in ciphertext.chunks_exact(8) {
                let mut dec = des_block(block, &ks, true);
                for i in 0..8 {
                    dec[i] ^= prev_block[i];
                }
                out.extend_from_slice(&dec);
                prev_block.copy_from_slice(block);
            }
        }
        Cipher::DesEde3Cbc => {
            let ks1 = des_key_schedule(&key[0..8]);
            let ks2 = des_key_schedule(&key[8..16]);
            let ks3 = des_key_schedule(&key[16..24]);
            for block in ciphertext.chunks_exact(8) {
                let b1 = des_block(block, &ks3, true);
                let b2 = des_block(&b1, &ks2, false);
                let mut dec = des_block(&b2, &ks1, true);
                for i in 0..8 {
                    dec[i] ^= prev_block[i];
                }
                out.extend_from_slice(&dec);
                prev_block.copy_from_slice(block);
            }
        }
    }

    pkcs7_unpad(&mut out, bs)?;
    Ok(out)
}

fn pkcs7_unpad(buf: &mut Vec<u8>, block_size: usize) -> Result<()> {
    let Some(&pad) = buf.last() else {
        return Err(TarsError::Config("Empty decrypted PEM payload".into()));
    };
    let pad_len = pad as usize;
    if pad_len == 0 || pad_len > block_size || pad_len > buf.len() {
        return Err(TarsError::Config(
            "Failed to decrypt PEM key (invalid password or corrupted padding)".into(),
        ));
    }
    if !buf[buf.len() - pad_len..].iter().all(|&b| b == pad) {
        return Err(TarsError::Config(
            "Failed to decrypt PEM key (invalid password or corrupted padding)".into(),
        ));
    }
    buf.truncate(buf.len() - pad_len);
    Ok(())
}

// ============================================================================
// PKCS#8 PBES2 (RFC 5208 / RFC 8018) decoder
// ============================================================================

const OID_PBES2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
const OID_PBKDF2: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0c];
const OID_HMAC_SHA1: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x07];
const OID_HMAC_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x09];
const OID_AES128_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x02];
const OID_AES192_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x16];
const OID_AES256_CBC: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];
const OID_DES_EDE3_CBC: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x03, 0x07];

#[derive(Clone, Copy)]
enum Prf {
    HmacSha1,
    HmacSha256,
}

fn decrypt_pkcs8_pbes2(der: &[u8], password: &[u8]) -> Result<Vec<u8>> {
    let (seq, _) = read_der_tlv(der, 0x30)?;
    let (alg_seq, rest) = read_der_tlv(seq, 0x30)?;
    let (encrypted_data, _) = read_der_tlv(rest, 0x04)?;

    let (alg_oid, alg_params) = read_der_tlv(alg_seq, 0x06)?;
    if alg_oid != OID_PBES2 {
        return Err(TarsError::Config(
            "Unsupported PKCS#8 encryption algorithm (only PBES2 is supported)".into(),
        ));
    }

    let (pbes2_params, _) = read_der_tlv(alg_params, 0x30)?;
    let (kdf_seq, enc_seq_bytes) = read_der_tlv(pbes2_params, 0x30)?;
    let (enc_seq, _) = read_der_tlv(enc_seq_bytes, 0x30)?;

    // Parse KDF (PBKDF2)
    let (kdf_oid, kdf_params_bytes) = read_der_tlv(kdf_seq, 0x06)?;
    if kdf_oid != OID_PBKDF2 {
        return Err(TarsError::Config(
            "Unsupported PBES2 KDF (only PBKDF2 is supported)".into(),
        ));
    }
    let (kdf_params, _) = read_der_tlv(kdf_params_bytes, 0x30)?;
    let (salt, rem) = read_der_tlv(kdf_params, 0x04)?;
    let (iter_bytes, mut rem) = read_der_tlv(rem, 0x02)?;
    let iterations = der_uint(iter_bytes)?;

    // Optional keyLength INTEGER
    let mut explicit_key_len: Option<usize> = None;
    if !rem.is_empty() && rem[0] == 0x02 {
        let (kl_bytes, next) = read_der_tlv(rem, 0x02)?;
        explicit_key_len = Some(der_uint(kl_bytes)? as usize);
        rem = next;
    }

    // Optional PRF AlgorithmIdentifier (default HMAC-SHA1)
    let prf = if !rem.is_empty() && rem[0] == 0x30 {
        let (prf_seq, _) = read_der_tlv(rem, 0x30)?;
        let (prf_oid, _) = read_der_tlv(prf_seq, 0x06)?;
        if prf_oid == OID_HMAC_SHA1 {
            Prf::HmacSha1
        } else if prf_oid == OID_HMAC_SHA256 {
            Prf::HmacSha256
        } else {
            return Err(TarsError::Config("Unsupported PBKDF2 PRF algorithm".into()));
        }
    } else {
        Prf::HmacSha1
    };

    // Parse encryption scheme
    let (enc_oid, enc_params) = read_der_tlv(enc_seq, 0x06)?;
    let cipher = if enc_oid == OID_AES128_CBC {
        Cipher::Aes128Cbc
    } else if enc_oid == OID_AES192_CBC {
        Cipher::Aes192Cbc
    } else if enc_oid == OID_AES256_CBC {
        Cipher::Aes256Cbc
    } else if enc_oid == OID_DES_EDE3_CBC {
        Cipher::DesEde3Cbc
    } else {
        return Err(TarsError::Config("Unsupported PBES2 encryption cipher".into()));
    };

    let (iv, _) = read_der_tlv(enc_params, 0x04)?;
    if iv.len() != cipher.block_size() {
        return Err(TarsError::Config("Invalid IV length in PKCS#8 PBES2".into()));
    }

    let key_len = explicit_key_len.unwrap_or_else(|| cipher.key_len());
    let key = pbkdf2(prf, password, salt, iterations, key_len);
    decrypt_cbc(cipher, &key, iv, encrypted_data)
}

fn read_der_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8])> {
    if input.len() < 2 || input[0] != expected_tag {
        return Err(TarsError::Config(format!(
            "ASN.1 DER parse error: expected tag 0x{:02x}",
            expected_tag
        )));
    }
    let len_byte = input[1];
    let (len, header_len) = if len_byte < 0x80 {
        (len_byte as usize, 2)
    } else {
        let num_bytes = (len_byte & 0x7f) as usize;
        if num_bytes == 0 || num_bytes > 4 || input.len() < 2 + num_bytes {
            return Err(TarsError::Config("Invalid ASN.1 DER length".into()));
        }
        let mut l = 0usize;
        for &b in &input[2..2 + num_bytes] {
            l = (l << 8) | (b as usize);
        }
        (l, 2 + num_bytes)
    };
    if input.len() < header_len + len {
        return Err(TarsError::Config("Truncated ASN.1 DER element".into()));
    }
    Ok((&input[header_len..header_len + len], &input[header_len + len..]))
}

fn der_uint(bytes: &[u8]) -> Result<u32> {
    let mut val = 0u64;
    for &b in bytes {
        val = (val << 8) | (b as u64);
    }
    u32::try_from(val).map_err(|_| TarsError::Config("ASN.1 integer overflow".into()))
}

fn pbkdf2(prf: Prf, password: &[u8], salt: &[u8], iterations: u32, dk_len: usize) -> Vec<u8> {
    let hash_len = match prf {
        Prf::HmacSha1 => 20,
        Prf::HmacSha256 => 32,
    };
    let blocks = (dk_len + hash_len - 1) / hash_len;
    let mut out = Vec::with_capacity(blocks * hash_len);
    for block_idx in 1..=(blocks as u32) {
        let mut msg = Vec::with_capacity(salt.len() + 4);
        msg.extend_from_slice(salt);
        msg.extend_from_slice(&block_idx.to_be_bytes());
        let mut u = hmac(prf, password, &msg);
        let mut t = u.clone();
        for _ in 1..iterations {
            u = hmac(prf, password, &u);
            for (ti, ui) in t.iter_mut().zip(u.iter()) {
                *ti ^= *ui;
            }
        }
        out.extend_from_slice(&t);
    }
    out.truncate(dk_len);
    out
}

fn hmac(prf: Prf, key: &[u8], data: &[u8]) -> Vec<u8> {
    let block_size = 64;
    let mut k = if key.len() > block_size {
        match prf {
            Prf::HmacSha1 => sha1_digest(key).to_vec(),
            Prf::HmacSha256 => sha256_digest(key).to_vec(),
        }
    } else {
        key.to_vec()
    };
    k.resize(block_size, 0);

    let mut ipad = vec![0x36u8; block_size];
    let mut opad = vec![0x5cu8; block_size];
    for i in 0..block_size {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }

    let mut inner = Vec::with_capacity(block_size + data.len());
    inner.extend_from_slice(&ipad);
    inner.extend_from_slice(data);
    let inner_hash = match prf {
        Prf::HmacSha1 => sha1_digest(&inner).to_vec(),
        Prf::HmacSha256 => sha256_digest(&inner).to_vec(),
    };

    let mut outer = Vec::with_capacity(block_size + inner_hash.len());
    outer.extend_from_slice(&opad);
    outer.extend_from_slice(&inner_hash);
    match prf {
        Prf::HmacSha1 => sha1_digest(&outer).to_vec(),
        Prf::HmacSha256 => sha256_digest(&outer).to_vec(),
    }
}

// ============================================================================
// MD5 (RFC 1321)
// ============================================================================

fn md5_digest(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
        0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
        0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
        0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
        0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
        0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
        0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
        0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];

    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

// ============================================================================
// SHA-1 (FIPS 180-4) & SHA-256 (FIPS 180-4)
// ============================================================================

fn sha1_digest(input: &[u8]) -> [u8; 20] {
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h0: u32 = 0x67452301;
    let mut h1: u32 = 0xefcdab89;
    let mut h2: u32 = 0x98badcfe;
    let mut h3: u32 = 0x10325476;
    let mut h4: u32 = 0xc3d2e1f0;

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdcu32),
                _ => (b ^ c ^ d, 0xca62c1d6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn sha256_digest(input: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];

    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        for (hi, v) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *hi = hi.wrapping_add(v);
        }
    }

    let mut out = [0u8; 32];
    for i in 0..8 {
        out[4 * i..4 * i + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

// ============================================================================
// AES-128 / AES-192 / AES-256 (FIPS 197) Decryption
// ============================================================================

const AES_SBOX: [u8; 256] = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

const AES_INV_SBOX: [u8; 256] = [
    0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
    0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
    0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
    0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
    0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
    0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
    0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
    0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
    0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
    0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
    0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
    0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
    0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
    0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
    0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
    0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d,
];

const AES_RCON: [u8; 11] = [0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

struct AesKey {
    round_keys: Vec<[u8; 16]>,
    nr: usize,
}

impl AesKey {
    fn new(key: &[u8]) -> Result<Self> {
        let (nk, nr) = match key.len() {
            16 => (4, 10),
            24 => (6, 12),
            32 => (8, 14),
            _ => return Err(TarsError::Config("Invalid AES key length".into())),
        };
        let total_words = 4 * (nr + 1);
        let mut w = vec![[0u8; 4]; total_words];
        for i in 0..nk {
            w[i].copy_from_slice(&key[4 * i..4 * i + 4]);
        }
        for i in nk..total_words {
            let mut temp = w[i - 1];
            if i % nk == 0 {
                temp.rotate_left(1);
                for b in &mut temp {
                    *b = AES_SBOX[*b as usize];
                }
                temp[0] ^= AES_RCON[i / nk];
            } else if nk > 6 && i % nk == 4 {
                for b in &mut temp {
                    *b = AES_SBOX[*b as usize];
                }
            }
            for j in 0..4 {
                w[i][j] = w[i - nk][j] ^ temp[j];
            }
        }
        let mut round_keys = Vec::with_capacity(nr + 1);
        for r in 0..=nr {
            let mut rk = [0u8; 16];
            for c in 0..4 {
                rk[4 * c..4 * c + 4].copy_from_slice(&w[4 * r + c]);
            }
            round_keys.push(rk);
        }
        Ok(Self { round_keys, nr })
    }

    fn decrypt_block(&self, state: &mut [u8; 16]) {
        add_round_key(state, &self.round_keys[self.nr]);
        for r in (1..self.nr).rev() {
            inv_shift_rows(state);
            inv_sub_bytes(state);
            add_round_key(state, &self.round_keys[r]);
            inv_mix_columns(state);
        }
        inv_shift_rows(state);
        inv_sub_bytes(state);
        add_round_key(state, &self.round_keys[0]);
    }
}

fn add_round_key(s: &mut [u8; 16], rk: &[u8; 16]) {
    for i in 0..16 {
        s[i] ^= rk[i];
    }
}

fn inv_sub_bytes(s: &mut [u8; 16]) {
    for b in s.iter_mut() {
        *b = AES_INV_SBOX[*b as usize];
    }
}

fn inv_shift_rows(s: &mut [u8; 16]) {
    // Column-major state: index = col*4 + row
    // Row 1: shift right by 1
    let t = s[13];
    s[13] = s[9];
    s[9] = s[5];
    s[5] = s[1];
    s[1] = t;
    // Row 2: shift right by 2
    s.swap(2, 10);
    s.swap(6, 14);
    // Row 3: shift right by 3 (= left by 1)
    let t = s[3];
    s[3] = s[7];
    s[7] = s[11];
    s[11] = s[15];
    s[15] = t;
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = a & 0x80;
        a <<= 1;
        if hi != 0 {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

fn inv_mix_columns(s: &mut [u8; 16]) {
    for c in 0..4 {
        let i = c * 4;
        let (s0, s1, s2, s3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
        s[i] = gf_mul(s0, 0x0e) ^ gf_mul(s1, 0x0b) ^ gf_mul(s2, 0x0d) ^ gf_mul(s3, 0x09);
        s[i + 1] = gf_mul(s0, 0x09) ^ gf_mul(s1, 0x0e) ^ gf_mul(s2, 0x0b) ^ gf_mul(s3, 0x0d);
        s[i + 2] = gf_mul(s0, 0x0d) ^ gf_mul(s1, 0x09) ^ gf_mul(s2, 0x0e) ^ gf_mul(s3, 0x0b);
        s[i + 3] = gf_mul(s0, 0x0b) ^ gf_mul(s1, 0x0d) ^ gf_mul(s2, 0x09) ^ gf_mul(s3, 0x0e);
    }
}

// ============================================================================
// DES / 3DES (FIPS 46-3) for legacy OpenSSL DES-CBC / DES-EDE3-CBC PEM keys
// ============================================================================

const DES_IP: [u8; 64] = [
    58,50,42,34,26,18,10,2, 60,52,44,36,28,20,12,4,
    62,54,46,38,30,22,14,6, 64,56,48,40,32,24,16,8,
    57,49,41,33,25,17, 9,1, 59,51,43,35,27,19,11,3,
    61,53,45,37,29,21,13,5, 63,55,47,39,31,23,15,7,
];

const DES_FP: [u8; 64] = [
    40,8,48,16,56,24,64,32, 39,7,47,15,55,23,63,31,
    38,6,46,14,54,22,62,30, 37,5,45,13,53,21,61,29,
    36,4,44,12,52,20,60,28, 35,3,43,11,51,19,59,27,
    34,2,42,10,50,18,58,26, 33,1,41, 9,49,17,57,25,
];

const DES_E: [u8; 48] = [
    32, 1, 2, 3, 4, 5,  4, 5, 6, 7, 8, 9,
     8, 9,10,11,12,13, 12,13,14,15,16,17,
    16,17,18,19,20,21, 20,21,22,23,24,25,
    24,25,26,27,28,29, 28,29,30,31,32, 1,
];

const DES_P: [u8; 32] = [
    16, 7,20,21,29,12,28,17,  1,15,23,26, 5,18,31,10,
     2, 8,24,14,32,27, 3, 9, 19,13,30, 6,22,11, 4,25,
];

const DES_PC1: [u8; 56] = [
    57,49,41,33,25,17, 9,  1,58,50,42,34,26,18,
    10, 2,59,51,43,35,27, 19,11, 3,60,52,44,36,
    63,55,47,39,31,23,15,  7,62,54,46,38,30,22,
    14, 6,61,53,45,37,29, 21,13, 5,28,20,12, 4,
];

const DES_PC2: [u8; 48] = [
    14,17,11,24, 1, 5,  3,28,15, 6,21,10,
    23,19,12, 4,26, 8, 16, 7,27,20,13, 2,
    41,52,31,37,47,55, 30,40,51,45,33,48,
    44,49,39,56,34,53, 46,42,50,36,29,32,
];

const DES_SHIFTS: [u32; 16] = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1];

const DES_SBOX: [[u8; 64]; 8] = [
    [14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7, 0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8,
     4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0, 15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13],
    [15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10, 3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5,
     0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15, 13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9],
    [10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8, 13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1,
     13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7, 1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12],
    [7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15, 13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9,
     10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4, 3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14],
    [2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9, 14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6,
     4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14, 11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3],
    [12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11, 10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8,
     9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6, 4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13],
    [4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1, 13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6,
     1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2, 6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12],
    [13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7, 1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2,
     7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8, 2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11],
];

fn permute(input: u64, in_bits: u32, table: &[u8]) -> u64 {
    let mut out = 0u64;
    for &pos in table {
        let bit = (input >> (in_bits - pos as u32)) & 1;
        out = (out << 1) | bit;
    }
    out
}

fn des_key_schedule(key: &[u8]) -> [u64; 16] {
    let k64 = u64::from_be_bytes([key[0], key[1], key[2], key[3], key[4], key[5], key[6], key[7]]);
    let k56 = permute(k64, 64, &DES_PC1);
    let mut c = (k56 >> 28) & 0x0fff_ffff;
    let mut d = k56 & 0x0fff_ffff;
    let mut subkeys = [0u64; 16];
    for i in 0..16 {
        let s = DES_SHIFTS[i];
        c = ((c << s) | (c >> (28 - s))) & 0x0fff_ffff;
        d = ((d << s) | (d >> (28 - s))) & 0x0fff_ffff;
        let cd = (c << 28) | d;
        subkeys[i] = permute(cd, 56, &DES_PC2);
    }
    subkeys
}

fn des_feistel(r: u32, subkey: u64) -> u32 {
    let expanded = permute(r as u64, 32, &DES_E) ^ subkey;
    let mut out = 0u32;
    for i in 0..8 {
        let chunk = ((expanded >> (42 - 6 * i)) & 0x3f) as usize;
        let row = ((chunk & 0x20) >> 4) | (chunk & 1);
        let col = (chunk >> 1) & 0x0f;
        let val = DES_SBOX[i][row * 16 + col] as u32;
        out = (out << 4) | val;
    }
    permute(out as u64, 32, &DES_P) as u32
}

fn des_block(input: &[u8], subkeys: &[u64; 16], decrypt: bool) -> [u8; 8] {
    let b64 = u64::from_be_bytes([
        input[0], input[1], input[2], input[3], input[4], input[5], input[6], input[7],
    ]);
    let ip = permute(b64, 64, &DES_IP);
    let mut l = (ip >> 32) as u32;
    let mut r = ip as u32;
    for i in 0..16 {
        let sk = if decrypt { subkeys[15 - i] } else { subkeys[i] };
        let next_r = l ^ des_feistel(r, sk);
        l = r;
        r = next_r;
    }
    let pre_out = ((r as u64) << 32) | (l as u64);
    permute(pre_out, 64, &DES_FP).to_be_bytes()
}
