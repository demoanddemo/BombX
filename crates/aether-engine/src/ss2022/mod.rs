//! Shadowsocks AEAD-2022 (SIP022) outbound implementation (M2a T6).
//!
//! Supports:
//! - `2022-blake3-aes-128-gcm`
//! - `2022-blake3-aes-256-gcm`
//! - `2022-blake3-chacha20-poly1305`

pub mod classic;
pub mod tcp;
pub mod udp;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};

use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit as BlockKeyInit};
use aes_gcm::{Aes128Gcm, Aes256Gcm, Nonce, aead::Aead};
use chacha20poly1305::{ChaCha20Poly1305, XChaCha20Poly1305, XNonce};

use crate::EngineError;
use crate::outbound::TargetAddr;

pub use classic::ClassicSsOutbound;
pub use tcp::{Ss2022Outbound, Ss2022Stream};
pub use udp::Ss2022UdpSocket;

pub const SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";
pub const HEADER_TYPE_CLIENT: u8 = 0;
pub const HEADER_TYPE_SERVER: u8 = 1;
pub const AEAD_TAG_LEN: usize = 16;
pub const MAX_CHUNK_LEN: usize = 0x3FFF;
pub const MAX_TIMESTAMP_DIFF_SECS: u64 = 30;

/// Supported Shadowsocks AEAD-2022 cipher suites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ss2022Cipher {
    Blake3Aes128Gcm,
    Blake3Aes256Gcm,
    Blake3ChaCha20Poly1305,
}

impl Ss2022Cipher {
    /// Parses a Shadowsocks 2022 method name.
    pub fn from_method(method: &str) -> Result<Self, EngineError> {
        match method.trim().to_ascii_lowercase().as_str() {
            "2022-blake3-aes-128-gcm" => Ok(Self::Blake3Aes128Gcm),
            "2022-blake3-aes-256-gcm" => Ok(Self::Blake3Aes256Gcm),
            "2022-blake3-chacha20-poly1305" => Ok(Self::Blake3ChaCha20Poly1305),
            other => Err(EngineError::OutboundFailed(format!(
                "unsupported SS-2022 method '{other}'"
            ))),
        }
    }

    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Blake3Aes128Gcm => 16,
            Self::Blake3Aes256Gcm | Self::Blake3ChaCha20Poly1305 => 32,
        }
    }

    #[must_use]
    pub const fn salt_len(self) -> usize {
        self.key_len()
    }
}

/// Derives a SIP022 session subkey using `blake3::derive_key`.
#[must_use]
pub fn derive_session_subkey(cipher: Ss2022Cipher, psk: &[u8], salt: &[u8]) -> Vec<u8> {
    let mut material = Vec::with_capacity(psk.len() + salt.len());
    material.extend_from_slice(psk);
    material.extend_from_slice(salt);
    let derived = blake3::derive_key(SUBKEY_CONTEXT, &material);
    derived[..cipher.key_len()].to_vec()
}

/// Encrypts `plaintext` with the given SIP022 cipher, subkey, and 12-byte nonce.
pub fn aead_encrypt(
    cipher: Ss2022Cipher,
    key: &[u8],
    nonce: &[u8; 12],
    plaintext: &[u8],
) -> Result<Vec<u8>, EngineError> {
    let n = Nonce::from_slice(nonce);
    match cipher {
        Ss2022Cipher::Blake3Aes128Gcm => {
            let c = Aes128Gcm::new_from_slice(key)
                .map_err(|_| EngineError::OutboundFailed("invalid aes-128 key".into()))?;
            c.encrypt(n, plaintext)
                .map_err(|_| EngineError::OutboundFailed("aes-128-gcm encrypt failed".into()))
        }
        Ss2022Cipher::Blake3Aes256Gcm => {
            let c = Aes256Gcm::new_from_slice(key)
                .map_err(|_| EngineError::OutboundFailed("invalid aes-256 key".into()))?;
            c.encrypt(n, plaintext)
                .map_err(|_| EngineError::OutboundFailed("aes-256-gcm encrypt failed".into()))
        }
        Ss2022Cipher::Blake3ChaCha20Poly1305 => {
            let c = ChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| EngineError::OutboundFailed("invalid chacha20 key".into()))?;
            c.encrypt(n, plaintext)
                .map_err(|_| EngineError::OutboundFailed("chacha20 encrypt failed".into()))
        }
    }
}

/// Decrypts `ciphertext` with the given SIP022 cipher, subkey, and 12-byte nonce.
pub fn aead_decrypt(
    cipher: Ss2022Cipher,
    key: &[u8],
    nonce: &[u8; 12],
    ciphertext: &[u8],
) -> Result<Vec<u8>, EngineError> {
    let n = Nonce::from_slice(nonce);
    match cipher {
        Ss2022Cipher::Blake3Aes128Gcm => {
            let c = Aes128Gcm::new_from_slice(key)
                .map_err(|_| EngineError::OutboundFailed("invalid aes-128 key".into()))?;
            c.decrypt(n, ciphertext)
                .map_err(|_| EngineError::OutboundFailed("aes-128-gcm decrypt failed".into()))
        }
        Ss2022Cipher::Blake3Aes256Gcm => {
            let c = Aes256Gcm::new_from_slice(key)
                .map_err(|_| EngineError::OutboundFailed("invalid aes-256 key".into()))?;
            c.decrypt(n, ciphertext)
                .map_err(|_| EngineError::OutboundFailed("aes-256-gcm decrypt failed".into()))
        }
        Ss2022Cipher::Blake3ChaCha20Poly1305 => {
            let c = ChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| EngineError::OutboundFailed("invalid chacha20 key".into()))?;
            c.decrypt(n, ciphertext)
                .map_err(|_| EngineError::OutboundFailed("chacha20 decrypt failed".into()))
        }
    }
}

/// Encrypts a 16-byte SIP022 UDP separate header block using AES-128/256-ECB.
pub fn aes_ecb_encrypt_block(
    cipher: Ss2022Cipher,
    psk: &[u8],
    block: &mut [u8; 16],
) -> Result<(), EngineError> {
    let mut b = aes::Block::from(*block);
    match cipher {
        Ss2022Cipher::Blake3Aes128Gcm => {
            let c = aes::Aes128::new_from_slice(psk)
                .map_err(|_| EngineError::OutboundFailed("invalid aes-128 psk".into()))?;
            c.encrypt_block(&mut b);
        }
        Ss2022Cipher::Blake3Aes256Gcm => {
            let c = aes::Aes256::new_from_slice(psk)
                .map_err(|_| EngineError::OutboundFailed("invalid aes-256 psk".into()))?;
            c.encrypt_block(&mut b);
        }
        Ss2022Cipher::Blake3ChaCha20Poly1305 => {
            return Err(EngineError::OutboundFailed(
                "chacha20 uses XChaCha20, not AES-ECB".into(),
            ));
        }
    }
    block.copy_from_slice(&b);
    Ok(())
}

/// Decrypts a 16-byte SIP022 UDP separate header block using AES-128/256-ECB.
pub fn aes_ecb_decrypt_block(
    cipher: Ss2022Cipher,
    psk: &[u8],
    block: &mut [u8; 16],
) -> Result<(), EngineError> {
    let mut b = aes::Block::from(*block);
    match cipher {
        Ss2022Cipher::Blake3Aes128Gcm => {
            let c = aes::Aes128::new_from_slice(psk)
                .map_err(|_| EngineError::OutboundFailed("invalid aes-128 psk".into()))?;
            c.decrypt_block(&mut b);
        }
        Ss2022Cipher::Blake3Aes256Gcm => {
            let c = aes::Aes256::new_from_slice(psk)
                .map_err(|_| EngineError::OutboundFailed("invalid aes-256 psk".into()))?;
            c.decrypt_block(&mut b);
        }
        Ss2022Cipher::Blake3ChaCha20Poly1305 => {
            return Err(EngineError::OutboundFailed(
                "chacha20 uses XChaCha20, not AES-ECB".into(),
            ));
        }
    }
    block.copy_from_slice(&b);
    Ok(())
}

/// XChaCha20-Poly1305 encrypt for `2022-blake3-chacha20-poly1305` UDP packets.
pub fn xchacha_encrypt(
    psk: &[u8],
    nonce: &[u8; 24],
    plaintext: &[u8],
) -> Result<Vec<u8>, EngineError> {
    let c = XChaCha20Poly1305::new_from_slice(psk)
        .map_err(|_| EngineError::OutboundFailed("invalid xchacha20 psk".into()))?;
    c.encrypt(XNonce::from_slice(nonce), plaintext)
        .map_err(|_| EngineError::OutboundFailed("xchacha20 encrypt failed".into()))
}

/// XChaCha20-Poly1305 decrypt for `2022-blake3-chacha20-poly1305` UDP packets.
pub fn xchacha_decrypt(
    psk: &[u8],
    nonce: &[u8; 24],
    ciphertext: &[u8],
) -> Result<Vec<u8>, EngineError> {
    let c = XChaCha20Poly1305::new_from_slice(psk)
        .map_err(|_| EngineError::OutboundFailed("invalid xchacha20 psk".into()))?;
    c.decrypt(XNonce::from_slice(nonce), ciphertext)
        .map_err(|_| EngineError::OutboundFailed("xchacha20 decrypt failed".into()))
}

/// Increments a 12-byte little-endian AEAD nonce in place.
pub fn increment_nonce(nonce: &mut [u8; 12]) {
    for byte in nonce.iter_mut() {
        let (next, overflow) = byte.overflowing_add(1);
        *byte = next;
        if !overflow {
            break;
        }
    }
}

/// Fills `buf` with cryptographically secure random bytes.
pub fn fill_random(buf: &mut [u8]) -> Result<(), EngineError> {
    getrandom::getrandom(buf)
        .map_err(|e| EngineError::OutboundFailed(format!("OS RNG failed: {e}")))
}

/// Current Unix timestamp in seconds.
#[must_use]
pub fn unix_timestamp_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Decodes a Base64-encoded SS-2022 PSK and validates its exact key length.
pub fn decode_psk(cipher: Ss2022Cipher, psk_b64: &str) -> Result<Vec<u8>, EngineError> {
    let decoded = decode_base64(psk_b64)
        .ok_or_else(|| EngineError::OutboundFailed("invalid base64 PSK".into()))?;
    if decoded.len() != cipher.key_len() {
        return Err(EngineError::OutboundFailed(format!(
            "SS-2022 PSK length {} != expected {}",
            decoded.len(),
            cipher.key_len()
        )));
    }
    Ok(decoded)
}

fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if b.is_ascii_whitespace() || b == b'=' {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        vals.push(v);
    }
    if vals.is_empty() || vals.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut chunks = vals.chunks_exact(4);
    for c in chunks.by_ref() {
        out.push((c[0] << 2) | (c[1] >> 4));
        out.push((c[1] << 4) | (c[2] >> 2));
        out.push((c[2] << 6) | c[3]);
    }
    let rem = chunks.remainder();
    if rem.len() == 2 {
        out.push((rem[0] << 2) | (rem[1] >> 4));
    } else if rem.len() == 3 {
        out.push((rem[0] << 2) | (rem[1] >> 4));
        out.push((rem[1] << 4) | (rem[2] >> 2));
    }
    Some(out)
}

/// Encodes a [`TargetAddr`] in SOCKS5 address format (`ATYP + ADDR + PORT BE`).
pub fn encode_socks5_addr(target: &TargetAddr, out: &mut Vec<u8>) -> Result<(), EngineError> {
    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            out.push(0x04);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
        TargetAddr::Domain(host, port) => {
            let bytes = host.as_bytes();
            let len = u8::try_from(bytes.len())
                .map_err(|_| EngineError::OutboundFailed("domain exceeds 255 bytes".into()))?;
            out.push(0x03);
            out.push(len);
            out.extend_from_slice(bytes);
            out.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

/// Decodes a SOCKS5 address from `buf`, returning `(TargetAddr, bytes_consumed)`.
pub fn decode_socks5_addr(buf: &[u8]) -> Result<(TargetAddr, usize), EngineError> {
    let &atyp = buf
        .first()
        .ok_or_else(|| EngineError::OutboundFailed("truncated socks5 addr".into()))?;
    match atyp {
        0x01 => {
            let slice = buf
                .get(1..7)
                .ok_or_else(|| EngineError::OutboundFailed("truncated ipv4 addr".into()))?;
            let ip = Ipv4Addr::new(slice[0], slice[1], slice[2], slice[3]);
            let port = u16::from_be_bytes([slice[4], slice[5]]);
            Ok((TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port)), 7))
        }
        0x04 => {
            let slice = buf
                .get(1..19)
                .ok_or_else(|| EngineError::OutboundFailed("truncated ipv6 addr".into()))?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&slice[..16]);
            let port = u16::from_be_bytes([slice[16], slice[17]]);
            Ok((
                TargetAddr::Ip(SocketAddr::new(IpAddr::V6(Ipv6Addr::from(octets)), port)),
                19,
            ))
        }
        0x03 => {
            let len = usize::from(
                *buf.get(1)
                    .ok_or_else(|| EngineError::OutboundFailed("truncated domain len".into()))?,
            );
            let total = 2 + len + 2;
            let slice = buf
                .get(2..total)
                .ok_or_else(|| EngineError::OutboundFailed("truncated domain addr".into()))?;
            let host = std::str::from_utf8(&slice[..len])
                .map_err(|_| EngineError::OutboundFailed("non-utf8 domain".into()))?
                .to_string();
            let port = u16::from_be_bytes([slice[len], slice[len + 1]]);
            Ok((TargetAddr::Domain(host, port), total))
        }
        other => Err(EngineError::OutboundFailed(format!(
            "invalid socks5 atyp 0x{other:02x}"
        ))),
    }
}
