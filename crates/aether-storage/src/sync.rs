//! Zero-knowledge E2EE backup & sync envelope (SPEC §5.4, M4 T2).
//!
//! Envelope layout before Base64 encoding:
//! `b"AET1" (4B) || salt (16B) || xnonce (24B) || XChaCha20-Poly1305(json_payload)`
//! Key derivation: PBKDF2-HMAC-SHA256 (100,000 iterations) from user passphrase + salt.

use std::collections::HashMap;

use chacha20poly1305::{XChaCha20Poly1305, XNonce, aead::Aead, aead::KeyInit};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;

use crate::{StorageError, UserOverrideRule};

const MAGIC: &[u8; 4] = b"AET1";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const PBKDF2_ITERS: u32 = 100_000;

/// Serializable subscription item inside an E2EE sync snapshot.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncSubscription {
    pub profile_id: String,
    pub name: String,
    pub source_url: Option<String>,
    pub user_agent: Option<String>,
    pub raw_content: String,
}

/// Complete control-plane configuration snapshot protected by E2EE.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SyncSnapshot {
    pub version: u32,
    pub routing_mode: String,
    pub subscriptions: Vec<SyncSubscription>,
    pub user_override_rules: Vec<UserOverrideRule>,
    pub selections: HashMap<String, String>,
    pub detours: HashMap<String, String>,
    pub hosts: Vec<(String, String)>,
}

fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    type HmacSha256 = Hmac<Sha256>;
    let mut u = [0u8; 32];
    let mut out = [0u8; 32];

    let Ok(mut mac) = <HmacSha256 as Mac>::new_from_slice(password) else {
        return out;
    };
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    u.copy_from_slice(&mac.finalize().into_bytes());
    out = u;

    for _ in 1..iterations {
        let Ok(mut m) = <HmacSha256 as Mac>::new_from_slice(password) else {
            break;
        };
        m.update(&u);
        u.copy_from_slice(&m.finalize().into_bytes());
        for (o, &b) in out.iter_mut().zip(u.iter()) {
            *o ^= b;
        }
    }
    out
}

/// Encrypts `snapshot` with `passphrase` into a Base64-encoded AEAD string.
pub fn encrypt_snapshot(passphrase: &str, snapshot: &SyncSnapshot) -> Result<String, StorageError> {
    if passphrase.len() < 4 {
        return Err(StorageError::Crypto(
            "passphrase must be at least 4 characters".to_string(),
        ));
    }
    let plaintext = serde_json::to_vec(snapshot)?;
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::getrandom(&mut salt).map_err(|e| StorageError::Crypto(e.to_string()))?;
    getrandom::getrandom(&mut nonce).map_err(|e| StorageError::Crypto(e.to_string()))?;

    let key = pbkdf2_hmac_sha256(passphrase.as_bytes(), &salt, PBKDF2_ITERS);
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| StorageError::Crypto("invalid cipher key".to_string()))?;
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), plaintext.as_ref())
        .map_err(|_| StorageError::Crypto("encryption failed".to_string()))?;

    let mut blob = Vec::with_capacity(4 + SALT_LEN + NONCE_LEN + ciphertext.len());
    blob.extend_from_slice(MAGIC);
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(&nonce);
    blob.extend_from_slice(&ciphertext);
    Ok(encode_base64(&blob))
}

/// Decrypts and verifies a Base64-encoded E2EE snapshot using `passphrase`.
pub fn decrypt_snapshot(passphrase: &str, encoded: &str) -> Result<SyncSnapshot, StorageError> {
    let blob = decode_base64(encoded)
        .ok_or_else(|| StorageError::Crypto("invalid base64 backup payload".to_string()))?;
    if blob.len() < 4 + SALT_LEN + NONCE_LEN + 16 || &blob[..4] != MAGIC {
        return Err(StorageError::Crypto(
            "unrecognized or truncated backup envelope".to_string(),
        ));
    }
    let salt = &blob[4..4 + SALT_LEN];
    let nonce = &blob[4 + SALT_LEN..4 + SALT_LEN + NONCE_LEN];
    let ciphertext = &blob[4 + SALT_LEN + NONCE_LEN..];

    let key = pbkdf2_hmac_sha256(passphrase.as_bytes(), salt, PBKDF2_ITERS);
    let cipher = XChaCha20Poly1305::new_from_slice(&key)
        .map_err(|_| StorageError::Crypto("invalid cipher key".to_string()))?;
    let plaintext = cipher
        .decrypt(XNonce::from_slice(nonce), ciphertext)
        .map_err(|_| {
            StorageError::Crypto(
                "decryption failed: wrong passphrase or corrupted data".to_string(),
            )
        })?;
    let snap: SyncSnapshot = serde_json::from_slice(&plaintext)?;
    Ok(snap)
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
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
