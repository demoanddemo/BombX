//! Tailscale X25519 identity key management & encoding (ADR-0011).
//!
//! Manages persistent `MachineKey`, `NodeKey` (WireGuard private key), and
//! `DiscoKey` stored under `shared/state/tailscale_identity.json`.
//! Changing `device_id` (via "重置 Tailscale 标识") rotates all keys cleanly.

use std::fs::File;
use std::io::Write;
use std::path::Path;

use serde::{Deserialize, Serialize};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::EngineError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TailscaleIdentity {
    pub device_id: String,
    pub machine_priv_hex: String,
    pub node_priv_hex: String,
    pub disco_priv_hex: String,
}

impl TailscaleIdentity {
    pub fn generate(device_id: String) -> Result<Self, EngineError> {
        let mut m = [0u8; 32];
        let mut n = [0u8; 32];
        let mut d = [0u8; 32];
        getrandom::getrandom(&mut m)
            .map_err(|e| EngineError::Io(std::io::Error::other(e.to_string())))?;
        getrandom::getrandom(&mut n)
            .map_err(|e| EngineError::Io(std::io::Error::other(e.to_string())))?;
        getrandom::getrandom(&mut d)
            .map_err(|e| EngineError::Io(std::io::Error::other(e.to_string())))?;
        Ok(Self {
            device_id,
            machine_priv_hex: encode_hex(&m),
            node_priv_hex: encode_hex(&n),
            disco_priv_hex: encode_hex(&d),
        })
    }

    pub fn load_or_create(state_dir: &Path, device_id: &str) -> Result<Self, EngineError> {
        let path = state_dir.join("tailscale_identity.json");
        if let Ok(raw) = std::fs::read_to_string(&path)
            && let Ok(existing) = serde_json::from_str::<Self>(&raw)
            && existing.device_id == device_id
            && decode_hex_32(&existing.machine_priv_hex).is_ok()
            && decode_hex_32(&existing.node_priv_hex).is_ok()
            && decode_hex_32(&existing.disco_priv_hex).is_ok()
        {
            return Ok(existing);
        }

        let fresh = Self::generate(device_id.to_string())?;
        let _ = std::fs::create_dir_all(state_dir);
        let tmp = state_dir.join("tailscale_identity.json.tmp");
        if let Ok(json) = serde_json::to_string_pretty(&fresh)
            && let Ok(mut f) = File::create(&tmp)
            && f.write_all(json.as_bytes()).is_ok()
            && f.sync_all().is_ok()
        {
            let _ = std::fs::rename(&tmp, &path);
        }
        Ok(fresh)
    }

    pub fn machine_secret(&self) -> Result<[u8; 32], EngineError> {
        decode_hex_32(&self.machine_priv_hex)
    }

    pub fn node_secret(&self) -> Result<[u8; 32], EngineError> {
        decode_hex_32(&self.node_priv_hex)
    }

    pub fn disco_secret(&self) -> Result<[u8; 32], EngineError> {
        decode_hex_32(&self.disco_priv_hex)
    }

    pub fn machine_public(&self) -> Result<[u8; 32], EngineError> {
        Ok(*PublicKey::from(&StaticSecret::from(self.machine_secret()?)).as_bytes())
    }

    pub fn node_public(&self) -> Result<[u8; 32], EngineError> {
        Ok(*PublicKey::from(&StaticSecret::from(self.node_secret()?)).as_bytes())
    }

    pub fn disco_public(&self) -> Result<[u8; 32], EngineError> {
        Ok(*PublicKey::from(&StaticSecret::from(self.disco_secret()?)).as_bytes())
    }

    pub fn machine_key_str(&self) -> Result<String, EngineError> {
        Ok(format!("mkey:{}", encode_hex(&self.machine_public()?)))
    }

    pub fn node_key_str(&self) -> Result<String, EngineError> {
        Ok(format!("nodekey:{}", encode_hex(&self.node_public()?)))
    }

    pub fn disco_key_str(&self) -> Result<String, EngineError> {
        Ok(format!("discokey:{}", encode_hex(&self.disco_public()?)))
    }
}

pub fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

pub fn decode_hex_32(hex: &str) -> Result<[u8; 32], EngineError> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(EngineError::OutboundFailed(format!(
            "expected 64-char hex key, got len {}",
            trimmed.len()
        )));
    }
    let mut out = [0u8; 32];
    let bytes = trimmed.as_bytes();
    for i in 0..32 {
        let hi = hex_nibble(bytes[i * 2])?;
        let lo = hex_nibble(bytes[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, EngineError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(EngineError::OutboundFailed(
            "invalid hex character in key".into(),
        )),
    }
}

/// Parses a prefixed Tailscale key (`mkey:...`, `nodekey:...`, `discokey:...`, or bare hex).
pub fn parse_tailscale_key(raw: &str) -> Result<[u8; 32], EngineError> {
    let hex = raw.trim().split(':').next_back().unwrap_or(raw.trim());
    decode_hex_32(hex)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn key_generation_and_prefix_roundtrip() {
        let id = TailscaleIdentity::generate("dev-1".into()).unwrap();
        let nk = id.node_key_str().unwrap();
        assert!(nk.starts_with("nodekey:"));
        let parsed = parse_tailscale_key(&nk).unwrap();
        assert_eq!(parsed, id.node_public().unwrap());
    }
}
