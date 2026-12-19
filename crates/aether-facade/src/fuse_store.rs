//! Fuse local key management, device settings, peer validation, and QR /
//! CloudKit signaling codecs (M4.16 T3, ADR-0027).
//!
//! Security invariants (SPEC §5.4, §5.8):
//! - The local X25519 static private key lives **only** in the OS Keychain
//!   (`SecretItem::FusePrivateKey`, `AfterFirstUnlockThisDeviceOnly`, never
//!   synchronized to iCloud). It is never written to SQLite, `runtime.bin`,
//!   QR codes, CloudKit records, logs, or error messages.
//! - Public keys, device metadata, and endpoints are validated before storage.

use std::net::{IpAddr, SocketAddr};

use aether_ir::fuse::MAX_DEVICE_NAME_LEN;
use aether_runtime::FuseRole;
use aether_storage::{Storage, StoredFusePeer};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

use crate::secret_store::{
    SecretItem, SecretStore, encode_key_hex, load_fuse_private_key, platform_store,
};
use crate::{AetherError, ErrorCode};

/// SQLite `settings` key holding [`FuseLocalSettings`] JSON (never private keys).
pub const FUSE_SETTINGS_KEY: &str = "fuse_settings_v1";

/// Default UDP listen port for a macOS Fuse Host.
pub const DEFAULT_FUSE_HOST_PORT: u16 = 51821;

/// URI scheme and path for offline Fuse QR pairing codes.
pub const FUSE_QR_PREFIX: &str = "bombx-fuse://pair?";

/// Current QR pairing payload schema version.
pub const FUSE_QR_VERSION: u8 = 1;

const MAX_DISPLAY_NAME_LEN: usize = 64;
pub(crate) const MAX_ENDPOINTS_PER_PEER: usize = 16;
const MAX_LAN_CIDRS_PER_PEER: usize = 16;
const QR_SIG_DOMAIN: &[u8] = b"bombx-fuse-qr-v1\0";
const SIGNALING_SIG_DOMAIN: &[u8] = b"bombx-fuse-sig-v1\0";

/// Public half of the local device's X25519 static keypair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FusePublicKeyInfo {
    pub public_key: [u8; 32],
    pub public_key_b64: String,
    /// Short human-readable SHA-256 fingerprint (`xxxx:xxxx:xxxx:xxxx`).
    pub fingerprint: String,
}

/// Local device Fuse configuration persisted in SQLite `settings` (`fuse_settings_v1`).
/// Never contains the X25519 private key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuseLocalSettings {
    pub enabled: bool,
    pub device_id: String,
    pub display_name: String,
    pub role: FuseRole,
    pub listen_port: u16,
    pub allow_lan_access: bool,
    pub allow_exit_node: bool,
    #[serde(default)]
    pub lan_cidrs: Vec<String>,
    #[serde(default)]
    pub default_relay_group: Option<String>,
}

impl Default for FuseLocalSettings {
    fn default() -> Self {
        Self {
            enabled: false,
            device_id: String::new(),
            display_name: default_device_display_name(),
            role: FuseRole::Client,
            listen_port: 0,
            allow_lan_access: false,
            allow_exit_node: false,
            lan_cidrs: Vec::new(),
            default_relay_group: None,
        }
    }
}

/// Offline QR pairing payload encoded inside `bombx-fuse://pair?v=1&p=...&sig=...`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuseQrPayload {
    pub v: u8,
    pub device_id: String,
    pub display_name: String,
    pub public_key: String,
    pub role: FuseRole,
    pub allow_lan_access: bool,
    pub allow_exit_node: bool,
    #[serde(default)]
    pub lan_cidrs: Vec<String>,
    #[serde(default)]
    pub endpoints: Vec<String>,
    pub created_at_ms: u64,
}

/// Device signaling record synced through the thin Apple CloudKit private-DB shell.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuseSignalingRecord {
    pub v: u8,
    pub device_id: String,
    pub display_name: String,
    pub public_key: String,
    pub role: FuseRole,
    pub allow_lan_access: bool,
    pub allow_exit_node: bool,
    #[serde(default)]
    pub lan_cidrs: Vec<String>,
    #[serde(default)]
    pub lan_endpoints: Vec<String>,
    #[serde(default)]
    pub wan_endpoints: Vec<String>,
    pub updated_at_ms: u64,
    /// Base64url-encoded 16-byte SHA-256 domain-separated integrity tag.
    pub checksum: String,
}

// ---------------------------------------------------------------------------
// Local X25519 Keychain management
// ---------------------------------------------------------------------------

/// Ensures the local device has an X25519 static keypair in the OS Keychain,
/// generating one on first use, and returns only its public half.
pub fn ensure_local_keypair() -> Result<FusePublicKeyInfo, AetherError> {
    ensure_local_keypair_with(platform_store().as_ref())
}

/// Generates a brand-new X25519 static keypair, replaces the Keychain entry,
/// and returns only the new public half.
pub fn rotate_local_keypair() -> Result<FusePublicKeyInfo, AetherError> {
    rotate_local_keypair_with(platform_store().as_ref())
}

/// Returns `true` if a local Fuse X25519 private key exists in the OS Keychain.
pub fn has_local_keypair() -> Result<bool, AetherError> {
    Ok(load_fuse_private_key(platform_store().as_ref())?.is_some())
}

/// Removes the local Fuse X25519 private key from the OS Keychain.
pub fn delete_local_keypair() -> Result<(), AetherError> {
    platform_store().delete(SecretItem::FusePrivateKey)
}

pub(crate) fn ensure_local_keypair_with(
    store: &dyn SecretStore,
) -> Result<FusePublicKeyInfo, AetherError> {
    if let Some(priv_bytes) = load_fuse_private_key(store)? {
        return Ok(public_info_from_private(&priv_bytes));
    }
    rotate_local_keypair_with(store)
}

pub(crate) fn rotate_local_keypair_with(
    store: &dyn SecretStore,
) -> Result<FusePublicKeyInfo, AetherError> {
    let mut raw = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(raw.as_mut()).map_err(|_| {
        AetherError::new(
            ErrorCode::InternalError,
            "failed to generate random bytes for Fuse keypair",
            true,
        )
    })?;
    // Clamp via StaticSecret::from and persist the canonical secret bytes.
    let secret = StaticSecret::from(*raw);
    let secret_bytes = Zeroizing::new(secret.to_bytes());
    let hex = encode_key_hex(&secret_bytes);
    store.store(SecretItem::FusePrivateKey, hex.as_str())?;
    Ok(public_info_from_private(&secret_bytes))
}

fn public_info_from_private(priv_bytes: &[u8; 32]) -> FusePublicKeyInfo {
    let secret = StaticSecret::from(*priv_bytes);
    let public = PublicKey::from(&secret);
    let bytes = public.to_bytes();
    FusePublicKeyInfo {
        public_key: bytes,
        public_key_b64: encode_public_key_b64(&bytes),
        fingerprint: public_key_fingerprint(&bytes),
    }
}

/// Standard base64 encoding of a 32-byte X25519 public key.
#[must_use]
pub fn encode_public_key_b64(key: &[u8; 32]) -> String {
    B64_STD.encode(key)
}

/// Decodes and validates a standard base64 32-byte X25519 public key.
/// Rejects wrong lengths and the all-zero low-order point.
pub fn decode_public_key_b64(b64: &str) -> Result<[u8; 32], AetherError> {
    let decoded = B64_STD.decode(b64.trim()).map_err(|_| {
        AetherError::new(
            ErrorCode::InvalidArgument,
            "Fuse public key is not valid base64",
            false,
        )
    })?;
    if decoded.len() != 32 {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "Fuse public key must be exactly 32 bytes",
            false,
        ));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&decoded);
    if out.iter().all(|&b| b == 0) {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "Fuse public key must not be all zeros",
            false,
        ));
    }
    Ok(out)
}

/// Computes a short human-readable SHA-256 fingerprint (`xxxx:xxxx:xxxx:xxxx`).
#[must_use]
pub fn public_key_fingerprint(key: &[u8; 32]) -> String {
    let digest = Sha256::digest(key);
    format!(
        "{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}",
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7]
    )
}

// ---------------------------------------------------------------------------
// Device ID, virtual IP, and validation helpers
// ---------------------------------------------------------------------------

/// Validates and normalizes a Fuse device identifier (1..=63 ASCII lowercase
/// alphanumeric / `-` / `_`, matching `<device>.fuse` DNS label rules).
pub fn validate_device_id(raw: &str) -> Result<String, AetherError> {
    let norm = raw.trim().to_ascii_lowercase();
    if norm.is_empty()
        || norm.len() > MAX_DEVICE_NAME_LEN
        || !norm
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "Fuse device_id must be 1..=63 ASCII letters, digits, '-' or '_'",
            false,
        ));
    }
    Ok(norm)
}

/// Generates a random, DNS-safe local device identifier (e.g. `fuse-a1b2c3d4`).
pub fn generate_device_id(prefix: &str) -> Result<String, AetherError> {
    let mut rnd = [0u8; 4];
    getrandom::getrandom(&mut rnd).map_err(|_| {
        AetherError::new(
            ErrorCode::InternalError,
            "failed to generate random Fuse device_id",
            true,
        )
    })?;
    let clean_prefix: String = prefix
        .trim()
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '-'
            }
        })
        .take(24)
        .collect();
    let base = clean_prefix.trim_matches('-');
    let base = if base.is_empty() { "device" } else { base };
    validate_device_id(&format!(
        "{base}-{:02x}{:02x}{:02x}{:02x}",
        rnd[0], rnd[1], rnd[2], rnd[3]
    ))
}

/// Deterministically allocates a virtual IPv4 address in `100.127.0.0/16` for
/// `device_id`, avoiding `.0.0`, `.0.1`, `.255.255`, and any address in `used`.
#[must_use]
pub fn allocate_virtual_ip(device_id: &str, used: &[[u8; 4]]) -> [u8; 4] {
    let digest = Sha256::digest(device_id.to_ascii_lowercase().as_bytes());
    let mut host = u16::from_be_bytes([digest[0], digest[1]]);
    for _ in 0..65_530 {
        // Keep host in 2..=65534 (skip 0.0, 0.1, 255.255).
        if host < 2 || host == u16::MAX {
            host = 2;
        }
        let candidate = [100, 127, (host >> 8) as u8, (host & 0xff) as u8];
        if !used.contains(&candidate) {
            return candidate;
        }
        host = host.wrapping_add(1);
    }
    [100, 127, 0, 2]
}

/// Formats a `100.127.x.y` virtual IPv4 address.
#[must_use]
pub fn format_virtual_ip(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

/// Parses and validates a `100.127.0.0/16` virtual IPv4 string.
pub fn parse_virtual_ip(s: &str) -> Result<[u8; 4], AetherError> {
    let v4: std::net::Ipv4Addr = s.trim().parse().map_err(|_| {
        AetherError::new(
            ErrorCode::InvalidArgument,
            "invalid Fuse virtual IPv4 address",
            false,
        )
    })?;
    let octets = v4.octets();
    if octets[0] != 100 || octets[1] != 127 {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "Fuse virtual IP must be inside 100.127.0.0/16",
            false,
        ));
    }
    Ok(octets)
}

fn validate_display_name(raw: &str) -> Result<String, AetherError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > MAX_DISPLAY_NAME_LEN
        || trimmed.chars().any(char::is_control)
    {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "Fuse display_name must be non-empty, <= 64 bytes, and free of control chars",
            false,
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_endpoints(endpoints: &[String]) -> Result<Vec<String>, AetherError> {
    if endpoints.len() > MAX_ENDPOINTS_PER_PEER {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "too many Fuse endpoints",
            false,
        ));
    }
    let mut out = Vec::with_capacity(endpoints.len());
    for ep in endpoints {
        let trimmed = ep.trim();
        let addr: SocketAddr = trimmed.parse().map_err(|_| {
            AetherError::new(
                ErrorCode::InvalidArgument,
                "invalid Fuse endpoint socket address",
                false,
            )
        })?;
        if addr.port() == 0 {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "Fuse endpoint port must be non-zero",
                false,
            ));
        }
        let s = addr.to_string();
        if !out.contains(&s) {
            out.push(s);
        }
    }
    Ok(out)
}

fn validate_cidrs(cidrs: &[String]) -> Result<Vec<String>, AetherError> {
    if cidrs.len() > MAX_LAN_CIDRS_PER_PEER {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "too many Fuse LAN CIDRs",
            false,
        ));
    }
    let mut out = Vec::with_capacity(cidrs.len());
    for cidr in cidrs {
        let trimmed = cidr.trim();
        let (ip_str, prefix_str) = trimmed.split_once('/').ok_or_else(|| {
            AetherError::new(
                ErrorCode::InvalidArgument,
                "Fuse LAN CIDR must be in ip/prefix format",
                false,
            )
        })?;
        let ip: IpAddr = ip_str.parse().map_err(|_| {
            AetherError::new(
                ErrorCode::InvalidArgument,
                "invalid IP address in Fuse LAN CIDR",
                false,
            )
        })?;
        let prefix: u8 = prefix_str.parse().map_err(|_| {
            AetherError::new(
                ErrorCode::InvalidArgument,
                "invalid prefix length in Fuse LAN CIDR",
                false,
            )
        })?;
        let max_prefix = match ip {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        };
        if prefix > max_prefix {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "Fuse LAN CIDR prefix length out of range",
                false,
            ));
        }
        let normalized = format!("{ip}/{prefix}");
        if !out.contains(&normalized) {
            out.push(normalized);
        }
    }
    Ok(out)
}

fn default_device_display_name() -> String {
    #[cfg(target_os = "ios")]
    {
        "iPhone".to_string()
    }
    #[cfg(target_os = "macos")]
    {
        "Mac".to_string()
    }
    #[cfg(not(any(target_os = "ios", target_os = "macos")))]
    {
        "BombX Device".to_string()
    }
}

// ---------------------------------------------------------------------------
// Local Fuse settings in SQLite `settings`
// ---------------------------------------------------------------------------

/// Loads local Fuse settings from SQLite `settings`, returning defaults if unset.
pub fn load_local_settings(storage: &Storage) -> Result<FuseLocalSettings, AetherError> {
    let Some(raw) = storage
        .get_setting(FUSE_SETTINGS_KEY)
        .map_err(storage_err)?
    else {
        return Ok(FuseLocalSettings::default());
    };
    serde_json::from_str(&raw).map_err(|e| {
        AetherError::new(
            ErrorCode::StorageError,
            format!("corrupt Fuse settings in SQLite: {e}"),
            false,
        )
    })
}

/// Validates and persists local Fuse settings in SQLite `settings`.
pub fn save_local_settings(
    storage: &Storage,
    settings: &FuseLocalSettings,
) -> Result<(), AetherError> {
    let mut normalized = settings.clone();
    if !normalized.device_id.is_empty() {
        normalized.device_id = validate_device_id(&normalized.device_id)?;
    }
    normalized.display_name = validate_display_name(&normalized.display_name)?;
    normalized.lan_cidrs = validate_cidrs(&normalized.lan_cidrs)?;
    if let Some(ref g) = normalized.default_relay_group {
        let trimmed = g.trim();
        normalized.default_relay_group = if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_string())
        };
    }
    let json = serde_json::to_string(&normalized).map_err(|e| {
        AetherError::new(
            ErrorCode::InternalError,
            format!("failed to serialize Fuse settings: {e}"),
            false,
        )
    })?;
    storage
        .set_setting(FUSE_SETTINGS_KEY, &json)
        .map_err(storage_err)
}

// ---------------------------------------------------------------------------
// QR pairing payload codec & integrity verification
// ---------------------------------------------------------------------------

/// Encodes a validated [`FuseQrPayload`] into a `bombx-fuse://pair?v=1&p=...&sig=...`
/// URI with a domain-separated SHA-256 integrity tag.
pub fn encode_qr_pairing_uri(payload: &FuseQrPayload) -> Result<String, AetherError> {
    let normalized = validate_qr_payload(payload)?;
    let pubkey = decode_public_key_b64(&normalized.public_key)?;
    let json_bytes = serde_json::to_vec(&normalized).map_err(|e| {
        AetherError::new(
            ErrorCode::InternalError,
            format!("failed to encode Fuse QR payload: {e}"),
            false,
        )
    })?;
    let p_b64 = B64_URL.encode(&json_bytes);
    let sig = compute_integrity_tag(QR_SIG_DOMAIN, &json_bytes, &pubkey);
    let sig_b64 = B64_URL.encode(sig);
    Ok(format!(
        "{FUSE_QR_PREFIX}v={FUSE_QR_VERSION}&p={p_b64}&sig={sig_b64}"
    ))
}

/// Decodes and verifies a `bombx-fuse://pair?v=1&p=...&sig=...` URI.
/// Rejects malformed URIs, unknown versions, tampered signatures, private-key
/// leakage, invalid public keys, or invalid endpoints/CIDRs.
pub fn decode_qr_pairing_uri(uri: &str) -> Result<FuseQrPayload, AetherError> {
    let trimmed = uri.trim();
    let query = trimmed.strip_prefix(FUSE_QR_PREFIX).ok_or_else(|| {
        AetherError::new(
            ErrorCode::InvalidArgument,
            "QR code is not a BombX Fuse pairing URI",
            false,
        )
    })?;
    let mut version: Option<&str> = None;
    let mut p_param: Option<&str> = None;
    let mut sig_param: Option<&str> = None;
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            match k {
                "v" => version = Some(v),
                "p" => p_param = Some(v),
                "sig" => sig_param = Some(v),
                _ => {}
            }
        }
    }
    if version != Some("1") {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "unsupported Fuse QR pairing version",
            false,
        ));
    }
    let p_b64 = p_param.ok_or_else(|| {
        AetherError::new(
            ErrorCode::InvalidArgument,
            "Fuse QR URI is missing payload parameter",
            false,
        )
    })?;
    let sig_b64 = sig_param.ok_or_else(|| {
        AetherError::new(
            ErrorCode::InvalidArgument,
            "Fuse QR URI is missing signature parameter",
            false,
        )
    })?;
    let json_bytes = B64_URL.decode(p_b64).map_err(|_| {
        AetherError::new(
            ErrorCode::InvalidArgument,
            "Fuse QR payload is not valid base64url",
            false,
        )
    })?;
    let sig_bytes = B64_URL.decode(sig_b64).map_err(|_| {
        AetherError::new(
            ErrorCode::InvalidArgument,
            "Fuse QR signature is not valid base64url",
            false,
        )
    })?;
    if sig_bytes.len() != 16 {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "Fuse QR signature has invalid length",
            false,
        ));
    }
    // Defense-in-depth: refuse any payload that attempts to carry a private key.
    let raw_val: serde_json::Value = serde_json::from_slice(&json_bytes).map_err(|_| {
        AetherError::new(
            ErrorCode::InvalidArgument,
            "Fuse QR payload is not valid JSON",
            false,
        )
    })?;
    if raw_val
        .as_object()
        .is_some_and(|m| m.contains_key("private_key") || m.contains_key("privateKey"))
    {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "Fuse QR payload must never contain a private key",
            false,
        ));
    }
    let payload: FuseQrPayload = serde_json::from_value(raw_val).map_err(|e| {
        AetherError::new(
            ErrorCode::InvalidArgument,
            format!("invalid Fuse QR payload fields: {e}"),
            false,
        )
    })?;
    let validated = validate_qr_payload(&payload)?;
    let pubkey = decode_public_key_b64(&validated.public_key)?;
    let expected = compute_integrity_tag(QR_SIG_DOMAIN, &json_bytes, &pubkey);
    if !constant_time_eq(&expected, &sig_bytes) {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "Fuse QR signature verification failed",
            false,
        ));
    }
    Ok(validated)
}

fn validate_qr_payload(p: &FuseQrPayload) -> Result<FuseQrPayload, AetherError> {
    if p.v != FUSE_QR_VERSION {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "unsupported Fuse QR payload version",
            false,
        ));
    }
    let device_id = validate_device_id(&p.device_id)?;
    let display_name = validate_display_name(&p.display_name)?;
    let pubkey = decode_public_key_b64(&p.public_key)?;
    let lan_cidrs = validate_cidrs(&p.lan_cidrs)?;
    let endpoints = validate_endpoints(&p.endpoints)?;
    Ok(FuseQrPayload {
        v: p.v,
        device_id,
        display_name,
        public_key: encode_public_key_b64(&pubkey),
        role: p.role,
        allow_lan_access: p.allow_lan_access,
        allow_exit_node: p.allow_exit_node,
        lan_cidrs,
        endpoints,
        created_at_ms: p.created_at_ms,
    })
}

// ---------------------------------------------------------------------------
// CloudKit signaling record codec & integrity verification
// ---------------------------------------------------------------------------

/// Signs and serializes a [`FuseSignalingRecord`] into canonical JSON for the
/// thin Apple CloudKit shell to store in `CKDatabase.privateCloudDatabase`.
pub fn encode_signaling_record(record: &FuseSignalingRecord) -> Result<String, AetherError> {
    let mut normalized = validate_signaling_fields(record)?;
    let pubkey = decode_public_key_b64(&normalized.public_key)?;
    let canonical = canonical_signaling_bytes(&normalized)?;
    let tag = compute_integrity_tag(SIGNALING_SIG_DOMAIN, &canonical, &pubkey);
    normalized.checksum = B64_URL.encode(tag);
    serde_json::to_string(&normalized).map_err(|e| {
        AetherError::new(
            ErrorCode::InternalError,
            format!("failed to serialize Fuse signaling record: {e}"),
            false,
        )
    })
}

/// Parses and verifies a [`FuseSignalingRecord`] JSON string received from the
/// Apple CloudKit shell.
pub fn decode_signaling_record(json: &str) -> Result<FuseSignalingRecord, AetherError> {
    let raw_val: serde_json::Value = serde_json::from_str(json).map_err(|_| {
        AetherError::new(
            ErrorCode::InvalidArgument,
            "Fuse signaling record is not valid JSON",
            false,
        )
    })?;
    if raw_val
        .as_object()
        .is_some_and(|m| m.contains_key("private_key") || m.contains_key("privateKey"))
    {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "Fuse signaling record must never contain a private key",
            false,
        ));
    }
    let record: FuseSignalingRecord = serde_json::from_value(raw_val).map_err(|e| {
        AetherError::new(
            ErrorCode::InvalidArgument,
            format!("invalid Fuse signaling record fields: {e}"),
            false,
        )
    })?;
    let normalized = validate_signaling_fields(&record)?;
    let pubkey = decode_public_key_b64(&normalized.public_key)?;
    let sig_bytes = B64_URL.decode(record.checksum.trim()).map_err(|_| {
        AetherError::new(
            ErrorCode::InvalidArgument,
            "Fuse signaling record checksum is not valid base64url",
            false,
        )
    })?;
    if sig_bytes.len() != 16 {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "Fuse signaling record checksum has invalid length",
            false,
        ));
    }
    let canonical = canonical_signaling_bytes(&normalized)?;
    let expected = compute_integrity_tag(SIGNALING_SIG_DOMAIN, &canonical, &pubkey);
    if !constant_time_eq(&expected, &sig_bytes) {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "Fuse signaling record checksum verification failed",
            false,
        ));
    }
    Ok(FuseSignalingRecord {
        checksum: record.checksum,
        ..normalized
    })
}

fn validate_signaling_fields(r: &FuseSignalingRecord) -> Result<FuseSignalingRecord, AetherError> {
    if r.v != FUSE_QR_VERSION {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "unsupported Fuse signaling record version",
            false,
        ));
    }
    let device_id = validate_device_id(&r.device_id)?;
    let display_name = validate_display_name(&r.display_name)?;
    let pubkey = decode_public_key_b64(&r.public_key)?;
    let lan_cidrs = validate_cidrs(&r.lan_cidrs)?;
    let lan_endpoints = validate_endpoints(&r.lan_endpoints)?;
    let wan_endpoints = validate_endpoints(&r.wan_endpoints)?;
    Ok(FuseSignalingRecord {
        v: r.v,
        device_id,
        display_name,
        public_key: encode_public_key_b64(&pubkey),
        role: r.role,
        allow_lan_access: r.allow_lan_access,
        allow_exit_node: r.allow_exit_node,
        lan_cidrs,
        lan_endpoints,
        wan_endpoints,
        updated_at_ms: r.updated_at_ms,
        checksum: String::new(),
    })
}

fn canonical_signaling_bytes(r: &FuseSignalingRecord) -> Result<Vec<u8>, AetherError> {
    let unsigned = FuseSignalingRecord {
        checksum: String::new(),
        ..r.clone()
    };
    serde_json::to_vec(&unsigned).map_err(|e| {
        AetherError::new(
            ErrorCode::InternalError,
            format!("failed to serialize canonical Fuse signaling record: {e}"),
            false,
        )
    })
}

/// Converts a verified [`FuseQrPayload`] into a [`StoredFusePeer`] ready for
/// SQLite persistence.
pub fn peer_from_qr_payload(
    payload: &FuseQrPayload,
    used_ips: &[[u8; 4]],
    existing_relay_group: Option<String>,
) -> Result<StoredFusePeer, AetherError> {
    let v = validate_qr_payload(payload)?;
    let vip = allocate_virtual_ip(&v.device_id, used_ips);
    Ok(StoredFusePeer {
        device_id: v.device_id,
        display_name: v.display_name,
        public_key_b64: v.public_key,
        role: role_to_str(v.role).to_string(),
        virtual_ip: format_virtual_ip(vip),
        allow_lan_access: v.allow_lan_access,
        allow_exit_node: v.allow_exit_node,
        lan_cidrs_json: serde_json::to_string(&v.lan_cidrs).unwrap_or_else(|_| "[]".into()),
        relay_group: existing_relay_group,
        static_endpoints_json: serde_json::to_string(&v.endpoints).unwrap_or_else(|_| "[]".into()),
        lan_endpoints_json: "[]".to_string(),
        wan_endpoints_json: "[]".to_string(),
        source: "qr".to_string(),
        updated_at_ms: v.created_at_ms.min(i64::MAX as u64) as i64,
    })
}

/// Converts a verified [`FuseSignalingRecord`] into a [`StoredFusePeer`],
/// preserving an existing virtual IP and user-selected `relay_group` if present.
pub fn peer_from_signaling_record(
    record: &FuseSignalingRecord,
    existing: Option<&StoredFusePeer>,
    used_ips: &[[u8; 4]],
) -> Result<StoredFusePeer, AetherError> {
    let v = validate_signaling_fields(record)?;
    let virtual_ip = existing
        .and_then(|e| parse_virtual_ip(&e.virtual_ip).ok())
        .map(format_virtual_ip)
        .unwrap_or_else(|| format_virtual_ip(allocate_virtual_ip(&v.device_id, used_ips)));
    Ok(StoredFusePeer {
        device_id: v.device_id,
        display_name: v.display_name,
        public_key_b64: v.public_key,
        role: role_to_str(v.role).to_string(),
        virtual_ip,
        allow_lan_access: v.allow_lan_access,
        allow_exit_node: v.allow_exit_node,
        lan_cidrs_json: serde_json::to_string(&v.lan_cidrs).unwrap_or_else(|_| "[]".into()),
        relay_group: existing.and_then(|e| e.relay_group.clone()),
        static_endpoints_json: existing
            .map(|e| e.static_endpoints_json.clone())
            .unwrap_or_else(|| "[]".to_string()),
        lan_endpoints_json: serde_json::to_string(&v.lan_endpoints).unwrap_or_else(|_| "[]".into()),
        wan_endpoints_json: serde_json::to_string(&v.wan_endpoints).unwrap_or_else(|_| "[]".into()),
        source: "cloudkit".to_string(),
        updated_at_ms: v.updated_at_ms.min(i64::MAX as u64) as i64,
    })
}

#[must_use]
pub fn role_to_str(role: FuseRole) -> &'static str {
    match role {
        FuseRole::Host => "host",
        FuseRole::Client => "client",
    }
}

#[must_use]
pub fn role_from_str(s: &str) -> FuseRole {
    if s.eq_ignore_ascii_case("host") {
        FuseRole::Host
    } else {
        FuseRole::Client
    }
}

fn compute_integrity_tag(domain: &[u8], payload: &[u8], pubkey: &[u8; 32]) -> [u8; 16] {
    let mut h = Sha256::new();
    h.update(domain);
    h.update(payload);
    h.update(pubkey);
    let digest = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&digest[..16]);
    out
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn storage_err(e: aether_storage::StorageError) -> AetherError {
    AetherError::new(ErrorCode::StorageError, e.to_string(), false)
}

/// Builds a [`aether_runtime::FuseRuntimeConfig`] from SQLite settings +
/// `fuse_peers`. Returns `Ok(None)` when Fuse is disabled (zero data-plane
/// overhead). Private X25519 keys are NEVER included.
pub fn build_runtime_config(
    storage: &Storage,
) -> Result<Option<aether_runtime::FuseRuntimeConfig>, AetherError> {
    let settings = load_local_settings(storage)?;
    if !settings.enabled {
        return Ok(None);
    }
    let stored_peers = storage.list_fuse_peers().map_err(storage_err)?;
    let local_device_id = if settings.device_id.is_empty() {
        "local-device".to_string()
    } else {
        settings.device_id.clone()
    };
    let local_vip = allocate_virtual_ip(&local_device_id, &[]);
    let mut used_ips = vec![local_vip];
    let mut runtime_peers = Vec::with_capacity(stored_peers.len());

    for p in stored_peers {
        let Ok(public_key) = decode_public_key_b64(&p.public_key_b64) else {
            continue;
        };
        let virtual_ip = parse_virtual_ip(&p.virtual_ip)
            .unwrap_or_else(|_| allocate_virtual_ip(&p.device_id, &used_ips));
        used_ips.push(virtual_ip);
        let lan_cidrs: Vec<String> = serde_json::from_str(&p.lan_cidrs_json).unwrap_or_default();
        let static_endpoints: Vec<String> =
            serde_json::from_str(&p.static_endpoints_json).unwrap_or_default();
        let lan_endpoints: Vec<String> =
            serde_json::from_str(&p.lan_endpoints_json).unwrap_or_default();
        let wan_endpoints: Vec<String> =
            serde_json::from_str(&p.wan_endpoints_json).unwrap_or_default();
        let mut combined = Vec::new();
        for ep in lan_endpoints
            .into_iter()
            .chain(wan_endpoints)
            .chain(static_endpoints)
        {
            if !combined.contains(&ep) {
                combined.push(ep);
            }
        }
        runtime_peers.push(aether_runtime::FusePeerRuntime {
            device_id: p.device_id,
            display_name: p.display_name,
            public_key,
            virtual_ip,
            allow_lan_access: p.allow_lan_access,
            allow_exit_node: p.allow_exit_node,
            lan_cidrs,
            relay_group: p.relay_group,
            static_endpoints: combined,
        });
    }

    Ok(Some(aether_runtime::FuseRuntimeConfig {
        enabled: true,
        device_id: local_device_id,
        display_name: settings.display_name,
        role: settings.role,
        listen_port: settings.listen_port,
        virtual_ip: local_vip,
        allow_lan_access: settings.allow_lan_access,
        allow_exit_node: settings.allow_exit_node,
        default_relay_group: settings.default_relay_group,
        peers: runtime_peers,
    }))
}

/// Atomically publishes live peer endpoints to `shared/state/fuse_endpoints.bin`
/// using write-temp + rename (SPEC §5.7, ADR-0027).
pub fn publish_endpoints_file(
    storage: &Storage,
    shared_dir: &std::path::Path,
) -> Result<u64, AetherError> {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    static GEN_COUNTER: AtomicU64 = AtomicU64::new(0);
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(1);
    let prev = GEN_COUNTER.load(Ordering::Relaxed);
    let generation = now_ms.max(prev.saturating_add(1));
    GEN_COUNTER.store(generation, Ordering::Relaxed);

    let stored_peers = storage.list_fuse_peers().map_err(storage_err)?;
    let peers = stored_peers
        .into_iter()
        .map(|p| {
            let lan_endpoints: Vec<String> =
                serde_json::from_str(&p.lan_endpoints_json).unwrap_or_default();
            let mut wan_endpoints: Vec<String> =
                serde_json::from_str(&p.wan_endpoints_json).unwrap_or_default();
            let static_endpoints: Vec<String> =
                serde_json::from_str(&p.static_endpoints_json).unwrap_or_default();
            for ep in static_endpoints {
                if !lan_endpoints.contains(&ep) && !wan_endpoints.contains(&ep) {
                    wan_endpoints.push(ep);
                }
            }
            aether_runtime::FusePeerEndpoints {
                device_id: p.device_id,
                lan_endpoints,
                wan_endpoints,
                updated_at_ms: p.updated_at_ms.max(0) as u64,
            }
        })
        .collect();

    let state = aether_runtime::FuseEndpointsState {
        generation,
        updated_at_ms: now_ms,
        peers,
    };
    let bytes = aether_runtime::encode_fuse_endpoints(&state)
        .map_err(|e| AetherError::new(ErrorCode::CompileFailed, e.to_string(), false))?;

    let state_dir = shared_dir.join("state");
    std::fs::create_dir_all(&state_dir).map_err(|e| {
        AetherError::new(
            ErrorCode::StorageError,
            format!("create shared/state failed: {e}"),
            true,
        )
    })?;
    let tmp = state_dir.join(format!("fuse_endpoints.bin.tmp.{generation}"));
    let final_path = state_dir.join("fuse_endpoints.bin");
    std::fs::write(&tmp, &bytes).map_err(|e| {
        AetherError::new(
            ErrorCode::StorageError,
            format!("write fuse_endpoints temp failed: {e}"),
            true,
        )
    })?;
    std::fs::rename(&tmp, &final_path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        AetherError::new(
            ErrorCode::StorageError,
            format!("rename fuse_endpoints failed: {e}"),
            true,
        )
    })?;
    Ok(generation)
}

// ---------------------------------------------------------------------------
// Direct-path diagnosis (M4.16 T15, Q55)
// ---------------------------------------------------------------------------

/// What [`direct_failure_hint`] looks at for one peer.
pub struct DirectHintInput<'a> {
    /// Live path: `"lan"` / `"p2p"` / `"relay"` / `"offline"`.
    pub path_kind: &'a str,
    /// This device's own public endpoints (data plane STUN).
    pub self_wan: &'a [String],
    pub peer_lan: &'a [String],
    pub peer_wan: &'a [String],
    pub peer_static: &'a [String],
    /// Relay group chosen for this peer, if any (Q50: off by default).
    pub relay_group: Option<&'a str>,
}

fn has_public_v6(endpoints: &[String]) -> bool {
    endpoints.iter().any(|e| {
        e.parse::<std::net::SocketAddr>()
            .is_ok_and(|a| match a.ip() {
                std::net::IpAddr::V6(v6) => {
                    let seg0 = v6.segments().first().copied().unwrap_or(0);
                    // Global unicast 2000::/3 only (no ULA / link-local).
                    (seg0 & 0xe000) == 0x2000
                }
                std::net::IpAddr::V4(_) => false,
            })
    })
}

/// Explains, in plain Chinese, why a peer has no direct path and what the user
/// can do. `None` when the path is direct (`lan` / `p2p`).
#[must_use]
pub fn direct_failure_hint(i: &DirectHintInput<'_>) -> Option<String> {
    let relay = i.relay_group.map(str::trim).filter(|g| !g.is_empty());
    match i.path_kind {
        "lan" | "p2p" => return None,
        "relay" | "proxy_relay" => {
            return Some(format!(
                "直连没有打通，正在经中转线路「{}」传输，会消耗这条线路的流量。",
                relay.unwrap_or("代理")
            ));
        }
        _ => {}
    }
    if let Some(g) = relay {
        return Some(format!(
            "直连和中转线路「{g}」都没有连上：确认这条线路支持 UDP 转发，或换一条线路。"
        ));
    }
    const PICK_RELAY: &str =
        "可以在下面选一条支持 UDP 的中转线路（Hysteria2、TUIC、Shadowsocks 等）。";
    if i.peer_wan.is_empty() && i.peer_lan.is_empty() && i.peer_static.is_empty() {
        return Some(
            "还不知道这台设备的地址：确认它开着 BombX 并登录了同一个 iCloud，或重新扫码配对。"
                .to_string(),
        );
    }
    // A public IPv6 address among the peer's LAN / pairing addresses is
    // reachable from outside too (no NAT on IPv6), so it counts as public.
    let peer_public_v6 = has_public_v6(i.peer_lan) || has_public_v6(i.peer_static);
    if i.peer_wan.is_empty() && !peer_public_v6 {
        return Some(format!(
            "对方没有上报公网地址：确认它开着 BombX、引信已开启并登录了同一个 iCloud。不在同一个局域网时，{PICK_RELAY}"
        ));
    }
    if i.self_wan.is_empty() {
        return Some(format!(
            "本机还没拿到公网地址（STUN 服务器没有回应），稍等片刻会自动重试。也{PICK_RELAY}"
        ));
    }
    if has_public_v6(i.self_wan) && (has_public_v6(i.peer_wan) || peer_public_v6) {
        return Some(format!(
            "已经向对方打洞，但没有收到回应，多半是家里路由器的防火墙挡住了入站 UDP。可以在路由器里放行 UDP 51821，或者{PICK_RELAY}"
        ));
    }
    Some(format!(
        "至少一端只有 IPv4，运营商的对称 NAT 下通常无法直连，{PICK_RELAY}"
    ))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod direct_hint_tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn hints_cover_each_failure_and_stay_silent_on_direct_paths() {
        let v6_self = s(&["[2408:8000::1]:40000"]);
        let v6_peer = s(&["[2409:8000::2]:51821"]);
        let v4 = s(&["203.0.113.5:40000"]);
        let lan = s(&["192.168.1.5:51821"]);
        let none: Vec<String> = Vec::new();
        let input = |path: &'static str,
                     self_wan: &'static [String],
                     peer_wan: &'static [String],
                     peer_lan: &'static [String],
                     relay: Option<&'static str>| DirectHintInput {
            path_kind: path,
            self_wan,
            peer_lan,
            peer_wan,
            peer_static: &[],
            relay_group: relay,
        };
        let leak = |v: Vec<String>| -> &'static [String] { Box::leak(v.into_boxed_slice()) };
        let (v6_self, v6_peer, v4, lan, none) = (
            leak(v6_self),
            leak(v6_peer),
            leak(v4),
            leak(lan),
            leak(none),
        );

        assert_eq!(
            direct_failure_hint(&input("p2p", none, none, none, None)),
            None
        );
        assert_eq!(
            direct_failure_hint(&input("lan", none, none, none, None)),
            None
        );
        let relay =
            direct_failure_hint(&input("relay", v6_self, v6_peer, lan, Some("HK"))).unwrap();
        assert!(relay.contains("「HK」"));
        let relay_down =
            direct_failure_hint(&input("offline", v6_self, v6_peer, lan, Some("HK"))).unwrap();
        assert!(relay_down.contains("支持 UDP 转发"));
        let unknown = direct_failure_hint(&input("offline", v6_self, none, none, None)).unwrap();
        assert!(unknown.contains("扫码配对"));
        let no_peer_wan = direct_failure_hint(&input("offline", v6_self, none, lan, None)).unwrap();
        assert!(no_peer_wan.contains("没有上报公网地址"));
        // The peer's public IPv6 among its LAN addresses is enough: no
        // "no public address" hint, the firewall hint instead.
        let v6_lan = direct_failure_hint(&input("offline", v6_self, none, v6_peer, None)).unwrap();
        assert!(v6_lan.contains("UDP 51821"));
        let no_self = direct_failure_hint(&input("offline", none, v6_peer, lan, None)).unwrap();
        assert!(no_self.contains("STUN"));
        let firewall = direct_failure_hint(&input("offline", v6_self, v6_peer, lan, None)).unwrap();
        assert!(firewall.contains("UDP 51821"));
        let nat = direct_failure_hint(&input("offline", v4, v6_peer, lan, None)).unwrap();
        assert!(nat.contains("对称 NAT"));
        // Unique local / link-local IPv6 is not public.
        let ula: &'static [String] = leak(s(&["[fd00::1]:1"]));
        let nat2 = direct_failure_hint(&input("offline", ula, v6_peer, lan, None)).unwrap();
        assert!(nat2.contains("对称 NAT"));
    }
}
