//! Short user secrets kept in the Keychain (SPEC §5.8: secrets never in
//! SQLite, `UserDefaults` or the shared directory).
//!
//! Each [`SecretItem`] is one generic-password item in the access group
//! shared by the App and the PacketTunnel (`keychain-access-groups`, first
//! entry), service `BombX Secrets`, one account per item. Accessibility is
//! `AfterFirstUnlockThisDeviceOnly` and the items never sync to iCloud. The
//! control plane writes and deletes; the tunnel only reads.
//!
//! Values never go to a log line or an error message. Non-Apple platforms
//! have no store and answer `Unsupported`; callers decide the fallback.
//! Tests use one process-wide memory store (feature `test-memory-keystore`),
//! so the control and data planes of one test see the same values.

// The tunnel only calls `load`; writing and deleting belong to the control plane.
#![cfg_attr(not(feature = "control-plane"), allow(dead_code))]

use zeroize::Zeroizing;

use crate::{AetherError, ErrorCode};

/// Longest secret accepted (bytes).
pub(crate) const SECRET_MAX_BYTES: usize = 4096;

/// The secrets this store holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(clippy::enum_variant_names)]
pub(crate) enum SecretItem {
    /// Tailscale / Headscale auth key (owner's phone check F3).
    TailscaleAuthKey,
    /// BYOK AI assistant API key (owner's phone check F5).
    AiApiKey,
    /// Local Fuse WireGuard X25519 static private key (M4.16 T3, SPEC §5.8).
    FusePrivateKey,
}

impl SecretItem {
    /// Keychain account of the item.
    #[cfg_attr(not(any(target_os = "ios", target_os = "macos")), allow(dead_code))]
    pub(crate) fn account(self) -> &'static str {
        match self {
            Self::TailscaleAuthKey => "tailscale-auth-key-v1",
            Self::AiApiKey => "ai-api-key-v1",
            Self::FusePrivateKey => "fuse-x25519-private-key-v1",
        }
    }
}

/// Storage for short secrets.
pub(crate) trait SecretStore: Send + Sync {
    /// Replaces the item with `value`.
    fn store(&self, item: SecretItem, value: &str) -> Result<(), AetherError>;
    fn load(&self, item: SecretItem) -> Result<Option<Zeroizing<String>>, AetherError>;
    /// Removes the item; `Ok` when there was none.
    fn delete(&self, item: SecretItem) -> Result<(), AetherError>;
}

#[allow(dead_code)] // only the non-Apple store answers with it
pub(crate) fn unsupported() -> AetherError {
    AetherError::new(
        ErrorCode::Unsupported,
        "secrets need the Apple Keychain; this platform has none",
        false,
    )
}

/// Refuses an empty, oversized or multi-line value (the error never holds it).
pub(crate) fn check_value(value: &str) -> Result<(), AetherError> {
    if value.is_empty() || value.len() > SECRET_MAX_BYTES || value.chars().any(char::is_control) {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "secret is empty, too long or contains control characters",
            false,
        ));
    }
    Ok(())
}

/// Encodes a 32-byte secret key into a zeroizing 64-character lowercase hex string.
#[cfg_attr(not(feature = "control-plane"), allow(dead_code))]
pub(crate) fn encode_key_hex(bytes: &[u8; 32]) -> Zeroizing<String> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = Zeroizing::new(String::with_capacity(64));
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Decodes a 64-character hex string into a zeroizing 32-byte secret key.
#[allow(dead_code)] // used by control-plane now and data-plane in M4.16 T6
pub(crate) fn decode_key_hex(text: &str) -> Result<Zeroizing<[u8; 32]>, AetherError> {
    let raw = text.as_bytes();
    if raw.len() != 64 {
        return Err(AetherError::new(
            ErrorCode::StorageError,
            "stored Fuse private key has invalid length",
            false,
        ));
    }
    let mut out = Zeroizing::new([0u8; 32]);
    for i in 0..32 {
        let hi = hex_nibble(raw[i * 2])?;
        let lo = hex_nibble(raw[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

#[allow(dead_code)]
fn hex_nibble(b: u8) -> Result<u8, AetherError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(AetherError::new(
            ErrorCode::StorageError,
            "stored Fuse private key is not valid hex",
            false,
        )),
    }
}

/// Loads the local Fuse X25519 static private key from the OS Keychain.
/// Returns `Ok(None)` if Fuse has never generated a key on this device.
#[allow(dead_code)] // used by control-plane now and data-plane in M4.16 T6
pub(crate) fn load_fuse_private_key(
    store: &dyn SecretStore,
) -> Result<Option<Zeroizing<[u8; 32]>>, AetherError> {
    match store.load(SecretItem::FusePrivateKey)? {
        Some(hex) => Ok(Some(decode_key_hex(hex.as_str())?)),
        None => Ok(None),
    }
}

/// The store this build uses: one process-wide memory store under the
/// `test-memory-keystore` feature (tests only), the Keychain on Apple
/// targets, otherwise none.
pub(crate) fn platform_store() -> std::sync::Arc<dyn SecretStore> {
    #[cfg(feature = "test-memory-keystore")]
    {
        static SHARED: std::sync::OnceLock<std::sync::Arc<MemoryStore>> =
            std::sync::OnceLock::new();
        let store = SHARED.get_or_init(|| std::sync::Arc::new(MemoryStore::default()));
        std::sync::Arc::clone(store) as std::sync::Arc<dyn SecretStore>
    }
    #[cfg(all(
        not(feature = "test-memory-keystore"),
        any(target_os = "ios", target_os = "macos")
    ))]
    {
        std::sync::Arc::new(keychain::KeychainStore)
    }
    #[cfg(all(
        not(feature = "test-memory-keystore"),
        not(any(target_os = "ios", target_os = "macos"))
    ))]
    {
        std::sync::Arc::new(UnsupportedStore)
    }
}

#[allow(dead_code)] // the memory or Keychain store replaces it on some builds
pub(crate) struct UnsupportedStore;

impl SecretStore for UnsupportedStore {
    fn store(&self, _item: SecretItem, _value: &str) -> Result<(), AetherError> {
        Err(unsupported())
    }
    fn load(&self, _item: SecretItem) -> Result<Option<Zeroizing<String>>, AetherError> {
        Err(unsupported())
    }
    fn delete(&self, _item: SecretItem) -> Result<(), AetherError> {
        Err(unsupported())
    }
}

#[cfg(any(test, feature = "test-memory-keystore"))]
#[derive(Default)]
pub(crate) struct MemoryStore {
    items: std::sync::Mutex<std::collections::HashMap<SecretItem, Zeroizing<String>>>,
}

#[cfg(any(test, feature = "test-memory-keystore"))]
impl SecretStore for MemoryStore {
    fn store(&self, item: SecretItem, value: &str) -> Result<(), AetherError> {
        check_value(value)?;
        let mut items = self.items.lock().map_err(|_| poisoned())?;
        items.insert(item, Zeroizing::new(value.to_string()));
        Ok(())
    }
    fn load(&self, item: SecretItem) -> Result<Option<Zeroizing<String>>, AetherError> {
        let items = self.items.lock().map_err(|_| poisoned())?;
        Ok(items.get(&item).cloned())
    }
    fn delete(&self, item: SecretItem) -> Result<(), AetherError> {
        let mut items = self.items.lock().map_err(|_| poisoned())?;
        items.remove(&item);
        Ok(())
    }
}

#[cfg(any(test, feature = "test-memory-keystore"))]
fn poisoned() -> AetherError {
    AetherError::new(
        ErrorCode::InternalError,
        "secret store lock poisoned",
        false,
    )
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
#[allow(dead_code)] // the memory store replaces it in test builds
mod keychain {
    use security_framework::access_control::{ProtectionMode, SecAccessControl};
    use security_framework::passwords::{
        PasswordOptions, delete_generic_password_options, generic_password,
        set_generic_password_options,
    };
    use zeroize::Zeroizing;

    use super::{SecretItem, SecretStore, check_value};
    use crate::{AetherError, ErrorCode};

    const SERVICE: &str = "BombX Secrets";
    /// `errSecItemNotFound`.
    const ITEM_NOT_FOUND: i32 = -25300;
    /// `errSecInteractionNotAllowed`: device not unlocked since boot.
    const INTERACTION_NOT_ALLOWED: i32 = -25308;

    pub(crate) struct KeychainStore;

    /// Query shared by add / read / delete: this-device store only (never the
    /// iCloud-synchronized one), data-protection keychain on macOS too.
    fn base_options(item: SecretItem) -> PasswordOptions {
        let mut o = PasswordOptions::new_generic_password(SERVICE, item.account());
        o.set_access_synchronized(Some(false));
        o.use_protected_keychain();
        o
    }

    fn keychain_err(op: &str, code: i32) -> AetherError {
        let recoverable = code == INTERACTION_NOT_ALLOWED;
        AetherError::new(
            ErrorCode::StorageError,
            format!("Keychain {op} failed (OSStatus {code})"),
            recoverable,
        )
    }

    impl SecretStore for KeychainStore {
        fn store(&self, item: SecretItem, value: &str) -> Result<(), AetherError> {
            check_value(value)?;
            // Replace, never update in place: an update cannot change the
            // access control of an existing item.
            self.delete(item)?;
            let mut o = base_options(item);
            let access = SecAccessControl::create_with_protection(
                Some(ProtectionMode::AccessibleAfterFirstUnlockThisDeviceOnly),
                0,
            )
            .map_err(|e| keychain_err("access control", e.code()))?;
            o.set_access_control(access);
            o.set_label(SERVICE);
            set_generic_password_options(value.as_bytes(), o)
                .map_err(|e| keychain_err("write", e.code()))
        }

        fn load(&self, item: SecretItem) -> Result<Option<Zeroizing<String>>, AetherError> {
            match generic_password(base_options(item)) {
                Ok(bytes) => {
                    let bytes = Zeroizing::new(bytes);
                    let text = std::str::from_utf8(&bytes).map_err(|_| {
                        AetherError::new(
                            ErrorCode::StorageError,
                            "secret in the Keychain is not UTF-8",
                            false,
                        )
                    })?;
                    Ok(Some(Zeroizing::new(text.to_string())))
                }
                Err(e) if e.code() == ITEM_NOT_FOUND => Ok(None),
                Err(e) => Err(keychain_err("read", e.code())),
            }
        }

        fn delete(&self, item: SecretItem) -> Result<(), AetherError> {
            match delete_generic_password_options(base_options(item)) {
                Ok(()) => Ok(()),
                Err(e) if e.code() == ITEM_NOT_FOUND => Ok(()),
                Err(e) => Err(keychain_err("delete", e.code())),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn memory_store_replaces_loads_and_deletes() {
        let s = MemoryStore::default();
        let item = SecretItem::TailscaleAuthKey;
        assert!(s.load(item).unwrap().is_none());
        s.store(item, "tskey-auth-one").unwrap();
        s.store(item, "tskey-auth-two").unwrap();
        assert_eq!(s.load(item).unwrap().unwrap().as_str(), "tskey-auth-two");
        s.delete(item).unwrap();
        s.delete(item).unwrap();
        assert!(s.load(item).unwrap().is_none());
    }

    #[test]
    fn bad_values_are_refused_without_echoing_them() {
        for v in ["", "a\nb", &"x".repeat(SECRET_MAX_BYTES + 1)] {
            let e = check_value(v).unwrap_err();
            assert_eq!(e.code, ErrorCode::InvalidArgument);
            if !v.is_empty() {
                assert!(!e.message.contains(v));
            }
        }
        check_value("tskey-auth-kAbC123").unwrap();
    }

    #[test]
    fn unsupported_store_says_so() {
        let s = UnsupportedStore;
        let item = SecretItem::TailscaleAuthKey;
        assert_eq!(s.load(item).unwrap_err().code, ErrorCode::Unsupported);
        assert_eq!(s.store(item, "k").unwrap_err().code, ErrorCode::Unsupported);
        assert_eq!(s.delete(item).unwrap_err().code, ErrorCode::Unsupported);
    }
}
