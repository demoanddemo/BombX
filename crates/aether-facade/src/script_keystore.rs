//! Where the key of the script store lives (ADR-0024 §3, Q38).
//!
//! `shared/state/script_store.bin` is encrypted with a 32-byte AES-256-GCM
//! key kept as one Keychain item in the access group shared by the App and
//! the PacketTunnel. The tunnel makes the key on first use; accessibility is
//! `AfterFirstUnlockThisDeviceOnly` and the item never syncs to iCloud.
//!
//! The key never goes to SQLite, the shared directory, an export, a sync
//! snapshot or a log line; error messages here never carry it. Non-Apple
//! platforms have no store and answer `Unsupported`, and the tunnel then
//! keeps script data in memory for the run.

use zeroize::Zeroizing;

use crate::{AetherError, ErrorCode};

pub(crate) const KEY_LEN: usize = 32;

/// Storage for the key.
pub(crate) trait ScriptKeyStore: Send + Sync {
    fn load(&self) -> Result<Option<Zeroizing<[u8; KEY_LEN]>>, AetherError>;
    /// Adds the key. `Ok(false)` when another process added one first.
    fn add(&self, key: &[u8; KEY_LEN]) -> Result<bool, AetherError>;
}

#[allow(dead_code)] // only the non-Apple store answers with it
pub(crate) fn unsupported() -> AetherError {
    AetherError::new(
        ErrorCode::Unsupported,
        "the script store key needs the Apple Keychain; this platform has none",
        false,
    )
}

/// The stored key, made with `generate` and added when there is none yet.
pub(crate) fn get_or_create(
    store: &dyn ScriptKeyStore,
    generate: impl FnOnce() -> Option<[u8; KEY_LEN]>,
) -> Result<Zeroizing<[u8; KEY_LEN]>, AetherError> {
    if let Some(key) = store.load()? {
        return Ok(key);
    }
    let key = Zeroizing::new(generate().ok_or_else(|| {
        AetherError::new(
            ErrorCode::InternalError,
            "no randomness for the script store key",
            true,
        )
    })?);
    if store.add(&key)? {
        return Ok(key);
    }
    // Lost the race: use the one that is there now.
    store.load()?.ok_or_else(|| {
        AetherError::new(
            ErrorCode::StorageError,
            "script store key vanished while being added",
            true,
        )
    })
}

/// The store this build uses: process memory under the `test-memory-keystore`
/// feature (tests only), the Keychain on Apple targets, otherwise none.
pub(crate) fn platform_store() -> std::sync::Arc<dyn ScriptKeyStore> {
    #[cfg(feature = "test-memory-keystore")]
    {
        std::sync::Arc::new(MemoryStore::default())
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

/// Non-Apple platforms: nothing can hold the key.
#[allow(dead_code)] // unused when another store is selected for this build
pub(crate) struct UnsupportedStore;

impl ScriptKeyStore for UnsupportedStore {
    fn load(&self) -> Result<Option<Zeroizing<[u8; KEY_LEN]>>, AetherError> {
        Err(unsupported())
    }
    fn add(&self, _key: &[u8; KEY_LEN]) -> Result<bool, AetherError> {
        Err(unsupported())
    }
}

/// Tests only: keeps the key in this process.
#[cfg(any(test, feature = "test-memory-keystore"))]
#[derive(Default)]
pub(crate) struct MemoryStore {
    key: std::sync::Mutex<Option<Zeroizing<[u8; KEY_LEN]>>>,
}

#[cfg(any(test, feature = "test-memory-keystore"))]
impl ScriptKeyStore for MemoryStore {
    fn load(&self) -> Result<Option<Zeroizing<[u8; KEY_LEN]>>, AetherError> {
        let slot = self.key.lock().map_err(|_| poisoned())?;
        Ok(slot.clone())
    }
    fn add(&self, key: &[u8; KEY_LEN]) -> Result<bool, AetherError> {
        let mut slot = self.key.lock().map_err(|_| poisoned())?;
        if slot.is_some() {
            return Ok(false);
        }
        *slot = Some(Zeroizing::new(*key));
        Ok(true)
    }
}

#[cfg(any(test, feature = "test-memory-keystore"))]
fn poisoned() -> AetherError {
    AetherError::new(ErrorCode::InternalError, "key store lock poisoned", false)
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
#[allow(dead_code)] // the memory store replaces it in test builds
mod keychain {
    use security_framework::access_control::{ProtectionMode, SecAccessControl};
    use security_framework::passwords::{
        PasswordOptions, generic_password, set_generic_password_options,
    };
    use zeroize::Zeroizing;

    use super::{KEY_LEN, ScriptKeyStore};
    use crate::{AetherError, ErrorCode};

    const SERVICE: &str = "BombX Script Store";
    const ACCOUNT: &str = "script-store-key-v1";
    /// `errSecItemNotFound`.
    const ITEM_NOT_FOUND: i32 = -25300;
    /// `errSecDuplicateItem`.
    const DUPLICATE_ITEM: i32 = -25299;
    /// `errSecInteractionNotAllowed`: device not unlocked since boot.
    const INTERACTION_NOT_ALLOWED: i32 = -25308;

    pub(crate) struct KeychainStore;

    /// This-device store only (never the iCloud-synchronized one),
    /// data-protection keychain on macOS too.
    fn base_options() -> PasswordOptions {
        let mut o = PasswordOptions::new_generic_password(SERVICE, ACCOUNT);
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

    impl ScriptKeyStore for KeychainStore {
        fn load(&self) -> Result<Option<Zeroizing<[u8; KEY_LEN]>>, AetherError> {
            match generic_password(base_options()) {
                Ok(bytes) => {
                    let bytes = Zeroizing::new(bytes);
                    let key: [u8; KEY_LEN] = bytes.as_slice().try_into().map_err(|_| {
                        AetherError::new(
                            ErrorCode::StorageError,
                            "script store key in the Keychain has the wrong size",
                            false,
                        )
                    })?;
                    Ok(Some(Zeroizing::new(key)))
                }
                Err(e) if e.code() == ITEM_NOT_FOUND => Ok(None),
                Err(e) => Err(keychain_err("read", e.code())),
            }
        }

        fn add(&self, key: &[u8; KEY_LEN]) -> Result<bool, AetherError> {
            let mut o = base_options();
            let access = SecAccessControl::create_with_protection(
                Some(ProtectionMode::AccessibleAfterFirstUnlockThisDeviceOnly),
                0,
            )
            .map_err(|e| keychain_err("access control", e.code()))?;
            o.set_access_control(access);
            o.set_label(SERVICE);
            match set_generic_password_options(key, o) {
                Ok(()) => Ok(true),
                Err(e) if e.code() == DUPLICATE_ITEM => Ok(false),
                Err(e) => Err(keychain_err("write", e.code())),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;

    #[test]
    fn key_is_made_once_and_kept() {
        let store = MemoryStore::default();
        let first = get_or_create(&store, || Some([7u8; KEY_LEN])).unwrap();
        let again = get_or_create(&store, || Some([9u8; KEY_LEN])).unwrap();
        assert_eq!(*first, [7u8; KEY_LEN]);
        assert_eq!(*again, [7u8; KEY_LEN]);
    }

    #[test]
    fn no_randomness_is_an_error() {
        let store = MemoryStore::default();
        assert!(get_or_create(&store, || None).is_err());
        assert!(store.load().unwrap().is_none());
    }

    #[test]
    fn unsupported_store_holds_nothing() {
        let s = UnsupportedStore;
        assert_eq!(s.load().unwrap_err().code, ErrorCode::Unsupported);
        assert_eq!(
            s.add(&[0u8; KEY_LEN]).unwrap_err().code,
            ErrorCode::Unsupported
        );
    }
}
