//! Where the MITM CA private key lives (ADR-0022 §3, Q37, SPEC §5.8).
//!
//! The CA certificate and its PKCS#8 private key are kept together as one
//! Keychain item in the access group shared by the App and the PacketTunnel
//! (`keychain-access-groups`, first entry, so no group string is needed here):
//! the control plane writes it, the tunnel only reads it. Accessibility is
//! `AfterFirstUnlockThisDeviceOnly` and the item never syncs to iCloud.
//!
//! The key never goes to SQLite, `runtime.bin`, the shared directory, an
//! export, a sync snapshot or a log line; error messages here never carry it.
//! Non-Apple platforms have no store and answer `Unsupported`.

// The tunnel role (`load` from the data-plane facade) is wired with the MITM
// engine in M4.15 T4; until then a data-plane-only build uses none of this.
#![cfg_attr(not(feature = "control-plane"), allow(dead_code))]

use zeroize::Zeroizing;

use crate::{AetherError, ErrorCode};

/// Blob layout version of the Keychain item (`[1][cert_len u32 BE][cert][key_len u32 BE][key]`).
const BLOB_VERSION: u8 = 1;
/// Upper bound on a CA certificate we accept or decode.
pub(crate) const MAX_CA_CERT_BYTES: usize = 16 * 1024;
/// Upper bound on a PKCS#8 private key (RSA 4096 is about 2.4 KiB).
pub(crate) const MAX_CA_KEY_BYTES: usize = 8 * 1024;

/// One CA: public certificate (DER) plus its PKCS#8 private key.
pub(crate) struct CaMaterial {
    pub cert_der: Vec<u8>,
    pub key_pkcs8: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for CaMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CaMaterial")
            .field("cert_der_len", &self.cert_der.len())
            .field("key_pkcs8", &"<redacted>")
            .finish()
    }
}

/// Storage for the CA. The control plane calls `store` / `delete`; both
/// roles call `load`.
pub(crate) trait CaKeyStore: Send + Sync {
    fn store(&self, material: &CaMaterial) -> Result<(), AetherError>;
    fn load(&self) -> Result<Option<CaMaterial>, AetherError>;
    fn delete(&self) -> Result<(), AetherError>;
}

#[allow(dead_code)] // only the non-Apple store answers with it
pub(crate) fn unsupported() -> AetherError {
    AetherError::new(
        ErrorCode::Unsupported,
        "MITM CA needs the Apple Keychain; this platform has none",
        false,
    )
}

/// Encodes the Keychain value. Returns the bytes in a zeroizing buffer.
pub(crate) fn encode_blob(material: &CaMaterial) -> Result<Zeroizing<Vec<u8>>, AetherError> {
    if material.cert_der.is_empty()
        || material.cert_der.len() > MAX_CA_CERT_BYTES
        || material.key_pkcs8.is_empty()
        || material.key_pkcs8.len() > MAX_CA_KEY_BYTES
    {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "CA certificate or key has an unexpected size",
            false,
        ));
    }
    let cert_len = u32::try_from(material.cert_der.len()).map_err(|_| {
        AetherError::new(
            ErrorCode::InvalidArgument,
            "CA certificate too large",
            false,
        )
    })?;
    let key_len = u32::try_from(material.key_pkcs8.len())
        .map_err(|_| AetherError::new(ErrorCode::InvalidArgument, "CA key too large", false))?;
    let mut out = Zeroizing::new(Vec::with_capacity(
        9 + material.cert_der.len() + material.key_pkcs8.len(),
    ));
    out.push(BLOB_VERSION);
    out.extend_from_slice(&cert_len.to_be_bytes());
    out.extend_from_slice(&material.cert_der);
    out.extend_from_slice(&key_len.to_be_bytes());
    out.extend_from_slice(&material.key_pkcs8);
    Ok(out)
}

/// Decodes the Keychain value written by [`encode_blob`].
pub(crate) fn decode_blob(blob: &[u8]) -> Result<CaMaterial, AetherError> {
    let corrupt = || {
        AetherError::new(
            ErrorCode::StorageError,
            "MITM CA Keychain item is corrupt",
            false,
        )
    };
    let (&version, rest) = blob.split_first().ok_or_else(corrupt)?;
    if version != BLOB_VERSION {
        return Err(corrupt());
    }
    let (cert, rest) = take_field(rest, MAX_CA_CERT_BYTES).ok_or_else(corrupt)?;
    let (key, rest) = take_field(rest, MAX_CA_KEY_BYTES).ok_or_else(corrupt)?;
    if !rest.is_empty() {
        return Err(corrupt());
    }
    Ok(CaMaterial {
        cert_der: cert.to_vec(),
        key_pkcs8: Zeroizing::new(key.to_vec()),
    })
}

/// Splits one `[len u32 BE][bytes]` field off the front; `None` when the
/// length is 0, above `max` or longer than what is left.
fn take_field(input: &[u8], max: usize) -> Option<(&[u8], &[u8])> {
    let len_bytes: [u8; 4] = input.get(..4)?.try_into().ok()?;
    let len = usize::try_from(u32::from_be_bytes(len_bytes)).ok()?;
    if len == 0 || len > max {
        return None;
    }
    let body = input.get(4..)?;
    Some((body.get(..len)?, body.get(len..)?))
}

/// The store this build uses: process memory under the `test-memory-keystore`
/// feature (tests only), the Keychain on Apple targets, otherwise none.
pub(crate) fn platform_store() -> std::sync::Arc<dyn CaKeyStore> {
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

impl CaKeyStore for UnsupportedStore {
    fn store(&self, _material: &CaMaterial) -> Result<(), AetherError> {
        Err(unsupported())
    }
    fn load(&self) -> Result<Option<CaMaterial>, AetherError> {
        Err(unsupported())
    }
    fn delete(&self) -> Result<(), AetherError> {
        // Nothing was ever stored, so there is nothing to remove.
        Ok(())
    }
}

/// Tests only: keeps the blob in this process (one store per facade).
#[cfg(feature = "test-memory-keystore")]
#[derive(Default)]
pub(crate) struct MemoryStore {
    blob: std::sync::Mutex<Option<Zeroizing<Vec<u8>>>>,
}

#[cfg(feature = "test-memory-keystore")]
impl CaKeyStore for MemoryStore {
    fn store(&self, material: &CaMaterial) -> Result<(), AetherError> {
        let blob = encode_blob(material)?;
        let mut slot = self.blob.lock().map_err(|_| poisoned())?;
        *slot = Some(blob);
        Ok(())
    }
    fn load(&self) -> Result<Option<CaMaterial>, AetherError> {
        let slot = self.blob.lock().map_err(|_| poisoned())?;
        slot.as_ref().map(|b| decode_blob(b)).transpose()
    }
    fn delete(&self) -> Result<(), AetherError> {
        let mut slot = self.blob.lock().map_err(|_| poisoned())?;
        *slot = None;
        Ok(())
    }
}

#[cfg(feature = "test-memory-keystore")]
fn poisoned() -> AetherError {
    AetherError::new(ErrorCode::InternalError, "key store lock poisoned", false)
}

#[cfg(any(target_os = "ios", target_os = "macos"))]
#[allow(dead_code)] // the memory store replaces it in test builds
mod keychain {
    use security_framework::access_control::{ProtectionMode, SecAccessControl};
    use security_framework::passwords::{
        PasswordOptions, delete_generic_password_options, generic_password,
        set_generic_password_options,
    };

    use super::{CaKeyStore, CaMaterial, decode_blob, encode_blob};
    use crate::{AetherError, ErrorCode};

    const SERVICE: &str = "BombX MITM CA";
    const ACCOUNT: &str = "ca-certificate-and-pkcs8-key";
    /// `errSecItemNotFound`.
    const ITEM_NOT_FOUND: i32 = -25300;
    /// `errSecInteractionNotAllowed`: device not unlocked since boot.
    const INTERACTION_NOT_ALLOWED: i32 = -25308;

    pub(crate) struct KeychainStore;

    /// Query shared by add / read / delete: this-device store only (never the
    /// iCloud-synchronized one), data-protection keychain on macOS too.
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

    impl CaKeyStore for KeychainStore {
        fn store(&self, material: &CaMaterial) -> Result<(), AetherError> {
            let blob = encode_blob(material)?;
            // Replace, never update in place: an update cannot change the
            // access control of an existing item.
            self.delete()?;
            let mut o = base_options();
            let access = SecAccessControl::create_with_protection(
                Some(ProtectionMode::AccessibleAfterFirstUnlockThisDeviceOnly),
                0,
            )
            .map_err(|e| keychain_err("access control", e.code()))?;
            o.set_access_control(access);
            o.set_label(SERVICE);
            set_generic_password_options(&blob, o).map_err(|e| keychain_err("write", e.code()))
        }

        fn load(&self) -> Result<Option<CaMaterial>, AetherError> {
            match generic_password(base_options()) {
                Ok(bytes) => {
                    let bytes = zeroize::Zeroizing::new(bytes);
                    decode_blob(&bytes).map(Some)
                }
                Err(e) if e.code() == ITEM_NOT_FOUND => Ok(None),
                Err(e) => Err(keychain_err("read", e.code())),
            }
        }

        fn delete(&self) -> Result<(), AetherError> {
            match delete_generic_password_options(base_options()) {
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

    fn sample() -> CaMaterial {
        CaMaterial {
            cert_der: vec![0x30, 0x82, 1, 2, 3],
            key_pkcs8: Zeroizing::new(vec![9, 8, 7]),
        }
    }

    #[test]
    fn blob_round_trip() {
        let blob = encode_blob(&sample()).unwrap();
        let back = decode_blob(&blob).unwrap();
        assert_eq!(back.cert_der, vec![0x30, 0x82, 1, 2, 3]);
        assert_eq!(back.key_pkcs8.as_slice(), &[9, 8, 7]);
    }

    #[test]
    fn corrupt_blobs_are_rejected() {
        let blob = encode_blob(&sample()).unwrap();
        for cut in 0..blob.len() {
            assert!(
                decode_blob(blob.get(..cut).unwrap()).is_err(),
                "cut at {cut}"
            );
        }
        let mut wrong_version = blob.to_vec();
        wrong_version[0] = 2;
        assert!(decode_blob(&wrong_version).is_err());
        let mut huge_len = blob.to_vec();
        huge_len[1] = 0xFF;
        assert!(decode_blob(&huge_len).is_err());
        let mut trailing = blob.to_vec();
        trailing.push(0);
        assert!(decode_blob(&trailing).is_err());
    }

    #[test]
    fn debug_never_prints_the_key() {
        let m = sample();
        let text = format!("{m:?}");
        assert!(text.contains("redacted"));
        assert!(!text.contains("[9, 8, 7]"));
    }

    #[test]
    fn unsupported_store_refuses_to_hold_a_key() {
        let s = UnsupportedStore;
        assert_eq!(s.store(&sample()).unwrap_err().code, ErrorCode::Unsupported);
        assert_eq!(s.load().unwrap_err().code, ErrorCode::Unsupported);
        assert!(s.delete().is_ok());
    }
}
