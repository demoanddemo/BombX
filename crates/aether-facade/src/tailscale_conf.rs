//! `shared/state/tailscale.conf` and where the Tailscale auth key lives
//! (ADR-0011; owner's phone check F3).
//!
//! The conf file is the plain `key=value` list the tunnel polls. The auth key
//! is not in it on Apple: it sits in the Keychain ([`SecretItem::TailscaleAuthKey`])
//! and the tunnel reads it from there. Platforms without a store keep the key
//! in the file as before. A key found in an older file is moved into the
//! Keychain once and the file rewritten without it.

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::secret_store::{SecretItem, SecretStore};
use crate::{AetherError, ErrorCode};

/// Fields of the conf file other than the key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct TailscaleSettings {
    pub enabled: bool,
    pub control_url: String,
    pub exit_node: String,
    pub always_derp: bool,
    pub use_subnets: bool,
    pub device_id: String,
}

fn storage_err(e: &std::io::Error) -> AetherError {
    AetherError::new(ErrorCode::StorageError, e.to_string(), true)
}

fn one_line(s: &str) -> String {
    s.trim().replace(['\n', '\r'], "")
}

pub(crate) fn conf_path(shared_dir: &Path) -> PathBuf {
    shared_dir.join("state").join("tailscale.conf")
}

/// Reads the file: settings and the key line if one is there.
pub(crate) fn read(shared_dir: &Path) -> (TailscaleSettings, Option<Zeroizing<String>>) {
    let Ok(raw) = std::fs::read_to_string(conf_path(shared_dir)) else {
        return (TailscaleSettings::default(), None);
    };
    let raw = Zeroizing::new(raw);
    let mut s = TailscaleSettings::default();
    let mut key = None;
    for line in raw.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let v = v.trim();
        match k.trim() {
            "enabled" => s.enabled = v == "true" || v == "1",
            "auth_key" if !v.is_empty() => key = Some(Zeroizing::new(v.to_string())),
            "control_url" => s.control_url = v.to_string(),
            "exit_node" => s.exit_node = v.to_string(),
            "always_derp" => s.always_derp = v == "true" || v == "1",
            "use_subnets" => s.use_subnets = v == "true" || v == "1",
            "device_id" => s.device_id = v.to_string(),
            _ => {}
        }
    }
    (s, key)
}

/// Writes the file atomically; `key` only on platforms without a store.
pub(crate) fn write(
    shared_dir: &Path,
    s: &TailscaleSettings,
    key: Option<&str>,
) -> Result<(), AetherError> {
    let state_dir = shared_dir.join("state");
    std::fs::create_dir_all(&state_dir).map_err(|e| storage_err(&e))?;
    let mut conf = Zeroizing::new(format!("enabled={}\n", s.enabled));
    if let Some(k) = key {
        conf.push_str(&format!("auth_key={}\n", one_line(k)));
    }
    conf.push_str(&format!(
        "control_url={}\nexit_node={}\nalways_derp={}\nuse_subnets={}\ndevice_id={}\n",
        one_line(&s.control_url),
        one_line(&s.exit_node),
        s.always_derp,
        s.use_subnets,
        one_line(&s.device_id),
    ));
    let tmp = state_dir.join("tailscale.conf.tmp");
    std::fs::write(&tmp, conf.as_bytes()).map_err(|e| storage_err(&e))?;
    std::fs::rename(&tmp, conf_path(shared_dir)).map_err(|e| storage_err(&e))
}

/// Saves the settings. A non-empty `new_key` replaces the stored key; an
/// empty one keeps whatever key is stored.
pub(crate) fn save(
    shared_dir: &Path,
    store: &dyn SecretStore,
    s: &TailscaleSettings,
    new_key: &str,
) -> Result<(), AetherError> {
    let new_key = one_line(new_key);
    let (_, file_key) = read(shared_dir);
    if new_key.is_empty() {
        // Keep the key: in the store, or (no store) the one in the file.
        return match store.load(SecretItem::TailscaleAuthKey) {
            Err(e) if e.code == ErrorCode::Unsupported => {
                write(shared_dir, s, file_key.as_deref().map(String::as_str))
            }
            Ok(None) if file_key.is_some() => {
                // Older file still holds the key: move it now.
                let k = file_key.as_deref().map(String::as_str).unwrap_or_default();
                store.store(SecretItem::TailscaleAuthKey, k)?;
                write(shared_dir, s, None)
            }
            Ok(_) => write(shared_dir, s, None),
            Err(e) => Err(e),
        };
    }
    match store.store(SecretItem::TailscaleAuthKey, &new_key) {
        Ok(()) => write(shared_dir, s, None),
        Err(e) if e.code == ErrorCode::Unsupported => write(shared_dir, s, Some(&new_key)),
        Err(e) => Err(e),
    }
}

/// Whether a key is saved (store, or the file where there is no store).
pub(crate) fn has_key(shared_dir: &Path, store: &dyn SecretStore) -> Result<bool, AetherError> {
    match store.load(SecretItem::TailscaleAuthKey) {
        Ok(Some(_)) => Ok(true),
        Ok(None)
        | Err(AetherError {
            code: ErrorCode::Unsupported,
            ..
        }) => Ok(read(shared_dir).1.is_some()),
        Err(e) => Err(e),
    }
}

/// Removes the key from the store and from the file.
pub(crate) fn delete_key(shared_dir: &Path, store: &dyn SecretStore) -> Result<(), AetherError> {
    match store.delete(SecretItem::TailscaleAuthKey) {
        Ok(()) => {}
        Err(e) if e.code == ErrorCode::Unsupported => {}
        Err(e) => return Err(e),
    }
    let (s, file_key) = read(shared_dir);
    if file_key.is_some() {
        write(shared_dir, &s, None)?;
    }
    Ok(())
}

/// Moves a key left in an older file into the store (once, at start).
/// Leaves the file as it is when there is no store or the store fails
/// (for example before the first unlock); the next save tries again.
pub(crate) fn migrate_file_key(shared_dir: &Path, store: &dyn SecretStore) {
    let (s, Some(file_key)) = read(shared_dir) else {
        return;
    };
    let stored = match store.load(SecretItem::TailscaleAuthKey) {
        Ok(Some(_)) => true,
        Ok(None) => store.store(SecretItem::TailscaleAuthKey, &file_key).is_ok(),
        Err(_) => false,
    };
    if stored {
        let _ = write(shared_dir, &s, None);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use super::*;
    use crate::secret_store::{MemoryStore, UnsupportedStore};

    /// Scratch directory removed on drop.
    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!("aether_ts_conf_{}_{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Self(p)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn settings() -> TailscaleSettings {
        TailscaleSettings {
            enabled: true,
            control_url: "https://hs.example".into(),
            exit_node: String::new(),
            always_derp: false,
            use_subnets: true,
            device_id: "dev-1".into(),
        }
    }

    fn file(dir: &Path) -> String {
        std::fs::read_to_string(conf_path(dir)).unwrap()
    }

    #[test]
    fn the_key_goes_to_the_store_not_the_file() {
        let dir = TempDir::new();
        let store = MemoryStore::default();
        save(dir.path(), &store, &settings(), " tskey-auth-abc\n").unwrap();
        let text = file(dir.path());
        assert!(!text.contains("tskey"), "{text}");
        assert!(!text.contains("auth_key"));
        assert!(text.contains("control_url=https://hs.example"));
        assert_eq!(
            store
                .load(SecretItem::TailscaleAuthKey)
                .unwrap()
                .unwrap()
                .as_str(),
            "tskey-auth-abc"
        );
        assert!(has_key(dir.path(), &store).unwrap());

        // Empty key on a later save keeps the stored one.
        let mut s = settings();
        s.enabled = false;
        save(dir.path(), &store, &s, "").unwrap();
        assert!(file(dir.path()).contains("enabled=false"));
        assert!(has_key(dir.path(), &store).unwrap());

        delete_key(dir.path(), &store).unwrap();
        assert!(!has_key(dir.path(), &store).unwrap());
        assert_eq!(read(dir.path()).0, s, "settings kept");
    }

    #[test]
    fn an_older_file_key_moves_into_the_store() {
        let dir = TempDir::new();
        std::fs::create_dir_all(dir.path().join("state")).unwrap();
        std::fs::write(
            conf_path(dir.path()),
            "enabled=true\nauth_key=tskey-auth-old\ncontrol_url=\nexit_node=\nalways_derp=false\nuse_subnets=true\ndevice_id=d\n",
        )
        .unwrap();
        let store = MemoryStore::default();
        migrate_file_key(dir.path(), &store);
        assert!(!file(dir.path()).contains("tskey"));
        assert_eq!(
            store
                .load(SecretItem::TailscaleAuthKey)
                .unwrap()
                .unwrap()
                .as_str(),
            "tskey-auth-old"
        );
        let (s, key) = read(dir.path());
        assert!(key.is_none());
        assert!(s.enabled);
        assert_eq!(s.device_id, "d");
    }

    #[test]
    fn a_save_with_an_empty_key_also_moves_an_older_file_key() {
        let dir = TempDir::new();
        let none = UnsupportedStore;
        save(dir.path(), &none, &settings(), "tskey-auth-legacy").unwrap();
        let store = MemoryStore::default();
        save(dir.path(), &store, &settings(), "").unwrap();
        assert!(!file(dir.path()).contains("tskey"));
        assert!(has_key(dir.path(), &store).unwrap());
    }

    #[test]
    fn without_a_store_the_key_stays_in_the_file() {
        let dir = TempDir::new();
        let store = UnsupportedStore;
        save(dir.path(), &store, &settings(), "tskey-auth-x").unwrap();
        assert!(file(dir.path()).contains("auth_key=tskey-auth-x"));
        save(dir.path(), &store, &settings(), "").unwrap();
        assert!(file(dir.path()).contains("auth_key=tskey-auth-x"), "kept");
        assert!(has_key(dir.path(), &store).unwrap());
        migrate_file_key(dir.path(), &store);
        assert!(
            file(dir.path()).contains("auth_key=tskey-auth-x"),
            "no store: left"
        );
        delete_key(dir.path(), &store).unwrap();
        assert!(!file(dir.path()).contains("auth_key"));
        assert!(!has_key(dir.path(), &store).unwrap());
    }
}
