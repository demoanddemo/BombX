//! `shared/state/script_store.bin`: `$persistentStore` / `$prefs` of the
//! data plane (ADR-0024 §3, Q38).
//!
//! Layout: `"ASST"`, version `1`, a 12-byte nonce, then the AES-256-GCM
//! ciphertext (the 5 header bytes and the nonce are its associated data) of a
//! postcard `Map<script name, Map<key, value>>`. The 32-byte key lives in the
//! Keychain; the facade hands it in. Every write takes a fresh nonce and goes
//! through a temp file and a rename.
//!
//! Limits: [`limits::SCRIPT_STORE_VALUE_MAX`] per value and
//! [`limits::SCRIPT_STORE_TOTAL_MAX`] over every name, key and value; a write
//! past either returns `false` to the script. A file that fails to decrypt or
//! decode is cleared with one event line; forwarding never depends on it.
//!
//! The map is read on first use and kept (at most 1 MiB) for the tunnel run.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use aether_script::ScriptStore;

use crate::limits;
use crate::logfile::{self, Level};

const MAGIC: &[u8; 4] = b"ASST";
const VERSION: u8 = 1;
const NONCE_LEN: usize = 12;
const HEADER_LEN: usize = MAGIC.len() + 1 + NONCE_LEN;

type Partitions = BTreeMap<String, BTreeMap<String, String>>;

/// One stored key, for the control plane's list (values are never listed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreKey {
    pub script: String,
    pub key: String,
    /// Length of the value in bytes.
    pub value_len: usize,
}

struct State {
    map: Partitions,
    /// Sum of every partition name, key and value length.
    total: usize,
}

/// The encrypted file store.
pub struct EncryptedScriptStore {
    path: PathBuf,
    cipher: Aes256Gcm,
    state: Mutex<Option<State>>,
}

impl std::fmt::Debug for EncryptedScriptStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedScriptStore")
            .field("path", &self.path)
            .field("key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

fn total_of(map: &Partitions) -> usize {
    map.iter()
        .map(|(name, keys)| name.len() + keys.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>())
        .sum()
}

impl EncryptedScriptStore {
    /// A store at `path` (normally `shared/state/script_store.bin`) under
    /// `key`. Nothing is read until the first access.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, key: &[u8; 32]) -> Self {
        Self {
            path: path.into(),
            cipher: Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key)),
            state: Mutex::new(None),
        }
    }

    /// A fresh random key for a new store (the facade keeps it in the
    /// Keychain). `None` when the system has no randomness to give.
    #[must_use]
    pub fn new_key() -> Option<[u8; 32]> {
        let mut key = [0u8; 32];
        getrandom::getrandom(&mut key).ok()?;
        Some(key)
    }

    /// `shared/state/script_store.bin` of `shared_dir`.
    #[must_use]
    pub fn path_in(shared_dir: &Path) -> PathBuf {
        shared_dir.join("state").join("script_store.bin")
    }

    fn lock(&self) -> Option<MutexGuard<'_, Option<State>>> {
        let mut guard = self.state.lock().ok()?;
        if guard.is_none() {
            let map = self.read_file();
            let total = total_of(&map);
            *guard = Some(State { map, total });
        }
        Some(guard)
    }

    /// The file's map; empty when it is missing, and cleared (with an event
    /// line) when it does not decrypt or decode.
    fn read_file(&self) -> Partitions {
        let Ok(raw) = std::fs::read(&self.path) else {
            return Partitions::new();
        };
        match self.decode(&raw) {
            Some(map) if total_of(&map) <= limits::SCRIPT_STORE_TOTAL_MAX => map,
            _ => {
                let _ = std::fs::remove_file(&self.path);
                logfile::event(Level::Warn, "脚本存储无法读取，已清空");
                Partitions::new()
            }
        }
    }

    fn decode(&self, raw: &[u8]) -> Option<Partitions> {
        if raw.len() < HEADER_LEN || &raw[..4] != MAGIC || raw[4] != VERSION {
            return None;
        }
        let (header, body) = raw.split_at(HEADER_LEN);
        let nonce = Nonce::from_slice(&header[5..]);
        let plain = self
            .cipher
            .decrypt(
                nonce,
                Payload {
                    msg: body,
                    aad: header,
                },
            )
            .ok()?;
        postcard::from_bytes(&plain).ok()
    }

    fn encode(&self, map: &Partitions) -> Option<Vec<u8>> {
        let plain = postcard::to_allocvec(map).ok()?;
        let mut nonce = [0u8; NONCE_LEN];
        getrandom::getrandom(&mut nonce).ok()?;
        let mut out = Vec::with_capacity(HEADER_LEN + plain.len() + 16);
        out.extend_from_slice(MAGIC);
        out.push(VERSION);
        out.extend_from_slice(&nonce);
        let sealed = self
            .cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: &out,
                },
            )
            .ok()?;
        out.extend_from_slice(&sealed);
        Some(out)
    }

    /// Writes `map` (temp + rename); removes the file when the map is empty.
    fn persist(&self, map: &Partitions) -> bool {
        if map.is_empty() {
            return match std::fs::remove_file(&self.path) {
                Ok(()) => true,
                Err(e) => e.kind() == std::io::ErrorKind::NotFound,
            };
        }
        let Some(bytes) = self.encode(map) else {
            return false;
        };
        let Some(dir) = self.path.parent() else {
            return false;
        };
        if std::fs::create_dir_all(dir).is_err() {
            return false;
        }
        let tmp = self.path.with_extension("bin.tmp");
        let written = std::fs::File::create(&tmp).and_then(|mut f| {
            f.write_all(&bytes)?;
            f.sync_all()
        });
        if written.is_err() || std::fs::rename(&tmp, &self.path).is_err() {
            let _ = std::fs::remove_file(&tmp);
            return false;
        }
        true
    }

    /// Every stored key, by script then key.
    #[must_use]
    pub fn keys(&self) -> Vec<StoreKey> {
        let Some(guard) = self.lock() else {
            return Vec::new();
        };
        let Some(st) = guard.as_ref() else {
            return Vec::new();
        };
        st.map
            .iter()
            .flat_map(|(script, keys)| {
                keys.iter().map(move |(k, v)| StoreKey {
                    script: script.clone(),
                    key: k.clone(),
                    value_len: v.len(),
                })
            })
            .collect()
    }

    /// Bytes counted against [`limits::SCRIPT_STORE_TOTAL_MAX`].
    #[must_use]
    pub fn total_bytes(&self) -> usize {
        self.lock()
            .and_then(|g| g.as_ref().map(|s| s.total))
            .unwrap_or(0)
    }

    /// Removes every partition (and the file).
    pub fn clear_all(&self) -> bool {
        let Some(mut guard) = self.lock() else {
            return false;
        };
        let Some(st) = guard.as_mut() else {
            return false;
        };
        if !self.persist(&Partitions::new()) {
            return false;
        }
        st.map.clear();
        st.total = 0;
        true
    }
}

impl ScriptStore for EncryptedScriptStore {
    fn get(&self, partition: &str, key: &str) -> Option<String> {
        let guard = self.lock()?;
        guard.as_ref()?.map.get(partition)?.get(key).cloned()
    }

    fn set(&self, partition: &str, key: &str, value: Option<&str>) -> bool {
        if value.is_some_and(|v| v.len() > limits::SCRIPT_STORE_VALUE_MAX) {
            return false;
        }
        let Some(mut guard) = self.lock() else {
            return false;
        };
        let Some(st) = guard.as_mut() else {
            return false;
        };
        let mut next = st.map.clone();
        match value {
            Some(v) => {
                next.entry(partition.to_string())
                    .or_default()
                    .insert(key.to_string(), v.to_string());
            }
            None => {
                let Some(keys) = next.get_mut(partition) else {
                    return true;
                };
                if keys.remove(key).is_none() {
                    return true;
                }
                if keys.is_empty() {
                    next.remove(partition);
                }
            }
        }
        let total = total_of(&next);
        if total > limits::SCRIPT_STORE_TOTAL_MAX || !self.persist(&next) {
            return false;
        }
        st.map = next;
        st.total = total;
        true
    }

    fn clear(&self, partition: &str) -> bool {
        let Some(mut guard) = self.lock() else {
            return false;
        };
        let Some(st) = guard.as_mut() else {
            return false;
        };
        if !st.map.contains_key(partition) {
            return true;
        }
        let mut next = st.map.clone();
        next.remove(partition);
        if !self.persist(&next) {
            return false;
        }
        st.total = total_of(&next);
        st.map = next;
        true
    }
}
