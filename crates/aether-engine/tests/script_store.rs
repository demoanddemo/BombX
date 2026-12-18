//! M4.15 T11: the encrypted script store `shared/state/script_store.bin`
//! (ADR-0024 §3, Q38).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use aether_engine::scripting::store::EncryptedScriptStore;
use aether_script::ScriptStore;

const KEY: [u8; 32] = [7u8; 32];

fn shared(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bombx-script-store-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("state")).unwrap();
    dir
}

#[test]
fn values_survive_a_new_store_and_never_appear_in_clear() {
    let dir = shared("round");
    let path = EncryptedScriptStore::path_in(&dir);
    assert_eq!(path, dir.join("state").join("script_store.bin"));
    let s = EncryptedScriptStore::new(&path, &KEY);
    assert!(s.set("weather", "token", Some("very-secret-value")));
    assert!(s.set("weather", "city", Some("Shanghai")));
    assert!(s.set("other", "token", Some("2")));
    assert_eq!(
        s.get("weather", "token").as_deref(),
        Some("very-secret-value")
    );
    // Partitions are per script.
    assert_eq!(s.get("other", "city"), None);

    let raw = std::fs::read(&path).unwrap();
    assert_eq!(&raw[..5], b"ASST\x01");
    assert!(!raw.windows(17).any(|w| w == b"very-secret-value"));
    assert!(!dir.join("state").join("script_store.bin.tmp").exists());

    // A fresh nonce on every write.
    assert!(s.set("other", "token", Some("2")));
    let again = std::fs::read(&path).unwrap();
    assert_ne!(raw[5..17], again[5..17]);

    let reopened = EncryptedScriptStore::new(&path, &KEY);
    assert_eq!(reopened.get("weather", "city").as_deref(), Some("Shanghai"));
    let keys = reopened.keys();
    assert_eq!(keys.len(), 3);
    assert!(
        keys.iter()
            .any(|k| k.script == "weather" && k.key == "token" && k.value_len == 17)
    );
    assert!(!format!("{reopened:?}").contains("7, 7"));

    // Removing a key, clearing a partition, clearing everything.
    assert!(reopened.set("weather", "city", None));
    assert_eq!(reopened.get("weather", "city"), None);
    assert!(reopened.clear("weather"));
    assert_eq!(reopened.get("weather", "token"), None);
    assert_eq!(reopened.get("other", "token").as_deref(), Some("2"));
    assert!(reopened.clear_all());
    assert_eq!(reopened.total_bytes(), 0);
    assert!(!path.exists(), "an empty store leaves no file");
}

#[test]
fn limits_refuse_the_write_and_keep_the_rest() {
    let dir = shared("limits");
    let s = EncryptedScriptStore::new(EncryptedScriptStore::path_in(&dir), &KEY);
    let value_max = aether_engine::limits::SCRIPT_STORE_VALUE_MAX;
    let total_max = aether_engine::limits::SCRIPT_STORE_TOTAL_MAX;
    assert!(!s.set("a", "big", Some(&"x".repeat(value_max + 1))));
    assert_eq!(s.get("a", "big"), None);
    let chunk = "y".repeat(value_max - 16);
    let mut stored = 0;
    for i in 0..8 {
        if s.set("a", &format!("k{i}"), Some(&chunk)) {
            stored += 1;
        }
    }
    assert!(stored >= 3, "{stored}");
    assert!(stored < 8);
    assert!(s.total_bytes() <= total_max);
    assert_eq!(s.get("a", "k0").as_deref(), Some(chunk.as_str()));
    // Replacing a value with a smaller one is always allowed.
    assert!(s.set("a", "k0", Some("small")));
}

#[test]
fn unreadable_file_is_cleared() {
    let dir = shared("corrupt");
    let path = EncryptedScriptStore::path_in(&dir);
    let s = EncryptedScriptStore::new(&path, &KEY);
    assert!(s.set("a", "k", Some("v")));

    // Another key cannot read it: the file is cleared, writes work again.
    let wrong = EncryptedScriptStore::new(&path, &[8u8; 32]);
    assert_eq!(wrong.get("a", "k"), None);
    assert!(!path.exists());
    assert!(wrong.set("a", "k", Some("new")));
    assert_eq!(
        EncryptedScriptStore::new(&path, &[8u8; 32])
            .get("a", "k")
            .as_deref(),
        Some("new")
    );

    // Garbage and a cut file are cleared too.
    for bad in [
        b"not a store".to_vec(),
        std::fs::read(&path).unwrap()[..20].to_vec(),
    ] {
        std::fs::write(&path, &bad).unwrap();
        let s = EncryptedScriptStore::new(&path, &[8u8; 32]);
        assert_eq!(s.get("a", "k"), None);
        assert!(!path.exists());
    }
}

#[test]
fn new_keys_differ() {
    let a = EncryptedScriptStore::new_key().unwrap();
    let b = EncryptedScriptStore::new_key().unwrap();
    assert_ne!(a, b);
}
