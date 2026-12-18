//! M4.15 T2: generations are published as `runtime.bin` schema 5 (ADR-0024).
//! With no MITM, rewrite or script configured the HTTP section is `None`
//! and the generation has no `scripts/` or `http/` directory. Writing those
//! directories is checked in the facade's `m415_publish_tests` (nothing in
//! the public API feeds the HTTP section until later M4.15 tasks).
#![cfg(feature = "control-plane")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::ControlPlaneFacade;

fn fixture(rel: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-fixtures/subscriptions")
        .join(rel);
    std::fs::read_to_string(p).unwrap()
}

fn current_dir(shared: &Path) -> PathBuf {
    let current = std::fs::read_to_string(shared.join("current")).unwrap();
    shared.join(current.trim())
}

#[test]
fn publishes_schema5_without_http_section() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "aether-m415-publish-{}-{nanos}",
        std::process::id()
    ));
    let shared = base.join("shared");
    let facade = ControlPlaneFacade::init(
        base.join("data").to_string_lossy().to_string(),
        shared.to_string_lossy().to_string(),
        base.join("ipc.sock").to_string_lossy().to_string(),
    )
    .unwrap();
    let rep = facade
        .import_subscription(fixture("uri/valid_plain.txt"), None)
        .unwrap();

    let first = facade.compile_and_activate(rep.profile_id.clone()).unwrap();
    let g1 = current_dir(&shared);
    let bytes = std::fs::read(g1.join("runtime.bin")).unwrap();
    let header = aether_runtime::peek_runtime_header(&bytes).unwrap();
    assert_eq!(header.schema_version, aether_runtime::SCHEMA_VERSION);
    const {
        assert!(aether_runtime::SCHEMA_VERSION >= 5);
    }
    let profile = aether_runtime::decode_runtime_profile(&bytes).unwrap();
    assert!(profile.http.is_none(), "no HTTP features → no HTTP section");
    assert!(!g1.join("scripts").exists());
    assert!(!g1.join("http").exists());

    // A second publish is a new directory; the first stays as it was.
    let g1_bytes = bytes.clone();
    let second = facade.compile_and_activate(rep.profile_id).unwrap();
    assert!(second.generation > first.generation);
    let g2 = current_dir(&shared);
    assert_ne!(g1, g2);
    assert_eq!(std::fs::read(g1.join("runtime.bin")).unwrap(), g1_bytes);
    let mut found_tmp = false;
    for entry in std::fs::read_dir(&shared).unwrap() {
        let name = entry.unwrap().file_name().to_string_lossy().to_string();
        found_tmp |= name.ends_with(".tmp");
    }
    assert!(!found_tmp, "no temp directory left behind");

    let _ = std::fs::remove_dir_all(&base);
}
