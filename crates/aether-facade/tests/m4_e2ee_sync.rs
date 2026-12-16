//! M4 T2 E2EE encrypted backup & sync roundtrip verification.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "control-plane")]

use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::{ControlPlaneFacade, ErrorCode, RoutingMode, RuleAction, RuleMatchKind};

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("aether-m4-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn e2ee_backup_export_restore_and_wrong_passphrase_rejected() {
    let src_dir = unique_temp_dir("src");
    let dst_dir = unique_temp_dir("dst");

    let src = ControlPlaneFacade::init(
        src_dir.join("data").to_string_lossy().to_string(),
        src_dir.join("shared").to_string_lossy().to_string(),
        src_dir.join("ipc.sock").to_string_lossy().to_string(),
    )
    .unwrap();

    let rep = src
        .import_subscription(
            "trojan://secretpass@127.0.0.1:443?sni=example.com#JP-01\n".into(),
            None,
        )
        .unwrap();
    src.compile_and_activate(rep.profile_id).unwrap();
    src.add_user_rule(
        RuleMatchKind::DomainSuffix,
        "ads.test".into(),
        RuleAction::Reject,
    )
    .unwrap();
    src.set_host_mapping("nas.local".into(), "192.168.1.5".into())
        .unwrap();
    src.set_routing_mode(RoutingMode::Global).unwrap();

    let encrypted = src
        .export_encrypted_backup("strong-sync-pass-2026".into())
        .unwrap();
    assert!(
        !encrypted.contains("secretpass"),
        "plaintext secret leaked into backup!"
    );
    assert!(
        !encrypted.contains("ads.test"),
        "plaintext rule leaked into backup!"
    );

    // Restore into a completely fresh ControlPlaneFacade instance.
    let dst = ControlPlaneFacade::init(
        dst_dir.join("data").to_string_lossy().to_string(),
        dst_dir.join("shared").to_string_lossy().to_string(),
        dst_dir.join("ipc.sock").to_string_lossy().to_string(),
    )
    .unwrap();

    // Wrong passphrase MUST fail with SyncCryptoFailed.
    let err = dst
        .import_encrypted_backup("wrong-pass".into(), encrypted.clone())
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::SyncCryptoFailed);

    // Correct passphrase restores subscriptions, user rules, hosts, and routing mode.
    let restored_count = dst
        .import_encrypted_backup("strong-sync-pass-2026".into(), encrypted)
        .unwrap();
    assert!(restored_count >= 3);
    assert_eq!(dst.get_routing_mode().unwrap(), RoutingMode::Global);
    assert_eq!(dst.list_nodes(None).unwrap().len(), 1);
    assert_eq!(dst.list_host_mappings().unwrap().len(), 1);
    assert!(dst.list_rules().unwrap().iter().any(|r| r.is_user_override));

    let _ = std::fs::remove_dir_all(&src_dir);
    let _ = std::fs::remove_dir_all(&dst_dir);
}
