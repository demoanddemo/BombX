//! M4.14 T4: `export_profile` writes the effective configuration in six
//! formats; each export imports again; the share copy holds no secret; user
//! rules come first.
#![cfg(feature = "control-plane")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::{ControlPlaneFacade, ExportFormat, RuleAction, RuleMatchKind};
use aether_ir::{IrRule, parse_subscription};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

const ALL: [ExportFormat; 6] = [
    ExportFormat::Clash,
    ExportFormat::SingBox,
    ExportFormat::Surge,
    ExportFormat::Shadowrocket,
    ExportFormat::QuantumultX,
    ExportFormat::Loon,
];

fn fixture(rel: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-fixtures/subscriptions")
        .join(rel);
    std::fs::read_to_string(p).unwrap()
}

fn facade_with(rel: &str) -> ControlPlaneFacade {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "aether-m414-export-{}-{nanos}-{}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, Ordering::Relaxed)
    ));
    let facade = ControlPlaneFacade::init(
        base.join("data").to_string_lossy().to_string(),
        base.join("shared").to_string_lossy().to_string(),
        base.join("ipc.sock").to_string_lossy().to_string(),
    )
    .unwrap();
    let rep = facade.import_subscription(fixture(rel), None).unwrap();
    facade.compile_and_activate(rep.profile_id).unwrap();
    facade
}

#[test]
fn every_format_exports_and_imports_again() {
    let facade = facade_with("export/source.yaml");
    for fmt in ALL {
        let out = facade.export_profile(fmt, true).unwrap();
        assert!(out.includes_secrets);
        assert!(out.file_name.starts_with("BombX"), "{}", out.file_name);
        let back = parse_subscription(&out.text)
            .unwrap_or_else(|e| panic!("{fmt:?} re-import failed: {e}\n{}", out.text));
        assert!(!back.profile.nodes.is_empty(), "{fmt:?}");
        assert!(
            matches!(back.profile.rules.last(), Some(IrRule::Final { .. })),
            "{fmt:?} ends without a final rule:\n{}",
            out.text
        );
        assert!(
            back.profile
                .rules
                .iter()
                .filter(|r| matches!(r, IrRule::Final { .. }))
                .count()
                == 1,
            "{fmt:?}"
        );
    }
    // Clash and sing-box carry every node of the fixture.
    let src = parse_subscription(&fixture("export/source.yaml")).unwrap();
    for fmt in [ExportFormat::Clash, ExportFormat::SingBox] {
        let out = facade.export_profile(fmt, true).unwrap();
        let back = parse_subscription(&out.text).unwrap();
        assert_eq!(back.profile.nodes.len(), src.profile.nodes.len(), "{fmt:?}");
    }
    // Formats that drop something say what.
    let surge = facade.export_profile(ExportFormat::Surge, true).unwrap();
    assert!(
        surge.unsupported.iter().any(|u| u.contains("VLESS")),
        "{:?}",
        surge.unsupported
    );
}

#[test]
fn share_copy_hides_every_secret() {
    let facade = facade_with("export/source.yaml");
    let secrets = [
        "ss-pass",
        "trojan-pass",
        "hy2-pass",
        "salamander-secret",
        "socks-pass",
        "http-pass",
        "anytls-pass",
        "tuic-pass",
        "00000000-0000-4000-8000-000000000001",
    ];
    for fmt in ALL {
        let out = facade.export_profile(fmt, false).unwrap();
        assert!(!out.includes_secrets);
        for s in secrets {
            assert!(
                !out.text.contains(s),
                "{fmt:?} share copy leaks {s}:\n{}",
                out.text
            );
        }
        parse_subscription(&out.text)
            .unwrap_or_else(|e| panic!("{fmt:?} share copy does not import: {e}"));
    }
}

#[test]
fn user_rules_come_first() {
    let facade = facade_with("export/source.yaml");
    facade
        .add_user_rule(
            RuleMatchKind::DomainSuffix,
            "mine.example".to_string(),
            RuleAction::Direct,
        )
        .unwrap();
    for fmt in [ExportFormat::Clash, ExportFormat::Surge, ExportFormat::Loon] {
        let out = facade.export_profile(fmt, true).unwrap();
        let back = parse_subscription(&out.text).unwrap();
        match back.profile.rules.first() {
            Some(IrRule::DomainSuffix { suffix, .. }) => assert_eq!(suffix, "mine.example"),
            other => panic!("{fmt:?}: first rule {other:?}\n{}", out.text),
        }
    }
}

#[test]
fn nothing_to_export_is_an_error() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "aether-m414-export-empty-{}-{nanos}-{}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, Ordering::Relaxed)
    ));
    let facade = ControlPlaneFacade::init(
        base.join("data").to_string_lossy().to_string(),
        base.join("shared").to_string_lossy().to_string(),
        base.join("ipc.sock").to_string_lossy().to_string(),
    )
    .unwrap();
    assert!(facade.export_profile(ExportFormat::Clash, false).is_err());
}
