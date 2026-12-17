//! M4.13 T1–T2: config history (snapshot per change, instant edits merged,
//! cap) and offline restore into a new generation.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "control-plane")]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::{ControlPlaneFacade, ErrorCode, RuleAction, RuleMatchKind};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

fn facade() -> (ControlPlaneFacade, PathBuf) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "aether-m413-versions-{}-{nanos}-{}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, Ordering::Relaxed)
    ));
    let f = ControlPlaneFacade::init(
        base.join("data").to_string_lossy().to_string(),
        base.join("shared").to_string_lossy().to_string(),
        base.join("ipc.sock").to_string_lossy().to_string(),
    )
    .unwrap();
    (f, base)
}

fn config(extra_comment: &str) -> String {
    format!(
        r#"# {extra_comment}
proxies:
  - {{name: HK 01, type: trojan, server: 192.0.2.10, port: 443, password: fixture-pass}}
proxy-groups:
  - {{name: Proxy, type: select, proxies: [HK 01]}}
rules:
  - DOMAIN-SUFFIX,work.example,Proxy
  - MATCH,DIRECT
"#
    )
}

fn import(f: &ControlPlaneFacade) -> String {
    let report = f.import_subscription(config("v1"), None).unwrap();
    f.compile_and_activate(report.profile_id.clone()).unwrap();
    report.profile_id
}

fn gen_dirs(base: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(base.join("shared"))
        .unwrap()
        .filter_map(|e| e.ok())
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with("gen-"))
        .collect();
    v.sort();
    v
}

#[test]
fn versions_record_changes_and_merge_instant_edits() {
    let (f, _base) = facade();
    assert!(f.list_config_versions().unwrap().is_empty());
    import(&f);
    let v = f.list_config_versions().unwrap();
    assert_eq!(v.len(), 1);
    assert!(v[0].is_active);
    assert!(v[0].summary.contains("1 个节点"), "{}", v[0].summary);

    // Two quick rule edits merge into one version (Q21 (b)).
    for host in ["a.example", "b.example"] {
        f.add_user_rule(RuleMatchKind::DomainExact, host.into(), RuleAction::Direct)
            .unwrap();
    }
    let v = f.list_config_versions().unwrap();
    assert_eq!(v.len(), 2, "{v:?}");
    assert_eq!(v[0].reason, "rules");
    assert!(v[0].summary.contains("2 条自定义规则"), "{}", v[0].summary);
    assert!(v[0].is_active && !v[1].is_active);

    // Recompiling the same inputs records nothing new.
    let pid = f.list_subscriptions().unwrap()[0].profile_id.clone();
    f.compile_and_activate(pid).unwrap();
    assert_eq!(f.list_config_versions().unwrap().len(), 2);
}

#[test]
fn versions_restore_offline_publishes_a_new_generation() {
    let (f, base) = facade();
    import(&f);
    let first = f.list_config_versions().unwrap()[0].id.clone();
    f.add_user_rule(
        RuleMatchKind::DomainExact,
        "a.example".into(),
        RuleAction::Reject,
    )
    .unwrap();
    assert!(
        f.list_rules()
            .unwrap()
            .iter()
            .any(|r| r.pattern == "a.example")
    );
    let gens_before = gen_dirs(&base);

    let restored = f.restore_config_version(first).unwrap();
    let gens_after = gen_dirs(&base);
    assert_eq!(gens_after.len(), gens_before.len() + 1, "{gens_after:?}");
    let newest = gens_after
        .iter()
        .find(|g| !gens_before.contains(g))
        .unwrap();
    assert!(
        newest.ends_with(&restored.summary.generation.to_string()),
        "{newest} vs {}",
        restored.summary.generation
    );
    // Published generations are untouched.
    for g in &gens_before {
        assert!(gens_after.contains(g), "{g} removed");
    }
    // The user rule added after the first version is gone.
    let rules = f.list_rules().unwrap();
    assert!(!rules.iter().any(|r| r.pattern == "a.example"), "{rules:?}");
    let v = f.list_config_versions().unwrap();
    assert_eq!(v[0].reason, "restore");
    assert!(v[0].is_active);
    assert_eq!(restored.report.items.len(), 0);
}

#[test]
fn versions_are_capped_and_keep_the_active_one() {
    let (f, _base) = facade();
    let pid = import(&f);
    for i in 0..14 {
        f.save_config_raw_content(pid.clone(), config(&format!("edit {i}")))
            .unwrap();
    }
    let v = f.list_config_versions().unwrap();
    assert!(v.len() <= 10, "{}", v.len());
    assert!(v[0].is_active);
    assert_eq!(v[0].reason, "config");
}

#[test]
fn versions_damaged_payload_is_refused_without_changes() {
    let (f, base) = facade();
    import(&f);
    let id: i64 = f.list_config_versions().unwrap()[0].id.parse().unwrap();
    {
        let store =
            aether_storage::Storage::open(base.join("data").join("control.sqlite")).unwrap();
        store
            .update_config_version(id, 1, "damaged", "{not json")
            .unwrap();
    }
    let gens = gen_dirs(&base);
    let err = f.restore_config_version(id.to_string()).unwrap_err();
    assert_eq!(err.code, ErrorCode::StorageError);
    assert!(err.message.contains("damaged"), "{}", err.message);
    assert_eq!(gen_dirs(&base), gens);
    assert!(f.restore_config_version("nope".into()).is_err());
}
