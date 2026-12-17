//! M4.13 T6: the audit reports empty groups, missing members and group
//! cycles; a cycle with no usable exit refuses to compile.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "control-plane")]

use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::{ControlPlaneFacade, ErrorCode};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

fn facade() -> (ControlPlaneFacade, PathBuf) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "aether-m413-audit-{}-{nanos}-{}",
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

const LIVE: &str = r#"
proxies:
  - name: HK 01
    type: trojan
    server: 192.0.2.10
    port: 443
    password: fixture-pass
proxy-groups:
  - name: Proxy
    type: select
    proxies: [Auto, HK 01]
  - name: Auto
    type: select
    proxies: [Proxy]
  - name: Ghost
    type: select
    proxies: [Nobody]
rules:
  - MATCH,Proxy
"#;

const DEAD: &str = r#"
proxies:
  - name: HK 01
    type: trojan
    server: 192.0.2.10
    port: 443
    password: fixture-pass
proxy-groups:
  - name: Proxy
    type: select
    proxies: [HK 01]
  - name: Work
    type: select
    proxies: [Backup]
  - name: Backup
    type: select
    proxies: [Work]
rules:
  - DOMAIN-SUFFIX,work.example,Work
  - MATCH,Proxy
"#;

#[test]
fn live_cycle_and_empty_group_are_warnings() {
    let (f, _base) = facade();
    let rep = f.import_subscription(LIVE.to_string(), None).unwrap();
    f.compile_and_activate(rep.profile_id).unwrap();

    let audit = f.audit_rules().unwrap();
    let groups: Vec<(&str, &str, &str)> = audit
        .issues
        .iter()
        .filter(|i| i.rule_index == u32::MAX)
        .map(|i| (i.severity.as_str(), i.kind.as_str(), i.rule_text.as_str()))
        .collect();
    // `Ghost` lost its only member at import (UnknownGroupMember) and the
    // regional fill-in gives an empty group the profile's nodes, so only the
    // cycle remains (empty / missing members are unit-tested in aether-ir).
    assert_eq!(groups, vec![("warning", "group_cycle", "Proxy → Auto")]);
    assert_eq!(audit.issue_count as usize, audit.issues.len());
}

#[test]
fn dead_cycle_refuses_to_compile() {
    let (f, base) = facade();
    let rep = f.import_subscription(DEAD.to_string(), None).unwrap();
    let err = f.compile_and_activate(rep.profile_id).unwrap_err();
    assert_eq!(err.code, ErrorCode::CompileFailed);
    assert!(
        err.message.contains("Work") && err.message.contains("Backup"),
        "{}",
        err.message
    );
    assert!(
        !base.join("shared").join("current").exists(),
        "nothing published"
    );
}
