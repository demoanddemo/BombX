//! M4.13 T3–T5: protected services, previews and held updates through the
//! facade entries (subscription refresh, `.conf` edit, AI rules). The 50
//! kit vectors and the edge cases run as `guard::tests` unit tests.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "control-plane")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::{
    ControlPlaneFacade, NodeRef, ProtectedService, ProtectionStatus, RuleAction, RuleMatchKind,
};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

fn facade() -> ControlPlaneFacade {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "aether-m413-guard-{}-{nanos}-{}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, Ordering::Relaxed)
    ));
    ControlPlaneFacade::init(
        base.join("data").to_string_lossy().to_string(),
        base.join("shared").to_string_lossy().to_string(),
        base.join("ipc.sock").to_string_lossy().to_string(),
    )
    .unwrap()
}

/// Serves whatever body is currently in the slot.
fn serve(body: Arc<Mutex<String>>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut sock) = stream else { break };
            let mut buf = [0u8; 2048];
            let _ = sock.read(&mut buf);
            let b = body.lock().unwrap().clone();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
                b.len()
            );
            let _ = sock.write_all(resp.as_bytes());
        }
    });
    format!("http://127.0.0.1:{port}/sub")
}

const NODES: &str = r#"
proxies:
  - {name: HK 01, type: trojan, server: 192.0.2.10, port: 443, password: fixture-pass}
  - {name: JP 01, type: trojan, server: 192.0.2.11, port: 443, password: fixture-pass}
proxy-groups:
  - {name: Work, type: select, proxies: [HK 01, JP 01]}
  - {name: Proxy, type: select, proxies: [JP 01, HK 01]}
"#;

fn body(rules: &[&str]) -> String {
    let mut s = NODES.to_string();
    s.push_str("rules:\n");
    for r in rules {
        s.push_str(&format!("  - {r}\n"));
    }
    s
}

fn v1() -> String {
    body(&[
        "DOMAIN-SUFFIX,work.example,Work",
        "DOMAIN,nas.example,DIRECT",
        "MATCH,Proxy",
    ])
}

/// Work rule removed: work.example falls through to Proxy.
fn v_block() -> String {
    body(&["DOMAIN,nas.example,DIRECT", "MATCH,Proxy"])
}

/// An IP rule ahead of the work rule: without the IP the outcome is unknown.
fn v_unknown() -> String {
    body(&[
        "IP-CIDR,198.51.100.0/24,DIRECT",
        "DOMAIN-SUFFIX,work.example,Work",
        "MATCH,Proxy",
    ])
}

/// Harmless: one more rule for an unrelated site.
fn v_ok() -> String {
    body(&[
        "DOMAIN-SUFFIX,work.example,Work",
        "DOMAIN,nas.example,DIRECT",
        "DOMAIN,news.example,Proxy",
        "MATCH,Proxy",
    ])
}

fn work_service() -> ProtectedService {
    ProtectedService {
        id: String::new(),
        name: "公司网站".into(),
        target: "https://intranet.work.example/login".into(),
        ip: None,
        port: None,
        udp: false,
        allowed_targets: vec!["Work".into()],
        pinned_node: None,
        allowed_dns: Vec::new(),
    }
}

struct Setup {
    f: ControlPlaneFacade,
    slot: Arc<Mutex<String>>,
    pid: String,
}

fn setup() -> Setup {
    let slot = Arc::new(Mutex::new(v1()));
    let url = serve(slot.clone());
    let f = facade();
    let sub = f
        .add_subscription_url(url, Some("Work sub".into()), None)
        .unwrap();
    f.save_protected_service(work_service()).unwrap();
    Setup {
        f,
        slot,
        pid: sub.profile_id,
    }
}

fn work_target(f: &ControlPlaneFacade) -> Option<String> {
    f.check_protected_services().unwrap().items[0]
        .after
        .target
        .clone()
}

#[test]
fn entry_protected_service_crud_and_self_check() {
    let f = facade();
    let mut bad = work_service();
    bad.name = "  ".into();
    assert!(f.save_protected_service(bad).is_err());
    let mut bad_ip = work_service();
    bad_ip.ip = Some("not-an-ip".into());
    assert!(f.save_protected_service(bad_ip).is_err());

    let saved = f.save_protected_service(work_service()).unwrap();
    assert!(!saved.id.is_empty());
    let mut edited = saved.clone();
    edited.allowed_targets = vec!["Work".into(), "DIRECT".into()];
    f.save_protected_service(edited).unwrap();
    let list = f.list_protected_services().unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].allowed_targets.len(), 2);

    // No subscription yet: nothing is known about the route.
    let report = f.check_protected_services().unwrap();
    assert_eq!(report.overall, ProtectionStatus::Unknown);

    f.delete_protected_service(saved.id.clone()).unwrap();
    assert!(f.delete_protected_service(saved.id).is_err());
    assert!(f.list_protected_services().unwrap().is_empty());

    for i in 0..50 {
        let mut s = work_service();
        s.name = format!("svc {i}");
        f.save_protected_service(s).unwrap();
    }
    assert!(
        f.save_protected_service(work_service()).is_err(),
        "51st refused"
    );
}

#[test]
fn entry_self_check_reports_rule_node_and_dns() {
    let s = setup();
    let mut pinned = work_service();
    pinned.name = "固定香港".into();
    pinned.pinned_node = Some(NodeRef {
        profile_id: s.pid.clone(),
        node_name: "HK 01".into(),
    });
    pinned.allowed_dns = vec!["default".into()];
    s.f.save_protected_service(pinned).unwrap();
    let report = s.f.check_protected_services().unwrap();
    assert_eq!(report.overall, ProtectionStatus::Unchanged, "{report:?}");
    let item = &report.items[1];
    assert_eq!(item.after.target.as_deref(), Some("Work"));
    assert_eq!(item.after.node.as_deref(), Some("HK 01"));
    assert_eq!(item.after.dns.as_deref(), Some("default"));
    assert!(item.after.rule.as_deref().unwrap().contains("work.example"));
}

#[test]
fn entry_harmless_refresh_applies() {
    let s = setup();
    *s.slot.lock().unwrap() = v_ok();
    s.f.refresh_subscription(s.pid.clone()).unwrap();
    let report = s.f.get_subscription_report(s.pid.clone()).unwrap().unwrap();
    assert_eq!(report.pending_update_id, None);
    assert!(s.f.list_pending_updates().unwrap().is_empty());
    assert_eq!(work_target(&s.f).as_deref(), Some("Work"));
    assert_eq!(s.f.list_config_versions().unwrap().len(), 2);
}

#[test]
fn entry_blocked_refresh_is_held_until_confirmed() {
    let s = setup();
    let versions_before = s.f.list_config_versions().unwrap().len();
    *s.slot.lock().unwrap() = v_block();
    let view = s.f.refresh_subscription(s.pid.clone()).unwrap();
    assert_eq!(view.node_count, 2);

    let report = s.f.get_subscription_report(s.pid.clone()).unwrap().unwrap();
    let pending_id = report.pending_update_id.clone().expect("held");
    let pending = s.f.list_pending_updates().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].id, pending_id);
    assert_eq!(pending[0].source_kind, "subscription");
    assert_eq!(pending[0].report.overall, ProtectionStatus::Block);
    let item = &pending[0].report.items[0];
    assert_eq!(item.before.target.as_deref(), Some("Work"));
    assert_eq!(item.after.target.as_deref(), Some("Proxy"));
    assert!(!item.reasons.is_empty());

    // Not applied: still Work, no new version.
    assert_eq!(work_target(&s.f).as_deref(), Some("Work"));
    assert_eq!(s.f.list_config_versions().unwrap().len(), versions_before);

    // Q19 (a): blocked needs the second confirmation.
    assert!(s.f.apply_pending_update(pending_id.clone(), false).is_err());
    let summary = s.f.apply_pending_update(pending_id, true).unwrap();
    assert!(summary.generation > 0);
    assert_eq!(work_target(&s.f).as_deref(), Some("Proxy"));
    assert!(s.f.list_pending_updates().unwrap().is_empty());
    assert_eq!(
        s.f.list_config_versions().unwrap()[0].reason,
        "subscription"
    );
}

#[test]
fn entry_unknown_is_held_and_goes_stale_when_the_version_changes() {
    let s = setup();
    *s.slot.lock().unwrap() = v_unknown();
    s.f.refresh_subscription(s.pid.clone()).unwrap();
    let pending = s.f.list_pending_updates().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].report.overall, ProtectionStatus::Unknown);
    assert!(!pending[0].report.items[0].missing.is_empty());
    let id = pending[0].id.clone();

    s.f.add_user_rule(
        RuleMatchKind::DomainExact,
        "other.example".into(),
        RuleAction::Direct,
    )
    .unwrap();
    let err = s.f.apply_pending_update(id, true).unwrap_err();
    assert!(err.message.contains("过期"), "{}", err.message);
    assert!(s.f.list_pending_updates().unwrap().is_empty());
}

#[test]
fn entry_unknown_with_known_ip_is_decided() {
    let s = setup();
    let mut svc = s.f.list_protected_services().unwrap().remove(0);
    svc.ip = Some("192.0.2.80".into());
    s.f.save_protected_service(svc).unwrap();
    *s.slot.lock().unwrap() = v_unknown();
    s.f.refresh_subscription(s.pid.clone()).unwrap();
    assert!(s.f.list_pending_updates().unwrap().is_empty(), "applied");
}

#[test]
fn entry_config_edit_is_held() {
    let s = setup();
    let err =
        s.f.save_config_raw_content(s.pid.clone(), v_block())
            .unwrap_err();
    assert!(err.message.contains("暂缓"), "{}", err.message);
    assert_eq!(s.f.get_config_raw_content(s.pid.clone()).unwrap(), v1());
    let pending = s.f.list_pending_updates().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].source_kind, "config");
    s.f.apply_pending_update(pending[0].id.clone(), true)
        .unwrap();
    assert_eq!(
        s.f.get_config_raw_content(s.pid.clone()).unwrap(),
        v_block()
    );
}

#[test]
fn entry_ai_rules_are_held_and_can_be_discarded() {
    let s = setup();
    // An AI rule that sends the protected site direct sits after the
    // stored user rules but ahead of the subscription rules.
    let err =
        s.f.apply_ai_rule_proposal(vec!["DOMAIN-SUFFIX,work.example,DIRECT".into()])
            .unwrap_err();
    assert!(err.message.contains("暂缓"), "{}", err.message);
    let pending = s.f.list_pending_updates().unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].source_kind, "ai");
    s.f.discard_pending_update(pending[0].id.clone()).unwrap();
    assert!(s.f.list_pending_updates().unwrap().is_empty());
    assert_eq!(work_target(&s.f).as_deref(), Some("Work"));

    // An unrelated AI rule applies.
    let ok =
        s.f.apply_ai_rule_proposal(vec!["DOMAIN,news.example,DIRECT".into()])
            .unwrap();
    assert_eq!(ok.applied_count, 1);
}

#[test]
fn entry_broken_candidate_is_refused_not_held() {
    let s = setup();
    let broken = r#"
proxies:
  - {name: HK 01, type: trojan, server: 192.0.2.10, port: 443, password: fixture-pass}
proxy-groups:
  - {name: Work, type: select, proxies: [Backup]}
  - {name: Backup, type: select, proxies: [Work]}
rules:
  - DOMAIN-SUFFIX,work.example,Work
  - MATCH,DIRECT
"#;
    *s.slot.lock().unwrap() = broken.to_string();
    assert!(s.f.refresh_subscription(s.pid.clone()).is_err());
    assert!(s.f.list_pending_updates().unwrap().is_empty());
    assert_eq!(work_target(&s.f).as_deref(), Some("Work"));
}

#[test]
fn entry_unprotected_profile_applies_as_before() {
    let slot = Arc::new(Mutex::new(v1()));
    let url = serve(slot.clone());
    let f = facade();
    let sub = f.add_subscription_url(url, None, None).unwrap();
    *slot.lock().unwrap() = v_block();
    f.refresh_subscription(sub.profile_id.clone()).unwrap();
    assert!(f.list_pending_updates().unwrap().is_empty());
}
