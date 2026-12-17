//! M4.12 T10: smart groups from mihomo and Surge, BombX smart keys, and
//! classic url-test groups that stay classic until upgraded (spec S9,
//! ADR-0017 §2).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "control-plane")]

static NEXT_DIR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::{ControlPlaneFacade, GroupStrategy, ParseWarningCode};
use aether_runtime::{RuntimeGroup, RuntimeProfile, SiteScope};

fn unique_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aether-m412-{tag}-{}-{nanos}-{}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn fixture(rel: &str) -> String {
    std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-fixtures/subscriptions")
            .join(rel),
    )
    .unwrap()
}

struct Env {
    facade: ControlPlaneFacade,
    shared: PathBuf,
    profile_id: String,
    warnings: Vec<(u32, ParseWarningCode, String)>,
}

fn import(tag: &str, rel: &str) -> Env {
    let base = unique_temp_dir(tag);
    let shared = base.join("shared");
    let facade = ControlPlaneFacade::init(
        base.join("data").to_string_lossy().to_string(),
        shared.to_string_lossy().to_string(),
        base.join("ipc.sock").to_string_lossy().to_string(),
    )
    .unwrap();
    let rep = facade.import_subscription(fixture(rel), None).unwrap();
    let warnings = rep
        .warnings
        .iter()
        .map(|w| (w.index, w.code, w.detail.clone()))
        .collect();
    Env {
        facade,
        shared,
        profile_id: rep.profile_id,
        warnings,
    }
}

fn compiled(env: &Env) -> RuntimeProfile {
    env.facade
        .compile_and_activate(env.profile_id.clone())
        .unwrap();
    runtime_of(&env.shared)
}

fn runtime_of(shared: &Path) -> RuntimeProfile {
    let current = std::fs::read_to_string(shared.join("current")).unwrap();
    let bytes = std::fs::read(shared.join(current.trim()).join("runtime.bin")).unwrap();
    aether_runtime::decode_runtime_profile(&bytes).unwrap()
}

fn group<'a>(p: &'a RuntimeProfile, name: &str) -> &'a RuntimeGroup {
    p.groups.iter().find(|g| g.name == name).unwrap()
}

fn node_id(p: &RuntimeProfile, name: &str) -> String {
    p.nodes.iter().find(|n| n.name == name).unwrap().id.clone()
}

fn weight(p: &RuntimeProfile, g: &RuntimeGroup, node: &str) -> Option<u32> {
    let id = node_id(p, node);
    g.smart
        .as_ref()
        .unwrap()
        .node_weights
        .iter()
        .find(|w| w.node_id == id)
        .map(|w| w.weight_milli)
}

#[test]
fn mihomo_smart_group_maps_priority_and_reports_lightgbm() {
    let env = import("mihomo", "clash/smart_groups.yaml");
    // Import report: the unreadable entry and each LightGBM / sampling key.
    let details: Vec<&str> = env.warnings.iter().map(|w| w.2.as_str()).collect();
    assert!(
        details.iter().any(|d| d.contains("'Broken'")),
        "{details:?}"
    );
    for key in ["uselightgbm", "collectdata", "sample-rate"] {
        assert!(
            details.iter().any(|d| d.contains(key)),
            "{key}: {details:?}"
        );
    }
    assert!(
        env.warnings
            .iter()
            .all(|w| w.0 == 0 && w.1 == ParseWarningCode::UnsupportedOption)
    );

    let p = compiled(&env);
    let g = group(&p, "Smart mihomo");
    assert!(g.smart.is_some());
    // mihomo: the factor is the weight (above 1 is preferred).
    assert_eq!(weight(&p, g, "HK Premium 01"), Some(1500));
    assert_eq!(weight(&p, g, "JP Backup 01"), Some(500));
    assert_eq!(weight(&p, g, "SG Standard 01"), None);
}

#[test]
fn bombx_smart_keys_are_compiled() {
    let env = import("bombx", "clash/smart_groups.yaml");
    let p = compiled(&env);
    let g = group(&p, "Smart BombX");
    let s = g.smart.as_ref().unwrap();
    assert_eq!(
        g.test_url.as_deref(),
        Some("http://cp.cloudflare.com/generate_204")
    );
    assert_eq!(s.site_scope, SiteScope::Host);
    assert_eq!(s.site_groups.len(), 2);
    assert!(
        s.site_groups.iter().all(|sg| sg.name == "@video"
            && ["ytimg.com", "googlevideo.com"].contains(&sg.suffix.as_str()))
    );
    assert_eq!(s.switch_threshold_pct, 30);
    assert_eq!(s.min_dwell_s, 120);
    assert_eq!(s.failure_penalty_ms, 2000);
    assert_eq!(s.max_retries, 1);
    assert!(s.notify_failover);
    // Regex weight rule "SG|JP" (case-insensitive).
    assert_eq!(weight(&p, g, "SG Standard 01"), Some(1200));
    assert_eq!(weight(&p, g, "HK Premium 01"), None);
}

#[test]
fn surge_smart_group_inverts_priority() {
    let env = import("surge", "shadowrocket/smart_group.conf");
    assert!(env.warnings.is_empty(), "{:?}", env.warnings);
    let p = compiled(&env);
    let g = group(&p, "Smart Surge");
    // Surge: the factor scales the score, so the weight is 1 / factor.
    assert_eq!(weight(&p, g, "HK Premium 01"), Some(2000));
    assert_eq!(weight(&p, g, "SG Standard 01"), Some(500));
    assert!(group(&p, "Auto").smart.is_none());
}

#[test]
fn url_test_stays_classic_until_upgraded_and_survives_recompile() {
    let env = import("upgrade", "clash/smart_groups.yaml");
    let p = compiled(&env);
    assert!(
        group(&p, "Auto").smart.is_none(),
        "imported url-test unchanged"
    );

    let candidates = env.facade.smart_upgrade_candidates().unwrap();
    assert_eq!(candidates, vec!["Auto".to_string()]);
    let views = env.facade.list_groups().unwrap();
    let strat = |name: &str| views.iter().find(|g| g.name == name).unwrap().strategy;
    assert_eq!(strat("Auto"), GroupStrategy::SmartAuto);
    assert_eq!(strat("Smart mihomo"), GroupStrategy::Smart);

    assert_eq!(
        env.facade.upgrade_group_to_smart("Auto".into()).unwrap(),
        "Auto"
    );
    assert!(env.facade.smart_upgrade_candidates().unwrap().is_empty());
    assert_eq!(
        env.facade
            .list_groups()
            .unwrap()
            .iter()
            .find(|g| g.name == "Auto")
            .unwrap()
            .strategy,
        GroupStrategy::Smart
    );
    let p = compiled(&env);
    let s = group(&p, "Auto").smart.clone().unwrap();
    assert_eq!(s, aether_runtime::RuntimeSmartConfig::default());

    // A manual group cannot be upgraded.
    assert!(env.facade.upgrade_group_to_smart("Nope".into()).is_err());

    env.facade.revert_smart_group("Auto".into()).unwrap();
    let p = compiled(&env);
    assert!(group(&p, "Auto").smart.is_none());
}

#[test]
fn site_pins_compile_into_the_smart_group() {
    let env = import("pins", "clash/smart_groups.yaml");
    let pin = env
        .facade
        .pin_smart_site(
            "Smart mihomo".into(),
            "https://www.Netflix.com/title/1".into(),
            "SG Standard 01".into(),
            true,
        )
        .unwrap();
    assert_eq!(pin.site, "www.netflix.com");
    env.facade
        .pin_smart_site(
            "Smart mihomo".into(),
            "@youtube".into(),
            "HK Premium 01".into(),
            false,
        )
        .unwrap();
    // Replacing a pin keeps one entry per (group, site).
    env.facade
        .pin_smart_site(
            "Smart mihomo".into(),
            "@youtube".into(),
            "JP Backup 01".into(),
            false,
        )
        .unwrap();
    assert_eq!(env.facade.list_smart_pins().unwrap().len(), 2);

    let p = compiled(&env);
    let pins = &group(&p, "Smart mihomo").smart.as_ref().unwrap().pins;
    assert_eq!(pins.len(), 2);
    let nf = pins.iter().find(|x| x.site == "www.netflix.com").unwrap();
    assert_eq!(nf.node_id, node_id(&p, "SG Standard 01"));
    assert!(nf.strict);
    let yt = pins.iter().find(|x| x.site == "@youtube").unwrap();
    assert_eq!(yt.node_id, node_id(&p, "JP Backup 01"));
    assert!(!yt.strict);
    // Pins of a smart group do not leak into other groups.
    assert!(
        group(&p, "Smart BombX")
            .smart
            .as_ref()
            .unwrap()
            .pins
            .is_empty()
    );

    env.facade
        .unpin_smart_site("Smart mihomo".into(), "www.netflix.com".into())
        .unwrap();
    let p = compiled(&env);
    assert_eq!(
        group(&p, "Smart mihomo").smart.as_ref().unwrap().pins.len(),
        1
    );
}
