//! M4.10: imported DNS sections, Settings hosts and the Fake-IP range reach
//! the compiled `runtime.bin` (ADR-0016).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "control-plane")]

/// macOS clocks have µs resolution: parallel tests can share `nanos`.
static NEXT_DIR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::{ControlPlaneFacade, ErrorCode};
use aether_runtime::{RuntimeHostEntry, decode_runtime_profile};

fn setup() -> (ControlPlaneFacade, PathBuf) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "aether-m410-{}-{nanos}-{}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let shared = base.join("shared");
    let facade = ControlPlaneFacade::init(
        base.join("data").to_string_lossy().to_string(),
        shared.to_string_lossy().to_string(),
        base.join("ipc.sock").to_string_lossy().to_string(),
    )
    .unwrap();
    (facade, shared)
}

const CLASH: &str = r#"
proxies:
  - { name: "SS A", type: ss, server: ss.example.com, port: 8388, cipher: aes-128-gcm, password: fixture-pass }
hosts:
  router.lan: 192.168.5.1
dns:
  enhanced-mode: fake-ip
  fake-ip-range: 28.0.0.0/8
  fake-ip-filter: ["*.lan"]
  nameserver: [223.5.5.5]
  nameserver-policy:
    "+.corp.example": "quic://dns.corp.example"
rules:
  - MATCH,DIRECT
"#;

fn compiled_dns(
    facade: &ControlPlaneFacade,
    shared: &std::path::Path,
    profile_id: &str,
) -> aether_runtime::RuntimeDnsConfig {
    let summary = facade.compile_and_activate(profile_id.to_string()).unwrap();
    let bytes = std::fs::read(
        shared
            .join(format!("gen-{:06}", summary.generation))
            .join("runtime.bin"),
    )
    .unwrap();
    decode_runtime_profile(&bytes).unwrap().dns
}

#[test]
fn imported_dns_and_settings_hosts_reach_runtime() {
    let (facade, shared) = setup();
    let rep = facade.import_subscription(CLASH.to_string(), None).unwrap();

    let dns = compiled_dns(&facade, &shared, &rep.profile_id);
    assert_eq!(dns.fake_ip_range.as_deref(), Some("28.0.0.0/8"));
    assert_eq!(dns.fake_ip_filter, vec!["*.lan".to_string()]);
    assert_eq!(dns.nameserver_policy.len(), 1);
    assert_eq!(
        dns.hosts,
        vec![RuntimeHostEntry {
            pattern: "router.lan".into(),
            ip: "192.168.5.1".into()
        }]
    );

    // Settings hosts come first and win over the profile's.
    facade
        .set_host_mapping("router.lan".into(), "10.0.0.1".into())
        .unwrap();
    let dns = compiled_dns(&facade, &shared, &rep.profile_id);
    assert_eq!(
        dns.hosts.first(),
        Some(&RuntimeHostEntry {
            pattern: "router.lan".into(),
            ip: "10.0.0.1".into()
        })
    );
    assert_eq!(dns.hosts.len(), 2);
}

#[test]
fn fake_ip_range_setting_overrides_profile_and_is_validated() {
    let (facade, shared) = setup();
    let rep = facade.import_subscription(CLASH.to_string(), None).unwrap();
    assert_eq!(facade.get_fake_ip_range().unwrap(), "");

    for bad in ["10.0.0.0/7", "10.0.0.0/25", "fc00::/18", "nonsense"] {
        let err = facade.set_fake_ip_range(bad.into()).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument, "{bad}");
    }

    facade.set_fake_ip_range("100.100.0.0/16".into()).unwrap();
    assert_eq!(facade.get_fake_ip_range().unwrap(), "100.100.0.0/16");
    assert_eq!(
        compiled_dns(&facade, &shared, &rep.profile_id)
            .fake_ip_range
            .as_deref(),
        Some("100.100.0.0/16")
    );

    // Clearing goes back to the profile's range.
    facade.set_fake_ip_range(String::new()).unwrap();
    assert_eq!(
        compiled_dns(&facade, &shared, &rep.profile_id)
            .fake_ip_range
            .as_deref(),
        Some("28.0.0.0/8")
    );
}
