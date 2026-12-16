//! M4.6 T5: the rule simulator evaluates complex rules with the same compiled
//! matcher the data plane uses, so "simulation result = real traffic"; the
//! exporters and the audit understand complex rules; PROCESS-NAME /
//! USER-AGENT raise `ApproximateMatch`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "control-plane")]

/// macOS clocks have µs resolution: parallel tests can share `nanos`.
static NEXT_DIR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

use std::net::IpAddr;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::{CompileWarningCode, ControlPlaneFacade};
use aether_rules::format::NO_PRIORITY;
use aether_rules::{MatchDecision, MatchInput, Network, RuleMatcher};

const CLASH: &str = r#"
proxies:
  - name: JP-1
    type: trojan
    server: 127.0.0.1
    port: 443
    password: secret
proxy-groups:
  - name: Proxy
    type: select
    proxies: [JP-1, DIRECT]
rules:
  - AND,((DOMAIN-SUFFIX,video.example.com),(NETWORK,UDP)),REJECT
  - OR,((DST-PORT,22),(DOMAIN-KEYWORD,ssh)),DIRECT
  - AND,((IP-CIDR,198.51.100.0/24),(DST-PORT,443/8443)),Proxy
  - DOMAIN-SUFFIX,example.com,Proxy
  - NOT,((DST-PORT,80/443/8000-8999)),DIRECT
  - DOMAIN-REGEX,^ad[0-9]+\.test$,REJECT
  - AND,((DOMAIN,app.test),(PROCESS-NAME,Telegram)),Proxy
  - IP-CIDR,203.0.113.0/24,DIRECT
  - MATCH,Proxy
"#;

fn setup() -> (
    ControlPlaneFacade,
    PathBuf,
    Vec<aether_facade::CompileWarning>,
) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "aether-m46-e2e-{}-{nanos}-{}",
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
    let rep = facade.import_subscription(CLASH.to_string(), None).unwrap();
    let out = facade.compile_and_activate(rep.profile_id).unwrap();
    (facade, shared, out.warnings)
}

#[test]
fn simulator_agrees_with_compiled_matcher() {
    let (facade, shared, warnings) = setup();
    let codes: Vec<(u32, CompileWarningCode)> =
        warnings.iter().map(|w| (w.rule_index, w.code)).collect();
    assert_eq!(codes, vec![(6, CompileWarningCode::ApproximateMatch)]);

    let current = std::fs::read_to_string(shared.join("current")).unwrap();
    let m = RuleMatcher::from_file(shared.join(current.trim()).join("rules.arule"), None).unwrap();

    // (simulator input, ip, port, expected rule index or None for no match)
    let cases: &[(&str, Option<&str>, u16, Option<u32>)] = &[
        ("udp://v.video.example.com:443", None, 443, Some(0)),
        ("https://v.video.example.com", None, 443, Some(3)),
        ("ssh://host.test:22", None, 22, Some(1)),
        ("https://sshgw.test", None, 443, Some(1)),
        ("https://api.test", Some("198.51.100.7"), 443, Some(2)),
        ("https://api.test:8443", Some("198.51.100.7"), 8443, Some(2)),
        ("http://api.test", Some("198.51.100.7"), 80, Some(8)),
        ("smtp://mail.test:25", None, 25, Some(4)),
        ("https://ad42.test", None, 443, Some(5)),
        ("https://ad42.test.evil", None, 443, Some(8)),
        // PROCESS-NAME is unknown: the AND does not match.
        ("https://app.test", None, 443, Some(8)),
        ("https://cdn.test", Some("203.0.113.9"), 443, Some(7)),
        ("https://plain.test", Some("192.0.2.1"), 443, Some(8)),
    ];
    for &(url, ip, port, want) in cases {
        let sim = facade
            .simulate_rule(url.to_string(), ip.map(str::to_string), None)
            .unwrap();
        assert_eq!(sim.port, port, "{url}: port");
        assert_eq!(
            sim.matched_index, want,
            "{url}: simulator ({})",
            sim.matched_rule
        );

        let host = sim.host.clone();
        let input = MatchInput {
            host: Some(host.as_str()),
            dst_ip: ip.map(|s| s.parse::<IpAddr>().unwrap()),
            dst_port: Some(port),
            network: Some(if url.starts_with("udp://") {
                Network::Udp
            } else {
                Network::Tcp
            }),
            ..Default::default()
        };
        let hit = match m.decide_input(&input) {
            MatchDecision::Decided(h) => h,
            // The simulator does not resolve: give the matcher the same IP (or none).
            MatchDecision::NeedResolve(b) => m.decide_after_resolve_input(&input, b, input.dst_ip),
        };
        let real = (hit.priority != NO_PRIORITY).then_some(hit.priority);
        assert_eq!(real, want, "{url}: matcher");
    }
}

#[test]
fn audit_and_exporters_understand_complex_rules() {
    let (facade, _shared, _) = setup();

    let audit = facade.audit_rules().unwrap();
    let approx: Vec<u32> = audit
        .issues
        .iter()
        .filter(|i| i.kind == "approximate_match")
        .map(|i| i.rule_index)
        .collect();
    assert_eq!(approx, vec![6]);

    let clash = facade.export_config_format("clash".to_string()).unwrap();
    assert!(clash.contains("  - AND,((DOMAIN-SUFFIX,video.example.com),(NETWORK,udp)),REJECT\n"));
    assert!(clash.contains("  - NOT,((DST-PORT,80/443/8000-8999)),DIRECT\n"));
    assert!(clash.contains(r"  - DOMAIN-REGEX,^ad[0-9]+\.test$,REJECT"));

    let surge = facade.export_config_format("surge".to_string()).unwrap();
    assert!(surge.contains("AND,((DOMAIN-SUFFIX,video.example.com),(PROTOCOL,UDP)),REJECT\n"));
    assert!(
        surge
            .contains("NOT,((OR,((DEST-PORT,80),(DEST-PORT,443),(DEST-PORT,8000-8999)))),DIRECT\n")
    );

    let sb = facade.export_config_format("singbox".to_string()).unwrap();
    let v: serde_json::Value = serde_json::from_str(&sb).unwrap();
    let rules = v["route"]["rules"].as_array().unwrap();
    assert!(rules.iter().any(|r| r["type"] == "logical"
        && r["mode"] == "and"
        && r["outbound"] == "block"
        && r["rules"][1]["network"][0] == "udp"));
    assert!(rules.iter().any(|r| r["invert"] == true
        && r["port"] == serde_json::json!([80, 443])
        && r["port_range"] == serde_json::json!(["8000:8999"])));
}
