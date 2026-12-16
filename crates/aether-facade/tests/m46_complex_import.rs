//! M4.6 T4: logical / port / network / regex rules imported from Clash,
//! Shadowrocket and sing-box compile into the `rules.arule` v2 COMPLEX
//! section and match end to end (ADR-0012).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "control-plane")]

/// macOS clocks have µs resolution: parallel tests can share `nanos`.
static NEXT_DIR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::{CompileWarningCode, ControlPlaneFacade};
use aether_rules::{Action, MatchDecision, MatchInput, Network, RuleMatcher};

fn unique_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aether-m46-{tag}-{}-{nanos}-{}",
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

/// Imports and compiles a fixture; returns the matcher and the warnings as
/// `(rule_index, code)`.
fn compile(rel: &str) -> (RuleMatcher, Vec<(u32, CompileWarningCode)>) {
    let base = unique_temp_dir("cx");
    let shared = base.join("shared");
    let facade = ControlPlaneFacade::init(
        base.join("data").to_string_lossy().to_string(),
        shared.to_string_lossy().to_string(),
        base.join("ipc.sock").to_string_lossy().to_string(),
    )
    .unwrap();
    let rep = facade.import_subscription(fixture(rel), None).unwrap();
    let out = facade.compile_and_activate(rep.profile_id).unwrap();
    let warnings = out
        .warnings
        .iter()
        .map(|w| (w.rule_index, w.code))
        .collect();
    (load_matcher(&shared), warnings)
}

fn load_matcher(shared_dir: &Path) -> RuleMatcher {
    let current = std::fs::read_to_string(shared_dir.join("current")).unwrap();
    RuleMatcher::from_file(shared_dir.join(current.trim()).join("rules.arule"), None).unwrap()
}

fn route(
    m: &RuleMatcher,
    host: Option<&str>,
    ip: Option<&str>,
    port: u16,
    net: Network,
    resolved: Option<&str>,
) -> Action {
    let input = MatchInput {
        host,
        dst_ip: ip.map(|s| s.parse::<IpAddr>().unwrap()),
        dst_port: Some(port),
        network: Some(net),
        ..Default::default()
    };
    match m.decide_input(&input) {
        MatchDecision::Decided(h) => h.action,
        MatchDecision::NeedResolve(best) => {
            m.decide_after_resolve_input(&input, best, resolved.map(|s| s.parse().unwrap()))
                .action
        }
    }
}

const PROXY: Action = Action::ProxyGroup(0);

#[test]
fn clash_logical_rules_compile_and_match() {
    let (m, warnings) = compile("clash/rules_logical.yaml");
    // USER-AGENT is approximate; only the AND containing GEOIP stays unsupported.
    assert_eq!(
        warnings,
        vec![
            (6, CompileWarningCode::ApproximateMatch),
            (8, CompileWarningCode::UnsupportedRuleType),
        ]
    );
    assert_eq!(m.complex_rule_count(), 8);

    use Network::{Tcp, Udp};
    let r = |h, p, n| route(&m, Some(h), None, p, n, None);
    assert_eq!(r("v.video.example.com", 443, Udp), Action::Reject);
    // 1: OR(a.example.org, AND(cdn, NOT tcp))
    assert_eq!(r("a.example.org", 443, Tcp), PROXY);
    assert_eq!(r("img.cdn.test", 443, Udp), PROXY);
    // 2: NOT(80/443/8000-8999) -> DIRECT for other ports
    assert_eq!(r("img.cdn.test", 25, Tcp), Action::Direct);
    // 5: regex (port 443 so rule 2 does not fire)
    assert_eq!(r("ad42.example.com", 443, Tcp), Action::Reject);
    // 7: AND(IP-CIDR no-resolve, port 445) with a raw IP
    assert_eq!(
        route(&m, None, Some("192.0.2.9"), 445, Tcp, None),
        Action::Direct
    );
    // falls through to MATCH
    assert_eq!(r("plain.test", 443, Tcp), PROXY);
}

#[test]
fn shadowrocket_logical_rules_compile_and_match() {
    let (m, warnings) = compile("shadowrocket/rules_logical.conf");
    assert_eq!(
        warnings,
        vec![
            (4, CompileWarningCode::ApproximateMatch),
            (5, CompileWarningCode::ApproximateMatch),
            (6, CompileWarningCode::UnsupportedRuleType),
        ]
    );
    use Network::{Tcp, Udp};
    let r = |h, p, n| route(&m, Some(h), None, p, n, None);
    assert_eq!(r("v.video.example.com", 443, Udp), Action::Reject);
    assert_eq!(r("v.video.example.com", 443, Tcp), Action::Direct); // NOT keyword ads
    assert_eq!(r("x.b.example.org", 443, Tcp), PROXY);
    assert_eq!(r("ads.test", 25, Tcp), Action::Reject);
    assert_eq!(r("ads.test", 443, Tcp), PROXY);
}

#[test]
fn singbox_route_rules_compile_and_match() {
    let (m, warnings) = compile("singbox/rules_logical.json");
    assert_eq!(
        warnings,
        vec![
            (4, CompileWarningCode::ApproximateMatch),
            (5, CompileWarningCode::UnsupportedRuleType),
            (6, CompileWarningCode::UnsupportedRuleType),
        ]
    );
    use Network::{Tcp, Udp};
    let r = |h, p, n| route(&m, Some(h), None, p, n, None);
    assert_eq!(r("v.video.example.com", 443, Udp), Action::Reject);
    assert_eq!(r("a.example.org", 8443, Tcp), PROXY);
    // invert of port_range 8000:8999 / 0:21: port 443 -> DIRECT
    assert_eq!(r("plain.test", 443, Tcp), Action::Direct);
    // port in range: inverted rule misses, OR rule (tcp + 25/465) n/a -> final Proxy
    assert_eq!(r("plain.test", 8080, Tcp), PROXY);
    assert_eq!(r("ad7.example.com", 8080, Tcp), Action::Reject);
    // ip_cidr in sing-box never resolves: raw IP only.
    assert_eq!(
        route(&m, None, Some("198.51.100.7"), 8080, Tcp, None),
        PROXY
    );
}
