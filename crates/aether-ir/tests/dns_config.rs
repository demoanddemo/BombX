//! M4.10: DNS sections of Clash, Shadowrocket / Surge and sing-box imports
//! reach `ProfileIR::dns` (ADR-0016).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use aether_ir::parse_subscription;
use aether_runtime::{RuntimeDnsConfig, RuntimeDnsPolicy, RuntimeHostEntry};

fn load(rel: &str) -> RuntimeDnsConfig {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-fixtures/subscriptions")
        .join(rel);
    let raw = std::fs::read_to_string(&path).unwrap();
    parse_subscription(&raw).unwrap().profile.dns
}

fn host(p: &str, ip: &str) -> RuntimeHostEntry {
    RuntimeHostEntry {
        pattern: p.into(),
        ip: ip.into(),
    }
}

fn policy(p: &str, servers: &[&str]) -> RuntimeDnsPolicy {
    RuntimeDnsPolicy {
        pattern: p.into(),
        servers: servers.iter().map(|s| (*s).to_string()).collect(),
    }
}

#[test]
fn clash_hosts_and_dns_section() {
    let dns = load("clash/dns.yaml");
    assert_eq!(
        dns.hosts,
        vec![
            host("router.lan", "192.168.5.1"),
            host("+.nas.lan", "192.168.5.20")
        ]
    );
    assert!(dns.fake_ip_enabled);
    assert_eq!(dns.fake_ip_range.as_deref(), Some("28.0.0.0/8"));
    assert_eq!(
        dns.fake_ip_filter,
        vec!["*.lan".to_string(), "+.msftconnecttest.com".to_string()]
    );
    assert_eq!(
        dns.direct_servers,
        vec![
            "223.5.5.5".to_string(),
            "https://doh.pub/dns-query".to_string()
        ]
    );
    assert_eq!(dns.proxy_servers, vec!["tls://1.1.1.1".to_string()]);
    let servers = ["10.0.0.53", "quic://dns.corp.example"];
    assert_eq!(
        dns.nameserver_policy,
        vec![
            policy("+.corp.example", &servers),
            policy("intranet.example", &servers)
        ]
    );
}

#[test]
fn shadowrocket_host_section() {
    let dns = load("shadowrocket/dns_host.conf");
    assert_eq!(
        dns.direct_servers,
        vec!["223.5.5.5".to_string(), "quic://dns.alidns.com".to_string()]
    );
    assert_eq!(
        dns.hosts,
        vec![
            host("router.lan", "192.168.5.1"),
            host("*.nas.lan", "192.168.5.20")
        ]
    );
    assert_eq!(
        dns.nameserver_policy,
        vec![policy(
            "*.corp.example",
            &["10.0.0.53", "https://dns.corp.example/dns-query"]
        )]
    );
}

#[test]
fn singbox_dns_servers_rules_fakeip_and_hosts() {
    let dns = load("singbox/dns.json");
    assert_eq!(dns.fake_ip_range.as_deref(), Some("28.0.0.0/8"));
    assert_eq!(
        dns.direct_servers,
        vec!["https://1.1.1.1/dns-query".to_string()]
    );
    // `predefined` is a JSON object: order is not significant.
    assert_eq!(dns.hosts.len(), 2);
    assert!(dns.hosts.contains(&host("router.lan", "192.168.5.1")));
    assert!(dns.hosts.contains(&host("nas.lan", "192.168.5.20")));
    assert_eq!(
        dns.nameserver_policy,
        vec![
            policy("+.corp.example", &["quic://dns.corp.example:8853"]),
            policy("dns.google", &["tls://8.8.8.8"]),
        ]
    );
}

#[test]
fn imported_dns_survives_runtime_compile() {
    let raw = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-fixtures/subscriptions/clash/dns.yaml"),
    )
    .unwrap();
    let outcome = parse_subscription(&raw).unwrap();
    let bytes = aether_ir::compile_runtime_bin(&outcome.profile, 7).unwrap();
    let profile = aether_runtime::decode_runtime_profile(&bytes).unwrap();
    assert_eq!(profile.dns, outcome.profile.dns);
}
