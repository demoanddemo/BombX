#![cfg(all(feature = "compiler", feature = "mmap-reader"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::IpAddr;

use aether_rules::{Action, CompileOptions, MatchDecision, RuleMatcher, SourceRule, compile_rules};

#[test]
fn fuse_target_compiles_as_named_group_and_preserves_first_match_priority() {
    let rules = vec![
        SourceRule::DomainExact {
            domain: "router.home".to_string(),
            target: "DIRECT".to_string(),
        },
        SourceRule::IpCidr {
            cidr: "192.168.30.0/24".to_string(),
            target: "FUSE:MyMacMini".to_string(),
            no_resolve: true,
        },
        SourceRule::DomainSuffix {
            suffix: "nas.home".to_string(),
            target: "FUSE:MyMacMini".to_string(),
        },
        SourceRule::Final {
            target: "Proxy".to_string(),
        },
    ];

    let compiled = compile_rules(
        &rules,
        &CompileOptions {
            generation: 1,
            groups: vec!["Proxy".to_string(), "FUSE:MyMacMini".to_string()],
            ..CompileOptions::default()
        },
    )
    .expect("compile rules");

    let matcher = RuleMatcher::from_bytes(compiled.bytes, Some(1)).expect("load matcher");

    // Rule 0 (DIRECT) beats everything.
    let m0 = matcher.decide(Some("router.home"), None);
    assert!(matches!(
        m0,
        MatchDecision::Decided(h) if h.action == Action::Direct && h.priority == 0
    ));

    // Rule 1 (IP-CIDR -> FUSE:MyMacMini, group_index = 1).
    let ip: IpAddr = "192.168.30.55".parse().unwrap();
    let m1 = matcher.decide(None, Some(ip));
    assert!(matches!(
        m1,
        MatchDecision::Decided(h) if h.action == Action::ProxyGroup(1) && h.priority == 1
    ));

    // Rule 2 (DOMAIN-SUFFIX -> FUSE:MyMacMini, group_index = 1).
    let m2 = matcher.decide(Some("files.nas.home"), None);
    assert!(matches!(
        m2,
        MatchDecision::Decided(h) if h.action == Action::ProxyGroup(1) && h.priority == 2
    ));

    // Fallback (Proxy, group_index = 0).
    let m3 = matcher.decide(Some("example.com"), None);
    assert!(matches!(
        m3,
        MatchDecision::Decided(h) if h.action == Action::ProxyGroup(0) && h.priority == 3
    ));
}
