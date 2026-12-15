#![cfg(all(feature = "compiler", feature = "mmap-reader"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::IpAddr;

use aether_rules::{
    Action, CompileOptions, CompileWarningCode, MatchDecision, RuleMatcher, SourceRule,
    compile_rules,
};

#[test]
fn compile_and_mmap_roundtrip_is_deterministic() {
    let rules = vec![
        SourceRule::DomainExact {
            domain: "exact.example.com".to_string(),
            target: "REJECT".to_string(),
        },
        SourceRule::DomainSuffix {
            suffix: "example.com".to_string(),
            target: "Proxy".to_string(),
        },
        SourceRule::IpCidr {
            cidr: "203.0.113.0/24".to_string(),
            target: "DIRECT".to_string(),
            no_resolve: false,
        },
        SourceRule::GeoIp {
            code: "CN".to_string(),
            target: "DIRECT".to_string(),
            no_resolve: false,
        },
        SourceRule::Final {
            target: "Proxy".to_string(),
        },
        SourceRule::DomainExact {
            domain: "dead.example.com".to_string(),
            target: "DIRECT".to_string(),
        },
    ];

    let opts = CompileOptions {
        generation: 42,
        groups: vec!["Proxy".to_string()],
        ..Default::default()
    };

    let out1 = compile_rules(&rules, &opts).expect("compile 1");
    let out2 = compile_rules(&rules, &opts).expect("compile 2");
    assert_eq!(
        out1.bytes, out2.bytes,
        "compiler output must be deterministic"
    );
    assert_eq!(out1.warnings.len(), 2);
    assert_eq!(
        out1.warnings[0].code,
        CompileWarningCode::GeoDataUnavailable
    );
    assert_eq!(
        out1.warnings[1].code,
        CompileWarningCode::DeadRuleAfterMatch
    );

    // Write to a temp file and load via real read-only mmap.
    let tmp_path = std::env::temp_dir().join("aether_rules_t4_smoke.arule");
    std::fs::write(&tmp_path, &out1.bytes).expect("write temp arule");
    let matcher = RuleMatcher::from_file(&tmp_path, Some(42)).expect("mmap load");
    let _ = std::fs::remove_file(&tmp_path);

    assert_eq!(matcher.header().generation, 42);
    assert_eq!(matcher.header().first_resolving_ip_priority, 2);
    assert_eq!(matcher.header().final_priority, 4);

    match matcher.decide(Some("exact.example.com"), None) {
        MatchDecision::Decided(hit) => {
            assert_eq!(hit.priority, 0);
            assert_eq!(hit.action, Action::Reject);
        }
        other => panic!("expected Decided, got {other:?}"),
    }

    match matcher.decide(Some("unknown.test"), None) {
        MatchDecision::NeedResolve(hit) => {
            assert_eq!(hit.priority, 4);
            let resolved =
                matcher.decide_after_resolve(hit, Some("203.0.113.5".parse::<IpAddr>().unwrap()));
            assert_eq!(resolved.priority, 2);
            assert_eq!(resolved.action, Action::Direct);
        }
        other => panic!("expected NeedResolve, got {other:?}"),
    }
}
