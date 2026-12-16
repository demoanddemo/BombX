#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

//! Exact IR for logical / port / network / regex rules (M4.6 T4, ADR-0012).

use std::path::PathBuf;

use aether_ir::rule_parse::parse_rule_line;
use aether_ir::{IrNetwork, IrRule, IrRuleExpr, RuleTarget, parse_subscription};
use aether_runtime::BuiltInTarget;

use IrRuleExpr as E;

fn s(v: &str) -> String {
    v.to_string()
}

fn group(name: &str) -> RuleTarget {
    RuleTarget::GroupOrNode(s(name))
}

fn complex(rule: &IrRule) -> (&IrRuleExpr, &RuleTarget) {
    match rule {
        IrRule::Complex { expr, target } => (expr, target),
        other => panic!("expected Complex, got {other:?}"),
    }
}

fn fixture(rel: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-fixtures/subscriptions")
        .join(rel);
    std::fs::read_to_string(p).unwrap()
}

const DIRECT: RuleTarget = RuleTarget::BuiltIn(BuiltInTarget::Direct);
const REJECT: RuleTarget = RuleTarget::BuiltIn(BuiltInTarget::Reject);

#[test]
fn clash_logical_rules_parse_to_exact_trees() {
    let out = parse_subscription(&fixture("clash/rules_logical.yaml")).unwrap();
    let r = &out.profile.rules;
    assert_eq!(r.len(), 10);

    assert_eq!(
        complex(&r[0]),
        (
            &E::And(vec![
                E::DomainSuffix(s("video.example.com")),
                E::Network(IrNetwork::Udp),
                E::DstPort(vec![(443, 443)]),
            ]),
            &REJECT
        )
    );
    assert_eq!(
        complex(&r[1]),
        (
            &E::Or(vec![
                E::Domain(s("a.example.org")),
                E::And(vec![
                    E::DomainKeyword(s("cdn")),
                    E::Not(Box::new(E::Network(IrNetwork::Tcp))),
                ]),
            ]),
            &group("Proxy")
        )
    );
    assert_eq!(
        complex(&r[2]).0,
        &E::Not(Box::new(E::DstPort(vec![
            (80, 80),
            (443, 443),
            (8000, 8999)
        ])))
    );
    assert_eq!(complex(&r[3]), (&E::DstPort(vec![(22, 22)]), &DIRECT));
    assert_eq!(complex(&r[4]).0, &E::Network(IrNetwork::Udp));
    assert_eq!(
        complex(&r[5]),
        (&E::DomainRegex(s(r"^ad[0-9]+\.example\.com$")), &REJECT)
    );
    assert_eq!(complex(&r[6]).0, &E::UserAgent(s("*MicroMessenger*")));
    assert_eq!(
        complex(&r[7]).0,
        &E::And(vec![
            E::IpCidr {
                cidr: s("192.0.2.0/24"),
                no_resolve: true
            },
            E::DstPort(vec![(445, 445)]),
        ])
    );
    // A logical rule with a condition the compiler cannot express stays raw.
    assert!(matches!(
        &r[8],
        IrRule::Unsupported { raw, target: Some(t) } if raw.starts_with("AND,((GEOIP,CN)") && *t == DIRECT
    ));
    assert!(matches!(&r[9], IrRule::Final { .. }));
}

#[test]
fn shadowrocket_surge_style_rules() {
    let out = parse_subscription(&fixture("shadowrocket/rules_logical.conf")).unwrap();
    let r = &out.profile.rules;
    assert_eq!(r.len(), 8);
    assert_eq!(
        complex(&r[0]).0,
        &E::And(vec![
            E::DomainSuffix(s("video.example.com")),
            E::DstPort(vec![(443, 443)]),
            E::Network(IrNetwork::Udp),
        ])
    );
    assert_eq!(
        complex(&r[2]).0,
        &E::Not(Box::new(E::DomainKeyword(s("ads"))))
    );
    assert_eq!(complex(&r[3]), (&E::DstPort(vec![(25, 25)]), &REJECT));
    assert_eq!(complex(&r[4]).0, &E::UserAgent(s("Instagram*")));
    assert_eq!(
        complex(&r[5]).0,
        &E::And(vec![
            E::Domain(s("c.example.org")),
            E::ProcessName(s("Telegram"))
        ])
    );
    assert!(matches!(&r[6], IrRule::Unsupported { .. }));
}

#[test]
fn singbox_route_rules_follow_sing_box_field_grouping() {
    let out = parse_subscription(&fixture("singbox/rules_logical.json")).unwrap();
    let r = &out.profile.rules;
    assert_eq!(r.len(), 8);
    // (domain*) AND port AND network; `block` outbound is REJECT.
    assert_eq!(
        complex(&r[0]),
        (
            &E::And(vec![
                E::DomainSuffix(s("video.example.com")),
                E::DstPort(vec![(443, 443)]),
                E::Network(IrNetwork::Udp),
            ]),
            &REJECT
        )
    );
    // Destination fields are OR-ed; ip_cidr never resolves; bare IP gets /32.
    assert_eq!(
        complex(&r[1]),
        (
            &E::Or(vec![
                E::Domain(s("a.example.org")),
                E::DomainKeyword(s("cdn")),
                E::IpCidr {
                    cidr: s("192.0.2.0/24"),
                    no_resolve: true
                },
                E::IpCidr {
                    cidr: s("198.51.100.7/32"),
                    no_resolve: true
                },
            ]),
            &group("Proxy")
        )
    );
    // invert + port_range with open start.
    assert_eq!(
        complex(&r[2]),
        (
            &E::Not(Box::new(E::DstPort(vec![(8000, 8999), (0, 21)]))),
            &DIRECT
        )
    );
    assert_eq!(
        complex(&r[3]).0,
        &E::Or(vec![
            E::DomainRegex(s(r"^ad[0-9]+\.example\.com$")),
            E::And(vec![
                E::Network(IrNetwork::Tcp),
                E::DstPort(vec![(25, 25), (465, 465)]),
            ]),
        ])
    );
    assert_eq!(complex(&r[4]), (&E::ProcessName(s("Telegram")), &REJECT));
    assert!(matches!(&r[5], IrRule::Unsupported { target: Some(t), .. } if *t == DIRECT));
    assert!(matches!(&r[6], IrRule::Unsupported { target: None, .. }));
    assert_eq!(
        r[7],
        IrRule::Final {
            target: group("Proxy")
        }
    );
}

#[test]
fn rule_line_edge_cases() {
    // Regex values may contain commas.
    assert_eq!(
        complex(&parse_rule_line(r"DOMAIN-REGEX,^a{1,3}\.example$,REJECT").unwrap()).0,
        &E::DomainRegex(s(r"^a{1,3}\.example$"))
    );
    assert_eq!(
        complex(&parse_rule_line(r"AND,((DOMAIN-REGEX,^b{2,4}$),(NETWORK,tcp)),DIRECT").unwrap()).0,
        &E::And(vec![
            E::DomainRegex(s("^b{2,4}$")),
            E::Network(IrNetwork::Tcp)
        ])
    );
    // Options after the target are ignored.
    assert!(matches!(
        parse_rule_line("AND,((DOMAIN,a.example),(DST-PORT,443)),REJECT,extended-matching"),
        Ok(IrRule::Complex { .. })
    ));
    // Range separators.
    assert_eq!(
        complex(&parse_rule_line("DST-PORT,1000:2000/3000,DIRECT").unwrap()).0,
        &E::DstPort(vec![(1000, 2000), (3000, 3000)])
    );
    // Malformed.
    for bad in [
        "AND,(DOMAIN,a.example),REJECT",
        "AND,((DOMAIN,a.example)",
        "AND,(()),REJECT",
        "OR,((DOMAIN),(NETWORK,UDP)),REJECT",
        "NOT,(),DIRECT",
        "DST-PORT,2000-1000,DIRECT",
        "DST-PORT,,DIRECT",
        "AND,((IP-CIDR,999.0.0.0/8)),DIRECT",
        "DOMAIN-REGEX,REJECT",
    ] {
        assert!(parse_rule_line(bad).is_err(), "should be malformed: {bad}");
    }
    // Nesting limit.
    let mut deep = s("(DOMAIN,a.example)");
    for _ in 0..12 {
        deep = format!("(AND,({deep}))");
    }
    let line = format!("AND,({deep}),REJECT");
    assert!(parse_rule_line(&line).is_err());
}
