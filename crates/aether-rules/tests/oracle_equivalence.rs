#![cfg(all(feature = "compiler", feature = "mmap-reader"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Property-based differential test: compiled `RuleMatcher` MUST produce the
//! exact same decision (including whether DNS resolution is triggered!) as a
//! naive sequential first-match oracle (`reference::NaiveMatcher`) implementing
//! mihomo's rule-by-rule evaluation semantics (`docs/ARULE_FORMAT.md` §4.4, §8).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use aether_rules::format::NO_PRIORITY;
use aether_rules::{
    Action, CompileOptions, MatchDecision, MatchInput, Network, RuleExpr, RuleMatcher, SourceRule,
    compile_rules,
};
use proptest::prelude::*;

mod reference {
    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum OracleDecision {
        Decided {
            priority: u32,
            action: Action,
        },
        NeedResolve {
            pre_priority: u32,
            pre_action: Action,
        },
    }

    pub struct NaiveMatcher {
        rules: Vec<SourceRule>,
        groups: Vec<String>,
    }

    impl NaiveMatcher {
        pub fn new(rules: Vec<SourceRule>, groups: Vec<String>) -> Self {
            Self { rules, groups }
        }

        fn resolve_action(&self, target: &str) -> Action {
            match target.to_ascii_uppercase().as_str() {
                "DIRECT" => Action::Direct,
                "REJECT" | "BLOCK" => Action::Reject,
                "REJECT-DROP" => Action::RejectDrop,
                _ => {
                    let idx = self
                        .groups
                        .iter()
                        .position(|g| g == target)
                        .expect("valid group");
                    Action::ProxyGroup(idx as u32)
                }
            }
        }

        /// Evaluates step 1 (before DNS resolution) sequentially like mihomo.
        ///
        /// A COMPLEX rule with a resolving IP leaf is where mihomo resolves
        /// (like a plain resolving IP rule). Once resolution is pending, later
        /// COMPLEX rules are only evaluated in the second stage, because they
        /// may test the resolved IP.
        pub fn decide(
            &self,
            host: Option<&str>,
            dst_ip: Option<IpAddr>,
            port: Option<u16>,
            net: Option<Network>,
        ) -> OracleDecision {
            let norm_host = host.map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase());
            let mut need_resolve = false;

            for (idx, rule) in self.rules.iter().enumerate() {
                let prio = idx as u32;
                match rule {
                    SourceRule::DomainExact { domain, target } => {
                        let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
                        if norm_host.as_deref() == Some(d.as_str()) {
                            let action = self.resolve_action(target);
                            return if need_resolve {
                                OracleDecision::NeedResolve {
                                    pre_priority: prio,
                                    pre_action: action,
                                }
                            } else {
                                OracleDecision::Decided {
                                    priority: prio,
                                    action,
                                }
                            };
                        }
                    }
                    SourceRule::DomainSuffix { suffix, target } => {
                        let s = suffix.trim().trim_end_matches('.').to_ascii_lowercase();
                        if let Some(ref h) = norm_host
                            && (h == &s
                                || (h.ends_with(&s)
                                    && h.as_bytes().get(h.len().saturating_sub(s.len() + 1))
                                        == Some(&b'.')))
                        {
                            let action = self.resolve_action(target);
                            return if need_resolve {
                                OracleDecision::NeedResolve {
                                    pre_priority: prio,
                                    pre_action: action,
                                }
                            } else {
                                OracleDecision::Decided {
                                    priority: prio,
                                    action,
                                }
                            };
                        }
                    }
                    SourceRule::DomainKeyword { keyword, target } => {
                        let kw = keyword.trim().to_ascii_lowercase();
                        if let Some(ref h) = norm_host
                            && !kw.is_empty()
                            && h.contains(&kw)
                        {
                            let action = self.resolve_action(target);
                            return if need_resolve {
                                OracleDecision::NeedResolve {
                                    pre_priority: prio,
                                    pre_action: action,
                                }
                            } else {
                                OracleDecision::Decided {
                                    priority: prio,
                                    action,
                                }
                            };
                        }
                    }
                    SourceRule::IpCidr {
                        cidr,
                        target,
                        no_resolve,
                    } => {
                        if let Some(ip) = dst_ip {
                            if cidr_contains(cidr, ip) {
                                return OracleDecision::Decided {
                                    priority: prio,
                                    action: self.resolve_action(target),
                                };
                            }
                        } else if !no_resolve {
                            need_resolve = true;
                        }
                    }
                    SourceRule::Complex { expr, target } => {
                        if dst_ip.is_some() {
                            if eval(expr, norm_host.as_deref(), dst_ip, port, net) {
                                return OracleDecision::Decided {
                                    priority: prio,
                                    action: self.resolve_action(target),
                                };
                            }
                        } else if need_resolve {
                            // deferred to the second stage
                        } else if resolving(expr) {
                            need_resolve = true;
                        } else if eval(expr, norm_host.as_deref(), None, port, net) {
                            return OracleDecision::Decided {
                                priority: prio,
                                action: self.resolve_action(target),
                            };
                        }
                    }
                    SourceRule::Final { target } => {
                        let action = self.resolve_action(target);
                        return if need_resolve {
                            OracleDecision::NeedResolve {
                                pre_priority: prio,
                                pre_action: action,
                            }
                        } else {
                            OracleDecision::Decided {
                                priority: prio,
                                action,
                            }
                        };
                    }
                    _ => {}
                }
            }

            if need_resolve {
                OracleDecision::NeedResolve {
                    pre_priority: NO_PRIORITY,
                    pre_action: Action::Direct,
                }
            } else {
                OracleDecision::Decided {
                    priority: NO_PRIORITY,
                    action: Action::Direct,
                }
            }
        }

        /// Evaluates full sequential mihomo semantics when `resolved_ip` becomes
        /// available at the first resolving IP rule.
        pub fn decide_full_with_resolution(
            &self,
            host: Option<&str>,
            resolved_ip: Option<IpAddr>,
            port: Option<u16>,
            net: Option<Network>,
        ) -> (u32, Action) {
            let norm_host = host.map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase());
            let mut cur_ip: Option<IpAddr> = None;

            for (idx, rule) in self.rules.iter().enumerate() {
                let prio = idx as u32;
                match rule {
                    SourceRule::DomainExact { domain, target } => {
                        let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
                        if norm_host.as_deref() == Some(d.as_str()) {
                            return (prio, self.resolve_action(target));
                        }
                    }
                    SourceRule::DomainSuffix { suffix, target } => {
                        let s = suffix.trim().trim_end_matches('.').to_ascii_lowercase();
                        if let Some(ref h) = norm_host
                            && (h == &s
                                || (h.ends_with(&s)
                                    && h.as_bytes().get(h.len().saturating_sub(s.len() + 1))
                                        == Some(&b'.')))
                        {
                            return (prio, self.resolve_action(target));
                        }
                    }
                    SourceRule::DomainKeyword { keyword, target } => {
                        let kw = keyword.trim().to_ascii_lowercase();
                        if let Some(ref h) = norm_host
                            && !kw.is_empty()
                            && h.contains(&kw)
                        {
                            return (prio, self.resolve_action(target));
                        }
                    }
                    SourceRule::IpCidr {
                        cidr,
                        target,
                        no_resolve,
                    } => {
                        if cur_ip.is_none() && !no_resolve {
                            cur_ip = resolved_ip;
                        }
                        if let Some(ip) = cur_ip
                            && cidr_contains(cidr, ip)
                        {
                            return (prio, self.resolve_action(target));
                        }
                    }
                    SourceRule::Complex { expr, target } => {
                        if cur_ip.is_none() && resolving(expr) {
                            cur_ip = resolved_ip;
                        }
                        if eval(expr, norm_host.as_deref(), cur_ip, port, net) {
                            return (prio, self.resolve_action(target));
                        }
                    }
                    SourceRule::Final { target } => {
                        return (prio, self.resolve_action(target));
                    }
                    _ => {}
                }
            }
            (NO_PRIORITY, Action::Direct)
        }
    }

    fn resolving(expr: &RuleExpr) -> bool {
        match expr {
            RuleExpr::And(c) | RuleExpr::Or(c) => c.iter().any(resolving),
            RuleExpr::Not(e) => resolving(e),
            RuleExpr::IpCidr { no_resolve, .. } => !no_resolve,
            _ => false,
        }
    }

    /// mihomo semantics: an unknown field makes its leaf false.
    fn eval(
        expr: &RuleExpr,
        host: Option<&str>,
        ip: Option<IpAddr>,
        port: Option<u16>,
        net: Option<Network>,
    ) -> bool {
        match expr {
            RuleExpr::And(c) => c.iter().all(|e| eval(e, host, ip, port, net)),
            RuleExpr::Or(c) => c.iter().any(|e| eval(e, host, ip, port, net)),
            RuleExpr::Not(e) => !eval(e, host, ip, port, net),
            RuleExpr::Domain(d) => host == Some(d.as_str()),
            RuleExpr::DomainSuffix(sfx) => host.is_some_and(|h| {
                h == sfx || (h.ends_with(sfx.as_str()) && h[..h.len() - sfx.len()].ends_with('.'))
            }),
            RuleExpr::DomainKeyword(k) => host.is_some_and(|h| h.contains(k.as_str())),
            RuleExpr::IpCidr { cidr, .. } => ip.is_some_and(|a| cidr_contains(cidr, a)),
            RuleExpr::DstPort(r) => {
                port.is_some_and(|p| r.iter().any(|&(lo, hi)| lo <= p && p <= hi))
            }
            RuleExpr::Network(n) => net == Some(*n),
            RuleExpr::DomainRegex(p) => {
                host.is_some_and(|h| regex_lite::Regex::new(p).unwrap().is_match(h))
            }
            other => panic!("oracle does not model {other:?}"),
        }
    }

    fn cidr_contains(cidr: &str, ip: IpAddr) -> bool {
        let (addr_s, pref_s) = cidr.split_once('/').unwrap();
        let net: IpAddr = addr_s.parse().unwrap();
        let pref: u8 = pref_s.parse().unwrap();
        match (net, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => {
                let mask = if pref == 0 {
                    0
                } else {
                    u32::MAX << (32 - pref)
                };
                (u32::from(n) & mask) == (u32::from(a) & mask)
            }
            (IpAddr::V6(n), IpAddr::V6(a)) => {
                let mask = if pref == 0 {
                    0
                } else {
                    u128::MAX << (128 - pref)
                };
                (u128::from(n) & mask) == (u128::from(a) & mask)
            }
            _ => false,
        }
    }
}

fn arb_target() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("DIRECT".to_string()),
        Just("REJECT".to_string()),
        Just("REJECT-DROP".to_string()),
        Just("GroupA".to_string()),
        Just("GroupB".to_string()),
    ]
}

fn arb_domain() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("example.com".to_string()),
        Just("www.example.com".to_string()),
        Just("api.example.com".to_string()),
        Just("notexample.com".to_string()),
        Just("ads.foo.test".to_string()),
        Just("sub.ads.example.com".to_string()),
        Just("bar.org".to_string()),
        Just("a.b.c.d.test".to_string()),
    ]
}

fn arb_keyword() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("ads".to_string()),
        Just("example".to_string()),
        Just("api".to_string()),
        Just("foo".to_string()),
        Just("bar".to_string()),
    ]
}

fn arb_v4_cidr() -> impl Strategy<Value = String> {
    (
        prop_oneof![Just(10u8), Just(192u8), Just(198u8), Just(203u8)],
        0u8..4u8,
        0u8..4u8,
        prop_oneof![Just(8u8), Just(16u8), Just(24u8), Just(30u8), Just(32u8)],
    )
        .prop_map(|(a, b, c, p)| format!("{a}.{b}.{c}.0/{p}"))
}

fn arb_v6_cidr() -> impl Strategy<Value = String> {
    (
        prop_oneof![Just(0x0db8u16), Just(0x0db9u16)],
        0u16..4u16,
        prop_oneof![Just(32u8), Just(48u8), Just(64u8), Just(128u8)],
    )
        .prop_map(|(b, c, p)| format!("2001:{b:x}:{c:x}::/{p}"))
}

fn arb_leaf() -> impl Strategy<Value = RuleExpr> {
    prop_oneof![
        arb_domain().prop_map(RuleExpr::Domain),
        arb_domain().prop_map(RuleExpr::DomainSuffix),
        arb_keyword().prop_map(RuleExpr::DomainKeyword),
        (arb_v4_cidr(), any::<bool>())
            .prop_map(|(cidr, no_resolve)| RuleExpr::IpCidr { cidr, no_resolve }),
        (arb_v6_cidr(), any::<bool>())
            .prop_map(|(cidr, no_resolve)| RuleExpr::IpCidr { cidr, no_resolve }),
        prop::collection::vec(arb_port_range(), 1..3).prop_map(RuleExpr::DstPort),
        prop_oneof![Just(Network::Tcp), Just(Network::Udp)].prop_map(RuleExpr::Network),
        prop_oneof![
            Just(r"^www\."),
            Just(r"example\.com$"),
            Just(r"^ads?\."),
            Just(r"(^|\.)foo\.test$"),
            Just(r"api|ads"),
            Just(r"^[a-z]+\.example\.com$"),
            Just(r"\.d\.test$"),
            Just(r"notexample"),
        ]
        .prop_map(|p| RuleExpr::DomainRegex(p.to_string())),
    ]
}

fn arb_port_range() -> impl Strategy<Value = (u16, u16)> {
    prop_oneof![
        Just((443, 443)),
        Just((80, 80)),
        Just((8000, 8999)),
        Just((22, 25))
    ]
}

fn arb_expr() -> impl Strategy<Value = RuleExpr> {
    arb_leaf().prop_recursive(3, 12, 3, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 1..4).prop_map(RuleExpr::And),
            prop::collection::vec(inner.clone(), 1..4).prop_map(RuleExpr::Or),
            inner.prop_map(|e| RuleExpr::Not(Box::new(e))),
        ]
    })
}

fn arb_rule() -> impl Strategy<Value = SourceRule> {
    prop_oneof![
        (arb_expr(), arb_target()).prop_map(|(expr, target)| SourceRule::Complex { expr, target }),
        (arb_domain(), arb_target())
            .prop_map(|(domain, target)| SourceRule::DomainExact { domain, target }),
        (arb_domain(), arb_target())
            .prop_map(|(suffix, target)| SourceRule::DomainSuffix { suffix, target }),
        (arb_keyword(), arb_target())
            .prop_map(|(keyword, target)| SourceRule::DomainKeyword { keyword, target }),
        (arb_v4_cidr(), arb_target(), any::<bool>()).prop_map(|(cidr, target, no_resolve)| {
            SourceRule::IpCidr {
                cidr,
                target,
                no_resolve,
            }
        }),
        (arb_v6_cidr(), arb_target(), any::<bool>()).prop_map(|(cidr, target, no_resolve)| {
            SourceRule::IpCidr {
                cidr,
                target,
                no_resolve,
            }
        }),
    ]
}

fn arb_ip() -> impl Strategy<Value = IpAddr> {
    prop_oneof![
        (
            prop_oneof![Just(10u8), Just(192u8), Just(198u8), Just(203u8), Just(1u8)],
            0u8..4u8,
            0u8..4u8,
            0u8..8u8,
        )
            .prop_map(|(a, b, c, d)| IpAddr::V4(Ipv4Addr::new(a, b, c, d))),
        (
            prop_oneof![Just(0x0db8u16), Just(0x0db9u16), Just(0x0dbau16)],
            0u16..4u16,
            0u16..4u16,
        )
            .prop_map(|(b, c, d)| IpAddr::V6(Ipv6Addr::new(0x2001, b, c, d, 0, 0, 0, 1))),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn compiled_matcher_equals_naive_oracle(
        mut rules in prop::collection::vec(arb_rule(), 0..25),
        has_final in any::<bool>(),
        final_target in arb_target(),
        queries in prop::collection::vec(
            (
                prop::option::of(arb_domain()),
                prop::option::of(arb_ip()),
                prop::option::of(arb_ip()),
                prop::option::of(prop_oneof![Just(443u16), Just(80u16), Just(8080u16), Just(23u16), Just(53u16)]),
                prop::option::of(prop_oneof![Just(Network::Tcp), Just(Network::Udp)]),
            ),
            1..20
        ),
    ) {
        if has_final {
            rules.push(SourceRule::Final { target: final_target });
        }
        let groups = vec!["GroupA".to_string(), "GroupB".to_string()];
        let opts = CompileOptions {
            generation: 1,
            groups: groups.clone(),
            ..Default::default()
        };
        let compiled = compile_rules(&rules, &opts).expect("compile");
        let matcher = RuleMatcher::from_bytes(compiled.bytes, Some(1)).expect("load");
        let oracle = reference::NaiveMatcher::new(rules, groups);

        for (host, dst_ip, resolved_ip, port, net) in queries {
            let host_ref = host.as_deref();
            let input = MatchInput {
                host: host_ref,
                dst_ip,
                dst_port: port,
                network: net,
                ..Default::default()
            };
            let actual = matcher.decide_input(&input);
            let expected = oracle.decide(host_ref, dst_ip, port, net);

            match (actual, expected) {
                (
                    MatchDecision::Decided(hit),
                    reference::OracleDecision::Decided { priority, action },
                ) => {
                    prop_assert_eq!(hit.priority, priority);
                    prop_assert_eq!(hit.action, action);
                }
                (
                    MatchDecision::NeedResolve(hit),
                    reference::OracleDecision::NeedResolve { pre_priority, pre_action },
                ) => {
                    prop_assert_eq!(hit.priority, pre_priority);
                    prop_assert_eq!(hit.action, pre_action);

                    let after = matcher.decide_after_resolve_input(&input, hit, resolved_ip);
                    let (exp_p, exp_a) =
                        oracle.decide_full_with_resolution(host_ref, resolved_ip, port, net);
                    prop_assert_eq!(after.priority, exp_p);
                    prop_assert_eq!(after.action, exp_a);
                }
                (a, e) => {
                    prop_assert!(false, "decision mismatch: actual={a:?}, expected={e:?}");
                }
            }
        }
    }
}
