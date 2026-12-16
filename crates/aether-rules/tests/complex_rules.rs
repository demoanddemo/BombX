#![cfg(all(feature = "compiler", feature = "mmap-reader"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! `COMPLEX` section (`rules.arule` v2, ADR-0012, ARULE_FORMAT §3.6 / §4.2 / §7.8).

use std::net::IpAddr;

use aether_rules::format::{
    CHECKSUM_LEN, COMPLEX_ENTRY_SIZE, FORMAT_VERSION, FORMAT_VERSION_V1, NO_PRIORITY,
    SECTION_COUNT_V1, SECTION_COUNT_V2, SectionKind, offset, op,
};
use aether_rules::{
    Action, AruleError, CompileOptions, CompileWarningCode, MatchDecision, MatchInput, Network,
    RuleExpr, RuleMatcher, SourceRule, compile_rules, user_agent_matches,
};

fn s(v: &str) -> String {
    v.to_string()
}

fn opts() -> CompileOptions {
    CompileOptions {
        generation: 3,
        groups: vec![s("Proxy"), s("Video")],
        ..Default::default()
    }
}

fn compile(rules: &[SourceRule]) -> (RuleMatcher, Vec<aether_rules::CompileWarning>) {
    let out = compile_rules(rules, &opts()).expect("compile");
    let m = RuleMatcher::from_bytes(out.bytes, Some(3)).expect("load");
    (m, out.warnings)
}

fn cx(expr: RuleExpr, target: &str) -> SourceRule {
    SourceRule::Complex {
        expr,
        target: s(target),
    }
}

fn ip(v: &str) -> IpAddr {
    v.parse().unwrap()
}

fn decided(m: &RuleMatcher, input: &MatchInput<'_>) -> (u32, Action) {
    match m.decide_input(input) {
        MatchDecision::Decided(h) => (h.priority, h.action),
        other => panic!("expected Decided, got {other:?}"),
    }
}

fn recompute_checksum(buf: &mut [u8]) {
    buf[offset::CHECKSUM..offset::CHECKSUM + CHECKSUM_LEN].fill(0);
    let hash = blake3::hash(buf);
    buf[offset::CHECKSUM..offset::CHECKSUM + CHECKSUM_LEN].copy_from_slice(hash.as_bytes());
}

fn slot(buf: &[u8], kind: SectionKind) -> (usize, u32, usize, usize) {
    for i in 0..8usize {
        let base = offset::SECTION_TABLE + i * 16;
        let k = u32::from_le_bytes(buf[base..base + 4].try_into().unwrap());
        if k == kind as u32 {
            let count = u32::from_le_bytes(buf[base + 4..base + 8].try_into().unwrap());
            let off = u32::from_le_bytes(buf[base + 8..base + 12].try_into().unwrap()) as usize;
            let len = u32::from_le_bytes(buf[base + 12..base + 16].try_into().unwrap()) as usize;
            return (base, count, off, len);
        }
    }
    panic!("no section {kind:?}");
}

fn sample_rules() -> Vec<SourceRule> {
    vec![
        // 0: QUIC to YouTube is rejected
        cx(
            RuleExpr::And(vec![
                RuleExpr::DomainSuffix(s("youtube.com")),
                RuleExpr::Network(Network::Udp),
                RuleExpr::DstPort(vec![(443, 443)]),
            ]),
            "REJECT",
        ),
        // 1: plain domain rule
        SourceRule::DomainSuffix {
            suffix: s("youtube.com"),
            target: s("Video"),
        },
        // 2: anything on SSH or the 8000-8999 range goes direct
        cx(RuleExpr::DstPort(vec![(22, 22), (8000, 8999)]), "DIRECT"),
        // 3: regex
        cx(RuleExpr::DomainRegex(s(r"^ad[0-9]+\.")), "REJECT"),
        // 4: process / user agent
        cx(
            RuleExpr::Or(vec![
                RuleExpr::ProcessName(s("Telegram")),
                RuleExpr::UserAgent(s("*MicroMessenger*")),
            ]),
            "Proxy",
        ),
        // 5: NOT TCP (i.e. UDP or unknown) on a no-resolve IP leaf
        cx(
            RuleExpr::And(vec![
                RuleExpr::IpCidr {
                    cidr: s("10.0.0.0/8"),
                    no_resolve: true,
                },
                RuleExpr::Not(Box::new(RuleExpr::Network(Network::Tcp))),
            ]),
            "DIRECT",
        ),
        SourceRule::Final { target: s("Proxy") },
    ]
}

#[test]
fn writes_v2_with_eight_sections() {
    let out = compile_rules(&sample_rules(), &opts()).unwrap();
    assert_eq!(out.header.section_count, SECTION_COUNT_V2);
    assert_eq!(out.header.sections[7].kind, SectionKind::Complex);
    assert_eq!(out.header.sections[7].entry_count, 5);
    assert_eq!(
        u16::from_le_bytes(out.bytes[4..6].try_into().unwrap()),
        FORMAT_VERSION
    );
    // Rule 4 (PROCESS-NAME / USER-AGENT) compiles but is flagged approximate.
    let codes: Vec<(u32, CompileWarningCode)> = out
        .warnings
        .iter()
        .map(|w| (w.rule_index, w.code))
        .collect();
    assert_eq!(codes, vec![(4, CompileWarningCode::ApproximateMatch)]);
    let m = RuleMatcher::from_bytes(out.bytes, Some(3)).unwrap();
    assert_eq!(m.complex_rule_count(), 5);
}

#[test]
fn evaluates_logical_port_network_regex_process_and_user_agent() {
    let (m, _) = compile(&sample_rules());
    let base = MatchInput {
        host: Some("www.youtube.com"),
        dst_port: Some(443),
        network: Some(Network::Udp),
        ..Default::default()
    };
    // AND hit beats the later DOMAIN-SUFFIX.
    assert_eq!(decided(&m, &base), (0, Action::Reject));
    // TCP: AND fails, plain suffix wins.
    let tcp = MatchInput {
        network: Some(Network::Tcp),
        ..base
    };
    assert_eq!(decided(&m, &tcp), (1, Action::ProxyGroup(1)));
    // Unknown network: the NETWORK leaf is false, so the AND is false.
    let unknown = MatchInput {
        network: None,
        ..base
    };
    assert_eq!(decided(&m, &unknown), (1, Action::ProxyGroup(1)));
    // v1-style decide(host, ip) sees no port / network.
    assert!(matches!(
        m.decide(Some("www.youtube.com"), None),
        MatchDecision::Decided(h) if h.priority == 1
    ));

    // Port ranges.
    let p = |port| MatchInput {
        host: Some("example.org"),
        dst_port: Some(port),
        network: Some(Network::Tcp),
        ..Default::default()
    };
    assert_eq!(decided(&m, &p(22)), (2, Action::Direct));
    assert_eq!(decided(&m, &p(8000)), (2, Action::Direct));
    assert_eq!(decided(&m, &p(8999)), (2, Action::Direct));
    assert_eq!(decided(&m, &p(9000)), (6, Action::ProxyGroup(0)));

    // Regex on the lowercased host.
    let r = |host| MatchInput {
        host: Some(host),
        ..Default::default()
    };
    assert_eq!(decided(&m, &r("AD12.example.com")), (3, Action::Reject));
    assert_eq!(
        decided(&m, &r("bad12.example.com")),
        (6, Action::ProxyGroup(0))
    );

    // Process (exact, case-sensitive) and User-Agent (wildcard, case-insensitive).
    let proc_in = MatchInput {
        process: Some("Telegram"),
        ..Default::default()
    };
    assert_eq!(decided(&m, &proc_in), (4, Action::ProxyGroup(0)));
    let proc_lower = MatchInput {
        process: Some("telegram"),
        ..Default::default()
    };
    assert_eq!(decided(&m, &proc_lower), (6, Action::ProxyGroup(0)));
    let ua = MatchInput {
        user_agent: Some("Mozilla/5.0 micromessenger/8.0"),
        ..Default::default()
    };
    assert_eq!(decided(&m, &ua), (4, Action::ProxyGroup(0)));

    // NOT of an unknown leaf is true: IP known, network unknown.
    let ip_only = MatchInput {
        dst_ip: Some(ip("10.1.2.3")),
        ..Default::default()
    };
    assert_eq!(decided(&m, &ip_only), (5, Action::Direct));
    let ip_tcp = MatchInput {
        network: Some(Network::Tcp),
        ..ip_only
    };
    assert_eq!(decided(&m, &ip_tcp), (6, Action::ProxyGroup(0)));
    // no-resolve IP leaf never matches without a known IP and never resolves.
    assert!(matches!(
        m.decide_input(&MatchInput::default()),
        MatchDecision::Decided(h) if h.priority == 6
    ));
}

#[test]
fn resolving_ip_leaf_sets_p_r_and_defers_later_complex_rules() {
    let rules = vec![
        SourceRule::DomainSuffix {
            suffix: s("corp.example"),
            target: s("Proxy"),
        },
        // 1: resolving IP leaf inside AND -> p_r = 1
        cx(
            RuleExpr::And(vec![
                RuleExpr::IpCidr {
                    cidr: s("192.168.0.0/16"),
                    no_resolve: false,
                },
                RuleExpr::DstPort(vec![(445, 445)]),
            ]),
            "DIRECT",
        ),
        // 2: no-resolve IP leaf after p_r: sees the resolved IP
        cx(
            RuleExpr::IpCidr {
                cidr: s("203.0.113.0/24"),
                no_resolve: true,
            },
            "REJECT",
        ),
        // 3: port-only rule after p_r: evaluated even when resolution fails
        cx(RuleExpr::DstPort(vec![(25, 25)]), "REJECT"),
        SourceRule::Final { target: s("Video") },
    ];
    let (m, warnings) = compile(&rules);
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(m.header().first_resolving_ip_priority, 1);

    let smb = MatchInput {
        host: Some("nas.lan"),
        dst_port: Some(445),
        network: Some(Network::Tcp),
        ..Default::default()
    };
    let MatchDecision::NeedResolve(best) = m.decide_input(&smb) else {
        panic!("expected NeedResolve");
    };
    assert_eq!(best.priority, 4);
    let hit = m.decide_after_resolve_input(&smb, best, Some(ip("192.168.1.10")));
    assert_eq!((hit.priority, hit.action), (1, Action::Direct));
    let hit = m.decide_after_resolve_input(&smb, best, Some(ip("203.0.113.9")));
    assert_eq!((hit.priority, hit.action), (2, Action::Reject));
    let hit = m.decide_after_resolve_input(&smb, best, Some(ip("8.8.8.8")));
    assert_eq!(hit.priority, 4);

    // Port-only rule after p_r is deferred, then applies with resolution failed.
    let smtp = MatchInput {
        host: Some("mail.example.org"),
        dst_port: Some(25),
        ..Default::default()
    };
    let MatchDecision::NeedResolve(best) = m.decide_input(&smtp) else {
        panic!("expected NeedResolve");
    };
    assert_eq!(
        best.priority, 4,
        "deferred rule must not count before resolution"
    );
    let hit = m.decide_after_resolve_input(&smtp, best, None);
    assert_eq!((hit.priority, hit.action), (3, Action::Reject));

    // Domain hit before p_r: decided, no resolution.
    let corp = MatchInput {
        host: Some("git.corp.example"),
        dst_port: Some(445),
        ..Default::default()
    };
    assert_eq!(decided(&m, &corp), (0, Action::ProxyGroup(0)));

    // IP known up front: everything evaluates in one stage.
    let direct_ip = MatchInput {
        dst_ip: Some(ip("192.168.3.4")),
        dst_port: Some(445),
        ..Default::default()
    };
    assert_eq!(decided(&m, &direct_ip), (1, Action::Direct));
}

#[test]
fn rule_set_complex_entries_take_the_rule_set_target() {
    let mut o = opts();
    o.rule_sets.insert(
        s("ports"),
        vec![cx(RuleExpr::DstPort(vec![(6881, 6889)]), "DIRECT")],
    );
    let rules = vec![SourceRule::RuleSet {
        name: s("ports"),
        target: s("REJECT"),
    }];
    let out = compile_rules(&rules, &o).unwrap();
    let m = RuleMatcher::from_bytes(out.bytes, None).unwrap();
    let input = MatchInput {
        dst_port: Some(6885),
        ..Default::default()
    };
    assert_eq!(decided(&m, &input), (0, Action::Reject));
}

#[test]
fn compiler_skips_invalid_expressions_with_warnings() {
    let mut deep = RuleExpr::Domain(s("a.example"));
    for _ in 0..40 {
        deep = RuleExpr::Or(vec![RuleExpr::Domain(s("b.example")), deep]);
    }
    let rules = vec![
        cx(RuleExpr::DomainRegex(s("(unclosed")), "REJECT"),
        cx(RuleExpr::And(vec![]), "REJECT"),
        cx(deep, "REJECT"),
        cx(RuleExpr::DstPort(vec![(10, 5)]), "REJECT"),
        cx(
            RuleExpr::IpCidr {
                cidr: s("not-a-cidr"),
                no_resolve: true,
            },
            "REJECT",
        ),
        cx(RuleExpr::Domain(s("x.example")), "NoSuchGroup"),
    ];
    let (m, warnings) = compile(&rules);
    let codes: Vec<_> = warnings.iter().map(|w| (w.rule_index, w.code)).collect();
    assert_eq!(
        codes,
        vec![
            (0, CompileWarningCode::UnsupportedMatcher),
            (1, CompileWarningCode::UnsupportedMatcher),
            (2, CompileWarningCode::UnsupportedMatcher),
            (3, CompileWarningCode::UnsupportedMatcher),
            (4, CompileWarningCode::UnsupportedMatcher),
            (5, CompileWarningCode::UnknownTarget),
        ]
    );
    assert_eq!(m.complex_rule_count(), 0);
    assert_eq!(m.header().first_resolving_ip_priority, NO_PRIORITY);
}

#[test]
fn deep_but_left_leaning_chains_stay_within_the_stack() {
    // A long flat AND keeps the stack at depth 2.
    let leaves: Vec<_> = (0..200)
        .map(|i| RuleExpr::Not(Box::new(RuleExpr::Domain(format!("n{i}.example")))))
        .collect();
    let (m, warnings) = compile(&[cx(RuleExpr::And(leaves), "REJECT")]);
    assert!(warnings.is_empty(), "{warnings:?}");
    let input = MatchInput {
        host: Some("other.example"),
        ..Default::default()
    };
    assert_eq!(decided(&m, &input), (0, Action::Reject));
    let input = MatchInput {
        host: Some("n150.example"),
        ..Default::default()
    };
    assert_eq!(decided(&m, &input).0, NO_PRIORITY);
}

/// Turns a v2 file without COMPLEX entries into the equivalent v1 file.
fn downgrade_to_v1(mut buf: Vec<u8>) -> Vec<u8> {
    let (base, count, _, _) = slot(&buf, SectionKind::Complex);
    assert_eq!(count, 0);
    buf[base..base + 16].fill(0);
    buf[offset::FORMAT_VERSION..offset::FORMAT_VERSION + 2]
        .copy_from_slice(&FORMAT_VERSION_V1.to_le_bytes());
    buf[offset::SECTION_COUNT..offset::SECTION_COUNT + 4]
        .copy_from_slice(&SECTION_COUNT_V1.to_le_bytes());
    recompute_checksum(&mut buf);
    buf
}

#[test]
fn reader_still_accepts_v1_files() {
    let rules = vec![
        SourceRule::DomainSuffix {
            suffix: s("example.com"),
            target: s("Proxy"),
        },
        SourceRule::IpCidr {
            cidr: s("10.0.0.0/8"),
            target: s("DIRECT"),
            no_resolve: false,
        },
    ];
    let v2 = compile_rules(&rules, &opts()).unwrap().bytes;
    let v1 = downgrade_to_v1(v2.clone());
    let a = RuleMatcher::from_bytes(v2, None).unwrap();
    let b = RuleMatcher::from_bytes(v1, None).unwrap();
    assert_eq!(b.header().section_count, SECTION_COUNT_V1);
    assert_eq!(b.complex_rule_count(), 0);
    for (host, ipa) in [
        (Some("www.example.com"), None),
        (Some("other.org"), None),
        (None, Some(ip("10.2.3.4"))),
    ] {
        assert_eq!(a.decide(host, ipa), b.decide(host, ipa));
    }
    let best = match b.decide(Some("other.org"), None) {
        MatchDecision::NeedResolve(h) => h,
        other => panic!("{other:?}"),
    };
    assert_eq!(
        b.decide_after_resolve(best, Some(ip("10.0.0.1"))).priority,
        1
    );
}

#[test]
fn version_and_section_count_must_agree() {
    let v2 = compile_rules(&sample_rules(), &opts()).unwrap().bytes;
    // v1 header with eight sections.
    let mut buf = v2.clone();
    buf[offset::FORMAT_VERSION..offset::FORMAT_VERSION + 2]
        .copy_from_slice(&FORMAT_VERSION_V1.to_le_bytes());
    recompute_checksum(&mut buf);
    assert!(matches!(
        RuleMatcher::from_bytes(buf, None).err().unwrap(),
        AruleError::InvalidSectionCount(8)
    ));
    // v1 header claiming seven sections while the COMPLEX kind is among them.
    let mut buf = v2.clone();
    buf[offset::FORMAT_VERSION..offset::FORMAT_VERSION + 2]
        .copy_from_slice(&FORMAT_VERSION_V1.to_le_bytes());
    buf[offset::SECTION_COUNT..offset::SECTION_COUNT + 4]
        .copy_from_slice(&SECTION_COUNT_V1.to_le_bytes());
    let (base, _, _, _) = slot(&buf, SectionKind::Complex);
    let (dbase, _, _, _) = slot(&buf, SectionKind::DomainFst);
    let tmp: Vec<u8> = buf[base..base + 16].to_vec();
    let dtmp: Vec<u8> = buf[dbase..dbase + 16].to_vec();
    buf[dbase..dbase + 16].copy_from_slice(&tmp);
    buf[base..base + 16].copy_from_slice(&dtmp);
    recompute_checksum(&mut buf);
    assert!(matches!(
        RuleMatcher::from_bytes(buf, None).err().unwrap(),
        AruleError::InvalidSectionKind(8)
    ));
    // v2 header with seven sections.
    let mut buf = v2;
    buf[offset::SECTION_COUNT..offset::SECTION_COUNT + 4]
        .copy_from_slice(&SECTION_COUNT_V1.to_le_bytes());
    recompute_checksum(&mut buf);
    assert!(matches!(
        RuleMatcher::from_bytes(buf, None).err().unwrap(),
        AruleError::InvalidSectionCount(7)
    ));
}

/// Applies `f` to the COMPLEX section bytes, fixes the checksum and loads.
fn corrupt(f: impl FnOnce(&mut [u8], u32)) -> AruleError {
    let mut buf = compile_rules(&sample_rules(), &opts()).unwrap().bytes;
    let (_, count, off, len) = slot(&buf, SectionKind::Complex);
    f(&mut buf[off..off + len], count);
    recompute_checksum(&mut buf);
    RuleMatcher::from_bytes(buf, None)
        .err()
        .expect("must be rejected")
}

fn entry_u32(sec: &[u8], idx: usize, field: usize) -> u32 {
    let b = idx * COMPLEX_ENTRY_SIZE + field;
    u32::from_le_bytes(sec[b..b + 4].try_into().unwrap())
}

fn set_entry_u32(sec: &mut [u8], idx: usize, field: usize, v: u32) {
    let b = idx * COMPLEX_ENTRY_SIZE + field;
    sec[b..b + 4].copy_from_slice(&v.to_le_bytes());
}

#[test]
fn rejects_every_complex_section_corruption() {
    let is_cx = |e: &AruleError| matches!(e, AruleError::InvalidComplexSection(_));

    // Unsorted priorities (entry 0 moved after entry 1).
    assert!(is_cx(&corrupt(|sec, _| set_entry_u32(sec, 0, 0, 99))));
    // Action id out of range.
    assert!(matches!(
        corrupt(|sec, _| set_entry_u32(sec, 0, 4, 999)),
        AruleError::InvalidActionId { .. }
    ));
    // Program outside the section / inside the entry table / empty.
    assert!(is_cx(&corrupt(|sec, _| set_entry_u32(
        sec,
        0,
        8,
        u32::MAX - 1
    ))));
    assert!(is_cx(&corrupt(|sec, _| set_entry_u32(sec, 0, 8, 0))));
    assert!(is_cx(&corrupt(|sec, _| set_entry_u32(sec, 0, 12, 0))));
    // Unknown flag bit, wrong resolving flag, reserved field.
    assert!(is_cx(&corrupt(|sec, _| set_entry_u32(sec, 0, 16, 0x80))));
    assert!(is_cx(&corrupt(|sec, _| set_entry_u32(sec, 0, 16, 1))));
    assert!(is_cx(&corrupt(|sec, _| set_entry_u32(sec, 0, 20, 7))));
    // Unknown opcode as the first program byte.
    assert!(is_cx(&corrupt(|sec, _| {
        let off = entry_u32(sec, 0, 8) as usize;
        sec[off] = 0xEE;
    })));
    // Operator at the very start underflows the stack.
    assert!(is_cx(&corrupt(|sec, _| {
        let off = entry_u32(sec, 0, 8) as usize;
        sec[off] = op::AND;
    })));
    // Regex leaf that no longer compiles (entry 2, rule 3, is `^ad[0-9]+\.`).
    assert!(is_cx(&corrupt(|sec, _| {
        let off = entry_u32(sec, 2, 8) as usize;
        assert_eq!(sec[off], op::DOMAIN_REGEX);
        sec[off + 3] = b'(';
    })));
    // Truncated program: shorten the last entry.
    assert!(is_cx(&corrupt(|sec, count| {
        let last = count as usize - 1;
        let len = entry_u32(sec, last, 12);
        set_entry_u32(sec, last, 12, len - 1);
    })));
    // Entry count larger than the table.
    let mut buf = compile_rules(&sample_rules(), &opts()).unwrap().bytes;
    let (base, _, _, _) = slot(&buf, SectionKind::Complex);
    buf[base + 4..base + 8].copy_from_slice(&10_000u32.to_le_bytes());
    recompute_checksum(&mut buf);
    assert!(is_cx(&RuleMatcher::from_bytes(buf, None).err().unwrap()));
}

#[test]
fn resolving_entry_before_p_r_is_rejected() {
    let rules = vec![
        SourceRule::IpCidr {
            cidr: s("10.0.0.0/8"),
            target: s("DIRECT"),
            no_resolve: false,
        },
        cx(
            RuleExpr::IpCidr {
                cidr: s("192.168.0.0/16"),
                no_resolve: false,
            },
            "DIRECT",
        ),
    ];
    let mut buf = compile_rules(&rules, &opts()).unwrap().bytes;
    // p_r = 0; move it past the resolving COMPLEX entry at priority 1.
    buf[offset::FIRST_RESOLVING_IP_PRIORITY..offset::FIRST_RESOLVING_IP_PRIORITY + 4]
        .copy_from_slice(&2u32.to_le_bytes());
    recompute_checksum(&mut buf);
    assert!(matches!(
        RuleMatcher::from_bytes(buf, None).err().unwrap(),
        AruleError::InvalidComplexSection(_)
    ));
}

#[test]
fn user_agent_wildcards() {
    let m = |p: &str, ua: &str| user_agent_matches(p.as_bytes(), ua.as_bytes());
    assert!(m("*", ""));
    assert!(m("*", "anything"));
    assert!(m("curl*", "curl/8.4.0"));
    assert!(m("CURL*", "curl/8.4.0"));
    assert!(!m("curl*", "xcurl/8"));
    assert!(m("*Mobile*Safari*", "Mozilla Mobile/15E148 Safari/604.1"));
    assert!(!m("*Mobile*Safari", "Mozilla Mobile/15E148 Safari/604.1"));
    assert!(m("a*b*c", "aXXbYYc"));
    assert!(!m("a*b*c", "aXXcYYb"));
    assert!(!m("", "x"));
    assert!(m("", ""));
}

#[test]
fn hosts_beyond_the_index_limits_fall_back_to_a_full_scan() {
    let rules = vec![
        cx(
            RuleExpr::And(vec![
                RuleExpr::DomainSuffix(s("deep.example")),
                RuleExpr::DstPort(vec![(443, 443)]),
            ]),
            "REJECT",
        ),
        cx(RuleExpr::DomainSuffix(s("other.example")), "DIRECT"),
        cx(RuleExpr::DomainRegex(s(r"\.deep\.example$")), "Proxy"),
    ];
    let (m, _) = compile(&rules);
    // 30 labels: more suffix lists than the merge can hold.
    let many = format!("{}deep.example", "x.".repeat(30));
    let input = MatchInput {
        host: Some(&many),
        dst_port: Some(443),
        ..Default::default()
    };
    assert_eq!(decided(&m, &input), (0, Action::Reject));
    let input = MatchInput {
        host: Some(&many),
        ..Default::default()
    };
    assert_eq!(decided(&m, &input), (2, Action::ProxyGroup(0)));
    // Longer than 256 bytes: suffix leaves still work, regex leaves never match.
    let long = format!("{}.deep.example", "a".repeat(300));
    let input = MatchInput {
        host: Some(&long),
        dst_port: Some(443),
        ..Default::default()
    };
    assert_eq!(decided(&m, &input), (0, Action::Reject));
    let input = MatchInput {
        host: Some(&long),
        ..Default::default()
    };
    assert_eq!(decided(&m, &input).0, NO_PRIORITY);
    // Mixed case and trailing dot hit the index like the evaluator does.
    let input = MatchInput {
        host: Some("WWW.Other.Example."),
        ..Default::default()
    };
    assert_eq!(decided(&m, &input), (1, Action::Direct));
}
