#![cfg(all(feature = "compiler", feature = "mmap-reader"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Additional coverage tests for `aether-rules` compiler expansion paths
//! (GEOIP, GEOSITE, RULE-SET, UnknownTarget, UnsupportedRuleType, IPv6 splitting
//! up to `u128::MAX`) and reader validation edge cases.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};

use aether_rules::format::{CHECKSUM_LEN, SectionKind, offset};
use aether_rules::{
    Action, AruleError, CompileOptions, CompileWarningCode, GeoSiteEntry, MatchDecision,
    RuleMatcher, SourceRule, compile_rules,
};

fn recompute_checksum(buf: &mut [u8]) {
    buf[offset::CHECKSUM..offset::CHECKSUM + CHECKSUM_LEN].fill(0);
    let hash = blake3::hash(buf);
    buf[offset::CHECKSUM..offset::CHECKSUM + CHECKSUM_LEN].copy_from_slice(hash.as_bytes());
}

fn find_section_slot(buf: &[u8], kind: SectionKind) -> (usize, u32, u32, u32) {
    for i in 0..7usize {
        let base = offset::SECTION_TABLE + i * 16;
        let k = u32::from_le_bytes(buf[base..base + 4].try_into().unwrap());
        if k == kind as u32 {
            let count = u32::from_le_bytes(buf[base + 4..base + 8].try_into().unwrap());
            let off = u32::from_le_bytes(buf[base + 8..base + 12].try_into().unwrap());
            let len = u32::from_le_bytes(buf[base + 12..base + 16].try_into().unwrap());
            return (base, count, off, len);
        }
    }
    panic!("section {kind:?} not found");
}

#[test]
fn compiler_expands_geoip_geosite_ruleset_and_emits_all_warning_codes() {
    let mut geoip = HashMap::new();
    geoip.insert(
        "CN".to_string(),
        vec!["114.114.114.0/24".to_string(), "2400:3200::/32".to_string()],
    );

    let mut geosite = HashMap::new();
    geosite.insert(
        "cn".to_string(),
        vec![
            GeoSiteEntry::Full("full.cn.example".to_string()),
            GeoSiteEntry::Domain("cn.example".to_string()),
            GeoSiteEntry::Keyword("cnkw".to_string()),
            GeoSiteEntry::Regexp("^bad.*$".to_string()),
        ],
    );

    let mut rule_sets = HashMap::new();
    rule_sets.insert(
        "custom".to_string(),
        vec![
            SourceRule::DomainExact {
                domain: "rs.example.com".to_string(),
                target: "IGNORED".to_string(),
            },
            SourceRule::DomainSuffix {
                suffix: "rs-suf.example.com".to_string(),
                target: "IGNORED".to_string(),
            },
            SourceRule::DomainKeyword {
                keyword: "rskw".to_string(),
                target: "IGNORED".to_string(),
            },
            SourceRule::IpCidr {
                cidr: "198.51.100.0/24".to_string(),
                target: "IGNORED".to_string(),
                no_resolve: true,
            },
        ],
    );
    // Recursive rule-set to exercise depth limit -> EmptyRuleSet.
    rule_sets.insert(
        "loop".to_string(),
        vec![SourceRule::RuleSet {
            name: "loop".to_string(),
            target: "DIRECT".to_string(),
        }],
    );

    let rules = vec![
        SourceRule::GeoSite {
            code: "cn".to_string(),
            target: "DIRECT".to_string(),
        },
        SourceRule::GeoSite {
            code: "missing".to_string(),
            target: "DIRECT".to_string(),
        },
        SourceRule::GeoIp {
            code: "CN".to_string(),
            target: "DIRECT".to_string(),
            no_resolve: false,
        },
        SourceRule::GeoIp {
            code: "ZZ".to_string(),
            target: "DIRECT".to_string(),
            no_resolve: true,
        },
        SourceRule::RuleSet {
            name: "custom".to_string(),
            target: "Proxy".to_string(),
        },
        SourceRule::RuleSet {
            name: "empty".to_string(),
            target: "Proxy".to_string(),
        },
        SourceRule::RuleSet {
            name: "loop".to_string(),
            target: "Proxy".to_string(),
        },
        SourceRule::DomainExact {
            domain: "unknown-target.example".to_string(),
            target: "NoSuchGroup".to_string(),
        },
        SourceRule::Unsupported {
            raw: "DST-PORT,22,DIRECT".to_string(),
        },
        // Overlapping IPv6 ranges including ::/0 (hits End128::Inf path!)
        SourceRule::IpCidr {
            cidr: "2001:db8::/32".to_string(),
            target: "REJECT-DROP".to_string(),
            no_resolve: false,
        },
        SourceRule::IpCidr {
            cidr: "::/0".to_string(),
            target: "Proxy".to_string(),
            no_resolve: false,
        },
        SourceRule::Final {
            target: "Proxy".to_string(),
        },
        SourceRule::DomainExact {
            domain: "after.match".to_string(),
            target: "DIRECT".to_string(),
        },
    ];

    let opts = CompileOptions {
        generation: 11,
        groups: vec!["Proxy".to_string()],
        rule_sets,
        geoip,
        geosite,
        asn: HashMap::new(),
    };

    let compiled = compile_rules(&rules, &opts).expect("compile");
    let codes: Vec<CompileWarningCode> = compiled.warnings.iter().map(|w| w.code).collect();
    assert!(codes.contains(&CompileWarningCode::UnsupportedMatcher));
    assert!(codes.contains(&CompileWarningCode::GeoDataUnavailable));
    assert!(codes.contains(&CompileWarningCode::EmptyRuleSet));
    assert!(codes.contains(&CompileWarningCode::UnknownTarget));
    assert!(codes.contains(&CompileWarningCode::UnsupportedRuleType));
    assert!(codes.contains(&CompileWarningCode::DeadRuleAfterMatch));

    let matcher = RuleMatcher::from_bytes(compiled.bytes, Some(11)).expect("load");
    // GeoSite full + suffix + keyword all work.
    assert!(matches!(
        matcher.decide(Some("full.cn.example"), None),
        MatchDecision::Decided(h) if h.action == Action::Direct && h.priority == 0
    ));
    assert!(matches!(
        matcher.decide(Some("sub.cn.example"), None),
        MatchDecision::Decided(h) if h.action == Action::Direct && h.priority == 0
    ));
    assert!(matches!(
        matcher.decide(Some("my-cnkw-host.test"), None),
        MatchDecision::Decided(h) if h.action == Action::Direct && h.priority == 0
    ));
    // Rule-set expanded entries share priority 4.
    assert!(matches!(
        matcher.decide(Some("rs.example.com"), Some("198.51.100.5".parse().unwrap())),
        MatchDecision::Decided(h) if h.action == Action::ProxyGroup(0) && h.priority == 4
    ));
    // IPv6 ::/0 split around 2001:db8::/32 and 2400:3200::/32.
    assert!(matches!(
        matcher.decide(None, Some(IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1)))),
        MatchDecision::Decided(h) if h.action == Action::RejectDrop
    ));
    assert!(matches!(
        matcher.decide(None, Some(IpAddr::V6(Ipv6Addr::from(u128::MAX)))),
        MatchDecision::Decided(h) if h.action == Action::ProxyGroup(0)
    ));
}

#[test]
fn reader_rejects_additional_corrupt_section_and_io_errors() {
    // Non-existent file -> Io error.
    assert!(matches!(
        RuleMatcher::from_file("nonexistent_dir_12345/rules.arule", None),
        Err(AruleError::Io(_))
    ));

    let rules = vec![
        SourceRule::DomainExact {
            domain: "a.example.com".to_string(),
            target: "REJECT".to_string(),
        },
        SourceRule::IpCidr {
            cidr: "2001:db8::/32".to_string(),
            target: "Proxy".to_string(),
            no_resolve: false,
        },
        SourceRule::IpCidr {
            cidr: "2001:db9::/32".to_string(),
            target: "Proxy".to_string(),
            no_resolve: false,
        },
        SourceRule::Final {
            target: "Proxy".to_string(),
        },
    ];
    let opts = CompileOptions {
        generation: 1,
        groups: vec!["Proxy".to_string()],
        ..Default::default()
    };
    let valid = compile_rules(&rules, &opts).expect("compile").bytes;

    // Invalid section kind (99).
    let mut blob = valid.clone();
    blob[offset::SECTION_TABLE..offset::SECTION_TABLE + 4].copy_from_slice(&99u32.to_le_bytes());
    recompute_checksum(&mut blob);
    assert!(matches!(
        RuleMatcher::from_bytes(blob, None),
        Err(AruleError::InvalidSectionKind(99))
    ));

    // Invalid fixed-size section length (mismatch entry_count * entry_size).
    let mut blob = valid.clone();
    let (slot, _, _, _) = find_section_slot(&blob, SectionKind::Actions);
    blob[slot + 4..slot + 8].copy_from_slice(&999u32.to_le_bytes());
    recompute_checksum(&mut blob);
    assert!(matches!(
        RuleMatcher::from_bytes(blob, None),
        Err(AruleError::InvalidSectionLength { .. })
    ));

    // Invalid action kind in ACTIONS section (kind = 9).
    let mut blob = valid.clone();
    let (_, _, off, _) = find_section_slot(&blob, SectionKind::Actions);
    blob[off as usize] = 9;
    recompute_checksum(&mut blob);
    assert!(matches!(
        RuleMatcher::from_bytes(blob, None),
        Err(AruleError::InvalidActionTable(_))
    ));

    // Missing DIRECT action in ACTIONS section (overwrite slot 0 Direct -> Reject).
    let mut blob = valid.clone();
    let (_, _, off, _) = find_section_slot(&blob, SectionKind::Actions);
    blob[off as usize] = 1;
    recompute_checksum(&mut blob);
    assert!(matches!(
        RuleMatcher::from_bytes(blob, None),
        Err(AruleError::InvalidActionTable(_))
    ));

    // IPv6 overlapping entries.
    let mut blob = valid.clone();
    let (_, _, off, _) = find_section_slot(&blob, SectionKind::Ipv6All);
    let base = off as usize;
    let first_start = blob[base..base + 16].to_vec();
    blob[base + 40..base + 56].copy_from_slice(&first_start);
    recompute_checksum(&mut blob);
    assert!(matches!(
        RuleMatcher::from_bytes(blob, None),
        Err(AruleError::InvalidIpSection(_))
    ));

    // Corrupt DOMAIN_FST bytes.
    let mut blob = valid;
    let (_, _, off, len) = find_section_slot(&blob, SectionKind::DomainFst);
    for b in &mut blob[off as usize..(off + len) as usize] {
        *b ^= 0xFF;
    }
    recompute_checksum(&mut blob);
    assert!(matches!(
        RuleMatcher::from_bytes(blob, None),
        Err(AruleError::InvalidFst(_))
    ));
}
