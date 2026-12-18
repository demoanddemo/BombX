#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use aether_ir::{
    DetectedFormat, IrError, IrNode, ParseWarningCode, ProfileIR, WarningScope,
    check_detour_cycles, compile_runtime_bin, extract_region_tag, parse_subscription,
};
use aether_runtime::{ProtocolConfig, ProtocolKind, TransportConfig, decode_runtime_profile};

fn fixture_path(rel: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-fixtures/subscriptions")
        .join(rel)
}

fn read_fixture(rel: &str) -> String {
    std::fs::read_to_string(fixture_path(rel)).expect("fixture file exists")
}

#[test]
fn uri_valid_plain_and_base64_variants_match() {
    let plain = parse_subscription(&read_fixture("uri/valid_plain.txt")).expect("valid plain");
    assert_eq!(plain.detected_format, DetectedFormat::UriList);
    assert_eq!(plain.profile.nodes.len(), 12);
    assert!(plain.warnings.is_empty());

    let b64 = parse_subscription(&read_fixture("uri/valid_base64.txt")).expect("valid b64");
    assert_eq!(b64.detected_format, DetectedFormat::UriList);
    assert_eq!(b64.profile.nodes, plain.profile.nodes);
    assert!(b64.warnings.is_empty());

    let b64_url = parse_subscription(&read_fixture("uri/valid_base64_urlsafe_nopad.txt"))
        .expect("valid b64 urlsafe nopad");
    assert_eq!(b64_url.detected_format, DetectedFormat::UriList);
    assert_eq!(b64_url.profile.nodes, plain.profile.nodes);
    assert!(b64_url.warnings.is_empty());

    let jp = plain
        .profile
        .nodes
        .iter()
        .find(|n| n.name == "🇯🇵 JP Reality 01")
        .expect("JP Reality node");
    assert_eq!(jp.protocol_kind(), ProtocolKind::Vless);
    assert_eq!(jp.server, "203.0.113.10");
    assert_eq!(jp.port, 443);
    assert_eq!(jp.region_tag.as_deref(), Some("JP"));

    // Verify compiling to runtime.bin and decoding back via aether-runtime.
    let bin = compile_runtime_bin(&plain.profile, 9).expect("compile runtime.bin");
    let decoded = decode_runtime_profile(&bin).expect("decode runtime.bin");
    assert_eq!(decoded.generation, 9);
    assert_eq!(decoded.nodes.len(), 12);
}

#[test]
fn uri_edge_ipv6_emoji_and_percent_encoding() {
    let out = parse_subscription(&read_fixture("uri/edge_ipv6_emoji.txt")).expect("edge ipv6");
    assert_eq!(out.detected_format, DetectedFormat::UriList);
    assert_eq!(out.profile.nodes.len(), 4);
    assert!(out.warnings.is_empty());

    let n0 = &out.profile.nodes[0];
    assert_eq!(n0.name, "IPv6 Trojan");
    assert_eq!(n0.server, "2001:db8::10");
    assert_eq!(n0.port, 443);

    let n1 = &out.profile.nodes[1];
    assert_eq!(n1.name, "✨ 日本 | Emoji & Symbols");
    assert_eq!(n1.server, "2001:db8::20");
    assert_eq!(n1.port, 8443);
    assert_eq!(n1.region_tag.as_deref(), Some("JP"));

    let n2 = &out.profile.nodes[2];
    assert_eq!(n2.name, "香港 # 1");
    assert_eq!(n2.server, "2001:db8::30");
    assert_eq!(n2.region_tag.as_deref(), Some("HK"));

    let n3 = &out.profile.nodes[3];
    assert_eq!(n3.name, "Percent Encoded Password");
    assert_eq!(
        n3.protocol,
        ProtocolConfig::Trojan {
            password: "p@ss:word".to_string()
        }
    );
}

#[test]
fn uri_malformed_mixed_produces_exact_warnings() {
    let out =
        parse_subscription(&read_fixture("uri/malformed_mixed.txt")).expect("malformed mixed");
    assert_eq!(out.detected_format, DetectedFormat::UriList);
    assert_eq!(out.profile.nodes.len(), 2);

    let mut actual: Vec<(WarningScope, u32, ParseWarningCode)> = out
        .warnings
        .iter()
        .map(|w| (w.scope, w.index, w.code))
        .collect();
    actual.sort_by_key(|&(_, idx, _)| idx);

    let expected = vec![
        (WarningScope::Node, 1, ParseWarningCode::InvalidPort),
        (WarningScope::Node, 2, ParseWarningCode::UnknownScheme),
        (WarningScope::Node, 3, ParseWarningCode::InvalidBase64),
        (WarningScope::Node, 4, ParseWarningCode::MissingField),
        (WarningScope::Node, 5, ParseWarningCode::InvalidAddress),
        (WarningScope::Node, 6, ParseWarningCode::InvalidJson),
        (WarningScope::Node, 8, ParseWarningCode::DuplicateNode),
        (WarningScope::Node, 9, ParseWarningCode::InvalidPort),
        (WarningScope::Node, 10, ParseWarningCode::UnsupportedOption),
    ];
    assert_eq!(actual, expected);
}

#[test]
fn sip008_valid_and_malformed() {
    let valid = parse_subscription(&read_fixture("sip008/valid.json")).expect("sip008 valid");
    assert_eq!(valid.detected_format, DetectedFormat::Sip008);
    assert_eq!(valid.profile.nodes.len(), 3);
    assert!(valid.warnings.is_empty());

    let us = valid
        .profile
        .nodes
        .iter()
        .find(|n| n.name == "🇺🇸 US SIP008 02")
        .expect("US node");
    assert_eq!(us.region_tag.as_deref(), Some("US"));
    assert_eq!(us.port, 443);

    let mal = parse_subscription(&read_fixture("sip008/malformed.json")).expect("sip008 malformed");
    assert_eq!(mal.detected_format, DetectedFormat::Sip008);
    assert_eq!(mal.profile.nodes.len(), 1);

    let actual: Vec<(WarningScope, u32, ParseWarningCode)> = mal
        .warnings
        .iter()
        .map(|w| (w.scope, w.index, w.code))
        .collect();
    let expected = vec![
        (WarningScope::Node, 1, ParseWarningCode::MissingField),
        (WarningScope::Node, 2, ParseWarningCode::InvalidPort),
        (WarningScope::Node, 3, ParseWarningCode::UnsupportedOption),
        (WarningScope::Node, 4, ParseWarningCode::InvalidAddress),
    ];
    assert_eq!(actual, expected);
}

#[test]
fn detour_cycle_detection_reports_full_cycle() {
    let make = |name: &str, detour: Option<&str>| IrNode {
        id: name.to_string(),
        name: name.to_string(),
        server: "198.51.100.1".to_string(),
        port: 443,
        region_tag: None,
        detour: detour.map(str::to_string),
        protocol: ProtocolConfig::Trojan {
            password: "pw".to_string(),
        },
        transport: TransportConfig::Tcp,
        tls: None,
        udp_enabled: true,
    };

    let nodes = vec![
        make("Hop A", Some("Hop B")),
        make("Hop B", Some("Hop C")),
        make("Hop C", Some("Hop A")),
        make("Direct-ish", None),
    ];
    let err = check_detour_cycles(&nodes).unwrap_err();
    match err {
        IrError::CircularDetour { cycle } => {
            assert!(cycle.contains("Hop A"));
            assert!(cycle.contains("Hop B"));
            assert!(cycle.contains("Hop C"));
        }
        other => panic!("expected CircularDetour, got {other:?}"),
    }

    // Also verify compile_runtime_bin rejects cycles.
    let ir = ProfileIR {
        nodes,
        ..Default::default()
    };
    assert!(matches!(
        compile_runtime_bin(&ir, 1),
        Err(IrError::CircularDetour { .. })
    ));
}

#[test]
fn region_tag_extraction_handles_flags_keywords_and_none() {
    assert_eq!(extract_region_tag("🇯🇵 Tokyo 01").as_deref(), Some("JP"));
    assert_eq!(extract_region_tag("香港 01").as_deref(), Some("HK"));
    assert_eq!(extract_region_tag("SG Hy2").as_deref(), Some("SG"));
    assert_eq!(extract_region_tag("AnyTLS Node"), None);
    assert_eq!(extract_region_tag("Lab SOCKS"), None);
}

#[test]
fn region_tag_extraction_covers_common_subscription_names() {
    let cases = [
        ("Trojan | 🇭🇰 HK 01", Some("HK")),
        ("香港 IEPL 02 [1.5x]", Some("HK")),
        ("台灣 HiNet", Some("TW")),
        ("美國 洛杉磯 01", Some("US")),
        ("HKG-01", Some("HK")),
        ("JPN Tokyo", Some("JP")),
        ("SGP 03", Some("SG")),
        ("USA-SJC-1", Some("US")),
        ("韓國 首爾", Some("KR")),
        ("澳门 01", Some("MO")),
        ("印度尼西亚 01", Some("ID")),
        ("印度 孟买", Some("IN")),
        ("马来西亚 01", Some("MY")),
        ("迪拜 01", Some("AE")),
        ("Node in the cloud", None),
        ("剩余流量：100GB", None),
    ];
    for (name, want) in cases {
        assert_eq!(extract_region_tag(name).as_deref(), want, "{name}");
    }
}
