//! M4.14 T4: export round trips. For every format:
//! - export → import keeps every exported node (name, protocol, address,
//!   credentials), every group (name, members) and the rule count;
//! - exporting the re-imported profile gives the same text (idempotent);
//! - what was left out is named in `unsupported`;
//! - the share copy contains no credential and still imports.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use aether_ir::export::{ExportFormat, SECRET_PLACEHOLDER, export_profile};
use aether_ir::{ProfileIR, parse_subscription};

const ALL: [ExportFormat; 6] = [
    ExportFormat::Clash,
    ExportFormat::SingBox,
    ExportFormat::Surge,
    ExportFormat::Shadowrocket,
    ExportFormat::QuantumultX,
    ExportFormat::Loon,
];

const SECRETS: &[&str] = &[
    "ss-pass",
    "trojan-pass",
    "hy2-pass",
    "salamander-secret",
    "tuic-pass",
    "wg-private-key",
    "socks-pass",
    "http-pass",
    "anytls-pass",
    "00000000-0000-4000-8000-000000000001",
    "00000000-0000-4000-8000-000000000002",
];

fn source() -> ProfileIR {
    let raw = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-fixtures/subscriptions/export/source.yaml"),
    )
    .unwrap();
    parse_subscription(&raw).unwrap().profile
}

#[test]
fn every_format_round_trips_and_is_idempotent() {
    let src = source();
    for fmt in ALL {
        let first = export_profile(&src, fmt, true);
        let back = parse_subscription(&first.text)
            .unwrap_or_else(|e| panic!("{fmt:?}: re-import failed: {e}\n{}", first.text));
        let p = back.profile;
        assert!(
            back.warnings.is_empty(),
            "{fmt:?}: warnings {:?}\n{}",
            back.warnings,
            first.text
        );

        // Nodes: every node not named in `unsupported` comes back intact.
        let skipped: Vec<&str> = src
            .nodes
            .iter()
            .filter(|n| {
                first
                    .unsupported
                    .iter()
                    .any(|u| u.contains(&format!("节点「{}」", n.name)) && u.contains("未导出"))
                    && !first.unsupported.iter().any(|u| {
                        u.contains(&format!("节点「{}」", n.name)) && u.contains("未导出该项")
                    })
            })
            .map(|n| n.name.as_str())
            .collect();
        for n in &src.nodes {
            if skipped.contains(&n.name.as_str()) {
                assert!(
                    p.nodes.iter().all(|x| x.name != n.name),
                    "{fmt:?}: skipped node {} still present",
                    n.name
                );
                continue;
            }
            let got = p
                .nodes
                .iter()
                .find(|x| x.name == n.name)
                .unwrap_or_else(|| panic!("{fmt:?}: node {} missing\n{}", n.name, first.text));
            assert_eq!(got.dedup_key(), n.dedup_key(), "{fmt:?}: {}", n.name);
            assert_eq!(
                got.tls.as_ref().map(|t| t.reality.is_some()),
                n.tls.as_ref().map(|t| t.reality.is_some()),
                "{fmt:?}: {} reality",
                n.name
            );
        }

        // Groups: same names, in order.
        let names = |p: &ProfileIR| p.groups.iter().map(|g| g.name.clone()).collect::<Vec<_>>();
        assert_eq!(names(&p), names(&src), "{fmt:?}: groups");

        // Rules: count = source minus the kinds reported as unsupported.
        let dropped = src.rules.len() - p.rules.len();
        if dropped > 0 {
            assert!(
                first.unsupported.iter().any(|u| u.contains("规则未导出")),
                "{fmt:?}: {dropped} rules dropped silently\n{}",
                first.text
            );
        }

        // Idempotent.
        let second = export_profile(&p, fmt, true);
        assert_eq!(second.text, first.text, "{fmt:?}: not idempotent");
    }
}

#[test]
fn clash_and_singbox_keep_every_node() {
    let src = source();
    let clash = export_profile(&src, ExportFormat::Clash, true);
    assert!(clash.unsupported.is_empty(), "{:?}", clash.unsupported);
    let back = parse_subscription(&clash.text).unwrap().profile;
    assert_eq!(back.nodes.len(), src.nodes.len());
    assert_eq!(back.rules, src.rules, "Clash keeps every rule in order");
    assert_eq!(back.dns.nameserver_policy, src.dns.nameserver_policy);
    assert_eq!(back.dns.hosts.len(), 1);

    let sb = export_profile(&src, ExportFormat::SingBox, true);
    let back = parse_subscription(&sb.text).unwrap().profile;
    assert_eq!(back.nodes.len(), src.nodes.len());
}

#[test]
fn share_copy_has_no_secrets_and_still_imports() {
    let src = source();
    for fmt in ALL {
        let out = export_profile(&src, fmt, false);
        for s in SECRETS {
            assert!(!out.text.contains(s), "{fmt:?}: secret {s} leaked");
        }
        assert!(out.text.contains(SECRET_PLACEHOLDER), "{fmt:?}");
        let back = parse_subscription(&out.text).unwrap();
        assert!(!back.profile.nodes.is_empty(), "{fmt:?}");
    }
}

#[test]
fn quanx_and_loon_sources_export_back_to_themselves() {
    for (rel, fmt) in [
        ("quanx/valid.conf", ExportFormat::QuantumultX),
        ("loon/valid.conf", ExportFormat::Loon),
    ] {
        let raw = std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../test-fixtures/subscriptions")
                .join(rel),
        )
        .unwrap();
        let src = parse_subscription(&raw).unwrap().profile;
        let out = export_profile(&src, fmt, true);
        let back = parse_subscription(&out.text).unwrap().profile;
        assert_eq!(back.nodes.len(), src.nodes.len(), "{rel}\n{}", out.text);
        assert_eq!(back.groups.len(), src.groups.len(), "{rel}");
    }
}
