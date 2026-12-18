#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use aether_ir::{IrError, compile_runtime_bin, parse_subscription};
use serde_json::Value;

fn fixtures_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-fixtures/subscriptions")
}

#[test]
fn subscription_fixtures_conform_to_manifest() {
    let root = fixtures_root();
    let manifest_text =
        std::fs::read_to_string(root.join("manifest.json")).expect("read manifest.json");
    let manifest: Value = serde_json::from_str(&manifest_text).expect("valid manifest JSON");
    let cases = manifest["cases"]
        .as_array()
        .expect("manifest.cases must be array");
    assert!(!cases.is_empty(), "manifest must contain cases");

    for case in cases {
        let rel = case["file"].as_str().expect("case.file");
        let raw = std::fs::read_to_string(root.join(rel))
            .unwrap_or_else(|e| panic!("failed reading fixture {rel}: {e}"));
        let expect = &case["expect"];
        let expect_result = expect["result"].as_str().expect("expect.result");

        match expect_result {
            "error" => {
                let err = parse_subscription(&raw)
                    .expect_err(&format!("fixture {rel} expected parse error"));
                let expected_code = expect["error_code"].as_str().expect("expect.error_code");
                match expected_code {
                    "ParseFailed" => assert!(
                        matches!(err, IrError::ParseFailed(_)),
                        "{rel}: expected ParseFailed, got {err:?}"
                    ),
                    other => panic!("{rel}: unexpected error_code {other}"),
                }
            }
            "ok" => {
                let outcome = parse_subscription(&raw)
                    .unwrap_or_else(|e| panic!("fixture {rel} failed to parse: {e}"));

                if let Some(fmt) = case.get("detected_format").and_then(Value::as_str) {
                    let actual_fmt = format!("{:?}", outcome.detected_format);
                    assert_eq!(actual_fmt, fmt, "{rel}: detected_format mismatch");
                }

                let exp_nodes = expect["nodes"].as_u64().expect("expect.nodes") as usize;
                let exp_groups = expect["groups"].as_u64().expect("expect.groups") as usize;
                let exp_rules = expect["rules"].as_u64().expect("expect.rules") as usize;

                assert_eq!(
                    outcome.profile.nodes.len(),
                    exp_nodes,
                    "{rel}: node count mismatch (warnings: {:?})",
                    outcome.warnings
                );
                assert_eq!(
                    outcome.profile.groups.len(),
                    exp_groups,
                    "{rel}: group count mismatch (warnings: {:?})",
                    outcome.warnings
                );
                assert_eq!(
                    outcome.profile.rules.len(),
                    exp_rules,
                    "{rel}: rule count mismatch (warnings: {:?})",
                    outcome.warnings
                );

                // Compare warnings as an order-insensitive exact multiset of (scope, index, code).
                let mut actual_warns: BTreeMap<(String, u32, String), usize> = BTreeMap::new();
                for w in &outcome.warnings {
                    let key = (format!("{:?}", w.scope), w.index, format!("{:?}", w.code));
                    *actual_warns.entry(key).or_insert(0) += 1;
                }

                let mut exp_warns: BTreeMap<(String, u32, String), usize> = BTreeMap::new();
                for w in expect["warnings"].as_array().expect("expect.warnings") {
                    let key = (
                        w["scope"].as_str().expect("scope").to_string(),
                        w["index"].as_u64().expect("index") as u32,
                        w["code"].as_str().expect("code").to_string(),
                    );
                    *exp_warns.entry(key).or_insert(0) += 1;
                }
                assert_eq!(
                    actual_warns, exp_warns,
                    "{rel}: warnings multiset mismatch.\nActual full warnings: {:?}",
                    outcome.warnings
                );

                // `same_nodes_as` cross-check.
                if let Some(other_rel) = case.get("same_nodes_as").and_then(Value::as_str) {
                    let other_raw =
                        std::fs::read_to_string(root.join(other_rel)).expect("read same_nodes_as");
                    let other = parse_subscription(&other_raw).expect("parse same_nodes_as");
                    assert_eq!(
                        outcome.profile.nodes, other.profile.nodes,
                        "{rel}: nodes differ from {other_rel}"
                    );
                }

                // `node_checks`
                if let Some(checks) = case.get("node_checks").and_then(Value::as_array) {
                    for chk in checks {
                        let name = chk["name"].as_str().expect("node_check.name");
                        let node = outcome
                            .profile
                            .nodes
                            .iter()
                            .find(|n| n.name == name)
                            .unwrap_or_else(|| panic!("{rel}: missing node '{name}'"));

                        if let Some(proto) = chk.get("protocol").and_then(Value::as_str) {
                            assert_eq!(
                                format!("{:?}", node.protocol_kind()),
                                proto,
                                "{rel}: node '{name}' protocol mismatch"
                            );
                        }
                        if let Some(server) = chk.get("server").and_then(Value::as_str) {
                            assert_eq!(node.server, server, "{rel}: node '{name}' server mismatch");
                        }
                        if let Some(port) = chk.get("port").and_then(Value::as_u64) {
                            assert_eq!(
                                u64::from(node.port),
                                port,
                                "{rel}: node '{name}' port mismatch"
                            );
                        }
                        if let Some(region) = chk.get("region_tag") {
                            assert_eq!(
                                node.region_tag.as_deref(),
                                region.as_str(),
                                "{rel}: node '{name}' region_tag mismatch"
                            );
                        }
                        if let Some(detour_val) = chk.get("detour") {
                            assert_eq!(
                                node.detour.as_deref(),
                                detour_val.as_str(),
                                "{rel}: node '{name}' detour mismatch"
                            );
                        }
                    }
                }

                // `group_checks`
                if let Some(checks) = case.get("group_checks").and_then(Value::as_array) {
                    for chk in checks {
                        let name = chk["name"].as_str().expect("group_check.name");
                        let group = outcome
                            .profile
                            .groups
                            .iter()
                            .find(|g| g.name == name)
                            .unwrap_or_else(|| panic!("{rel}: missing group '{name}'"));

                        if let Some(strat) = chk.get("strategy").and_then(Value::as_str) {
                            assert_eq!(
                                format!("{:?}", group.strategy),
                                strat,
                                "{rel}: group '{name}' strategy mismatch"
                            );
                        }
                        if let Some(count) = chk.get("member_count").and_then(Value::as_u64) {
                            assert_eq!(
                                group.members.len(),
                                count as usize,
                                "{rel}: group '{name}' member_count mismatch"
                            );
                        }
                    }
                }

                // Dead policy-group cycle compile_expect check (M4.13 T6).
                if let Some(ce) = case.get("compile_expect")
                    && ce.get("result").and_then(Value::as_str) == Some("error")
                    && ce.get("error_code").and_then(Value::as_str) == Some("DeadGroupCycle")
                {
                    let err = compile_runtime_bin(&outcome.profile, 1)
                        .expect_err(&format!("{rel}: expected DeadGroupCycle"));
                    let msg = err.to_string();
                    assert!(
                        matches!(err, IrError::DeadGroupCycle { .. }),
                        "{rel}: expected DeadGroupCycle, got {err:?}"
                    );
                    if let Some(substrs) = ce.get("message_contains").and_then(Value::as_array) {
                        for s in substrs {
                            let needle = s.as_str().expect("needle");
                            assert!(
                                msg.contains(needle),
                                "{rel}: DeadGroupCycle message '{msg}' missing '{needle}'"
                            );
                        }
                    }
                }

                // Detour cycle compile_expect check.
                if let Some(ce) = case.get("compile_expect")
                    && ce.get("result").and_then(Value::as_str) == Some("error")
                    && ce.get("error_code").and_then(Value::as_str) == Some("CircularDetour")
                {
                    let err = compile_runtime_bin(&outcome.profile, 1)
                        .expect_err(&format!("{rel}: expected CircularDetour"));
                    let msg = err.to_string();
                    assert!(
                        matches!(err, IrError::CircularDetour { .. }),
                        "{rel}: expected CircularDetour, got {err:?}"
                    );
                    if let Some(substrs) = ce.get("message_contains").and_then(Value::as_array) {
                        for s in substrs {
                            let needle = s.as_str().expect("needle");
                            assert!(
                                msg.contains(needle),
                                "{rel}: CircularDetour message '{msg}' missing '{needle}'"
                            );
                        }
                    }
                }
            }
            other => panic!("{rel}: unknown expect.result '{other}'"),
        }
    }
}

fn http_action_kind(a: &aether_ir::http::IrHttpAction) -> &'static str {
    use aether_ir::http::IrHttpAction as A;
    match a {
        A::Reject(_) => "Reject",
        A::Redirect { .. } => "Redirect",
        A::UrlRewrite { .. } => "UrlRewrite",
        A::Header { .. } => "Header",
        A::Body { .. } => "Body",
        A::MapLocal(_) => "MapLocal",
    }
}

/// M4.15 T1: `test-fixtures/http/` cases parse to the counts, MITM settings
/// and warnings their manifest lists.
#[test]
fn http_fixtures_conform_to_manifest() {
    use aether_ir::http::{HttpFlavor, parse_http_sections};

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-fixtures/http");
    let manifest: Value = serde_json::from_str(
        &std::fs::read_to_string(root.join("manifest.json")).expect("read http manifest"),
    )
    .expect("valid http manifest JSON");
    let cases = manifest["cases"].as_array().expect("cases array");
    assert!(!cases.is_empty());

    for case in cases {
        let rel = case["file"].as_str().expect("case.file");
        let raw = std::fs::read_to_string(root.join(rel))
            .unwrap_or_else(|e| panic!("failed reading fixture {rel}: {e}"));
        let flavor = match case["flavor"].as_str().expect("case.flavor") {
            "Surge" => HttpFlavor::Surge,
            "QuantumultX" => HttpFlavor::QuantumultX,
            "Loon" => HttpFlavor::Loon,
            other => panic!("{rel}: unknown flavor {other}"),
        };
        let cfg = parse_http_sections(&raw, flavor);
        let expect = &case["expect"];

        assert_eq!(
            cfg.rules.len() as u64,
            expect["rules"].as_u64().expect("expect.rules"),
            "{rel}: rule count (warnings: {:?})",
            cfg.warnings
        );

        let mut actual_kinds: BTreeMap<String, u64> = BTreeMap::new();
        for r in &cfg.rules {
            *actual_kinds
                .entry(http_action_kind(&r.action).to_string())
                .or_insert(0) += 1;
        }
        let expected_kinds: BTreeMap<String, u64> = expect["actions"]
            .as_object()
            .expect("expect.actions")
            .iter()
            .map(|(k, v)| (k.clone(), v.as_u64().expect("count")))
            .collect();
        assert_eq!(actual_kinds, expected_kinds, "{rel}: action kinds");

        let m = &expect["mitm"];
        let strs = |v: &Value| -> Vec<String> {
            v.as_array()
                .expect("array")
                .iter()
                .map(|s| s.as_str().expect("str").to_string())
                .collect()
        };
        assert_eq!(
            cfg.mitm.hostnames,
            strs(&m["hostnames"]),
            "{rel}: hostnames"
        );
        assert_eq!(
            cfg.mitm.hostnames_disabled,
            strs(&m["hostnames_disabled"]),
            "{rel}: hostnames_disabled"
        );
        assert_eq!(
            format!("{:?}", cfg.mitm.hostname_merge),
            m["hostname_merge"].as_str().expect("hostname_merge"),
            "{rel}: hostname_merge"
        );
        assert_eq!(
            cfg.mitm.skip_server_cert_verify,
            m["skip_server_cert_verify"].as_bool().expect("skip"),
            "{rel}: skip_server_cert_verify"
        );
        assert_eq!(
            cfg.mitm.ca.is_some(),
            m["has_ca"].as_bool().expect("has_ca"),
            "{rel}: has_ca"
        );

        let mut actual_warns: BTreeMap<(String, u32, String), usize> = BTreeMap::new();
        for w in &cfg.warnings {
            *actual_warns
                .entry((w.section.clone(), w.index, format!("{:?}", w.code)))
                .or_insert(0) += 1;
        }
        let mut expected_warns: BTreeMap<(String, u32, String), usize> = BTreeMap::new();
        for w in expect["warnings"].as_array().expect("expect.warnings") {
            let key = (
                w["section"].as_str().expect("section").to_string(),
                w["index"].as_u64().expect("index") as u32,
                w["code"].as_str().expect("code").to_string(),
            );
            *expected_warns.entry(key).or_insert(0) += 1;
        }
        assert_eq!(
            actual_warns, expected_warns,
            "{rel}: warnings {:?}",
            cfg.warnings
        );
    }
}

#[test]
fn module_fixtures_conform_to_manifest() {
    use aether_ir::module::parse_module;

    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-fixtures/modules");
    let manifest: Value = serde_json::from_str(
        &std::fs::read_to_string(root.join("manifest.json")).expect("read modules manifest"),
    )
    .expect("valid modules manifest JSON");
    let cases = manifest["cases"].as_array().expect("cases array");
    assert!(!cases.is_empty());

    for case in cases {
        let rel = case["file"].as_str().expect("case.file");
        let raw = std::fs::read_to_string(root.join(rel))
            .unwrap_or_else(|e| panic!("failed reading module fixture {rel}: {e}"));
        let parsed = parse_module(&raw, Some(rel))
            .unwrap_or_else(|e| panic!("failed parsing module fixture {rel}: {e}"));
        let expect = &case["expect"];

        assert_eq!(
            format!("{:?}", parsed.format),
            case["format"].as_str().expect("case.format"),
            "{rel}: format mismatch"
        );
        assert_eq!(
            parsed.metadata.name.as_deref(),
            expect["name"].as_str(),
            "{rel}: name mismatch"
        );
        assert_eq!(
            parsed.arguments.len() as u64,
            expect["arguments"].as_u64().expect("expect.arguments"),
            "{rel}: arguments count"
        );
        assert_eq!(
            parsed.rules.len() as u64,
            expect["rules"].as_u64().expect("expect.rules"),
            "{rel}: rules count"
        );
        assert_eq!(
            parsed.http.rules.len() as u64,
            expect["http_rules"].as_u64().expect("expect.http_rules"),
            "{rel}: http_rules count (http warnings: {:?})",
            parsed.http.warnings
        );
        assert_eq!(
            parsed.http.scripts.len() as u64,
            expect["scripts"].as_u64().expect("expect.scripts"),
            "{rel}: scripts count (http warnings: {:?})",
            parsed.http.warnings
        );
        assert_eq!(
            parsed.hosts.len() as u64,
            expect["hosts"].as_u64().expect("expect.hosts"),
            "{rel}: hosts count"
        );
        let exp_hosts: Vec<String> = expect["mitm_hostnames"]
            .as_array()
            .expect("mitm_hostnames")
            .iter()
            .map(|v| v.as_str().expect("str").to_string())
            .collect();
        assert_eq!(
            parsed.http.mitm.hostnames, exp_hosts,
            "{rel}: mitm_hostnames"
        );

        let actual_skipped: Vec<String> = parsed
            .skipped_sections
            .iter()
            .map(|s| s.name.clone())
            .collect();
        let exp_skipped: Vec<String> = expect["skipped_sections"]
            .as_array()
            .expect("skipped_sections")
            .iter()
            .map(|v| v.as_str().expect("str").to_string())
            .collect();
        assert_eq!(actual_skipped, exp_skipped, "{rel}: skipped_sections");

        let mut actual_warns: BTreeMap<(String, u32, String), usize> = BTreeMap::new();
        for w in &parsed.warnings {
            *actual_warns
                .entry((w.section.clone(), w.index, format!("{:?}", w.code)))
                .or_insert(0) += 1;
        }
        let mut expected_warns: BTreeMap<(String, u32, String), usize> = BTreeMap::new();
        for w in expect["warnings"].as_array().expect("expect.warnings") {
            let key = (
                w["section"].as_str().expect("section").to_string(),
                w["index"].as_u64().expect("index") as u32,
                w["code"].as_str().expect("code").to_string(),
            );
            *expected_warns.entry(key).or_insert(0) += 1;
        }
        assert_eq!(
            actual_warns, expected_warns,
            "{rel}: module warnings {:?}",
            parsed.warnings
        );
    }
}
