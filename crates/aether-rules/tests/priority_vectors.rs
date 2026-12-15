#![cfg(all(feature = "compiler", feature = "mmap-reader"))]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::IpAddr;
use std::path::PathBuf;

use aether_rules::format::NO_PRIORITY;
use aether_rules::{Action, CompileOptions, MatchDecision, RuleMatcher, SourceRule, compile_rules};
use serde_json::Value;

fn parse_vector_rule(line: &str) -> SourceRule {
    let parts: Vec<&str> = line.split(',').map(str::trim).collect();
    match parts[0].to_ascii_uppercase().as_str() {
        "DOMAIN" => SourceRule::DomainExact {
            domain: parts[1].to_string(),
            target: parts[2].to_string(),
        },
        "DOMAIN-SUFFIX" => SourceRule::DomainSuffix {
            suffix: parts[1].to_string(),
            target: parts[2].to_string(),
        },
        "DOMAIN-KEYWORD" => SourceRule::DomainKeyword {
            keyword: parts[1].to_string(),
            target: parts[2].to_string(),
        },
        "IP-CIDR" | "IP-CIDR6" => SourceRule::IpCidr {
            cidr: parts[1].to_string(),
            target: parts[2].to_string(),
            no_resolve: parts
                .get(3..)
                .is_some_and(|opts| opts.iter().any(|o| o.eq_ignore_ascii_case("no-resolve"))),
        },
        "MATCH" | "FINAL" => SourceRule::Final {
            target: parts[1].to_string(),
        },
        other => panic!("unexpected rule kind in priority_vectors.json: {other}"),
    }
}

fn action_to_name(action: Action, groups: &[String]) -> String {
    match action {
        Action::Direct => "DIRECT".to_string(),
        Action::Reject => "REJECT".to_string(),
        Action::RejectDrop => "REJECT-DROP".to_string(),
        Action::ProxyGroup(idx) => groups[idx as usize].clone(),
    }
}

fn json_priority(v: &Value) -> u32 {
    match v {
        Value::Null => NO_PRIORITY,
        Value::Number(n) => n.as_u64().expect("priority u64") as u32,
        other => panic!("unexpected priority JSON: {other}"),
    }
}

#[test]
fn priority_vectors_match_normative_spec() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-fixtures/rules/priority_vectors.json");
    let text = std::fs::read_to_string(&path).expect("read priority_vectors.json");
    let root: Value = serde_json::from_str(&text).expect("parse priority_vectors.json");
    let sets = root["sets"].as_array().expect("sets array");
    assert!(!sets.is_empty());

    for set in sets {
        let set_name = set["name"].as_str().expect("set.name");
        let groups: Vec<String> = set["groups"]
            .as_array()
            .expect("groups")
            .iter()
            .map(|v| v.as_str().expect("group name").to_string())
            .collect();
        let rules: Vec<SourceRule> = set["rules"]
            .as_array()
            .expect("rules")
            .iter()
            .map(|v| parse_vector_rule(v.as_str().expect("rule line")))
            .collect();

        let opts = CompileOptions {
            generation: 1,
            groups: groups.clone(),
            ..Default::default()
        };
        let compiled = compile_rules(&rules, &opts).expect("compile vector set");
        assert!(
            compiled.warnings.is_empty(),
            "{set_name}: unexpected warnings {:?}",
            compiled.warnings
        );

        let matcher = RuleMatcher::from_bytes(compiled.bytes, Some(1)).expect("load matcher");

        // Verify expected_header.
        let exp_hdr = &set["expected_header"];
        assert_eq!(
            matcher.header().first_resolving_ip_priority,
            json_priority(&exp_hdr["first_resolving_ip_priority"]),
            "{set_name}: first_resolving_ip_priority mismatch"
        );
        assert_eq!(
            matcher.header().final_priority,
            json_priority(&exp_hdr["final_priority"]),
            "{set_name}: final_priority mismatch"
        );

        // Verify expected_sections if present.
        if let Some(exp_secs) = set.get("expected_sections").and_then(Value::as_object) {
            for (sec_name, sec_val) in exp_secs {
                let exp_arr = sec_val.as_array().expect("section entries array");
                match sec_name.as_str() {
                    "IPV4_ALL" | "IPV4_POST_RESOLVE" => {
                        let actual = if sec_name == "IPV4_ALL" {
                            matcher.ipv4_all_entries()
                        } else {
                            matcher.ipv4_post_resolve_entries()
                        };
                        assert_eq!(actual.len(), exp_arr.len(), "{set_name}/{sec_name} len");
                        for (a, e) in actual.iter().zip(exp_arr.iter()) {
                            assert_eq!(a.start.to_string(), e["start"].as_str().unwrap());
                            assert_eq!(a.end.to_string(), e["end"].as_str().unwrap());
                            assert_eq!(a.priority, e["priority"].as_u64().unwrap() as u32);
                            let act = matcher.action(a.action_id).unwrap();
                            assert_eq!(action_to_name(act, &groups), e["action"].as_str().unwrap());
                        }
                    }
                    "IPV6_ALL" | "IPV6_POST_RESOLVE" => {
                        let actual = if sec_name == "IPV6_ALL" {
                            matcher.ipv6_all_entries()
                        } else {
                            matcher.ipv6_post_resolve_entries()
                        };
                        assert_eq!(actual.len(), exp_arr.len(), "{set_name}/{sec_name} len");
                        for (a, e) in actual.iter().zip(exp_arr.iter()) {
                            assert_eq!(a.start.to_string(), e["start"].as_str().unwrap());
                            assert_eq!(a.end.to_string(), e["end"].as_str().unwrap());
                            assert_eq!(a.priority, e["priority"].as_u64().unwrap() as u32);
                            let act = matcher.action(a.action_id).unwrap();
                            assert_eq!(action_to_name(act, &groups), e["action"].as_str().unwrap());
                        }
                    }
                    other => panic!("unexpected expected_sections key: {other}"),
                }
            }
        }

        // Verify every query case.
        for case in set["cases"].as_array().expect("cases") {
            let cid = case["id"].as_str().expect("case.id");
            let host = case["host"].as_str();
            let dst_ip: Option<IpAddr> = case["dst_ip"]
                .as_str()
                .map(|s| s.parse().expect("valid dst_ip"));

            let decision = matcher.decide(host, dst_ip);
            let exp = &case["expect"];
            match exp["decision"].as_str().expect("expect.decision") {
                "Decided" => {
                    let MatchDecision::Decided(hit) = decision else {
                        panic!("{set_name}/{cid}: expected Decided, got {decision:?}");
                    };
                    assert_eq!(
                        hit.priority,
                        json_priority(&exp["priority"]),
                        "{set_name}/{cid}: priority mismatch"
                    );
                    assert_eq!(
                        action_to_name(hit.action, &groups),
                        exp["action"].as_str().unwrap(),
                        "{set_name}/{cid}: action mismatch"
                    );
                }
                "NeedResolve" => {
                    let MatchDecision::NeedResolve(best) = decision else {
                        panic!("{set_name}/{cid}: expected NeedResolve, got {decision:?}");
                    };
                    assert_eq!(
                        best.priority,
                        json_priority(&exp["priority_before_resolve"]),
                        "{set_name}/{cid}: priority_before_resolve mismatch"
                    );

                    let after = &case["after_resolve"];
                    let resolved_ip: Option<IpAddr> = after["resolved_ip"]
                        .as_str()
                        .map(|s| s.parse().expect("valid resolved_ip"));
                    let final_hit = matcher.decide_after_resolve(best, resolved_ip);
                    assert_eq!(
                        final_hit.priority,
                        json_priority(&after["priority"]),
                        "{set_name}/{cid}: after_resolve priority mismatch"
                    );
                    assert_eq!(
                        action_to_name(final_hit.action, &groups),
                        after["action"].as_str().unwrap(),
                        "{set_name}/{cid}: after_resolve action mismatch"
                    );
                }
                other => panic!("{set_name}/{cid}: unknown decision {other}"),
            }
        }
    }
}
