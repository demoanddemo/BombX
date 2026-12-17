//! M4.14 T1 / T2: Quantumult X and Loon details the manifest cannot express.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::HashMap;

use aether_ir::{
    DetectedFormat, IrNetworkMatch, parse_subscription, parse_subscription_with_remote,
    remote_proxy_urls,
};
use aether_runtime::{GroupMember, ProtocolConfig};

fn fixture(rel: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../test-fixtures/subscriptions")
            .join(rel),
    )
    .unwrap()
}

#[test]
fn quanx_remote_nodes_and_resource_tag_regex() {
    let raw = fixture("quanx/valid.conf");
    let urls = remote_proxy_urls(&raw);
    assert_eq!(urls.len(), 1, "disabled server_remote is not listed");
    assert_eq!(urls[0].url, "https://sub.example.com/qx.txt");
    assert_eq!(urls[0].tag.as_deref(), Some("Airport"));

    let body = "shadowsocks=198.51.100.120:8388, method=aes-256-gcm, password=r1, tag=Remote HK 1\n\
                trojan=198.51.100.121:443, password=r2, over-tls=true, tag=Remote JP 1\n";
    let mut remote = HashMap::new();
    remote.insert(urls[0].url.clone(), body.to_string());
    let with = parse_subscription_with_remote(
        &format!("{raw}\n[policy]\nstatic = AirportAll, resource-tag-regex=^Air\n"),
        &remote,
    )
    .unwrap();
    assert_eq!(with.profile.nodes.len(), 7);
    let all = with
        .profile
        .groups
        .iter()
        .find(|g| g.name == "AirportAll")
        .unwrap();
    assert_eq!(
        all.members,
        vec![
            GroupMember::Node("Remote HK 1".into()),
            GroupMember::Node("Remote JP 1".into())
        ]
    );
    // server-tag-regex also sees remote nodes: they are loaded before [policy].
    let auto = with
        .profile
        .groups
        .iter()
        .find(|g| g.name == "Auto")
        .unwrap();
    assert!(
        auto.members
            .contains(&GroupMember::Node("Remote HK 1".into()))
    );
}

#[test]
fn quanx_ssid_policy_and_skipped_sections() {
    let out = parse_subscription(&fixture("quanx/valid.conf")).unwrap();
    assert_eq!(out.detected_format, DetectedFormat::QuantumultX);
    let names: Vec<&str> = out
        .extras
        .skipped_sections
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    assert_eq!(names, vec!["rewrite_local", "mitm"]);
    assert_eq!(out.extras.skipped_sections[0].lines, 2);
    assert!(out.extras.network_policies.iter().any(|p| {
        p.matcher == IrNetworkMatch::Wifi("MyHomeWiFi".into()) && p.member == "DIRECT"
    }));
    let us = out
        .profile
        .nodes
        .iter()
        .find(|n| n.name == "US VLESS")
        .unwrap();
    let tls = us.tls.as_ref().unwrap();
    assert_eq!(
        tls.reality.as_ref().unwrap().short_id.as_deref(),
        Some("0123abcd")
    );
    // tls-verification=true keeps verification on; absent means off (QX default).
    let jp = out
        .profile
        .nodes
        .iter()
        .find(|n| n.name == "JP Trojan")
        .unwrap();
    assert!(!jp.tls.as_ref().unwrap().insecure);
    assert!(tls.insecure);
}

#[test]
fn loon_quoted_password_with_commas_and_remote_filter() {
    let raw = fixture("loon/valid.conf");
    let out = parse_subscription(&raw).unwrap();
    assert_eq!(out.detected_format, DetectedFormat::Loon);
    let ss = out
        .profile
        .nodes
        .iter()
        .find(|n| n.name == "HK SS")
        .unwrap();
    match &ss.protocol {
        ProtocolConfig::Shadowsocks {
            password, method, ..
        } => {
            assert_eq!(password, "test,ss,pass");
            assert_eq!(method, "aes-128-gcm");
        }
        other => panic!("unexpected {other:?}"),
    }

    let urls = remote_proxy_urls(&raw);
    assert_eq!(urls.len(), 1);
    let body = "JP Remote = trojan,198.51.100.130,443,\"r1\"\nUS Remote = trojan,198.51.100.131,443,\"r2\"\n";
    let mut remote = HashMap::new();
    remote.insert(urls[0].url.clone(), body.to_string());
    let with = parse_subscription_with_remote(&raw, &remote).unwrap();
    let pick = with
        .profile
        .groups
        .iter()
        .find(|g| g.name == "Airport Pick")
        .unwrap();
    assert_eq!(
        pick.members,
        vec![
            GroupMember::Node("JP Remote".into()),
            GroupMember::Node("US Remote".into())
        ],
        "remote list expands to all nodes, the JP filter adds nothing new"
    );
}

#[test]
fn surge_style_conf_still_goes_to_shadowrocket() {
    let raw = "[Proxy]\nA = trojan, 198.51.100.1, 443, password=x\nB = http, 198.51.100.2, 80, user, pass\n";
    let out = parse_subscription(raw).unwrap();
    assert_eq!(out.detected_format, DetectedFormat::ShadowrocketConf);
    assert_eq!(out.profile.nodes.len(), 2);
}

#[test]
fn uri_list_remote_body_is_accepted() {
    let raw = "[server_remote]\nhttps://sub.example.com/a, tag=A\n[policy]\nstatic = P, resource-tag-regex=A\n[filter_local]\nfinal, P\n";
    let mut remote = HashMap::new();
    remote.insert(
        "https://sub.example.com/a".to_string(),
        "trojan://pw@198.51.100.140:443#URI%20Node\n".to_string(),
    );
    let out = parse_subscription_with_remote(raw, &remote).unwrap();
    assert_eq!(out.profile.nodes.len(), 1);
    assert_eq!(out.profile.groups[0].members.len(), 1);
}
