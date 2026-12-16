//! M4.7 T6: exact gRPC / H2 / HTTPUpgrade (and Shadowrocket WS) transport
//! mapping for every subscription format.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use aether_ir::parse_subscription;
use aether_runtime::TransportConfig;

fn transports(rel: &str) -> Vec<(String, TransportConfig)> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-fixtures/subscriptions")
        .join(rel);
    let raw = std::fs::read_to_string(&path).unwrap();
    let out = parse_subscription(&raw).unwrap();
    assert!(out.warnings.is_empty(), "{rel}: {:?}", out.warnings);
    out.profile
        .nodes
        .into_iter()
        .map(|n| (n.name, n.transport))
        .collect()
}

fn grpc(service: &str, authority: Option<&str>) -> TransportConfig {
    TransportConfig::Grpc {
        service_name: service.into(),
        authority: authority.map(Into::into),
    }
}

fn h2(path: &str, hosts: &[&str]) -> TransportConfig {
    TransportConfig::H2 {
        path: path.into(),
        hosts: hosts.iter().map(|h| (*h).to_string()).collect(),
    }
}

fn up(path: &str, host: &str, headers: &[(&str, &str)]) -> TransportConfig {
    TransportConfig::HttpUpgrade {
        path: path.into(),
        host: Some(host.into()),
        headers: headers
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect(),
    }
}

fn ws(path: &str, host: &str, headers: &[(&str, &str)]) -> TransportConfig {
    TransportConfig::Ws {
        path: path.into(),
        host: Some(host.into()),
        headers: headers
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect(),
        max_early_data: None,
        early_data_header_name: None,
    }
}

fn assert_all(rel: &str, expected: &[(&str, TransportConfig)]) {
    let got = transports(rel);
    let want: Vec<(String, TransportConfig)> = expected
        .iter()
        .map(|(n, t)| ((*n).to_string(), t.clone()))
        .collect();
    assert_eq!(got, want, "{rel}");
}

#[test]
fn clash_transports() {
    assert_all(
        "clash/transports.yaml",
        &[
            ("VLESS gRPC", grpc("svc-name", None)),
            (
                "VMess H2 list",
                h2("/h2", &["a.example.com", "b.example.com"]),
            ),
            ("VMess H2 string host", h2("/", &["c.example.com"])),
            (
                "Trojan HTTPUpgrade",
                up("/up", "up.example.com", &[("X-Test", "1")]),
            ),
        ],
    );
}

#[test]
fn singbox_transports() {
    assert_all(
        "singbox/transports.json",
        &[
            ("VLESS gRPC", grpc("svc-name", None)),
            ("VMess H2", h2("/h2", &["a.example.com", "b.example.com"])),
            ("VMess H2 string host", h2("/", &["c.example.com"])),
            (
                "Trojan HTTPUpgrade",
                up("/up", "up.example.com", &[("X-Test", "1")]),
            ),
        ],
    );
}

#[test]
fn uri_transports() {
    assert_all(
        "uri/transports.txt",
        &[
            ("VLESS gRPC", grpc("svc-name", Some("auth.example.com"))),
            ("VLESS H2", h2("/h2", &["a.example.com", "b.example.com"])),
            ("Trojan HTTPUpgrade", up("/up", "up.example.com", &[])),
            // Regression: no `path` used to become service name "/".
            ("VMess gRPC no path", grpc("", Some("auth.example.com"))),
            ("VMess HTTPUpgrade", up("/up", "up.example.com", &[])),
        ],
    );
}

#[test]
fn shadowrocket_transports() {
    assert_all(
        "shadowrocket/transports.conf",
        &[
            ("VLESS gRPC", grpc("svc-name", Some("auth.example.com"))),
            ("VMess H2", h2("/h2", &["a.example.com", "b.example.com"])),
            ("Trojan HTTPUpgrade", up("/up", "up.example.com", &[])),
            ("VMess WS", ws("/ws", "ws.example.com", &[])),
            (
                "Trojan Surge WS",
                ws("/sws", "sws.example.com", &[("X-Test", "1")]),
            ),
        ],
    );
}
