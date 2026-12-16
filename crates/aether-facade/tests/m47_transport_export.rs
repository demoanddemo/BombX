//! M4.7 T6: the rule debugger's exporters write gRPC / H2 / HTTPUpgrade back.
//! Round trip: import a fixture, export it, parse the export again with
//! `aether-ir`, and compare transports. Surge has none of the three and
//! skips such nodes with a comment.
#![cfg(feature = "control-plane")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

/// macOS clocks have µs resolution: parallel tests can share `nanos`.
static NEXT_DIR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::ControlPlaneFacade;
use aether_ir::parse_subscription;
use aether_runtime::TransportConfig;

fn fixture(rel: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-fixtures/subscriptions")
        .join(rel);
    std::fs::read_to_string(p).unwrap()
}

fn facade_with(rel: &str) -> ControlPlaneFacade {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "aether-m47-export-{}-{nanos}-{}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let facade = ControlPlaneFacade::init(
        base.join("data").to_string_lossy().to_string(),
        base.join("shared").to_string_lossy().to_string(),
        base.join("ipc.sock").to_string_lossy().to_string(),
    )
    .unwrap();
    let rep = facade.import_subscription(fixture(rel), None).unwrap();
    facade.compile_and_activate(rep.profile_id).unwrap();
    facade
}

fn transports_of(text: &str) -> Vec<(String, TransportConfig)> {
    let out = parse_subscription(text).unwrap_or_else(|e| panic!("re-parse failed: {e}\n{text}"));
    out.profile
        .nodes
        .into_iter()
        .map(|n| (n.name, n.transport))
        .collect()
}

#[test]
fn clash_and_singbox_exports_round_trip_transports() {
    for rel in ["singbox/transports.json", "clash/transports.yaml"] {
        let original = transports_of(&fixture(rel));
        let facade = facade_with(rel);
        for fmt in ["clash", "singbox"] {
            let text = facade.export_config_format(fmt.to_string()).unwrap();
            let back = transports_of(&text);
            assert_eq!(back, original, "{rel} -> {fmt}:\n{text}");
        }
    }
}

#[test]
fn surge_export_skips_unsupported_transports_with_a_note() {
    let facade = facade_with("shadowrocket/transports.conf");
    let text = facade.export_config_format("surge".to_string()).unwrap();
    for (name, kind) in [
        ("VLESS gRPC", None), // VLESS is not a Surge proxy type at all
        ("VMess H2", Some("HTTP/2")),
        ("Trojan HTTPUpgrade", Some("HTTPUpgrade")),
    ] {
        if let Some(kind) = kind {
            assert!(
                text.contains(&format!(
                    "# {name}: skipped, Surge does not support the {kind} transport"
                )),
                "{text}"
            );
        }
        assert!(!text.contains(&format!("{name} = ")), "{text}");
    }
    // WebSocket nodes survive and parse back with the same transport.
    let back = transports_of(&text);
    let original = transports_of(&fixture("shadowrocket/transports.conf"));
    let ws: Vec<_> = original
        .into_iter()
        .filter(|(_, t)| matches!(t, TransportConfig::Ws { .. }))
        .collect();
    assert_eq!(back, ws, "{text}");
}
