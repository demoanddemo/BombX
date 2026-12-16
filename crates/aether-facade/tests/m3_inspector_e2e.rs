//! M3 T3 end-to-end Inspector rule-apply latency & persistence test (MILESTONES M3 [A]).
//!
//! Verifies:
//! - Telemetry `ConnectionBatch` populates recent Inspector connection cache
//! - `create_rule_from_connection` persists to SQLite `user_override_rules`,
//!   recompiles with override priority, publishes `gen-000002`, and sends IPC
//!   `ReloadRuntime` within `inspector_rule_apply_ms_max` (500 ms in `budgets.toml`)
//! - `trigger_health_probe` sends IPC `TriggerProbe`
//! - `export_redacted_diagnostics` outputs redacted diagnostics.
#![cfg(feature = "control-plane")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use aether_facade::{
    ConnectionSummary, ControlPlaneFacade, MemoryPressureLevel, RuleAction, RuleMatchKind,
    TelemetrySink, TrafficTick,
};
use aether_ipc::server::{HandlerFuture, IpcHandler, TelemetryHub, run_server};

struct TestSink {
    seen_conns: Arc<AtomicU64>,
}

impl TelemetrySink for TestSink {
    fn on_traffic_tick(&self, _tick: TrafficTick) {}
    fn on_connections(&self, events: Vec<ConnectionSummary>) {
        self.seen_conns
            .fetch_add(events.len() as u64, Ordering::SeqCst);
    }
    fn on_memory_warning(&self, _level: MemoryPressureLevel, _footprint_bytes: u64) {}
    fn on_disconnected(&self, _reason: String) {}
}

struct MockDataPlaneHandler {
    reloaded_gen: Arc<AtomicU64>,
    probe_count: Arc<AtomicU64>,
}

impl IpcHandler for MockDataPlaneHandler {
    fn handle(&self, req: aether_ipc::IpcRequest) -> HandlerFuture<'_> {
        let r = Arc::clone(&self.reloaded_gen);
        let p = Arc::clone(&self.probe_count);
        Box::pin(async move {
            match req {
                aether_ipc::IpcRequest::ReloadRuntime { generation } => {
                    r.store(generation, Ordering::SeqCst);
                    Ok(aether_ipc::IpcResponse::ReloadDone { generation })
                }
                aether_ipc::IpcRequest::TriggerProbe { .. } => {
                    p.fetch_add(1, Ordering::SeqCst);
                    Ok(aether_ipc::IpcResponse::Ack)
                }
                aether_ipc::IpcRequest::Ping { seq } => Ok(aether_ipc::IpcResponse::Pong { seq }),
                _ => Ok(aether_ipc::IpcResponse::Ack),
            }
        })
    }
}

#[test]
fn inspector_create_rule_compile_publish_reload_within_budget() {
    let base = std::env::temp_dir().join(format!("aether-m3-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    let data_dir = base.join("data");
    let shared_dir = base.join("shared");
    std::fs::create_dir_all(&data_dir).unwrap();
    std::fs::create_dir_all(&shared_dir).unwrap();

    #[cfg(windows)]
    let ipc_endpoint = format!(r"\\.\pipe\aether-m3-e2e-{}", std::process::id());
    #[cfg(unix)]
    let ipc_endpoint = base.join("ipc.sock").to_string_lossy().to_string();

    let reloaded_gen = Arc::new(AtomicU64::new(0));
    let probe_count = Arc::new(AtomicU64::new(0));
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();

    let ep_srv = ipc_endpoint.clone();
    let handler = Arc::new(MockDataPlaneHandler {
        reloaded_gen: Arc::clone(&reloaded_gen),
        probe_count: Arc::clone(&probe_count),
    });
    let hub = Arc::new(TelemetryHub::new());
    let hub_push = Arc::clone(&hub);

    std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            tokio::spawn(async move {
                for _ in 0..200 {
                    hub_push.publish(aether_ipc::IpcEvent::ConnectionBatch {
                        generation: 1,
                        events: vec![aether_ipc::IpcConnectionSummary {
                            conn_id: 42,
                            started_at_ms: 1_700_000_000_000,
                            host: "tracker.example.com".into(),
                            dst_ip: Some("203.0.113.5".into()),
                            dst_port: 443,
                            is_udp: false,
                            dns_ms: 8,
                            handshake_ms: 45,
                            rule_priority: Some(0),
                            outbound_chain: vec!["DIRECT".into()],
                            upload_bytes: 512,
                            download_bytes: 1024,
                            is_active: true,
                            error_reason: None,
                        }],
                    });
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            });
            let _ = run_server(ep_srv, handler, hub, shutdown_rx).await;
        });
    });

    std::thread::sleep(Duration::from_millis(80));

    let facade = ControlPlaneFacade::init(
        data_dir.to_string_lossy().to_string(),
        shared_dir.to_string_lossy().to_string(),
        ipc_endpoint,
    )
    .unwrap();

    let sub_yaml = r#"
proxies:
  - name: "JP-1"
    type: trojan
    server: 203.0.113.10
    port: 443
    password: secret-password-should-not-leak
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - JP-1
      - DIRECT
rules:
  - MATCH,Proxy
"#;

    let report = facade
        .import_subscription(sub_yaml.to_string(), Some("https://sub.example".into()))
        .unwrap();
    let gen1 = facade.compile_and_activate(report.profile_id).unwrap();
    assert_eq!(gen1.generation, 1);

    // Subscribe telemetry and wait for ConnectionBatch (conn_id = 42).
    let seen = Arc::new(AtomicU64::new(0));
    let token = facade
        .subscribe_telemetry(Box::new(TestSink {
            seen_conns: Arc::clone(&seen),
        }))
        .unwrap();
    let wait_start = Instant::now();
    while seen.load(Ordering::SeqCst) == 0 && wait_start.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(seen.load(Ordering::SeqCst) > 0, "expected ConnectionBatch");

    // Measure end-to-end Inspector rule apply: SQLite insert + compile + publish + IPC reload.
    let apply_start = Instant::now();
    let rule_id = facade
        .create_rule_from_connection(42, RuleMatchKind::DomainExact, RuleAction::Reject)
        .unwrap();
    let apply_elapsed = apply_start.elapsed();
    assert!(!rule_id.is_empty());
    assert_eq!(reloaded_gen.load(Ordering::SeqCst), 2);
    // Budget from budgets.toml: inspector_rule_apply_ms_max = 500 ms.
    assert!(
        apply_elapsed < Duration::from_millis(500),
        "inspector rule apply took {apply_elapsed:?} >= 500ms budget"
    );

    // Trigger health probe via IPC.
    facade.trigger_health_probe(Some("Proxy".into())).unwrap();
    assert_eq!(probe_count.load(Ordering::SeqCst), 1);

    // Export redacted diagnostics (no credentials leaked).
    let diag = facade.export_redacted_diagnostics().unwrap();
    assert!(diag.contains("generation=2"));
    assert!(diag.contains("user_override_rules=1"));
    assert!(!diag.contains("secret-password-should-not-leak"));

    facade.unsubscribe_telemetry(token).unwrap();
    let _ = shutdown_tx.send(());
    let _ = std::fs::remove_dir_all(&base);
}
