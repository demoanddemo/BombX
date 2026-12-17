//! M4.12 T11: smart routing facade methods over IPC v1.4 (`smart_status`,
//! `smart_node_stats`, `probe_smart_node`) and the smart part of the
//! decision chain (spec S8, S10), against a mock data plane.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "control-plane")]

static NEXT_DIR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aether_facade::{ControlPlaneFacade, ErrorCode, TraceStage};
use aether_ipc::server::{HandlerFuture, IpcHandler, TelemetryHub, run_server};
use aether_ipc::{
    IpcConnectionSummary, IpcConnectionTrace, IpcFailPhase, IpcHostSource, IpcRequest, IpcResponse,
    IpcRouteKind, IpcSmartCandidate, IpcSmartChoice, IpcSmartGroupStatus, IpcSmartNodeStats,
    IpcSmartReason, IpcSmartRetry, IpcSmartTrace,
};

const CLASH: &str = r#"
proxies:
  - name: HK-1
    type: trojan
    server: 127.0.0.1
    port: 443
    password: fixture
  - name: SG-1
    type: trojan
    server: 127.0.0.2
    port: 443
    password: fixture
proxy-groups:
  - name: Smart
    type: smart
    proxies: [HK-1, SG-1]
rules:
  - MATCH,Smart
"#;

/// Node ids the mock answers with (filled in after import).
#[derive(Default)]
struct Ids {
    hk: String,
    sg: String,
    requests: Vec<String>,
}

struct MockDataPlane(Arc<Mutex<Ids>>);

fn stats(node: &str, health: &str, cost: u32, connect: u32) -> IpcSmartNodeStats {
    IpcSmartNodeStats {
        node_id: node.to_string(),
        health: health.to_string(),
        cost,
        connect_ms: connect,
        ttfb_ms: u32::MAX,
        success_permille: 975,
        samples: 12,
        last_sample_ms: 1_700_000_000_000,
    }
}

impl IpcHandler for MockDataPlane {
    fn handle(&self, req: IpcRequest) -> HandlerFuture<'_> {
        let ids = Arc::clone(&self.0);
        Box::pin(async move {
            let (hk, sg) = {
                let mut g = ids.lock().unwrap();
                g.requests.push(format!("{req:?}"));
                (g.hk.clone(), g.sg.clone())
            };
            match req {
                IpcRequest::GetSmartStatus { group_id } => Ok(IpcResponse::SmartStatus {
                    groups: if group_id.as_deref().is_none_or(|g| g == "Smart") {
                        vec![IpcSmartGroupStatus {
                            group_id: "Smart".to_string(),
                            choices: vec![IpcSmartChoice {
                                site_key: "@youtube".to_string(),
                                node_id: hk.clone(),
                            }],
                            nodes: vec![
                                stats(&hk, "healthy", 90, 40),
                                stats(&sg, "dead", u32::MAX, u32::MAX),
                            ],
                        }]
                    } else {
                        Vec::new()
                    },
                }),
                IpcRequest::GetNodeStats { node_id, .. } => Ok(IpcResponse::NodeStats {
                    stats: (node_id == hk).then(|| stats(&hk, "suspect", 300, 120)),
                }),
                IpcRequest::ProbeNode { node_id, .. } => Ok(IpcResponse::ProbeResult {
                    node_id,
                    handshake_ms: Some(25),
                    full_ms: None,
                }),
                IpcRequest::GetConnectionTrace { conn_id } => Ok(IpcResponse::ConnectionTrace {
                    trace: Some(Box::new(smart_trace(conn_id, &hk, &sg))),
                }),
                IpcRequest::ReloadRuntime { generation } => {
                    Ok(IpcResponse::ReloadDone { generation })
                }
                IpcRequest::Ping { seq } => Ok(IpcResponse::Pong { seq }),
                _ => Ok(IpcResponse::Ack),
            }
        })
    }
}

fn smart_trace(conn_id: u64, hk: &str, sg: &str) -> IpcConnectionTrace {
    IpcConnectionTrace {
        generation: 0,
        summary: IpcConnectionSummary {
            conn_id,
            started_at_ms: 1_700_000_000_000,
            host: "www.youtube.com".to_string(),
            dst_ip: Some("198.18.0.9".to_string()),
            dst_port: 443,
            is_udp: false,
            dns_ms: 0,
            handshake_ms: 80,
            rule_priority: Some(0),
            outbound_chain: vec!["Smart".to_string(), "HK-1".to_string()],
            upload_bytes: 10,
            download_bytes: 20,
            is_active: false,
            error_reason: None,
        },
        host_source: IpcHostSource::FakeIpReverse,
        route_kind: IpcRouteKind::Rules,
        resolve: None,
        fallback_used: false,
        smart: Some(IpcSmartTrace {
            group_id: "Smart".to_string(),
            site_key: "@youtube".to_string(),
            reason: IpcSmartReason::Failover,
            candidates: vec![
                IpcSmartCandidate {
                    node_id: sg.to_string(),
                    cost: 150,
                    latency_ms: 90,
                    success_permille: 990,
                    samples: 30,
                    health: "healthy".to_string(),
                },
                IpcSmartCandidate {
                    node_id: hk.to_string(),
                    cost: 210,
                    latency_ms: u32::MAX,
                    success_permille: 500,
                    samples: 0,
                    health: "healthy".to_string(),
                },
            ],
            chosen_node: Some(hk.to_string()),
            retries: vec![IpcSmartRetry {
                node_id: sg.to_string(),
                phase: IpcFailPhase::BeforeFirstByte,
            }],
        }),
        mitm: None,
    }
}

struct Env {
    facade: ControlPlaneFacade,
    ids: Arc<Mutex<Ids>>,
}

fn setup(with_server: bool) -> Env {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "aether-m412f-{}-{nanos}-{}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&base).unwrap();
    let endpoint = base.join("ipc.sock").to_string_lossy().to_string();
    let ids = Arc::new(Mutex::new(Ids::default()));
    if with_server {
        let handler = Arc::new(MockDataPlane(Arc::clone(&ids)));
        let ep = endpoint.clone();
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        std::thread::spawn(move || {
            let _keep = tx;
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            rt.block_on(async move {
                let _ = run_server(ep, handler, Arc::new(TelemetryHub::new()), rx).await;
            });
        });
        for _ in 0..50 {
            if std::path::Path::new(&endpoint).exists() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    let facade = ControlPlaneFacade::init(
        base.join("data").to_string_lossy().to_string(),
        base.join("shared").to_string_lossy().to_string(),
        endpoint,
    )
    .unwrap();
    let rep = facade.import_subscription(CLASH.to_string(), None).unwrap();
    let _ = facade.compile_and_activate(rep.profile_id);
    let nodes = facade.list_nodes(None).unwrap();
    let id = |name: &str| nodes.iter().find(|n| n.name == name).unwrap().id.clone();
    {
        let mut g = ids.lock().unwrap();
        g.hk = id("HK-1");
        g.sg = id("SG-1");
    }
    Env { facade, ids }
}

#[test]
fn smart_status_maps_names_and_unknowns() {
    let env = setup(true);
    let groups = env.facade.smart_status(None).unwrap();
    assert_eq!(groups.len(), 1);
    let g = &groups[0];
    assert_eq!(g.group_name, "Smart");
    assert_eq!(g.choices.len(), 1);
    assert_eq!(g.choices[0].site, "@youtube");
    assert_eq!(g.choices[0].node_name, "HK-1");
    let hk = g.nodes.iter().find(|n| n.node_name == "HK-1").unwrap();
    assert_eq!(hk.cost_ms, Some(90));
    assert_eq!(hk.connect_ms, Some(40));
    assert_eq!(hk.ttfb_ms, None);
    assert!((hk.success_rate - 0.975).abs() < 1e-9);
    let sg = g.nodes.iter().find(|n| n.node_name == "SG-1").unwrap();
    assert_eq!(sg.health, "dead");
    assert_eq!(sg.cost_ms, None, "not selectable");

    assert!(
        env.facade
            .smart_status(Some("Other".into()))
            .unwrap()
            .is_empty()
    );
}

#[test]
fn node_stats_normalises_the_site_and_probe_reports_both_measurements() {
    let env = setup(true);
    let hk = env.ids.lock().unwrap().hk.clone();
    let st = env
        .facade
        .smart_node_stats(hk.clone(), Some("https://WWW.Example.com/path".into()))
        .unwrap()
        .unwrap();
    assert_eq!(st.health, "suspect");
    assert_eq!(st.connect_ms, Some(120));
    assert!(
        env.ids
            .lock()
            .unwrap()
            .requests
            .iter()
            .any(|r| r.contains("www.example.com"))
    );
    assert!(
        env.facade
            .smart_node_stats("nope".into(), None)
            .unwrap()
            .is_none()
    );

    let p = env.facade.probe_smart_node(hk.clone(), None).unwrap();
    assert_eq!(p.node_id, hk);
    assert_eq!(p.handshake_ms, Some(25));
    assert_eq!(p.full_ms, None);
}

#[test]
fn decision_chain_explains_the_smart_choice() {
    let env = setup(true);
    let t = env.facade.get_connection_trace(5).unwrap();
    let step = t
        .steps
        .iter()
        .find(|s| s.stage == TraceStage::PolicyGroup)
        .unwrap();
    assert!(step.title.starts_with("智能选路"), "{}", step.title);
    for want in [
        "原节点不可用",
        "@youtube",
        "SG-1（90 ms",
        "HK-1（延迟未知",
        "SG-1 首字节前断开",
    ] {
        assert!(
            step.detail.contains(want),
            "missing {want}: {}",
            step.detail
        );
    }
}

#[test]
fn without_a_tunnel_the_error_says_so() {
    let env = setup(false);
    let err = env.facade.smart_status(None).unwrap_err();
    assert_eq!(err.code, ErrorCode::IpcDisconnected);
    assert!(err.message.contains("tunnel is not running"));
}
