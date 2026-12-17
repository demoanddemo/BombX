//! M4.8: rule debugger decision chain. The data plane keeps a decision log
//! (ADR-0015); the control plane resolves `generation + rule_priority` to the
//! exact rule text, and the simulator uses the same ordered rule list the
//! compiler used, so its answer matches real traffic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "control-plane")]

/// macOS clocks have µs resolution: parallel tests can share `nanos`.
static NEXT_DIR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aether_facade::{ControlPlaneFacade, TraceStage};
use aether_ipc::server::{HandlerFuture, IpcHandler, TelemetryHub, run_server};
use aether_ipc::{
    IpcConnectionSummary, IpcConnectionTrace, IpcHostSource, IpcRequest, IpcResolveTrace,
    IpcResponse, IpcRouteKind,
};
use aether_rules::format::NO_PRIORITY;
use aether_rules::{MatchDecision, MatchInput, Network, RuleMatcher};

const CLASH: &str = r#"
proxies:
  - name: JP-1
    type: trojan
    server: 127.0.0.1
    port: 443
    password: secret
proxy-groups:
  - name: Proxy
    type: select
    proxies: [JP-1, DIRECT]
rules:
  - DOMAIN,ads.example.com,REJECT
  - DOMAIN-SUFFIX,example.com,Proxy
  - DOMAIN-KEYWORD,video,DIRECT
  - IP-CIDR,203.0.113.0/24,DIRECT
  - GEOIP,ZZ,DIRECT
  - MATCH,Proxy
"#;

/// Canned decision-log entries served by the mock data plane.
#[derive(Default)]
struct MockLog {
    traces: Mutex<Vec<IpcConnectionTrace>>,
}

struct MockDataPlane(Arc<MockLog>);

impl IpcHandler for MockDataPlane {
    fn handle(&self, req: IpcRequest) -> HandlerFuture<'_> {
        let log = Arc::clone(&self.0);
        Box::pin(async move {
            let traces = log.traces.lock().unwrap().clone();
            match req {
                IpcRequest::GetConnectionTrace { conn_id } => Ok(IpcResponse::ConnectionTrace {
                    trace: traces
                        .into_iter()
                        .find(|t| t.summary.conn_id == conn_id)
                        .map(Box::new),
                }),
                IpcRequest::GetRecentConnections { limit } => {
                    let skip = traces.len().saturating_sub(usize::from(limit));
                    Ok(IpcResponse::RecentConnections {
                        traces: traces.into_iter().skip(skip).collect(),
                    })
                }
                IpcRequest::ReloadRuntime { generation } => {
                    Ok(IpcResponse::ReloadDone { generation })
                }
                IpcRequest::Ping { seq } => Ok(IpcResponse::Pong { seq }),
                _ => Ok(IpcResponse::Ack),
            }
        })
    }
}

struct Env {
    facade: ControlPlaneFacade,
    shared: PathBuf,
    log: Arc<MockLog>,
    generation: u64,
}

fn setup() -> Env {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "aether-m48-{}-{nanos}-{}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&base).unwrap();
    let shared = base.join("shared");
    let endpoint = base.join("ipc.sock").to_string_lossy().to_string();

    let log = Arc::new(MockLog::default());
    let handler = Arc::new(MockDataPlane(Arc::clone(&log)));
    let ep = endpoint.clone();
    let (_tx, rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || {
        let _keep = _tx;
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

    let facade = ControlPlaneFacade::init(
        base.join("data").to_string_lossy().to_string(),
        shared.to_string_lossy().to_string(),
        endpoint,
    )
    .unwrap();
    let rep = facade.import_subscription(CLASH.to_string(), None).unwrap();
    let generation = facade
        .compile_and_activate(rep.profile_id)
        .unwrap()
        .generation;
    Env {
        facade,
        shared,
        log,
        generation,
    }
}

fn summary(
    conn_id: u64,
    host: &str,
    dst_ip: &str,
    priority: Option<u32>,
    chain: &[&str],
) -> IpcConnectionSummary {
    IpcConnectionSummary {
        conn_id,
        started_at_ms: 1_700_000_000_000,
        host: host.to_string(),
        dst_ip: Some(dst_ip.to_string()),
        dst_port: 443,
        is_udp: false,
        dns_ms: 0,
        handshake_ms: 42,
        rule_priority: priority,
        outbound_chain: chain.iter().map(|s| (*s).to_string()).collect(),
        upload_bytes: 100,
        download_bytes: 2000,
        is_active: false,
        error_reason: None,
    }
}

fn push(env: &Env, t: IpcConnectionTrace) {
    env.log.traces.lock().unwrap().push(t);
}

fn fake_ip_trace(
    env: &Env,
    conn_id: u64,
    host: &str,
    priority: Option<u32>,
    chain: &[&str],
) -> IpcConnectionTrace {
    IpcConnectionTrace {
        generation: env.generation,
        summary: summary(conn_id, host, "198.18.0.7", priority, chain),
        host_source: IpcHostSource::FakeIpReverse,
        route_kind: IpcRouteKind::Rules,
        resolve: None,
        fallback_used: false,
        smart: None,
        mitm: None,
    }
}

/// What the compiled `rules.arule` decides for a Fake-IP TCP flow, the way
/// the data plane matches it (host, no IP, resolve result if any).
fn real_priority(shared: &std::path::Path, host: &str, resolved: Option<IpAddr>) -> Option<u32> {
    let current = std::fs::read_to_string(shared.join("current")).unwrap();
    let m = RuleMatcher::from_file(shared.join(current.trim()).join("rules.arule"), None).unwrap();
    let input = MatchInput {
        host: Some(host),
        dst_ip: None,
        dst_port: Some(443),
        network: Some(Network::Tcp),
        ..Default::default()
    };
    let hit = match m.decide_input(&input) {
        MatchDecision::Decided(h) => h,
        MatchDecision::NeedResolve(b) => m.decide_after_resolve_input(&input, b, resolved),
    };
    (hit.priority != NO_PRIORITY).then_some(hit.priority)
}

#[test]
fn trace_shows_rule_text_skipped_rules_group_node_and_agrees_with_simulator() {
    let env = setup();
    let p = real_priority(&env.shared, "www.example.com", None);
    assert_eq!(p, Some(1));
    push(
        &env,
        fake_ip_trace(&env, 7, "www.example.com", p, &["Proxy", "JP-1"]),
    );

    let t = env.facade.get_connection_trace(7).unwrap();
    assert_eq!(t.generation, env.generation);
    assert_eq!(t.matched_rule, "DOMAIN-SUFFIX,example.com,Proxy");
    assert_eq!(t.matched_source, "订阅规则");
    assert_eq!(t.matched_index, Some(1));
    assert_eq!(t.skipped_total, 1);
    assert_eq!(
        t.skipped_rules,
        vec!["#1 [订阅规则] DOMAIN,ads.example.com,REJECT".to_string()]
    );
    assert_eq!(t.policy_groups, vec!["Proxy".to_string()]);
    assert_eq!(t.final_node, "JP-1");
    assert_eq!(t.connection.matched_rule, "DOMAIN-SUFFIX,example.com,Proxy");
    assert_eq!(t.simulator_agrees, Some(true), "{}", t.simulator_note);

    let stages: Vec<TraceStage> = t.steps.iter().map(|s| s.stage).collect();
    assert_eq!(
        stages,
        vec![
            TraceStage::HostSource,
            TraceStage::Dns,
            TraceStage::Rule,
            TraceStage::PolicyGroup,
            TraceStage::Node,
            TraceStage::Outcome,
        ]
    );
    let node = t
        .steps
        .iter()
        .find(|s| s.stage == TraceStage::Node)
        .unwrap();
    assert_eq!(node.elapsed_ms, Some(42));
}

#[test]
fn dial_time_resolve_is_a_dns_step_and_simulator_uses_the_resolved_ip() {
    let env = setup();
    let ip: IpAddr = "203.0.113.9".parse().unwrap();
    let p = real_priority(&env.shared, "cdn.test", Some(ip));
    assert_eq!(p, Some(3), "IP-CIDR wins after resolve");
    let mut t = fake_ip_trace(&env, 8, "cdn.test", p, &["DIRECT"]);
    t.resolve = Some(IpcResolveTrace {
        candidate_priority: Some(5),
        resolved_ip: Some(ip.to_string()),
        resolve_ms: 17,
        error: None,
    });
    push(&env, t);

    let t = env.facade.get_connection_trace(8).unwrap();
    let dns = t.steps.iter().find(|s| s.stage == TraceStage::Dns).unwrap();
    assert_eq!(dns.elapsed_ms, Some(17));
    assert!(dns.title.contains("203.0.113.9"), "{}", dns.title);
    assert!(
        dns.detail.contains("FINAL,Proxy"),
        "candidate shown: {}",
        dns.detail
    );
    assert_eq!(t.matched_rule, "IP-CIDR,203.0.113.0/24,DIRECT");
    assert!(t.policy_groups.is_empty());
    assert_eq!(t.final_node, "DIRECT");
    assert_eq!(t.simulator_agrees, Some(true), "{}", t.simulator_note);
}

#[test]
fn disagreement_and_stale_generation_are_reported() {
    let env = setup();
    // A priority the simulator would not pick for this host.
    push(
        &env,
        fake_ip_trace(&env, 9, "www.example.com", Some(2), &["DIRECT"]),
    );
    let t = env.facade.get_connection_trace(9).unwrap();
    assert_eq!(t.simulator_agrees, Some(false));

    // Generation older than the latest compile: no comparison.
    let mut old = fake_ip_trace(&env, 10, "www.example.com", Some(1), &["Proxy", "JP-1"]);
    old.generation = env.generation.saturating_sub(1);
    push(&env, old);
    let t = env.facade.get_connection_trace(10).unwrap();
    assert_eq!(t.simulator_agrees, None);
    assert_eq!(t.matched_rule, "#1");

    // Evicted from the decision log.
    assert!(env.facade.get_connection_trace(999).is_err());
}

#[test]
fn route_overrides_skip_the_rule_list() {
    let env = setup();
    let mut t = fake_ip_trace(&env, 11, "nas.tail1234.ts.net", None, &["Tailscale"]);
    t.route_kind = IpcRouteKind::Tailscale;
    push(&env, t);
    let t = env.facade.get_connection_trace(11).unwrap();
    let stages: Vec<TraceStage> = t.steps.iter().map(|s| s.stage).collect();
    assert!(stages.contains(&TraceStage::RouteOverride));
    assert!(!stages.contains(&TraceStage::Rule));
    assert_eq!(t.simulator_agrees, None);
    assert_eq!(t.final_node, "Tailscale");
}

#[test]
fn recent_connections_come_from_the_decision_log_with_rule_text() {
    let env = setup();
    for id in 1..=3 {
        push(
            &env,
            fake_ip_trace(&env, id, "www.example.com", Some(1), &["Proxy", "JP-1"]),
        );
    }
    let list = env.facade.list_recent_connections(2).unwrap();
    let ids: Vec<u64> = list.iter().map(|c| c.conn_id).collect();
    assert_eq!(ids, vec![2, 3]);
    assert!(
        list.iter()
            .all(|c| c.matched_rule == "DOMAIN-SUFFIX,example.com,Proxy")
    );
}

/// Regression: the simulator used to rebuild its own rule list and missed the
/// rules the compiler inserts (per-domain node pins here), so it named a
/// different rule than the one real traffic hit.
#[test]
fn simulator_sees_pinned_domain_rules_like_the_compiler() {
    let env = setup();
    env.facade
        .pin_domain_node("pinned.example.com".to_string(), "JP-1".to_string())
        .unwrap();
    let real = real_priority(&env.shared, "www.pinned.example.com", None);
    assert_eq!(real, Some(0), "the pin is compiled first");
    let sim = env
        .facade
        .simulate_rule("https://www.pinned.example.com".to_string(), None, None)
        .unwrap();
    assert_eq!(
        sim.matched_index, real,
        "{} / {}",
        sim.matched_rule, sim.matched_source
    );
    assert_eq!(sim.matched_source, "固定节点");
}
