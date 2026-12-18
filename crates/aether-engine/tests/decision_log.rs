//! M4.8 T2: the data-plane decision log keeps every routed connection, bounded,
//! and records the dial-time DNS resolve for the rule debugger (ADR-0015).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use aether_engine::outbound::{DirectOutbound, Outbound, TargetAddr};
use aether_engine::route::{HitRouter, ResolveThenRouteOutbound, RoutedOutbound, RuleResolver};
use aether_engine::{DecisionLog, LoadedGeneration, limits};
use aether_ipc::{IpcConnectionSummary, IpcHostSource, IpcRouteKind};
use aether_rules::{Action, CompileOptions, MatchDecision, RuleMatcher, SourceRule, compile_rules};
use aether_runtime::{RuntimeDnsConfig, RuntimeProfile};

fn summary(conn_id: u64) -> IpcConnectionSummary {
    IpcConnectionSummary {
        conn_id,
        started_at_ms: 1,
        host: format!("h{conn_id}.test"),
        dst_ip: Some("198.18.0.2".to_string()),
        dst_port: 443,
        is_udp: false,
        dns_ms: 0,
        handshake_ms: 0,
        rule_priority: Some(3),
        outbound_chain: vec!["Proxy".to_string()],
        upload_bytes: 0,
        download_bytes: 0,
        is_active: true,
        error_reason: None,
    }
}

#[test]
fn log_is_bounded_and_drops_oldest() {
    let log = DecisionLog::with_capacity(4);
    for id in 1..=6 {
        log.begin(
            7,
            summary(id),
            IpcHostSource::FakeIpReverse,
            IpcRouteKind::Rules,
        );
    }
    assert_eq!(log.len(), 4);
    assert!(log.get(1).is_none());
    assert!(log.get(2).is_none());
    let recent: Vec<u64> = log.recent(10).iter().map(|t| t.summary.conn_id).collect();
    assert_eq!(recent, vec![3, 4, 5, 6], "oldest first");
    let last_two: Vec<u64> = log.recent(2).iter().map(|t| t.summary.conn_id).collect();
    assert_eq!(last_two, vec![5, 6]);
}

#[test]
fn global_capacity_comes_from_limits() {
    assert_eq!(limits::DECISION_LOG_CAPACITY, 256);
    let a = DecisionLog::global().next_conn_id();
    let b = DecisionLog::global().next_conn_id();
    assert!(b > a, "process-wide ids never repeat");
}

#[test]
fn update_replaces_summary_but_keeps_decision_facts() {
    let log = DecisionLog::with_capacity(8);
    log.begin(
        9,
        summary(1),
        IpcHostSource::IpLiteral,
        IpcRouteKind::Tailscale,
    );
    let mut closed = summary(1);
    closed.is_active = false;
    closed.upload_bytes = 10;
    closed.download_bytes = 20;
    closed.handshake_ms = 33;
    log.update(&closed);
    log.set_fallback_used(1);
    let t = log.get(1).unwrap();
    assert_eq!(t.generation, 9);
    assert_eq!(t.host_source, IpcHostSource::IpLiteral);
    assert_eq!(t.route_kind, IpcRouteKind::Tailscale);
    assert!(!t.summary.is_active);
    assert_eq!((t.summary.upload_bytes, t.summary.download_bytes), (10, 20));
    assert!(t.fallback_used);

    // An evicted (or never begun) connection is not re-added by an update.
    log.update(&summary(42));
    assert!(log.get(42).is_none());
}

#[test]
fn begin_with_same_id_replaces_old_entry() {
    let log = DecisionLog::with_capacity(8);
    log.begin(1, summary(5), IpcHostSource::IpLiteral, IpcRouteKind::Rules);
    log.begin(
        2,
        summary(5),
        IpcHostSource::FakeIpReverse,
        IpcRouteKind::Rules,
    );
    assert_eq!(log.len(), 1);
    assert_eq!(log.get(5).unwrap().generation, 2);
}

fn matcher(rules: &[SourceRule]) -> RuleMatcher {
    let compiled = compile_rules(
        rules,
        &CompileOptions {
            generation: 1,
            groups: vec!["Proxy".to_string()],
            ..Default::default()
        },
    )
    .unwrap();
    RuleMatcher::from_bytes(compiled.bytes, Some(1)).unwrap()
}

fn loaded(m: RuleMatcher) -> Arc<LoadedGeneration> {
    Arc::new(LoadedGeneration {
        generation: 1,
        profile: RuntimeProfile {
            generation: 1,
            profile_id: "t".to_string(),
            nodes: Vec::new(),
            groups: Vec::new(),
            default_group_id: None,
            dns: RuntimeDnsConfig::default(),
            network_policies: Vec::new(),
            http: None,
            fuse: None,
        },
        matcher: m,
        dir: None,
    })
}

fn direct_router() -> HitRouter {
    Box::new(|hit| match hit.action {
        Action::Direct => Some(RoutedOutbound {
            outbound: Arc::new(DirectOutbound),
            chain: vec!["DIRECT".to_string()],
            fallback: None,
        }),
        _ => None,
    })
}

fn resolver(ip: Option<IpAddr>) -> RuleResolver {
    Arc::new(move |_| Box::pin(async move { ip }))
}

fn rules() -> Vec<SourceRule> {
    vec![
        SourceRule::DomainSuffix {
            suffix: "other.test".to_string(),
            target: "Proxy".to_string(),
        },
        SourceRule::IpCidr {
            cidr: "127.0.0.0/8".to_string(),
            target: "DIRECT".to_string(),
            no_resolve: false,
        },
        SourceRule::Final {
            target: "REJECT".to_string(),
        },
    ]
}

#[tokio::test]
async fn resolve_trace_reports_candidate_ip_and_time() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accept = tokio::spawn(async move { listener.accept().await.is_ok() });

    let m = matcher(&rules());
    let MatchDecision::NeedResolve(best) = m.decide(Some("svc.test"), None) else {
        panic!("expected NeedResolve");
    };
    let ob = ResolveThenRouteOutbound::new(
        loaded(m),
        "svc.test".to_string(),
        best,
        direct_router(),
        resolver(Some(IpAddr::V4(Ipv4Addr::LOCALHOST))),
    );
    assert!(ob.resolve_trace().is_none(), "nothing before the dial");
    ob.dial_tcp(&TargetAddr::Ip(addr), None).await.unwrap();
    assert!(accept.await.unwrap());

    let (trace, fallback_used) = ob.resolve_trace().unwrap();
    assert_eq!(
        trace.candidate_priority,
        Some(2),
        "MATCH was the first-stage best"
    );
    assert_eq!(trace.resolved_ip.as_deref(), Some("127.0.0.1"));
    assert!(trace.error.is_none());
    assert!(!fallback_used);
    assert_eq!(
        ob.route_detail().unwrap().1,
        Some(1),
        "IP-CIDR won after resolve"
    );
}

#[tokio::test]
async fn failed_resolve_is_reported_as_error() {
    let m = matcher(&rules());
    let MatchDecision::NeedResolve(best) = m.decide(Some("gone.test"), None) else {
        panic!("expected NeedResolve");
    };
    let ob = ResolveThenRouteOutbound::new(
        loaded(m),
        "gone.test".to_string(),
        best,
        direct_router(),
        resolver(None),
    );
    let target = TargetAddr::Domain("gone.test".to_string(), 443);
    assert!(
        ob.dial_tcp(&target, None).await.is_err(),
        "MATCH,REJECT stands"
    );
    let (trace, _) = ob.resolve_trace().unwrap();
    assert!(trace.resolved_ip.is_none());
    assert!(trace.error.is_some());
}

/// A decision-log entry as large as real ones get: long host, emoji node
/// names, a smart group with 8 candidates and failed attempts, an error.
fn big_trace_log(log: &DecisionLog, count: u64) {
    use aether_ipc::{
        IpcFailPhase, IpcSmartCandidate, IpcSmartReason, IpcSmartRetry, IpcSmartTrace,
    };
    let node =
        |i: u64| format!("🇭🇰 香港 IPLC 专线 {i:02} | 倍率 1.5x | Netflix / Disney+ / HBO 解锁");
    for id in 1..=count {
        let mut s = summary(id);
        s.host = format!("very-long-subdomain-{id}.static.content-delivery.example-cdn.com");
        s.outbound_chain = vec!["智能选择".to_string(), node(id % 8)];
        s.error_reason = Some("TLS handshake with the node failed: unexpected end of file while reading the server certificate chain".to_string());
        log.begin(9, s, IpcHostSource::FakeIpReverse, IpcRouteKind::Rules);
        log.set_smart(
            id,
            IpcSmartTrace {
                group_id: "智能选择".to_string(),
                site_key: "example-cdn.com".to_string(),
                reason: IpcSmartReason::Failover,
                candidates: (0..8)
                    .map(|i| IpcSmartCandidate {
                        node_id: node(i),
                        cost: 1234,
                        latency_ms: 87,
                        success_permille: 990,
                        samples: 4321,
                        health: "healthy".to_string(),
                    })
                    .collect(),
                chosen_node: Some(node(3)),
                retries: (0..3)
                    .map(|i| IpcSmartRetry {
                        node_id: node(i),
                        phase: IpcFailPhase::Handshake,
                    })
                    .collect(),
            },
        );
    }
}

#[test]
fn recent_answer_always_fits_one_ipc_frame() {
    let log = DecisionLog::with_capacity(limits::DECISION_LOG_CAPACITY);
    big_trace_log(&log, 256);
    let recent = log.recent(200);
    let frame = aether_ipc::ServerFrame::Response {
        id: 1,
        body: aether_ipc::IpcResponse::RecentConnections {
            traces: recent.clone(),
        },
    };
    let bytes = aether_ipc::encode_frame(&frame).expect("answer must fit one frame");
    assert!(bytes.len() <= aether_ipc::MAX_FRAME_LEN as usize);
    assert!(!recent.is_empty());
    assert!(recent.len() < 200, "this many large entries are trimmed");
    let ids: Vec<u64> = recent.iter().map(|t| t.summary.conn_id).collect();
    assert_eq!(*ids.last().unwrap(), 256, "newest entry always included");
    assert!(ids.windows(2).all(|w| w[0] < w[1]), "oldest first");

    // About 1.3 KB per entry, like a smart group with long node names: the
    // same 200 entries untrimmed do not fit one frame, which is what left the
    // Inspector list empty.
    let all = DecisionLog::with_capacity(256);
    big_trace_log(&all, 200);
    let untrimmed: Vec<_> = (1..=200).filter_map(|id| all.get(id)).collect();
    let too_big = aether_ipc::encode_frame(&aether_ipc::ServerFrame::Response {
        id: 1,
        body: aether_ipc::IpcResponse::RecentConnections { traces: untrimmed },
    });
    assert!(too_big.is_err(), "fixture is larger than one frame");
}

#[test]
fn recent_keeps_every_small_entry() {
    let log = DecisionLog::with_capacity(limits::DECISION_LOG_CAPACITY);
    for id in 1..=256 {
        log.begin(
            1,
            summary(id),
            IpcHostSource::FakeIpReverse,
            IpcRouteKind::Rules,
        );
    }
    assert_eq!(log.recent(200).len(), 200);
}
