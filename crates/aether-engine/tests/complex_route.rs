//! M4.6 T6: the data plane passes destination port, network and (plaintext
//! HTTP) User-Agent into `MatchInput`, so complex rules (`DST-PORT`,
//! `NETWORK`, `USER-AGENT`, ADR-0012) decide real connections, in both rule
//! stages.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::Arc;

use aether_engine::inbound::{LocalInboundConfig, start_mixed_inbound};
use aether_engine::outbound::{DirectOutbound, Outbound, TargetAddr};
use aether_engine::route::{
    ConnMeta, HitRouter, ResolveThenRouteOutbound, RoutedOutbound, RuleResolver,
    decide_with_resolve, decide_with_resolve_meta,
};
use aether_engine::{GenerationStore, LoadedGeneration, SelectionStore};
use aether_rules::{
    Action, CompileOptions, MatchDecision, Network, RuleExpr, RuleMatcher, SourceRule,
    compile_rules,
};
use aether_runtime::{RuntimeDnsConfig, RuntimeProfile, encode_runtime_profile};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

fn compile(rules: &[SourceRule], generation: u64) -> Vec<u8> {
    let out = compile_rules(
        rules,
        &CompileOptions {
            generation,
            groups: vec!["Proxy".to_string()],
            ..Default::default()
        },
    )
    .unwrap();
    out.bytes
}

fn matcher(rules: &[SourceRule]) -> RuleMatcher {
    RuleMatcher::from_bytes(compile(rules, 1), Some(1)).unwrap()
}

fn cx(expr: RuleExpr, target: &str) -> SourceRule {
    SourceRule::Complex {
        expr,
        target: target.to_string(),
    }
}

fn fin(t: &str) -> SourceRule {
    SourceRule::Final {
        target: t.to_string(),
    }
}

fn s(v: &str) -> String {
    v.to_string()
}

#[tokio::test]
async fn first_stage_uses_port_and_network() {
    // AND(DOMAIN-SUFFIX,svc.test; DST-PORT,22) DIRECT
    // AND(NETWORK,UDP; DST-PORT,443) REJECT    (block QUIC)
    // MATCH,Proxy
    let m = matcher(&[
        cx(
            RuleExpr::And(vec![
                RuleExpr::DomainSuffix(s("svc.test")),
                RuleExpr::DstPort(vec![(22, 22)]),
            ]),
            "DIRECT",
        ),
        cx(
            RuleExpr::And(vec![
                RuleExpr::Network(Network::Udp),
                RuleExpr::DstPort(vec![(443, 443)]),
            ]),
            "REJECT",
        ),
        fin("Proxy"),
    ]);
    let never = |_: String| async { panic!("no resolving rule: must not resolve") };
    let route = |host: &'static str, port: u16, net: Network| {
        let m = &m;
        async move {
            decide_with_resolve_meta(m, Some(host), None, &ConnMeta::new(port, net), never)
                .await
                .action
        }
    };
    assert_eq!(
        route("git.svc.test", 22, Network::Tcp).await,
        Action::Direct
    );
    assert_eq!(
        route("git.svc.test", 443, Network::Tcp).await,
        Action::ProxyGroup(0)
    );
    assert_eq!(route("video.test", 443, Network::Udp).await, Action::Reject);
    assert_eq!(
        route("video.test", 443, Network::Tcp).await,
        Action::ProxyGroup(0)
    );
    // Without port / network (old callers, DNS side) those leaves never match.
    assert_eq!(
        decide_with_resolve(&m, Some("git.svc.test"), None, never)
            .await
            .action,
        Action::ProxyGroup(0)
    );
}

fn loaded(m: RuleMatcher) -> Arc<LoadedGeneration> {
    Arc::new(LoadedGeneration {
        generation: 1,
        profile: profile(1),
        matcher: m,
        dir: None,
    })
}

fn profile(generation: u64) -> RuntimeProfile {
    RuntimeProfile {
        generation,
        profile_id: "t".to_string(),
        nodes: Vec::new(),
        groups: Vec::new(),
        default_group_id: None,
        dns: RuntimeDnsConfig::default(),
        network_policies: Vec::new(),
        http: None,
        fuse: None,
    }
}

fn direct_or_reject_router() -> HitRouter {
    Box::new(|hit| match hit.action {
        Action::Direct => Some(RoutedOutbound {
            outbound: Arc::new(DirectOutbound),
            chain: vec!["DIRECT".to_string()],
            fallback: None,
        }),
        _ => None,
    })
}

#[tokio::test]
async fn second_stage_keeps_port_for_deferred_complex_rules() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { while listener.accept().await.is_ok() {} });

    // IP-CIDR,10.0.0.0/8,DIRECT (resolving: p_r = 0), then a complex rule at
    // or after p_r, which is evaluated only in the second stage.
    let rules = [
        SourceRule::IpCidr {
            cidr: s("10.0.0.0/8"),
            target: s("DIRECT"),
            no_resolve: false,
        },
        cx(
            RuleExpr::And(vec![
                RuleExpr::DomainSuffix(s("svc.test")),
                RuleExpr::DstPort(vec![(addr.port(), addr.port())]),
            ]),
            "DIRECT",
        ),
        fin("REJECT"),
    ];
    let resolver: RuleResolver =
        Arc::new(|_| Box::pin(async { Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))) }));
    let meta = ConnMeta::new(addr.port(), Network::Tcp);
    let make = |meta: Option<ConnMeta>| {
        let m = matcher(&rules);
        let best = match m.decide_input(&ConnMeta::default().input(Some("api.svc.test"), None)) {
            MatchDecision::NeedResolve(b) => b,
            MatchDecision::Decided(_) => panic!("expected NeedResolve"),
        };
        let ob = ResolveThenRouteOutbound::new(
            loaded(m),
            s("api.svc.test"),
            best,
            direct_or_reject_router(),
            Arc::clone(&resolver),
        );
        match meta {
            Some(meta) => ob.with_meta(meta),
            None => ob,
        }
    };

    let with_port = make(Some(meta));
    with_port
        .dial_tcp(&TargetAddr::Ip(addr), None)
        .await
        .unwrap();
    assert_eq!(with_port.route_detail(), Some((vec![s("DIRECT")], Some(1))));

    // Without the port the deferred rule cannot match: MATCH,REJECT.
    let without = make(None);
    assert!(without.dial_tcp(&TargetAddr::Ip(addr), None).await.is_err());
    assert_eq!(without.route_detail(), Some((vec![s("REJECT")], Some(2))));
}

fn publish(shared: &Path, rules: &[SourceRule]) {
    let gen_dir = shared.join("gen-1");
    std::fs::create_dir_all(&gen_dir).unwrap();
    std::fs::write(
        gen_dir.join("runtime.bin"),
        encode_runtime_profile(&profile(1)).unwrap(),
    )
    .unwrap();
    std::fs::write(gen_dir.join("rules.arule"), compile(rules, 1)).unwrap();
    std::fs::write(shared.join("current"), "gen-1").unwrap();
}

async fn http_get(proxy: std::net::SocketAddr, port: u16, ua: &str) -> String {
    let mut c = TcpStream::connect(proxy).await.unwrap();
    let req = format!(
        "GET http://127.0.0.1:{port}/ HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUser-Agent: {ua}\r\nConnection: close\r\n\r\n"
    );
    c.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    let _ = c.read_to_string(&mut out).await;
    out
}

#[tokio::test]
async fn local_http_inbound_matches_user_agent() {
    // Tiny origin server.
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = origin.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                let _ = sock.read(&mut buf).await;
                let _ = sock
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            });
        }
    });

    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let shared =
        std::env::temp_dir().join(format!("aether-cxroute-{}-{nanos}", std::process::id()));
    publish(
        &shared,
        &[
            cx(RuleExpr::UserAgent(s("*BadBot*")), "REJECT"),
            fin("DIRECT"),
        ],
    );
    let gens = Arc::new(GenerationStore::new());
    gens.reload(&shared, Some(1)).unwrap();

    let mut handle = start_mixed_inbound(
        LocalInboundConfig {
            enabled: true,
            port: 0,
            allow_lan: false,
            rewrite_rules: Vec::new(),
        },
        gens,
        Arc::new(SelectionStore::new()),
    )
    .await
    .unwrap();

    let ok = http_get(handle.local_addr, origin_port, "Mozilla/5.0").await;
    assert!(ok.contains("200 OK") && ok.ends_with("ok"), "{ok}");
    let blocked = http_get(handle.local_addr, origin_port, "x BadBot/2.1 y").await;
    assert!(blocked.starts_with("HTTP/1.1 403"), "{blocked}");
    handle.stop();
}
