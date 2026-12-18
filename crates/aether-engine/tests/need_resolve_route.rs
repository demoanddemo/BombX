//! Regression (M4.6 T1): when the first-stage rule decision is `NeedResolve`,
//! the data plane MUST resolve the host and consult `decide_after_resolve`
//! (ARULE_FORMAT §4.2). Before the fix, resolving `IP-CIDR` / `GEOIP` rules
//! never matched domain (Fake-IP) traffic and fell through to `MATCH`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use aether_engine::LoadedGeneration;
use aether_engine::outbound::{DirectOutbound, Outbound, TargetAddr};
use aether_engine::route::{
    HitRouter, ResolveThenRouteOutbound, RoutedOutbound, RuleResolver, decide_with_resolve,
};
use aether_rules::{Action, CompileOptions, MatchDecision, RuleMatcher, SourceRule, compile_rules};
use aether_runtime::{RuntimeDnsConfig, RuntimeProfile};

fn matcher(rules: &[SourceRule], geoip: HashMap<String, Vec<String>>) -> RuleMatcher {
    let compiled = compile_rules(
        rules,
        &CompileOptions {
            generation: 1,
            groups: vec!["Proxy".to_string()],
            geoip,
            ..Default::default()
        },
    )
    .unwrap();
    RuleMatcher::from_bytes(compiled.bytes, Some(1)).unwrap()
}

fn suffix(s: &str, t: &str) -> SourceRule {
    SourceRule::DomainSuffix {
        suffix: s.to_string(),
        target: t.to_string(),
    }
}

fn cidr(c: &str, t: &str, no_resolve: bool) -> SourceRule {
    SourceRule::IpCidr {
        cidr: c.to_string(),
        target: t.to_string(),
        no_resolve,
    }
}

fn fin(t: &str) -> SourceRule {
    SourceRule::Final {
        target: t.to_string(),
    }
}

/// `DOMAIN-SUFFIX,google.com,Proxy` / `IP-CIDR,10.0.0.0/8,DIRECT` / `MATCH,Proxy`
fn lan_profile() -> RuleMatcher {
    matcher(
        &[
            suffix("google.com", "Proxy"),
            cidr("10.0.0.0/8", "DIRECT", false),
            fin("Proxy"),
        ],
        HashMap::new(),
    )
}

#[tokio::test]
async fn resolving_ip_rule_wins_after_resolve() {
    let m = lan_profile();
    // The first stage alone cannot decide: a resolving IP rule may still win.
    assert!(matches!(
        m.decide(Some("nas.home.arpa"), None),
        MatchDecision::NeedResolve(_)
    ));
    let hit = decide_with_resolve(&m, Some("nas.home.arpa"), None, |_| async {
        Some(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)))
    })
    .await;
    assert_eq!(hit.priority, 1);
    assert_eq!(hit.action, Action::Direct);
}

#[tokio::test]
async fn domain_hit_before_ip_rule_never_resolves() {
    let m = lan_profile();
    let calls = AtomicUsize::new(0);
    let hit = decide_with_resolve(&m, Some("www.google.com"), None, |_| {
        calls.fetch_add(1, Ordering::SeqCst);
        async { Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))) }
    })
    .await;
    assert_eq!(hit.priority, 0);
    assert_eq!(hit.action, Action::ProxyGroup(0));
    assert_eq!(calls.load(Ordering::SeqCst), 0, "must not resolve");
}

#[tokio::test]
async fn failed_or_non_matching_resolve_keeps_first_stage_result() {
    let m = lan_profile();
    let none = decide_with_resolve(&m, Some("x.example"), None, |_| async { None }).await;
    assert_eq!(none.priority, 2);
    let other = decide_with_resolve(&m, Some("x.example"), None, |_| async {
        Some(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)))
    })
    .await;
    assert_eq!(other.priority, 2);
    assert_eq!(other.action, Action::ProxyGroup(0));
}

#[tokio::test]
async fn no_resolve_ip_rules_do_not_trigger_resolution() {
    let m = matcher(
        &[cidr("10.0.0.0/8", "DIRECT", true), fin("Proxy")],
        HashMap::new(),
    );
    let calls = AtomicUsize::new(0);
    let hit = decide_with_resolve(&m, Some("nas.home.arpa"), None, |_| {
        calls.fetch_add(1, Ordering::SeqCst);
        async { Some(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))) }
    })
    .await;
    assert_eq!(hit.priority, 1);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn geoip_rule_matches_domain_traffic_after_resolve() {
    let mut geoip = HashMap::new();
    geoip.insert("CN".to_string(), vec!["114.114.0.0/16".to_string()]);
    let m = matcher(
        &[
            SourceRule::GeoIp {
                code: "CN".to_string(),
                target: "DIRECT".to_string(),
                no_resolve: false,
            },
            fin("Proxy"),
        ],
        geoip,
    );
    let hit = decide_with_resolve(&m, Some("www.example.cn"), None, |_| async {
        Some(IpAddr::V4(Ipv4Addr::new(114, 114, 114, 114)))
    })
    .await;
    assert_eq!(hit.priority, 0);
    assert_eq!(hit.action, Action::Direct);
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

fn fixed_resolver(ip: IpAddr) -> RuleResolver {
    Arc::new(move |_| Box::pin(async move { Some(ip) }))
}

fn first_stage_best(m: &RuleMatcher, host: &str) -> aether_rules::MatchHit {
    match m.decide(Some(host), None) {
        MatchDecision::NeedResolve(best) => best,
        MatchDecision::Decided(_) => panic!("expected NeedResolve"),
    }
}

#[tokio::test]
async fn lazy_outbound_routes_direct_after_resolve() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accept = tokio::spawn(async move { listener.accept().await.is_ok() });

    // IP-CIDR,127.0.0.0/8,DIRECT then MATCH,REJECT: only the resolved IP saves it.
    let m = matcher(
        &[cidr("127.0.0.0/8", "DIRECT", false), fin("REJECT")],
        HashMap::new(),
    );
    let best = first_stage_best(&m, "svc.test");
    let ob = ResolveThenRouteOutbound::new(
        loaded(m),
        "svc.test".to_string(),
        best,
        direct_or_reject_router(),
        fixed_resolver(IpAddr::V4(Ipv4Addr::LOCALHOST)),
    );
    ob.dial_tcp(&TargetAddr::Ip(addr), None).await.unwrap();
    assert!(accept.await.unwrap());
    assert_eq!(
        ob.route_detail(),
        Some((vec!["DIRECT".to_string()], Some(0)))
    );
}

#[tokio::test]
async fn lazy_outbound_rejects_when_resolved_ip_hits_reject_rule() {
    let m = matcher(
        &[cidr("10.0.0.0/8", "REJECT", false), fin("DIRECT")],
        HashMap::new(),
    );
    let best = first_stage_best(&m, "ads.test");
    let ob = ResolveThenRouteOutbound::new(
        loaded(m),
        "ads.test".to_string(),
        best,
        direct_or_reject_router(),
        fixed_resolver(IpAddr::V4(Ipv4Addr::new(10, 9, 9, 9))),
    );
    let target = TargetAddr::Domain("ads.test".to_string(), 443);
    assert!(ob.dial_tcp(&target, None).await.is_err());
    assert_eq!(
        ob.route_detail(),
        Some((vec!["REJECT".to_string()], Some(0)))
    );
}
