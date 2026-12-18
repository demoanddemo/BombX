//! End-to-end TUN packet pump: reads raw IP packets from the OS TUN / `utun` fd,
//! handles Fake-IP / split DNS (`dst_port == 53`), drives `smoltcp` `TunTcpStack`
//! for TCP flows, relays UDP via `UdpNatTable`, routes every flow through
//! `RuleMatcher` + `SelectionStore` + `OutboundRegistry`, and emits aggregated
//! `TrafficTick` + `ConnectionBatch` events to `TelemetryHub`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aether_ipc::server::TelemetryHub;
use aether_ipc::{IpcConnectionSummary, IpcEvent, IpcHostSource, IpcRouteKind};

use crate::trace::DecisionLog;
use aether_rules::{Action, MatchDecision, MatchHit, Network};
use aether_runtime::{BuiltInTarget, GroupMember, RuntimeDnsConfig};
use smoltcp::iface::SocketHandle;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot};

use crate::dns::{DnsEngine, DnsHandleOutcome, is_fake_ip};
use crate::generation::{GenerationStore, LoadedGeneration, SelectionStore};
use crate::mitm::MitmRuntime;
use crate::outbound::{DirectOutbound, Outbound, OutboundRegistry, TargetAddr};
use crate::route::{
    ConnMeta, HitRouter, ResolveThenRouteOutbound, RoutedOutbound, default_rule_resolver,
};
use crate::tun::packet::{
    IP_PROTO_TCP, IP_PROTO_UDP, build_ipv4_udp_packet, parse_ip_meta, parse_udp_datagram,
};
use crate::tun::stack::TunTcpStack;

const DEFAULT_DNS_SERVERS: &[&str] = &["223.5.5.5:53", "1.1.1.1:53", "8.8.8.8:53"];
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(90);
const TCP_POLL_INTERVAL: Duration = Duration::from_millis(5);
const FLOW_CHANNEL_CAP: usize = 16;
const MAX_CONCURRENT_UDP_TASKS: usize = 32;
const MAX_CONCURRENT_DNS_TASKS: usize = 32;
#[cfg(unix)]
const TUN_CHANNEL_CAP: usize = 128;

/// Handle returned by [`spawn_tun_fd_pump`] to gracefully stop the pump.
pub struct TunPumpHandle {
    stop_tx: Option<oneshot::Sender<()>>,
}

impl TunPumpHandle {
    pub fn stop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

struct ActiveTcpRelay {
    to_remote_tx: Option<mpsc::Sender<Vec<u8>>>,
    from_remote_rx: mpsc::Receiver<Vec<u8>>,
    pending_tx: Vec<u8>,
    pending_offset: usize,
    remote_closed: bool,
    upload_bytes: Arc<AtomicU64>,
    download_bytes: Arc<AtomicU64>,
}

struct CachedRegistry {
    generation: u64,
    registry: Arc<OutboundRegistry>,
}

enum RouteDecision {
    Reject {
        rule_priority: Option<u32>,
    },
    Outbound {
        outbound: Arc<dyn Outbound>,
        fallback: Option<(Arc<dyn Outbound>, String)>,
        chain: Vec<String>,
        rule_priority: Option<u32>,
    },
}

/// Records a connection update in the decision log (always) and publishes it
/// to telemetry subscribers (only when someone listens).
fn emit_conn(hub: &TelemetryHub, generation: u64, summary: IpcConnectionSummary) {
    DecisionLog::global().update(&summary);
    if !summary.is_active {
        // Connection log (ADR-0020); a no-op unless the user turned it on.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        crate::logfile::connection(&crate::logfile::ConnRecord {
            host: if summary.host.is_empty() {
                summary.dst_ip.clone().unwrap_or_default()
            } else {
                summary.host.clone()
            },
            port: summary.dst_port,
            udp: summary.is_udp,
            rule: summary.rule_priority,
            chain: summary.outbound_chain.clone(),
            up: summary.upload_bytes,
            down: summary.download_bytes,
            ms: now.saturating_sub(summary.started_at_ms),
            error: summary.error_reason.clone(),
        });
    }
    if hub.subscriber_count() > 0 {
        hub.publish(IpcEvent::ConnectionBatch {
            generation,
            events: vec![summary],
        });
    }
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn effective_dns_config(loaded: Option<&LoadedGeneration>) -> RuntimeDnsConfig {
    let mut cfg = loaded
        .map(|g| g.profile.dns.clone())
        .unwrap_or_else(|| RuntimeDnsConfig {
            fake_ip_enabled: true,
            ..Default::default()
        });
    if cfg.direct_servers.is_empty() {
        cfg.direct_servers = DEFAULT_DNS_SERVERS
            .iter()
            .map(|s| (*s).to_string())
            .collect();
    }
    if cfg.proxy_servers.is_empty() {
        cfg.proxy_servers = vec!["1.1.1.1:53".to_string(), "8.8.8.8:53".to_string()];
    }
    cfg
}

fn resolve_registry(
    loaded: &LoadedGeneration,
    cache: &mut Option<CachedRegistry>,
) -> Arc<OutboundRegistry> {
    if let Some(c) = cache.as_ref()
        && c.generation == loaded.generation
    {
        return Arc::clone(&c.registry);
    }
    let reg = Arc::new(OutboundRegistry::from_runtime_profile(&loaded.profile));
    *cache = Some(CachedRegistry {
        generation: loaded.generation,
        registry: Arc::clone(&reg),
    });
    reg
}

fn pick_group_outbound(
    loaded: &LoadedGeneration,
    selections: &SelectionStore,
    registry: &OutboundRegistry,
    group_idx: u32,
) -> (Arc<dyn Outbound>, Vec<String>) {
    let mut current_idx = group_idx as usize;
    let mut chain = Vec::new();

    for _hop in 0..4 {
        let Some(group) = loaded.profile.groups.get(current_idx) else {
            return (Arc::new(DirectOutbound), vec!["DIRECT".to_string()]);
        };
        chain.push(group.name.clone());

        // Fuse synthetic groups (`FUSE:<device>`) route directly to FuseClientTunnel (M4.16).
        if let Some(ob) = crate::fuse::FuseRuntime::global().outbound_for_target(&group.name) {
            return (ob, chain);
        }

        // Smart groups pick their node per connection (M4.12, ADR-0017).
        if group.strategy == aether_runtime::GroupStrategy::SmartAuto {
            let rt = crate::smart::runtime::SmartRuntime::global();
            rt.ensure_installed(loaded);
            if rt.is_smart_group(&group.id) {
                return (
                    Arc::new(crate::smart::measure::SmartGroupOutbound::new(
                        group.id.clone(),
                        chain.clone(),
                    )),
                    chain,
                );
            }
        }

        let selected_id = selections.selected(&group.id).or_else(|| {
            selections.selected(&group.name).or_else(|| {
                group.members.iter().find_map(|m| match m {
                    GroupMember::Node(id) => Some(id.clone()),
                    GroupMember::Group(id) => Some(id.clone()),
                    GroupMember::BuiltIn(BuiltInTarget::Direct) => Some("DIRECT".to_string()),
                    _ => None,
                })
            })
        });

        if let Some(target_id) = selected_id {
            if target_id.eq_ignore_ascii_case("DIRECT") {
                chain.push("DIRECT".to_string());
                return (Arc::new(DirectOutbound), chain);
            }
            if let Some(ob) = crate::fuse::FuseRuntime::global().outbound_for_target(&target_id) {
                chain.push(target_id);
                return (ob, chain);
            }
            if let Some(ob) = registry.get(&target_id) {
                chain.push(target_id);
                return (ob, chain);
            }
            if let Some(node) = loaded.profile.nodes.iter().find(|n| n.name == target_id)
                && let Some(ob) = registry.get(&node.id)
            {
                chain.push(node.name.clone());
                return (ob, chain);
            }
            // If selected target is another policy group (e.g. AI -> Proxy), follow it!
            if let Some(next_idx) = loaded.profile.groups.iter().position(|g| {
                g.id.eq_ignore_ascii_case(&target_id) || g.name.eq_ignore_ascii_case(&target_id)
            }) && next_idx != current_idx
            {
                current_idx = next_idx;
                continue;
            }
        }
        break;
    }

    // Fallback to first usable node in the profile, or Direct if none exist.
    for node in &loaded.profile.nodes {
        if let Some(ob) = registry.get(&node.id) {
            chain.push(node.name.clone());
            return (ob, chain);
        }
    }
    (Arc::new(DirectOutbound), vec!["DIRECT".to_string()])
}

fn pick_fallback_outbound(
    loaded: &LoadedGeneration,
    registry: &OutboundRegistry,
    primary_chain: &[String],
) -> Option<(Arc<dyn Outbound>, String)> {
    let primary_id = primary_chain.last().map(String::as_str).unwrap_or("");
    if primary_id.eq_ignore_ascii_case("DIRECT")
        || primary_chain
            .iter()
            .any(|c| c.get(..5).is_some_and(|p| p.eq_ignore_ascii_case("FUSE:")))
    {
        return None;
    }
    for node in &loaded.profile.nodes {
        if node.id != primary_id
            && node.name != primary_id
            && let Some(ob) = registry.get(&node.id)
        {
            return Some((ob, format!("fallback:{}", node.name)));
        }
    }
    None
}

fn decide_route(
    generations: &GenerationStore,
    selections: &Arc<SelectionStore>,
    registry_cache: &mut Option<CachedRegistry>,
    tailscale: Option<&Arc<crate::tailscale::TailscaleManager>>,
    host: Option<&str>,
    dst_ip: IpAddr,
    meta: ConnMeta,
) -> (u64, RouteDecision, IpcRouteKind) {
    // Native Tailscale / Headscale routing (100.64.0.0/10, advertised subnets like
    // 192.168.x.0/24, *.ts.net MagicDNS, or configured Exit Node) takes precedence
    // over normal proxy rules so home soft routers & tailnet peers always work alongside
    // overseas proxy nodes (ADR-0011).
    if let Some(ts) = tailscale
        && (ts.should_route_ip(dst_ip)
            || host.is_some_and(|h| h.to_ascii_lowercase().ends_with(".ts.net")))
    {
        let gen_id = generations.current().map_or(0, |g| g.generation);
        return (
            gen_id,
            RouteDecision::Outbound {
                outbound: Arc::new(crate::tailscale::TailscaleOutbound(Arc::clone(ts))),
                fallback: None,
                chain: vec!["Tailscale".to_string()],
                rule_priority: None,
            },
            IpcRouteKind::Tailscale,
        );
    }

    // Fuse mesh domains (`<device>.fuse`) and virtual IPs (`100.127.0.0/16`) always
    // route to their FuseClientTunnel regardless of Global/Direct mode overrides (M4.16).
    if let Some(h) = host
        && let Some(dev_id) = crate::fuse::parse_fuse_domain(h)
    {
        let target_id = format!("FUSE:{dev_id}");
        if let Some(ob) = crate::fuse::FuseRuntime::global().outbound_for_target(&target_id) {
            let gen_id = generations.current().map_or(0, |g| g.generation);
            return (
                gen_id,
                RouteDecision::Outbound {
                    outbound: ob,
                    fallback: None,
                    chain: vec![target_id],
                    rule_priority: None,
                },
                IpcRouteKind::Rules,
            );
        }
    }
    if let IpAddr::V4(v4) = dst_ip
        && let Some((target_id, ob)) =
            crate::fuse::FuseRuntime::global().outbound_for_virtual_ip(v4)
    {
        let gen_id = generations.current().map_or(0, |g| g.generation);
        return (
            gen_id,
            RouteDecision::Outbound {
                outbound: ob,
                fallback: None,
                chain: vec![target_id],
                rule_priority: None,
            },
            IpcRouteKind::Rules,
        );
    }

    // A Fake-IP range address with no host: this tunnel never handed it out
    // (the pool reverse-maps every address it allocated), so it is an upstream
    // device's Fake-IP, e.g. a soft router's transparent gateway. Only that
    // device can carry it (ADR-0016).
    if host.is_none() && is_fake_ip(dst_ip) {
        let gen_id = generations.current().map_or(0, |g| g.generation);
        return (
            gen_id,
            RouteDecision::Outbound {
                outbound: Arc::new(DirectOutbound),
                fallback: None,
                chain: vec!["DIRECT".to_string()],
                rule_priority: None,
            },
            IpcRouteKind::UpstreamFakeIp,
        );
    }

    let Some(loaded) = generations.current() else {
        return (
            0,
            RouteDecision::Outbound {
                outbound: Arc::new(DirectOutbound),
                fallback: None,
                chain: vec!["DIRECT".to_string()],
                rule_priority: None,
            },
            IpcRouteKind::NoProfile,
        );
    };

    // Loop guard: connections targeting any configured proxy node's own server
    // (e.g. latency probes or subscription refreshes) MUST always go DIRECT.
    let targets_proxy_server = loaded.profile.nodes.iter().any(|n| {
        host.is_some_and(|h| n.server.eq_ignore_ascii_case(h))
            || n.server.parse::<IpAddr>().ok() == Some(dst_ip)
    });
    if targets_proxy_server {
        return (
            loaded.generation,
            RouteDecision::Outbound {
                outbound: Arc::new(DirectOutbound),
                fallback: None,
                chain: vec!["DIRECT".to_string()],
                rule_priority: None,
            },
            IpcRouteKind::ProxyServerBypass,
        );
    }

    // Per-network override (ADR-0019): new connections only.
    if let Some(ov) = crate::netpolicy::NetworkPolicyState::global().apply(&loaded, selections)
        && let Some(mode) = &ov.mode
    {
        let routed = match mode {
            crate::netpolicy::ModeOverride::Direct => RoutedOutbound {
                outbound: Arc::new(DirectOutbound),
                chain: vec!["DIRECT".to_string()],
                fallback: None,
            },
            crate::netpolicy::ModeOverride::Global(idx) => {
                let reg = resolve_registry(&loaded, registry_cache);
                let (outbound, chain) = pick_group_outbound(&loaded, selections, &reg, *idx);
                let fallback = if outbound.is_smart_group() {
                    None
                } else {
                    pick_fallback_outbound(&loaded, &reg, &chain)
                };
                RoutedOutbound {
                    outbound,
                    chain,
                    fallback,
                }
            }
        };
        let mut chain = vec![ov.label()];
        chain.extend(routed.chain);
        return (
            loaded.generation,
            RouteDecision::Outbound {
                outbound: routed.outbound,
                fallback: routed.fallback,
                chain,
                rule_priority: None,
            },
            IpcRouteKind::Rules,
        );
    }

    let ip_for_match = if is_fake_ip(dst_ip) {
        None
    } else {
        Some(dst_ip)
    };
    let hit = match loaded.matcher.decide_input(&meta.input(host, ip_for_match)) {
        MatchDecision::Decided(h) => h,
        MatchDecision::NeedResolve(best) => {
            // A resolving IP-CIDR / GEOIP rule could still win (ARULE_FORMAT §4.2):
            // finish the decision at dial time so DNS never blocks the pump.
            let Some(h) = host else {
                return (
                    loaded.generation,
                    route_from_hit(&loaded, selections, registry_cache, best),
                    IpcRouteKind::Rules,
                );
            };
            let reg = resolve_registry(&loaded, registry_cache);
            let router_loaded = Arc::clone(&loaded);
            let router_selections = Arc::clone(selections);
            let router: HitRouter =
                Box::new(move |hit| hit_to_routed(&router_loaded, &router_selections, &reg, hit));
            let outbound = ResolveThenRouteOutbound::new(
                Arc::clone(&loaded),
                h.to_string(),
                best,
                router,
                default_rule_resolver(),
            )
            .with_meta(meta);
            return (
                loaded.generation,
                RouteDecision::Outbound {
                    outbound: Arc::new(outbound),
                    fallback: None,
                    chain: vec!["RULE-RESOLVE".to_string()],
                    rule_priority: None,
                },
                IpcRouteKind::Rules,
            );
        }
    };
    (
        loaded.generation,
        route_from_hit(&loaded, selections, registry_cache, hit),
        IpcRouteKind::Rules,
    )
}

/// Maps a final hit to the outbound, telemetry chain and failover target.
/// `None` means the hit rejects the connection.
fn hit_to_routed(
    loaded: &LoadedGeneration,
    selections: &SelectionStore,
    reg: &Arc<OutboundRegistry>,
    hit: MatchHit,
) -> Option<RoutedOutbound> {
    match hit.action {
        Action::Reject | Action::RejectDrop => None,
        Action::Direct => Some(RoutedOutbound {
            outbound: Arc::new(DirectOutbound),
            chain: vec!["DIRECT".to_string()],
            fallback: None,
        }),
        Action::ProxyGroup(group_idx) => {
            let (outbound, chain) = pick_group_outbound(loaded, selections, reg, group_idx);
            // A smart group retries on its own nodes; no extra fallback.
            let smart = outbound.is_smart_group();
            let fallback = if smart {
                None
            } else {
                pick_fallback_outbound(loaded, reg, &chain)
            };
            Some(RoutedOutbound {
                outbound,
                chain,
                fallback,
            })
        }
    }
}

fn route_from_hit(
    loaded: &LoadedGeneration,
    selections: &SelectionStore,
    registry_cache: &mut Option<CachedRegistry>,
    hit: MatchHit,
) -> RouteDecision {
    let routed = match hit.action {
        Action::Reject | Action::RejectDrop => None,
        Action::Direct => Some(RoutedOutbound {
            outbound: Arc::new(DirectOutbound),
            chain: vec!["DIRECT".to_string()],
            fallback: None,
        }),
        Action::ProxyGroup(_) => {
            let reg = resolve_registry(loaded, registry_cache);
            hit_to_routed(loaded, selections, &reg, hit)
        }
    };
    match routed {
        None => RouteDecision::Reject {
            rule_priority: Some(hit.priority),
        },
        Some(r) => RouteDecision::Outbound {
            outbound: r.outbound,
            fallback: r.fallback,
            chain: r.chain,
            rule_priority: Some(hit.priority),
        },
    }
}

/// Runs the core async TUN packet pump over generic IP packet channels.
///
/// Works identically on iOS/macOS/Linux (bridged to a real TUN/utun fd by
/// [`spawn_tun_fd_pump`]) and in cross-platform unit tests on Windows.
pub async fn run_tun_pump(
    rx_from_tun: mpsc::Receiver<Vec<u8>>,
    tx_to_tun: mpsc::Sender<Vec<u8>>,
    tcp_stack: Arc<Mutex<TunTcpStack>>,
    generations: Arc<GenerationStore>,
    selections: Arc<SelectionStore>,
    telemetry_hub: Arc<TelemetryHub>,
    stop_rx: oneshot::Receiver<()>,
) {
    run_tun_pump_with_tailscale(
        rx_from_tun,
        tx_to_tun,
        tcp_stack,
        generations,
        selections,
        telemetry_hub,
        None,
        stop_rx,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
pub async fn run_tun_pump_with_tailscale(
    mut rx_from_tun: mpsc::Receiver<Vec<u8>>,
    tx_to_tun: mpsc::Sender<Vec<u8>>,
    tcp_stack: Arc<Mutex<TunTcpStack>>,
    generations: Arc<GenerationStore>,
    selections: Arc<SelectionStore>,
    telemetry_hub: Arc<TelemetryHub>,
    tailscale: Option<Arc<crate::tailscale::TailscaleManager>>,
    mut stop_rx: oneshot::Receiver<()>,
) {
    let dns_engine = Arc::new(DnsEngine::new());
    let udp_sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_UDP_TASKS));
    let dns_sem = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_DNS_TASKS));
    let mut registry_cache: Option<CachedRegistry> = None;
    let mut relays: HashMap<SocketHandle, ActiveTcpRelay> = HashMap::new();
    let total_up = Arc::new(AtomicU64::new(0));
    let total_down = Arc::new(AtomicU64::new(0));
    let mut prev_up: u64 = 0;
    let mut prev_down: u64 = 0;

    let start_instant = Instant::now();
    let mut poll_tick = tokio::time::interval(TCP_POLL_INTERVAL);
    poll_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut stats_tick = tokio::time::interval(Duration::from_secs(1));
    stats_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut scratch = vec![0u8; 16 * 1024];
    let mut dns_generation: u64 = u64::MAX;

    loop {
        tokio::select! {
            _ = &mut stop_rx => {
                break;
            }
            maybe_pkt = rx_from_tun.recv() => {
                let Some(pkt) = maybe_pkt else {
                    break;
                };
                // New generation: apply its DNS settings (ADR-0016).
                if let Some(g) = generations.current()
                    && g.generation != dns_generation
                {
                    dns_generation = g.generation;
                    if crate::dns::fake_ip::set_fake_ip_range(g.profile.dns.fake_ip_range.as_deref()) {
                        dns_engine.fake_ip.clear();
                    }
                    crate::outbound::set_active_dns_config(Some(Arc::new(g.profile.dns.clone())));
                }
                let Some(meta) = parse_ip_meta(&pkt) else {
                    continue;
                };

                // 1. Handle UDP DNS packets (dst_port == 53)
                if meta.proto == IP_PROTO_UDP
                    && let Some((src_sa, dst_sa, payload)) = parse_udp_datagram(&pkt)
                    && dst_sa.port() == 53
                {
                    if let (SocketAddr::V4(src_v4), SocketAddr::V4(dst_v4)) = (src_sa, dst_sa) {
                        let loaded = generations.current();
                        let dns_cfg = effective_dns_config(loaded.as_deref());
                        let matcher = loaded.as_ref().map(|g| &g.matcher);

                        // CRITICAL for iOS NEPacketTunnelProvider: proxy node server hostnames
                        // MUST bypass Fake-IP and resolve directly to real IPs so outbound dials
                        // never loop back into 198.18.0.0/15.
                        let is_proxy_server_host = crate::dns::parse_question(payload)
                            .and_then(|q| {
                                loaded.as_ref().map(|g| {
                                    g.profile
                                        .nodes
                                        .iter()
                                        .any(|n| n.server.eq_ignore_ascii_case(&q.qname))
                                })
                            })
                            .unwrap_or(false);

                        let outcome = if is_proxy_server_host {
                            Some(DnsHandleOutcome::NeedsUpstream {
                                use_proxy_dns: false,
                                qname: String::new(),
                            })
                        } else {
                            dns_engine.classify_query(payload, matcher, &dns_cfg)
                        };

                        if let Some(outcome) = outcome {
                            match outcome {
                                DnsHandleOutcome::Synthetic(resp_wire) => {
                                    if let Some(reply_pkt) = build_ipv4_udp_packet(dst_v4, src_v4, &resp_wire) {
                                        let _ = tx_to_tun.try_send(reply_pkt);
                                    }
                                }
                                DnsHandleOutcome::NeedsUpstream { use_proxy_dns, .. } => {
                                    if let Ok(permit) = Arc::clone(&dns_sem).try_acquire_owned() {
                                        let dns_ref = Arc::clone(&dns_engine);
                                        let tx_clone = tx_to_tun.clone();
                                        let query_owned = payload.to_vec();
                                        let qname = crate::dns::parse_question(payload)
                                            .map(|q| q.qname)
                                            .unwrap_or_default();
                                        let servers = DnsEngine::upstream_servers(
                                            &dns_cfg,
                                            &qname,
                                            use_proxy_dns,
                                        );
                                        tokio::spawn(async move {
                                            let _permit = permit;
                                            if let Ok(resp_wire) = dns_ref
                                                .resolve_upstream(&query_owned, &servers, None)
                                                .await
                                                && let Some(reply_pkt) =
                                                    build_ipv4_udp_packet(dst_v4, src_v4, &resp_wire)
                                            {
                                                let _ = tx_clone.try_send(reply_pkt);
                                            }
                                        });
                                    }
                                }
                            }
                        }
                    }
                    continue;
                }

                // 2. Handle TCP packets via smoltcp TunTcpStack
                if meta.proto == IP_PROTO_TCP {
                    let now_ms = start_instant.elapsed().as_millis() as i64;
                    let (tx_pkts, accepted) = {
                        let Ok(mut stack) = tcp_stack.lock() else { continue };
                        let _ = stack.inject_packet(pkt);
                        let pkts = stack.poll(now_ms);
                        let mut flows = Vec::new();
                        while let Some(flow) = stack.next_accepted() {
                            flows.push(flow);
                        }
                        (pkts, flows)
                    };

                    for out_pkt in tx_pkts {
                        let _ = tx_to_tun.try_send(out_pkt);
                    }

                    for flow in accepted {
                        let domain = if is_fake_ip(flow.dst.ip()) {
                            dns_engine.fake_ip.lookup_host(flow.dst.ip())
                        } else {
                            None
                        };
                        let host_display = domain
                            .clone()
                            .unwrap_or_else(|| flow.dst.ip().to_string());
                        let target = match domain.clone() {
                            Some(d) => TargetAddr::Domain(d, flow.dst.port()),
                            None => TargetAddr::Ip(flow.dst),
                        };
                        let (gen_id, route, route_kind) = decide_route(
                            &generations,
                            &selections,
                            &mut registry_cache,
                            tailscale.as_ref(),
                            domain.as_deref(),
                            flow.dst.ip(),
                            ConnMeta::new(flow.dst.port(), Network::Tcp),
                        );

                        let conn_id = DecisionLog::global().next_conn_id();
                        let started_at_ms = now_epoch_ms();
                        {
                            let (initial_chain, initial_priority) = match &route {
                                RouteDecision::Reject { rule_priority } => {
                                    (vec!["REJECT".to_string()], *rule_priority)
                                }
                                RouteDecision::Outbound { chain, rule_priority, .. } => {
                                    (chain.clone(), *rule_priority)
                                }
                            };
                            DecisionLog::global().begin(
                                gen_id,
                                IpcConnectionSummary {
                                    conn_id,
                                    started_at_ms,
                                    host: host_display.clone(),
                                    dst_ip: Some(flow.dst.ip().to_string()),
                                    dst_port: flow.dst.port(),
                                    is_udp: false,
                                    dns_ms: 0,
                                    handshake_ms: 0,
                                    rule_priority: initial_priority,
                                    outbound_chain: initial_chain,
                                    upload_bytes: 0,
                                    download_bytes: 0,
                                    is_active: true,
                                    error_reason: None,
                                },
                                if domain.is_some() {
                                    IpcHostSource::FakeIpReverse
                                } else {
                                    IpcHostSource::IpLiteral
                                },
                                route_kind,
                            );
                        }

                        match route {
                            RouteDecision::Reject { rule_priority } => {
                                if let Ok(mut stack) = tcp_stack.lock() {
                                    stack.close_tcp(flow.handle);
                                }
                                emit_conn(&telemetry_hub, gen_id, IpcConnectionSummary {
                                            conn_id,
                                            started_at_ms,
                                            host: host_display,
                                            dst_ip: Some(flow.dst.ip().to_string()),
                                            dst_port: flow.dst.port(),
                                            is_udp: false,
                                            dns_ms: 0,
                                            handshake_ms: 0,
                                            rule_priority,
                                            outbound_chain: vec!["REJECT".to_string()],
                                            upload_bytes: 0,
                                            download_bytes: 0,
                                            is_active: false,
                                            error_reason: Some("rejected by rule".to_string()),
                                        });
                            }
                            RouteDecision::Outbound {
                                outbound,
                                fallback,
                                mut chain,
                                mut rule_priority,
                            } => {
                                // HTTPS decryption sits after routing (ADR-0022):
                                // the chosen node still carries the connection.
                                let mitm = MitmRuntime::global();
                                let port = flow.dst.port();
                                let outbound = mitm.wrap_current_traced(
                                    &generations,
                                    outbound,
                                    domain.as_deref(),
                                    port,
                                    Some(conn_id),
                                );
                                let fallback = fallback.map(|(ob, label)| {
                                    (
                                        mitm.wrap_current_traced(
                                            &generations,
                                            ob,
                                            domain.as_deref(),
                                            port,
                                            Some(conn_id),
                                        ),
                                        label,
                                    )
                                });
                                let (to_remote_tx, mut to_remote_rx) =
                                    mpsc::channel::<Vec<u8>>(FLOW_CHANNEL_CAP);
                                let (from_remote_tx, from_remote_rx) =
                                    mpsc::channel::<Vec<u8>>(FLOW_CHANNEL_CAP);
                                let conn_up = Arc::new(AtomicU64::new(0));
                                let conn_down = Arc::new(AtomicU64::new(0));

                                relays.insert(
                                    flow.handle,
                                    ActiveTcpRelay {
                                        to_remote_tx: Some(to_remote_tx),
                                        from_remote_rx,
                                        pending_tx: Vec::new(),
                                        pending_offset: 0,
                                        remote_closed: false,
                                        upload_bytes: Arc::clone(&conn_up),
                                        download_bytes: Arc::clone(&conn_down),
                                    },
                                );

                                let hub_clone = Arc::clone(&telemetry_hub);
                                let total_up_clone = Arc::clone(&total_up);
                                let total_down_clone = Arc::clone(&total_down);
                                let dst_ip_str = flow.dst.ip().to_string();
                                let dst_port = flow.dst.port();

                                tokio::spawn(async move {
                                    let dial_start = Instant::now();
                                    let mut dial_res = tokio::time::timeout(
                                        DIAL_TIMEOUT,
                                        outbound.dial_tcp(&target, None),
                                    )
                                    .await;
                                    // Transparent automatic failover: if primary proxy dial fails
                                    // or times out, seamlessly retry once on a healthy fallback node.
                                    if !matches!(dial_res, Ok(Ok(_)))
                                        && let Some((fb_ob, fb_label)) = fallback
                                    {
                                        let fb_res = tokio::time::timeout(
                                            Duration::from_secs(5),
                                            fb_ob.dial_tcp(&target, None),
                                        )
                                        .await;
                                        if matches!(fb_res, Ok(Ok(_))) {
                                            chain.push(fb_label);
                                            dial_res = fb_res;
                                            DecisionLog::global().set_fallback_used(conn_id);
                                        }
                                    }
                                    let handshake_ms = u32::try_from(dial_start.elapsed().as_millis())
                                        .unwrap_or(u32::MAX);
                                    if let Some((final_chain, final_priority)) = outbound.route_detail() {
                                        chain = final_chain;
                                        if final_priority.is_some() {
                                            rule_priority = final_priority;
                                        }
                                    }
                                    if let Some(smart) = outbound.smart_trace() {
                                        DecisionLog::global().set_smart(conn_id, smart.to_ipc());
                                    }
                                    if let Some((resolve, fallback_used)) = outbound.resolve_trace() {
                                        DecisionLog::global().set_resolve(conn_id, resolve);
                                        if fallback_used {
                                            DecisionLog::global().set_fallback_used(conn_id);
                                        }
                                    }

                                    let mut stream = match dial_res {
                                        Ok(Ok(s)) => s,
                                        Ok(Err(e)) => {
                                            emit_conn(&hub_clone, gen_id, IpcConnectionSummary {
                                                        conn_id,
                                                        started_at_ms,
                                                        host: host_display,
                                                        dst_ip: Some(dst_ip_str),
                                                        dst_port,
                                                        is_udp: false,
                                                        dns_ms: 0,
                                                        handshake_ms,
                                                        rule_priority,
                                                        outbound_chain: chain,
                                                        upload_bytes: 0,
                                                        download_bytes: 0,
                                                        is_active: false,
                                                        error_reason: Some(e.to_string()),
                                                    });
                                            return;
                                        }
                                        Err(_) => {
                                            emit_conn(&hub_clone, gen_id, IpcConnectionSummary {
                                                        conn_id,
                                                        started_at_ms,
                                                        host: host_display,
                                                        dst_ip: Some(dst_ip_str),
                                                        dst_port,
                                                        is_udp: false,
                                                        dns_ms: 0,
                                                        handshake_ms,
                                                        rule_priority,
                                                        outbound_chain: chain,
                                                        upload_bytes: 0,
                                                        download_bytes: 0,
                                                        is_active: false,
                                                        error_reason: Some("dial timed out".to_string()),
                                                    });
                                            return;
                                        }
                                    };

                                    emit_conn(&hub_clone, gen_id, IpcConnectionSummary {
                                                conn_id,
                                                started_at_ms,
                                                host: host_display.clone(),
                                                dst_ip: Some(dst_ip_str.clone()),
                                                dst_port,
                                                is_udp: false,
                                                dns_ms: 0,
                                                handshake_ms,
                                                rule_priority,
                                                outbound_chain: chain.clone(),
                                                upload_bytes: 0,
                                                download_bytes: 0,
                                                is_active: true,
                                                error_reason: None,
                                            });

                                    let mut read_buf = vec![0u8; 8 * 1024];
                                    let mut local_eof = false;

                                    loop {
                                        tokio::select! {
                                            maybe_up = to_remote_rx.recv(), if !local_eof => {
                                                match maybe_up {
                                                    Some(data) => {
                                                        let len = data.len() as u64;
                                                        if !matches!(
                                                            tokio::time::timeout(
                                                                TCP_IDLE_TIMEOUT,
                                                                stream.write_all(&data),
                                                            )
                                                            .await,
                                                            Ok(Ok(()))
                                                        ) {
                                                            break;
                                                        }
                                                        conn_up.fetch_add(len, Ordering::Relaxed);
                                                        total_up_clone.fetch_add(len, Ordering::Relaxed);
                                                    }
                                                    None => {
                                                        local_eof = true;
                                                        let _ = stream.shutdown().await;
                                                    }
                                                }
                                            }
                                            res = tokio::time::timeout(
                                                TCP_IDLE_TIMEOUT,
                                                stream.read(&mut read_buf),
                                            ) => {
                                                match res {
                                                    Ok(Ok(0)) | Ok(Err(_)) | Err(_) => {
                                                        break;
                                                    }
                                                    Ok(Ok(n)) => {
                                                        let len = n as u64;
                                                        conn_down.fetch_add(len, Ordering::Relaxed);
                                                        total_down_clone.fetch_add(len, Ordering::Relaxed);
                                                        if from_remote_tx.send(read_buf[..n].to_vec()).await.is_err() {
                                                            break;
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }

                                    emit_conn(&hub_clone, gen_id, IpcConnectionSummary {
                                                conn_id,
                                                started_at_ms,
                                                host: host_display,
                                                dst_ip: Some(dst_ip_str),
                                                dst_port,
                                                is_udp: false,
                                                dns_ms: 0,
                                                handshake_ms,
                                                rule_priority,
                                                outbound_chain: chain,
                                                upload_bytes: conn_up.load(Ordering::Relaxed),
                                                download_bytes: conn_down.load(Ordering::Relaxed),
                                                is_active: false,
                                                error_reason: None,
                                            });
                                });
                            }
                        }
                    }
                    continue;
                }

                // 3. Bounded non-DNS IPv4 UDP forwarding (skip UDP/443 QUIC so browsers
                // fall back to TCP/TLS without spawning per-packet UDP socket storms that
                // trigger iOS 50 MiB Jetsam OOM kills).
                // Dropping UDP/443 also keeps hosts listed for HTTPS decryption on TCP,
                // where they can be decrypted; no per-host QUIC check is needed (ADR-0022).
                if meta.proto == IP_PROTO_UDP
                    && let Some((src_sa, dst_sa, payload)) = parse_udp_datagram(&pkt)
                    && dst_sa.port() != 443
                    && let (SocketAddr::V4(src_v4), SocketAddr::V4(dst_v4)) = (src_sa, dst_sa)
                    && let Ok(permit) = Arc::clone(&udp_sem).try_acquire_owned()
                {
                    let domain = if is_fake_ip(dst_sa.ip()) {
                        dns_engine.fake_ip.lookup_host(dst_sa.ip())
                    } else {
                        None
                    };
                    let target = match domain.clone() {
                        Some(d) => TargetAddr::Domain(d, dst_sa.port()),
                        None => TargetAddr::Ip(dst_sa),
                    };
                    let (_, route, _) = decide_route(
                        &generations,
                        &selections,
                        &mut registry_cache,
                        tailscale.as_ref(),
                        domain.as_deref(),
                        dst_sa.ip(),
                        ConnMeta::new(dst_sa.port(), Network::Udp),
                    );
                    if let RouteDecision::Outbound { outbound, .. } = route {
                        let payload_owned = payload.to_vec();
                        let tx_clone = tx_to_tun.clone();
                        tokio::spawn(async move {
                            let _permit = permit;
                            if let Ok(Ok(udp_sock)) = tokio::time::timeout(
                                Duration::from_secs(2),
                                outbound.dial_udp(&target),
                            )
                            .await
                            {
                                let _ = udp_sock.send_to(&payload_owned, &target).await;
                                let mut buf = vec![0u8; 2048];
                                if let Ok(Ok((n, _))) = tokio::time::timeout(
                                    Duration::from_secs(2),
                                    udp_sock.recv_from(&mut buf),
                                )
                                .await
                                    && let Some(reply_pkt) =
                                        build_ipv4_udp_packet(dst_v4, src_v4, &buf[..n])
                                {
                                    let _ = tx_clone.try_send(reply_pkt);
                                }
                            }
                        });
                    }
                }
            }
            _ = poll_tick.tick() => {
                if relays.is_empty() {
                    continue;
                }
                let now_ms = start_instant.elapsed().as_millis() as i64;
                let tx_pkts = {
                    let Ok(mut stack) = tcp_stack.lock() else { continue };
                    let mut dead_handles = Vec::new();

                    for (&handle, relay) in &mut relays {
                        if !stack.contains_handle(handle) {
                            dead_handles.push(handle);
                            continue;
                        }
                        // Drain bytes from smoltcp -> remote
                        if let Some(tx) = &relay.to_remote_tx {
                            while stack.can_recv(handle) {
                                let n = stack.recv_tcp(handle, &mut scratch);
                                if n == 0 {
                                    break;
                                }
                                if tx.try_send(scratch[..n].to_vec()).is_err() {
                                    break;
                                }
                            }
                            if !stack.may_recv(handle) {
                                relay.to_remote_tx = None;
                            }
                        }

                        // Drain bytes from remote -> smoltcp
                        loop {
                            if relay.pending_offset < relay.pending_tx.len() {
                                if !stack.can_send(handle) {
                                    break;
                                }
                                let sent = stack.send_tcp(handle, &relay.pending_tx[relay.pending_offset..]);
                                if sent == 0 {
                                    break;
                                }
                                relay.pending_offset += sent;
                                if relay.pending_offset >= relay.pending_tx.len() {
                                    relay.pending_tx.clear();
                                    relay.pending_offset = 0;
                                }
                            } else if !relay.remote_closed {
                                match relay.from_remote_rx.try_recv() {
                                    Ok(chunk) => {
                                        relay.pending_tx = chunk;
                                        relay.pending_offset = 0;
                                    }
                                    Err(mpsc::error::TryRecvError::Empty) => break,
                                    Err(mpsc::error::TryRecvError::Disconnected) => {
                                        relay.remote_closed = true;
                                        stack.close_tcp(handle);
                                        break;
                                    }
                                }
                            } else {
                                break;
                            }
                        }

                        if stack.is_closed(handle) {
                            dead_handles.push(handle);
                        }
                    }

                    let pkts = stack.poll(now_ms);
                    // Prune closed sockets and remove BOTH previously-closed and
                    // newly-pruned handles from `relays` so we NEVER index a removed
                    // `SocketHandle` on the next tick (prevents iOS Extension panic!).
                    let pruned_handles = stack.prune_closed();
                    for h in dead_handles {
                        relays.remove(&h);
                    }
                    for h in pruned_handles {
                        relays.remove(&h);
                    }
                    pkts
                };

                for out_pkt in tx_pkts {
                    let _ = tx_to_tun.try_send(out_pkt);
                }
            }
            _ = stats_tick.tick() => {
                if telemetry_hub.subscriber_count() > 0 {
                    let cur_up = total_up.load(Ordering::Relaxed);
                    let cur_down = total_down.load(Ordering::Relaxed);
                    let up_bps = cur_up.saturating_sub(prev_up);
                    let down_bps = cur_down.saturating_sub(prev_down);
                    prev_up = cur_up;
                    prev_down = cur_down;
                    telemetry_hub.publish(IpcEvent::TrafficTick {
                        timestamp_ms: now_epoch_ms(),
                        upload_bps: up_bps,
                        download_bps: down_bps,
                        total_upload_bytes: cur_up,
                        total_download_bytes: cur_down,
                        active_connections: relays.len() as u32,
                        memory_footprint_bytes: crate::trace::memory_footprint(),
                        active_group_score: 100,
                    });
                }
            }
        }
    }

    // Touch unused fields cleanly so struct stays tidy across platforms.
    for (_, r) in relays {
        let _ = (r.upload_bytes, r.download_bytes);
    }
}

/// Spawns the OS `tun_fd` reader/writer threads (on Unix/iOS/macOS/Linux) and
/// attaches them to [`run_tun_pump`] on the provided Tokio runtime handle.
pub fn spawn_tun_fd_pump(
    tun_fd: i32,
    runtime: &tokio::runtime::Handle,
    tcp_stack: Arc<Mutex<TunTcpStack>>,
    generations: Arc<GenerationStore>,
    selections: Arc<SelectionStore>,
    telemetry_hub: Arc<TelemetryHub>,
    tailscale: Option<Arc<crate::tailscale::TailscaleManager>>,
) -> TunPumpHandle {
    let (stop_tx, stop_rx) = oneshot::channel();

    #[cfg(unix)]
    if tun_fd > 0 {
        use std::io::{Read, Write};
        use std::mem::ManuallyDrop;
        use std::os::unix::io::FromRawFd;

        let (rx_tx, rx_from_tun) = mpsc::channel::<Vec<u8>>(TUN_CHANNEL_CAP);
        let (tx_to_tun, mut tx_rx) = mpsc::channel::<Vec<u8>>(TUN_CHANNEL_CAP);

        // Dedicated reader thread for blocking `utun` / `tun` fd.
        let _ = std::thread::Builder::new()
            .name("aether-tun-rx".to_string())
            .spawn(move || {
                // SAFETY: `tun_fd` is a valid kernel `utun`/`tun` descriptor owned by
                // the host `NEPacketTunnelProvider` / VPN service. Wrapping in
                // `ManuallyDrop` ensures Rust never closes the OS-owned descriptor.
                #[allow(unsafe_code)]
                let mut file = ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(tun_fd) });
                let mut buf = vec![0u8; 65_536];
                loop {
                    match file.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            #[cfg(any(target_os = "ios", target_os = "macos"))]
                            let pkt = if n > 4 {
                                buf[4..n].to_vec()
                            } else {
                                continue;
                            };
                            #[cfg(not(any(target_os = "ios", target_os = "macos")))]
                            let pkt = buf[..n].to_vec();

                            if rx_tx.blocking_send(pkt).is_err() {
                                break;
                            }
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
            });

        // Dedicated writer thread for blocking `utun` / `tun` fd.
        let _ = std::thread::Builder::new()
            .name("aether-tun-tx".to_string())
            .spawn(move || {
                // SAFETY: Same OS-owned `utun`/`tun` fd wrapped in `ManuallyDrop` so
                // dropping never closes the descriptor. Concurrent `read` and `write`
                // on a Darwin `utun` / Linux `tun` fd is kernel-safe.
                #[allow(unsafe_code)]
                let mut file = ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(tun_fd) });
                #[cfg(any(target_os = "ios", target_os = "macos"))]
                let mut frame: Vec<u8> = Vec::with_capacity(2048);
                while let Some(pkt) = tx_rx.blocking_recv() {
                    if pkt.is_empty() {
                        continue;
                    }
                    #[cfg(any(target_os = "ios", target_os = "macos"))]
                    {
                        let ver = pkt[0] >> 4;
                        let af: [u8; 4] = match ver {
                            4 => [0, 0, 0, 2],  // AF_INET
                            6 => [0, 0, 0, 30], // AF_INET6 on Darwin
                            _ => continue,
                        };
                        frame.clear();
                        frame.extend_from_slice(&af);
                        frame.extend_from_slice(&pkt);
                        let _ = file.write_all(&frame);
                    }
                    #[cfg(not(any(target_os = "ios", target_os = "macos")))]
                    {
                        let _ = file.write_all(&pkt);
                    }
                }
            });

        runtime.spawn(run_tun_pump_with_tailscale(
            rx_from_tun,
            tx_to_tun,
            tcp_stack,
            generations,
            selections,
            telemetry_hub,
            tailscale,
            stop_rx,
        ));
    } else {
        let _ = (
            runtime,
            tcp_stack,
            generations,
            selections,
            telemetry_hub,
            tailscale,
            stop_rx,
        );
    }

    #[cfg(not(unix))]
    {
        let _ = (
            tun_fd,
            runtime,
            tcp_stack,
            generations,
            selections,
            telemetry_hub,
            tailscale,
            stop_rx,
        );
    }

    TunPumpHandle {
        stop_tx: Some(stop_tx),
    }
}

/// Helper to build an IPv4/UDP DNS query packet for deterministic pump tests.
#[doc(hidden)]
#[must_use]
pub fn build_test_dns_udp_packet(
    src: SocketAddrV4,
    dst: SocketAddrV4,
    dns_query: &[u8],
) -> Option<Vec<u8>> {
    let _ = Ipv4Addr::UNSPECIFIED;
    build_ipv4_udp_packet(src, dst, dns_query)
}
