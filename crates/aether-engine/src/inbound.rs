//! Local mixed-port HTTP + SOCKS5 inbound proxy server (ADR-0010, M4.5 T1).
//!
//! Default OFF (`enabled = false` allocates zero tasks and zero memory).
//! When enabled, listens on `127.0.0.1:<port>` (or `0.0.0.0:<port>` when
//! `allow_lan = true`), detects SOCKS5 (`0x05`) vs HTTP (`CONNECT` or plain
//! HTTP), applies optional URL/Header rewrite rules, and routes every outbound
//! connection through the active `GenerationStore` + `SelectionStore` + `OutboundRegistry`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use aether_ipc::{IpcConnectionSummary, IpcHostSource, IpcRouteKind};
use aether_rules::{Action, MatchDecision, MatchHit, Network};
use aether_runtime::{BuiltInTarget, GroupMember};
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use crate::EngineError;
use crate::generation::{GenerationStore, LoadedGeneration, SelectionStore};
use crate::http::{EngineConfig, HttpDialer, HttpRules, Mode, RuleChain, serve};
use crate::mitm::MitmRuntime;
use crate::outbound::BoxedStream;
use crate::outbound::{DirectOutbound, Outbound, OutboundRegistry, TargetAddr};
use crate::rewrite::RewriteRule;
use crate::route::{
    ConnMeta, HitRouter, ResolveThenRouteOutbound, RoutedOutbound, default_rule_resolver,
};
use crate::trace::DecisionLog;

/// Persisted local inbound configuration read from `shared/state/inbound.conf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalInboundConfig {
    pub enabled: bool,
    pub port: u16,
    pub allow_lan: bool,
    pub rewrite_rules: Vec<RewriteRule>,
}

impl LocalInboundConfig {
    /// Parses the lightweight `shared/state/inbound.conf` text format (zero JSON/serde deps).
    #[must_use]
    pub fn parse_conf(raw: &str) -> Self {
        let mut cfg = Self::default();
        for line in raw.lines() {
            let trimmed = line.trim();
            if let Some(v) = trimmed.strip_prefix("enabled=") {
                cfg.enabled = v.trim() == "true";
            } else if let Some(v) = trimmed.strip_prefix("port=") {
                if let Ok(p) = v.trim().parse::<u16>() {
                    cfg.port = p;
                }
            } else if let Some(v) = trimmed.strip_prefix("allow_lan=") {
                cfg.allow_lan = v.trim() == "true";
            } else if let Some(v) = trimmed.strip_prefix("rewrite=") {
                let parts: Vec<&str> = v.splitn(4, '\t').collect();
                if parts.len() >= 3
                    && let Some(action) =
                        crate::rewrite::parse_rewrite_action(parts[2], parts.get(3).copied())
                {
                    cfg.rewrite_rules.push(RewriteRule {
                        id: parts[0].to_string(),
                        pattern: parts[1].to_string(),
                        action,
                        enabled: true,
                    });
                }
            }
        }
        cfg
    }
}

impl Default for LocalInboundConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            port: 7890,
            allow_lan: false,
            rewrite_rules: Vec::new(),
        }
    }
}

/// Handle for a running local mixed HTTP/SOCKS5 inbound server.
pub struct MixedInboundHandle {
    pub local_addr: SocketAddr,
    stop_tx: Option<oneshot::Sender<()>>,
}

impl MixedInboundHandle {
    pub fn stop(&mut self) {
        if let Some(tx) = self.stop_tx.take() {
            let _ = tx.send(());
        }
    }
}

/// Starts the mixed HTTP + SOCKS5 inbound server on the given Tokio runtime handle.
pub async fn start_mixed_inbound(
    cfg: LocalInboundConfig,
    generations: Arc<GenerationStore>,
    selections: Arc<SelectionStore>,
) -> Result<MixedInboundHandle, EngineError> {
    let bind_ip = if cfg.allow_lan {
        IpAddr::V4(Ipv4Addr::UNSPECIFIED)
    } else {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    };
    let listener = TcpListener::bind(SocketAddr::new(bind_ip, cfg.port)).await?;
    let local_addr = listener.local_addr()?;
    let (stop_tx, mut stop_rx) = oneshot::channel::<()>();
    let rewrite_rules = Arc::new(HttpRules::from_legacy(&cfg.rewrite_rules));

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut stop_rx => break,
                res = listener.accept() => {
                    let Ok((stream, _peer)) = res else { continue };
                    let _ = stream.set_nodelay(true);
                    let gens = Arc::clone(&generations);
                    let sels = Arc::clone(&selections);
                    let rewrites = Arc::clone(&rewrite_rules);
                    tokio::spawn(async move {
                        let _ = handle_client(stream, gens, sels, rewrites).await;
                    });
                }
            }
        }
    });

    Ok(MixedInboundHandle {
        local_addr,
        stop_tx: Some(stop_tx),
    })
}

async fn handle_client(
    client: TcpStream,
    generations: Arc<GenerationStore>,
    selections: Arc<SelectionStore>,
    rewrite_rules: Arc<HttpRules>,
) -> Result<(), EngineError> {
    let mut first = [0u8; 1];
    client.peek(&mut first).await?;
    if first[0] == 0x05 {
        handle_socks5(client, generations, selections).await
    } else {
        handle_http(client, generations, selections, rewrite_rules).await
    }
}

async fn handle_socks5(
    mut client: TcpStream,
    generations: Arc<GenerationStore>,
    selections: Arc<SelectionStore>,
) -> Result<(), EngineError> {
    let mut hdr = [0u8; 2];
    client.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        return Ok(());
    }
    let mut methods = vec![0u8; usize::from(hdr[1])];
    client.read_exact(&mut methods).await?;
    // Reply: NO AUTH (0x00)
    client.write_all(&[0x05, 0x00]).await?;

    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 0x05 || req[1] != 0x01 {
        let _ = client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(());
    }

    let target = match req[3] {
        0x01 => {
            let mut b = [0u8; 6];
            client.read_exact(&mut b).await?;
            let ip = Ipv4Addr::new(b[0], b[1], b[2], b[3]);
            let port = u16::from_be_bytes([b[4], b[5]]);
            TargetAddr::Ip(SocketAddr::new(IpAddr::V4(ip), port))
        }
        0x03 => {
            let mut l = [0u8; 1];
            client.read_exact(&mut l).await?;
            let mut host = vec![0u8; usize::from(l[0])];
            client.read_exact(&mut host).await?;
            let mut p = [0u8; 2];
            client.read_exact(&mut p).await?;
            let domain = String::from_utf8_lossy(&host).to_string();
            TargetAddr::Domain(domain, u16::from_be_bytes(p))
        }
        0x04 => {
            let mut b = [0u8; 18];
            client.read_exact(&mut b).await?;
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&b[..16]);
            let port = u16::from_be_bytes([b[16], b[17]]);
            TargetAddr::Ip(SocketAddr::new(
                IpAddr::V6(std::net::Ipv6Addr::from(octets)),
                port,
            ))
        }
        _ => {
            let _ = client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
    };

    let route = pick_inbound_route(&generations, &selections, &target, None);
    let (conn_id, mut summary) = begin_inbound_decision(&target, &route);
    let Some(outbound) = route.outbound else {
        summary.is_active = false;
        summary.error_reason = Some("rejected by rule".to_string());
        DecisionLog::global().update(&summary);
        let _ = client
            .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(());
    };
    let outbound = mitm_wrap(&generations, outbound, &target, Some(conn_id));

    let dial_start = Instant::now();
    let mut upstream = match outbound.dial_tcp(&target, None).await {
        Ok(s) => s,
        Err(err) => {
            summary.is_active = false;
            summary.error_reason = Some(err.to_string());
            DecisionLog::global().update(&summary);
            let _ = client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
    };
    summary.handshake_ms = u32::try_from(dial_start.elapsed().as_millis()).unwrap_or(u32::MAX);
    DecisionLog::global().update(&summary);

    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    if let Ok((up, down)) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
        summary.upload_bytes = up;
        summary.download_bytes = down;
    }
    summary.is_active = false;
    DecisionLog::global().update(&summary);
    Ok(())
}

async fn handle_http(
    mut client: TcpStream,
    generations: Arc<GenerationStore>,
    selections: Arc<SelectionStore>,
    legacy_rules: Arc<HttpRules>,
) -> Result<(), EngineError> {
    let mut raw = Vec::with_capacity(1024);
    let mut buf = [0u8; 2048];
    let header_end = loop {
        let n = client.read(&mut buf).await?;
        if n == 0 {
            return Ok(());
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() > 16 * 1024 {
            return Ok(());
        }
    };

    let head_str = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let first_line = head_str.split("\r\n").next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target_uri = parts.next().unwrap_or("");

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some(target) = parse_host_port(target_uri, 443) else {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            return Ok(());
        };
        let route = pick_inbound_route(&generations, &selections, &target, None);
        let (conn_id, mut summary) = begin_inbound_decision(&target, &route);
        let Some(outbound) = route.outbound else {
            summary.is_active = false;
            summary.error_reason = Some("rejected by rule".to_string());
            DecisionLog::global().update(&summary);
            let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
            return Ok(());
        };
        let outbound = mitm_wrap(&generations, outbound, &target, Some(conn_id));
        let dial_start = Instant::now();
        let mut upstream = match outbound.dial_tcp(&target, None).await {
            Ok(s) => s,
            Err(err) => {
                summary.is_active = false;
                summary.error_reason = Some(err.to_string());
                DecisionLog::global().update(&summary);
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                return Ok(());
            }
        };
        summary.handshake_ms = u32::try_from(dial_start.elapsed().as_millis()).unwrap_or(u32::MAX);
        DecisionLog::global().update(&summary);
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let extra = &raw[header_end + 4..];
        if !extra.is_empty() {
            upstream.write_all(extra).await?;
        }
        if let Ok((up, down)) = tokio::io::copy_bidirectional(&mut client, &mut upstream).await {
            summary.upload_bytes = up.saturating_add(extra.len() as u64);
            summary.download_bytes = down;
        }
        summary.is_active = false;
        DecisionLog::global().update(&summary);
        return Ok(());
    }

    // Plain HTTP proxy request: the HTTP engine applies the local rewrite
    // rules, then the generation's HTTP rules (M4.15 T5).
    let mut lists = vec![legacy_rules];
    if let Some(rules) = generations
        .current()
        .as_ref()
        .and_then(crate::http::rules_for)
    {
        lists.push(rules);
    }
    let conn_id = DecisionLog::global().next_conn_id();
    let cfg = EngineConfig {
        rules: RuleChain(lists),
        mode: Mode::Proxy,
        skip_verify: false,
        conn_id: Some(conn_id),
    };
    let dialer: Arc<dyn HttpDialer> = Arc::new(ProxyDialer {
        generations,
        selections,
        conn_id,
        recorded: AtomicBool::new(false),
    });
    serve(client, raw, cfg, dialer, None).await;
    Ok(())
}

/// Routes each upstream of a plain-HTTP proxy connection by the rules, with
/// the request's `User-Agent`.
struct ProxyDialer {
    generations: Arc<GenerationStore>,
    selections: Arc<SelectionStore>,
    conn_id: u64,
    recorded: AtomicBool,
}

#[async_trait]
impl HttpDialer for ProxyDialer {
    async fn dial(
        &self,
        target: &TargetAddr,
        user_agent: Option<&str>,
    ) -> Result<BoxedStream, EngineError> {
        let route = pick_inbound_route(&self.generations, &self.selections, target, user_agent);
        let first = !self.recorded.swap(true, Ordering::Relaxed);
        let mut summary = if first {
            Some(begin_inbound_decision_with_id(self.conn_id, target, &route))
        } else {
            None
        };
        let Some(outbound) = route.outbound else {
            if let Some(ref mut s) = summary {
                s.is_active = false;
                s.error_reason = Some("rejected by rule".to_string());
                DecisionLog::global().update(s);
            }
            return Err(EngineError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "rejected by rule",
            )));
        };
        let dial_start = Instant::now();
        match outbound.dial_tcp(target, None).await {
            Ok(stream) => {
                if let Some(ref mut s) = summary {
                    s.handshake_ms =
                        u32::try_from(dial_start.elapsed().as_millis()).unwrap_or(u32::MAX);
                    s.is_active = false;
                    DecisionLog::global().update(s);
                }
                Ok(stream)
            }
            Err(err) => {
                if let Some(ref mut s) = summary {
                    s.is_active = false;
                    s.error_reason = Some(err.to_string());
                    DecisionLog::global().update(s);
                }
                Err(err)
            }
        }
    }
}

fn parse_host_port(raw: &str, default_port: u16) -> Option<TargetAddr> {
    let s = raw.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Some(TargetAddr::Ip(sa));
    }
    if let Some((h, p)) = s.rsplit_once(':')
        && !h.contains(':')
        && let Ok(port) = p.parse::<u16>()
    {
        if let Ok(ip) = h.parse::<IpAddr>() {
            return Some(TargetAddr::Ip(SocketAddr::new(ip, port)));
        }
        return Some(TargetAddr::Domain(h.to_string(), port));
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Some(TargetAddr::Ip(SocketAddr::new(ip, default_port)));
    }
    Some(TargetAddr::Domain(s.to_string(), default_port))
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

struct InboundRoute {
    generation_id: u64,
    route_kind: IpcRouteKind,
    rule_priority: u32,
    chain: Vec<String>,
    outbound: Option<Arc<dyn Outbound>>,
}

fn begin_inbound_decision(
    target: &TargetAddr,
    route: &InboundRoute,
) -> (u64, IpcConnectionSummary) {
    let conn_id = DecisionLog::global().next_conn_id();
    let summary = begin_inbound_decision_with_id(conn_id, target, route);
    (conn_id, summary)
}

fn begin_inbound_decision_with_id(
    conn_id: u64,
    target: &TargetAddr,
    route: &InboundRoute,
) -> IpcConnectionSummary {
    let (host, dst_ip, dst_port, host_source) = match target {
        TargetAddr::Domain(d, p) => (d.clone(), None, *p, IpcHostSource::ProxyRequest),
        TargetAddr::Ip(sa) => (
            sa.ip().to_string(),
            Some(sa.ip().to_string()),
            sa.port(),
            IpcHostSource::IpLiteral,
        ),
    };
    let summary = IpcConnectionSummary {
        conn_id,
        started_at_ms: now_epoch_ms(),
        host,
        dst_ip,
        dst_port,
        is_udp: false,
        dns_ms: 0,
        handshake_ms: 0,
        rule_priority: (route.rule_priority != aether_rules::format::NO_PRIORITY)
            .then_some(route.rule_priority),
        outbound_chain: route.chain.clone(),
        upload_bytes: 0,
        download_bytes: 0,
        is_active: true,
        error_reason: None,
    };
    DecisionLog::global().begin(
        route.generation_id,
        summary.clone(),
        host_source,
        route.route_kind,
    );
    summary
}

/// Lets HTTPS decryption take the tunnelled bytes when the target is listed
/// (ADR-0022), writing its verdict into `conn_id`'s decision record (F4);
/// otherwise returns the routed outbound unchanged.
fn mitm_wrap(
    generations: &GenerationStore,
    outbound: Arc<dyn Outbound>,
    target: &TargetAddr,
    conn_id: Option<u64>,
) -> Arc<dyn Outbound> {
    let host = match target {
        TargetAddr::Domain(d, _) => Some(d.as_str()),
        TargetAddr::Ip(_) => None,
    };
    MitmRuntime::global().wrap_current_traced(generations, outbound, host, target.port(), conn_id)
}

/// Every local-inbound connection is TCP; `user_agent` is only known for a
/// plaintext HTTP proxy request (not for `CONNECT` / SOCKS5).
pub(crate) fn pick_outbound(
    generations: &GenerationStore,
    selections: &Arc<SelectionStore>,
    target: &TargetAddr,
    user_agent: Option<&str>,
) -> Option<Arc<dyn Outbound>> {
    pick_inbound_route(generations, selections, target, user_agent).outbound
}

fn route_from_hit(
    loaded: &LoadedGeneration,
    selections: &SelectionStore,
    hit: MatchHit,
) -> InboundRoute {
    let outbound = outbound_for_hit(loaded, selections, hit);
    let chain = match (&hit.action, &outbound) {
        (Action::Reject | Action::RejectDrop, _) => vec!["REJECT".to_string()],
        (Action::Direct, _) => vec!["DIRECT".to_string()],
        (Action::ProxyGroup(idx), Some(ob)) => {
            let mut c = Vec::new();
            if let Some(g) = loaded.profile.groups.get(*idx as usize) {
                c.push(g.name.clone());
            }
            let ob_id = ob.id().to_string();
            if c.last().map(String::as_str) != Some(ob_id.as_str()) {
                c.push(ob_id);
            }
            c
        }
        (_, None) => vec!["REJECT".to_string()],
    };
    InboundRoute {
        generation_id: loaded.generation,
        route_kind: IpcRouteKind::Rules,
        rule_priority: hit.priority,
        chain,
        outbound,
    }
}

fn pick_inbound_route(
    generations: &GenerationStore,
    selections: &Arc<SelectionStore>,
    target: &TargetAddr,
    user_agent: Option<&str>,
) -> InboundRoute {
    let Some(loaded) = generations.current() else {
        return InboundRoute {
            generation_id: 0,
            route_kind: IpcRouteKind::NoProfile,
            rule_priority: aether_rules::format::NO_PRIORITY,
            chain: vec!["DIRECT".to_string()],
            outbound: Some(Arc::new(DirectOutbound)),
        };
    };
    let (host, ip, port) = match target {
        TargetAddr::Domain(h, p) => (Some(h.as_str()), None, *p),
        TargetAddr::Ip(sa) => (None, Some(sa.ip()), sa.port()),
    };
    // Per-network override (ADR-0019): new connections only.
    if let Some(ov) = crate::netpolicy::NetworkPolicyState::global().apply(&loaded, selections)
        && let Some(mode) = ov.mode
    {
        return match mode {
            crate::netpolicy::ModeOverride::Direct => InboundRoute {
                generation_id: loaded.generation,
                route_kind: IpcRouteKind::Rules,
                rule_priority: aether_rules::format::NO_PRIORITY,
                chain: vec!["DIRECT".to_string()],
                outbound: Some(Arc::new(DirectOutbound)),
            },
            crate::netpolicy::ModeOverride::Global(idx) => route_from_hit(
                &loaded,
                selections,
                MatchHit {
                    priority: aether_rules::format::NO_PRIORITY,
                    action_id: 0,
                    action: Action::ProxyGroup(idx),
                },
            ),
        };
    }
    let mut meta = ConnMeta::new(port, Network::Tcp);
    meta.user_agent = user_agent.map(str::to_string);
    match loaded.matcher.decide_input(&meta.input(host, ip)) {
        MatchDecision::Decided(hit) => route_from_hit(&loaded, selections, hit),
        MatchDecision::NeedResolve(best) => {
            let Some(h) = host else {
                return route_from_hit(&loaded, selections, best);
            };
            // A resolving IP rule could still win (ARULE_FORMAT §4.2): resolve at dial time.
            let router_loaded = Arc::clone(&loaded);
            let router_selections = Arc::clone(selections);
            let router: HitRouter = Box::new(move |hit| {
                outbound_for_hit(&router_loaded, &router_selections, hit).map(|outbound| {
                    RoutedOutbound {
                        chain: vec![outbound.id().to_string()],
                        outbound,
                        fallback: None,
                    }
                })
            });
            let fallback_route = route_from_hit(&loaded, selections, best);
            InboundRoute {
                generation_id: loaded.generation,
                route_kind: IpcRouteKind::Rules,
                rule_priority: best.priority,
                chain: fallback_route.chain,
                outbound: Some(Arc::new(
                    ResolveThenRouteOutbound::new(
                        Arc::clone(&loaded),
                        h.to_string(),
                        best,
                        router,
                        default_rule_resolver(),
                    )
                    .with_meta(meta),
                )),
            }
        }
    }
}

pub(crate) fn outbound_for_hit(
    loaded: &LoadedGeneration,
    selections: &SelectionStore,
    hit: MatchHit,
) -> Option<Arc<dyn Outbound>> {
    match hit.action {
        Action::Reject | Action::RejectDrop => None,
        Action::Direct => Some(Arc::new(DirectOutbound)),
        Action::ProxyGroup(idx) => {
            let group = loaded.profile.groups.get(idx as usize)?;
            if let Some(ob) = crate::fuse::FuseRuntime::global().outbound_for_target(&group.name) {
                return Some(ob);
            }
            // Smart groups pick their node per connection (M4.12, ADR-0017).
            if group.strategy == aether_runtime::GroupStrategy::SmartAuto {
                let rt = crate::smart::runtime::SmartRuntime::global();
                rt.ensure_installed(loaded);
                if rt.is_smart_group(&group.id) {
                    return Some(Arc::new(crate::smart::measure::SmartGroupOutbound::new(
                        group.id.clone(),
                        vec![group.name.clone()],
                    )));
                }
            }
            let reg = OutboundRegistry::from_runtime_profile(&loaded.profile);
            let sel_id = selections.selected(&group.id).or_else(|| {
                selections.selected(&group.name).or_else(|| {
                    group.members.iter().find_map(|m| match m {
                        GroupMember::Node(id) | GroupMember::Group(id) => Some(id.clone()),
                        GroupMember::BuiltIn(BuiltInTarget::Direct) => Some("DIRECT".to_string()),
                        _ => None,
                    })
                })
            });
            if let Some(id) = sel_id {
                if id.eq_ignore_ascii_case("DIRECT") {
                    return Some(Arc::new(DirectOutbound));
                }
                if let Some(ob) = crate::fuse::FuseRuntime::global().outbound_for_target(&id) {
                    return Some(ob);
                }
                if let Some(ob) = reg.get(&id) {
                    return Some(ob);
                }
            }
            Some(Arc::new(DirectOutbound))
        }
    }
}
