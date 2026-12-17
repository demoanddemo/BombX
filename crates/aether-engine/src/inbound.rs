//! Local mixed-port HTTP + SOCKS5 inbound proxy server (ADR-0010, M4.5 T1).
//!
//! Default OFF (`enabled = false` allocates zero tasks and zero memory).
//! When enabled, listens on `127.0.0.1:<port>` (or `0.0.0.0:<port>` when
//! `allow_lan = true`), detects SOCKS5 (`0x05`) vs HTTP (`CONNECT` or plain
//! HTTP), applies optional URL/Header rewrite rules, and routes every outbound
//! connection through the active `GenerationStore` + `SelectionStore` + `OutboundRegistry`.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use aether_rules::{Action, MatchDecision, MatchHit, Network};
use aether_runtime::{BuiltInTarget, GroupMember};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

use crate::EngineError;
use crate::generation::{GenerationStore, LoadedGeneration, SelectionStore};
use crate::mitm::MitmRuntime;
use crate::outbound::{DirectOutbound, Outbound, OutboundRegistry, TargetAddr};
use crate::rewrite::{
    RewriteAction, RewriteRule, build_synthetic_http_response, match_rewrite_rule,
};
use crate::route::{
    ConnMeta, HitRouter, ResolveThenRouteOutbound, RoutedOutbound, default_rule_resolver,
};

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
    let rewrite_rules = Arc::new(cfg.rewrite_rules);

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
    rewrite_rules: Arc<Vec<RewriteRule>>,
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

    let Some(outbound) = pick_outbound(&generations, &selections, &target, None) else {
        let _ = client
            .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await;
        return Ok(());
    };
    let outbound = mitm_wrap(&generations, outbound, &target);

    let mut upstream = match outbound.dial_tcp(&target, None).await {
        Ok(s) => s,
        Err(_) => {
            let _ = client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
    };

    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
}

async fn handle_http(
    mut client: TcpStream,
    generations: Arc<GenerationStore>,
    selections: Arc<SelectionStore>,
    rewrite_rules: Arc<Vec<RewriteRule>>,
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
    let mut lines = head_str.split("\r\n");
    let first_line = lines.next().unwrap_or("");
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target_uri = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some(target) = parse_host_port(target_uri, 443) else {
            let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            return Ok(());
        };
        let Some(outbound) = pick_outbound(&generations, &selections, &target, None) else {
            let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
            return Ok(());
        };
        let outbound = mitm_wrap(&generations, outbound, &target);
        let mut upstream = match outbound.dial_tcp(&target, None).await {
            Ok(s) => s,
            Err(_) => {
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                return Ok(());
            }
        };
        client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await?;
        let extra = &raw[header_end + 4..];
        if !extra.is_empty() {
            upstream.write_all(extra).await?;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        return Ok(());
    }

    // Plain HTTP proxy request: check opt-in URL & Header Rewrite rules first.
    let mut headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect();

    if let Some(rule) = match_rewrite_rule(&rewrite_rules, target_uri) {
        if let Some(synthetic) = build_synthetic_http_response(&rule.action) {
            client.write_all(&synthetic).await?;
            return Ok(());
        }
        match &rule.action {
            RewriteAction::HeaderReplace { name, value } => {
                if let Some(existing) = headers
                    .iter_mut()
                    .find(|(k, _)| k.eq_ignore_ascii_case(name))
                {
                    existing.1 = value.clone();
                } else {
                    headers.push((name.clone(), value.clone()));
                }
            }
            RewriteAction::HeaderDelete { name } => {
                headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
            }
            _ => {}
        }
    }

    let (host_port_str, path) = if let Some(rest) = target_uri.strip_prefix("http://") {
        match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        }
    } else {
        let host_hdr = headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("host"))
            .map(|(_, v)| v.as_str())
            .unwrap_or("");
        (host_hdr, target_uri)
    };

    let Some(target) = parse_host_port(host_port_str, 80) else {
        let _ = client.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        return Ok(());
    };
    let user_agent = headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("user-agent"))
        .map(|(_, v)| v.as_str());
    let Some(outbound) = pick_outbound(&generations, &selections, &target, user_agent) else {
        let _ = client.write_all(b"HTTP/1.1 403 Forbidden\r\n\r\n").await;
        return Ok(());
    };
    let mut upstream = match outbound.dial_tcp(&target, None).await {
        Ok(s) => s,
        Err(_) => {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
            return Ok(());
        }
    };

    let mut rebuilt = format!("{method} {path} {version}\r\n");
    for (k, v) in &headers {
        if k.eq_ignore_ascii_case("proxy-connection") {
            continue;
        }
        rebuilt.push_str(&format!("{k}: {v}\r\n"));
    }
    rebuilt.push_str("\r\n");
    upstream.write_all(rebuilt.as_bytes()).await?;
    let extra = &raw[header_end + 4..];
    if !extra.is_empty() {
        upstream.write_all(extra).await?;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
    Ok(())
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

/// Every local-inbound connection is TCP; `user_agent` is only known for a
/// plaintext HTTP proxy request (not for `CONNECT` / SOCKS5).
/// Lets HTTPS decryption take the tunnelled bytes when the target is listed
/// (ADR-0022); otherwise returns the routed outbound unchanged.
fn mitm_wrap(
    generations: &GenerationStore,
    outbound: Arc<dyn Outbound>,
    target: &TargetAddr,
) -> Arc<dyn Outbound> {
    let host = match target {
        TargetAddr::Domain(d, _) => Some(d.as_str()),
        TargetAddr::Ip(_) => None,
    };
    MitmRuntime::global().wrap_current(generations, outbound, host, target.port())
}

fn pick_outbound(
    generations: &GenerationStore,
    selections: &Arc<SelectionStore>,
    target: &TargetAddr,
    user_agent: Option<&str>,
) -> Option<Arc<dyn Outbound>> {
    let Some(loaded) = generations.current() else {
        return Some(Arc::new(DirectOutbound));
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
            crate::netpolicy::ModeOverride::Direct => Some(Arc::new(DirectOutbound)),
            crate::netpolicy::ModeOverride::Global(idx) => outbound_for_hit(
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
        MatchDecision::Decided(hit) => outbound_for_hit(&loaded, selections, hit),
        MatchDecision::NeedResolve(best) => {
            let Some(h) = host else {
                return outbound_for_hit(&loaded, selections, best);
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
            Some(Arc::new(
                ResolveThenRouteOutbound::new(
                    Arc::clone(&loaded),
                    h.to_string(),
                    best,
                    router,
                    default_rule_resolver(),
                )
                .with_meta(meta),
            ))
        }
    }
}

fn outbound_for_hit(
    loaded: &LoadedGeneration,
    selections: &SelectionStore,
    hit: MatchHit,
) -> Option<Arc<dyn Outbound>> {
    match hit.action {
        Action::Reject | Action::RejectDrop => None,
        Action::Direct => Some(Arc::new(DirectOutbound)),
        Action::ProxyGroup(idx) => {
            let group = loaded.profile.groups.get(idx as usize)?;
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
                if let Some(ob) = reg.get(&id) {
                    return Some(ob);
                }
            }
            Some(Arc::new(DirectOutbound))
        }
    }
}
