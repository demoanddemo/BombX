//! Fuse own public candidate endpoints via STUN (M4.16 T12, ADR-0027
//! amendment, Q53).
//!
//! STUN requests ride on the tunnel's own [`FuseUdpTransport`] sockets so the
//! reflexive address reported by the server is exactly the mapping a peer must
//! punch towards. Responses are demultiplexed by the transport
//! ([`FuseInboundDatagram::Stun`]) and fed back into [`FuseStunProber`], which
//! the Client / Host reactors own.
//!
//! Servers are tried in order (Cloudflare first, Google only when the first
//! yields nothing in a round, Q53). Host names resolve on a spawned task so
//! the reactor never blocks on DNS.
//!
//! [`FuseInboundDatagram::Stun`]: crate::fuse::transport::FuseInboundDatagram::Stun

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::fuse::transport::FuseUdpTransport;
use crate::limits;

/// One STUN server: a host name to resolve, or an address (tests, overrides).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FuseStunServer {
    Host(String, u16),
    Addr(SocketAddr),
}

/// The default server list (Q53): Cloudflare, then Google.
#[must_use]
pub fn default_stun_servers() -> Vec<FuseStunServer> {
    limits::FUSE_STUN_SERVERS
        .iter()
        .map(|(h, p)| FuseStunServer::Host((*h).to_string(), *p))
        .collect()
}

/// Shared, cheaply readable list of this tunnel's reflexive endpoints.
pub type SelfEndpoints = Arc<Mutex<Vec<SocketAddr>>>;

/// Per-transport STUN state machine driven by a reactor.
pub struct FuseStunProber {
    servers: Vec<FuseStunServer>,
    /// Index of the server tried in the current round.
    server_idx: usize,
    /// Addresses resolved for the current server (`Some` once resolution ends).
    resolved: Arc<Mutex<Option<Vec<SocketAddr>>>>,
    resolving: bool,
    pending: Vec<([u8; 12], Instant)>,
    /// Whether the current round already produced a mapping.
    round_found: bool,
    round_active: bool,
    last_round: Option<Instant>,
    found: SelfEndpoints,
}

impl FuseStunProber {
    #[must_use]
    pub fn new(servers: Vec<FuseStunServer>) -> Self {
        Self {
            servers,
            server_idx: 0,
            resolved: Arc::new(Mutex::new(None)),
            resolving: false,
            pending: Vec::new(),
            round_found: false,
            round_active: false,
            last_round: None,
            found: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Handle for readers outside the reactor (IPC `GetFuseSelfEndpoints`).
    #[must_use]
    pub fn shared(&self) -> SelfEndpoints {
        Arc::clone(&self.found)
    }

    /// Current reflexive endpoints.
    #[must_use]
    pub fn endpoints(&self) -> Vec<SocketAddr> {
        self.found.lock().map(|g| g.clone()).unwrap_or_default()
    }

    /// Whether a periodic refresh round is due (never while a round runs).
    #[must_use]
    pub fn refresh_due(&self, now: Instant) -> bool {
        if self.servers.is_empty() || self.round_active {
            return false;
        }
        self.last_round.is_none_or(|t| {
            now.saturating_duration_since(t) >= Duration::from_secs(limits::FUSE_STUN_REFRESH_SECS)
        })
    }

    /// Forgets old mappings (network changed) so the next round starts clean.
    pub fn reset(&mut self) {
        if let Ok(mut g) = self.found.lock() {
            g.clear();
        }
        self.pending.clear();
        self.round_active = false;
        self.resolving = false;
        self.last_round = None;
    }

    /// Starts a round from the first server (no-op while one is running).
    pub fn start_round(&mut self, now: Instant) {
        if self.servers.is_empty() || self.round_active {
            return;
        }
        self.round_active = true;
        self.round_found = false;
        self.server_idx = 0;
        self.last_round = Some(now);
        self.begin_server();
    }

    fn begin_server(&mut self) {
        let Some(server) = self.servers.get(self.server_idx).cloned() else {
            self.round_active = false;
            return;
        };
        self.pending.clear();
        let slot = Arc::new(Mutex::new(None));
        self.resolved = Arc::clone(&slot);
        self.resolving = true;
        match server {
            FuseStunServer::Addr(a) => {
                if let Ok(mut g) = slot.lock() {
                    *g = Some(vec![a]);
                }
            }
            FuseStunServer::Host(host, port) => {
                tokio::spawn(async move {
                    // The data plane's direct DNS path, never the system
                    // resolver: with the tunnel up, the system resolver hands
                    // out Fake-IPs (198.18.0.0/15) that lead nowhere from the
                    // tunnel's own sockets.
                    let limit = Duration::from_secs(limits::FUSE_STUN_RESOLVE_TIMEOUT_SECS);
                    let (v4, v6) = tokio::join!(
                        tokio::time::timeout(limit, crate::outbound::resolve_domain_direct(&host)),
                        tokio::time::timeout(limit, crate::outbound::resolve_bootstrap_v6(&host)),
                    );
                    let mut found: Vec<SocketAddr> = Vec::new();
                    if let Ok(Ok(ip)) = v4 {
                        found.push(SocketAddr::new(ip, port));
                    }
                    if let Ok(Some(ip)) = v6 {
                        found.push(SocketAddr::new(ip, port));
                    }
                    let addrs = pick_addrs(found);
                    if let Ok(mut g) = slot.lock() {
                        *g = Some(addrs);
                    }
                });
            }
        }
    }

    /// Sends requests once resolution finished and moves on to the next server
    /// when the current one stays silent. Call from a periodic reactor tick.
    pub async fn pump(&mut self, transport: &FuseUdpTransport, now: Instant) {
        if !self.round_active {
            return;
        }
        if self.resolving {
            let ready = self.resolved.lock().ok().and_then(|mut g| g.take());
            let Some(addrs) = ready else { return };
            self.resolving = false;
            let mut sent: Vec<String> = Vec::new();
            for addr in addrs {
                if addr.is_ipv6() && !transport.supports_ipv6() {
                    continue;
                }
                let tx = random_tx_id();
                if transport.send_stun_request(addr, tx).await.is_ok() {
                    self.pending.push((tx, now));
                    sent.push(addr.to_string());
                }
            }
            crate::logfile::event(
                crate::logfile::Level::Info,
                &format!(
                    "引信 STUN：向服务器 #{} 发出 {} 个请求 {:?}",
                    self.server_idx + 1,
                    sent.len(),
                    sent
                ),
            );
        }
        let timeout = Duration::from_millis(limits::FUSE_STUN_TIMEOUT_MS);
        self.pending
            .retain(|(_, sent)| now.saturating_duration_since(*sent) < timeout);
        if self.pending.is_empty() && !self.resolving {
            if self.round_found {
                self.round_active = false;
                let found = self.found.lock().map(|g| g.clone()).unwrap_or_default();
                crate::logfile::event(
                    crate::logfile::Level::Info,
                    &format!("引信 STUN：本机公网地址 {found:?}"),
                );
            } else {
                crate::logfile::event(
                    crate::logfile::Level::Warn,
                    &format!("引信 STUN：服务器 #{} 没有回应", self.server_idx + 1),
                );
                self.server_idx += 1;
                self.begin_server();
            }
        }
    }

    /// Feeds a STUN response; returns `true` when the endpoint list changed.
    pub fn on_response(&mut self, tx_id: [u8; 12], mapped: SocketAddr) -> bool {
        let Some(pos) = self.pending.iter().position(|(t, _)| *t == tx_id) else {
            return false;
        };
        self.pending.remove(pos);
        self.round_found = true;
        if mapped.ip().is_unspecified() || mapped.port() == 0 {
            return false;
        }
        let Ok(mut g) = self.found.lock() else {
            return false;
        };
        if g.contains(&mapped) {
            return false;
        }
        // Keep at most one mapping per family: the newest wins.
        g.retain(|a| a.is_ipv4() != mapped.is_ipv4());
        g.push(mapped);
        g.sort_by_key(|a| a.is_ipv6());
        true
    }
}

/// At most one IPv4 and one IPv6 address per server.
fn pick_addrs(all: Vec<SocketAddr>) -> Vec<SocketAddr> {
    let mut out = Vec::with_capacity(2);
    if let Some(v4) = all.iter().find(|a| a.is_ipv4()) {
        out.push(*v4);
    }
    if let Some(v6) = all.iter().find(|a| a.is_ipv6()) {
        out.push(*v6);
    }
    out
}

fn random_tx_id() -> [u8; 12] {
    let mut b = [0u8; 12];
    let _ = getrandom::getrandom(&mut b);
    b
}
