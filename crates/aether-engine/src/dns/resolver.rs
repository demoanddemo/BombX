//! Lightweight DoH (RFC 8484), DoT (RFC 7858), and UDP DNS client (ADR-0007).
//!
//! Uses `tokio-rustls` + `webpki-roots` directly (zero `reqwest` / `hyper`) and
//! supports tunneling DNS queries through any [`Outbound`] to prevent DNS leaks.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aether_rules::{Action, MatchDecision, RuleMatcher};
use aether_runtime::RuntimeDnsConfig;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;
use tokio_rustls::TlsConnector;

use crate::EngineError;
use crate::dns::fake_ip::FakeIpPool;
use crate::dns::policy::is_captive_portal_domain;
use crate::dns::wire::{
    QTYPE_A, QTYPE_AAAA, build_a_response, build_aaaa_response, build_empty_noerror_response,
    parse_question,
};
use crate::outbound::{DirectOutbound, Outbound, TargetAddr};

const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const FAKE_IP_TTL_SECS: u32 = 1;
const MAX_DNS_MSG_LEN: usize = 65_535;

/// Parsed DNS upstream endpoint (UDP, DoT, or DoH).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsUpstream {
    Udp(SocketAddr),
    DoT {
        server: TargetAddr,
        server_name: String,
    },
    DoH {
        server: TargetAddr,
        server_name: String,
        host_header: String,
        path: String,
    },
}

impl DnsUpstream {
    /// Parses a DNS server string (`https://...`, `tls://...`, `ip`, `ip:port`).
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        let s = raw.trim();
        if let Some(rest) = s.strip_prefix("https://") {
            let (host_port, path) = match rest.split_once('/') {
                Some((hp, p)) => (hp, format!("/{p}")),
                None => (rest, "/dns-query".to_string()),
            };
            let (host, port) = split_host_default_port(host_port, 443)?;
            let server = to_target_addr(&host, port);
            return Some(Self::DoH {
                server,
                server_name: host.clone(),
                host_header: if port == 443 {
                    host
                } else {
                    format!("{host}:{port}")
                },
                path,
            });
        }
        if let Some(rest) = s.strip_prefix("tls://") {
            let host_port = rest.split_once('/').map_or(rest, |(hp, _)| hp);
            let (host, port) = split_host_default_port(host_port, 853)?;
            let server = to_target_addr(&host, port);
            return Some(Self::DoT {
                server,
                server_name: host,
            });
        }
        let host_port = s.strip_prefix("udp://").unwrap_or(s);
        if let Ok(sa) = host_port.parse::<SocketAddr>() {
            return Some(Self::Udp(sa));
        }
        if let Ok(ip) = host_port.parse::<IpAddr>() {
            return Some(Self::Udp(SocketAddr::new(ip, 53)));
        }
        None
    }
}

fn split_host_default_port(hp: &str, default_port: u16) -> Option<(String, u16)> {
    let hp = hp.trim();
    if hp.is_empty() {
        return None;
    }
    if let Some(rest) = hp.strip_prefix('[') {
        let (v6, after) = rest.split_once(']')?;
        let port = match after.strip_prefix(':') {
            Some(p) => p.parse::<u16>().ok()?,
            None => default_port,
        };
        return Some((v6.to_string(), port));
    }
    if let Some((h, p)) = hp.rsplit_once(':')
        && !h.contains(':')
        && let Ok(port) = p.parse::<u16>()
    {
        return Some((h.to_string(), port));
    }
    Some((hp.to_string(), default_port))
}

fn to_target_addr(host: &str, port: u16) -> TargetAddr {
    if let Ok(ip) = host.parse::<IpAddr>() {
        TargetAddr::Ip(SocketAddr::new(ip, port))
    } else {
        TargetAddr::Domain(host.to_string(), port)
    }
}

/// Builds a shared `rustls::ClientConfig` with Mozilla root CAs (`webpki-roots`).
pub fn default_tls_config() -> Result<Arc<rustls::ClientConfig>, EngineError> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    // Use `ring` to avoid native CMake/NASM build requirements across iOS/Windows/Linux.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| EngineError::OutboundFailed(format!("TLS config init failed: {e}")))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Sends a raw DNS wire query over UDP, DoT (RFC 7858), or DoH (RFC 8484).
pub async fn exchange_dns(
    upstream: &DnsUpstream,
    query_wire: &[u8],
    outbound: &dyn Outbound,
    tls_config: Arc<rustls::ClientConfig>,
) -> Result<Vec<u8>, EngineError> {
    tokio::time::timeout(
        DNS_TIMEOUT,
        exchange_dns_inner(upstream, query_wire, outbound, tls_config),
    )
    .await
    .map_err(|_| EngineError::OutboundFailed("DNS upstream timeout".to_string()))?
}

async fn exchange_dns_inner(
    upstream: &DnsUpstream,
    query_wire: &[u8],
    outbound: &dyn Outbound,
    tls_config: Arc<rustls::ClientConfig>,
) -> Result<Vec<u8>, EngineError> {
    match upstream {
        DnsUpstream::Udp(addr) => {
            let bind = if addr.is_ipv6() {
                "[::]:0"
            } else {
                "0.0.0.0:0"
            };
            let sock = UdpSocket::bind(bind).await?;
            sock.send_to(query_wire, addr).await?;
            let mut buf = vec![0u8; 4096];
            let (n, _) = sock.recv_from(&mut buf).await?;
            buf.truncate(n);
            Ok(buf)
        }
        DnsUpstream::DoT {
            server,
            server_name,
        } => {
            let tcp = outbound.dial_tcp(server, None).await?;
            let sni = ServerName::try_from(server_name.clone())
                .map_err(|e| EngineError::OutboundFailed(format!("invalid DoT SNI: {e}")))?;
            let mut tls = TlsConnector::from(tls_config)
                .connect(sni, tcp)
                .await
                .map_err(|e| EngineError::OutboundFailed(format!("DoT TLS handshake: {e}")))?;

            let len = u16::try_from(query_wire.len())
                .map_err(|_| EngineError::OutboundFailed("DNS query too large".to_string()))?;
            tls.write_all(&len.to_be_bytes()).await?;
            tls.write_all(query_wire).await?;
            tls.flush().await?;

            let mut resp_len_buf = [0u8; 2];
            tls.read_exact(&mut resp_len_buf).await?;
            let resp_len = usize::from(u16::from_be_bytes(resp_len_buf));
            let mut resp = vec![0u8; resp_len];
            tls.read_exact(&mut resp).await?;
            Ok(resp)
        }
        DnsUpstream::DoH {
            server,
            server_name,
            host_header,
            path,
        } => {
            let tcp = outbound.dial_tcp(server, None).await?;
            let sni = ServerName::try_from(server_name.clone())
                .map_err(|e| EngineError::OutboundFailed(format!("invalid DoH SNI: {e}")))?;
            let mut tls = TlsConnector::from(tls_config)
                .connect(sni, tcp)
                .await
                .map_err(|e| EngineError::OutboundFailed(format!("DoH TLS handshake: {e}")))?;

            let req_head = format!(
                "POST {path} HTTP/1.1\r\nHost: {host_header}\r\nContent-Type: application/dns-message\r\nAccept: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                query_wire.len()
            );
            tls.write_all(req_head.as_bytes()).await?;
            tls.write_all(query_wire).await?;
            tls.flush().await?;

            let mut raw_resp = Vec::with_capacity(1024);
            let mut chunk = [0u8; 1024];
            loop {
                let n = tls.read(&mut chunk).await?;
                if n == 0 {
                    break;
                }
                if raw_resp.len().saturating_add(n) > MAX_DNS_MSG_LEN + 8192 {
                    return Err(EngineError::OutboundFailed(
                        "DoH response exceeds size limit".to_string(),
                    ));
                }
                if let Some(slice) = chunk.get(..n) {
                    raw_resp.extend_from_slice(slice);
                }
            }

            parse_http_dns_body(&raw_resp)
        }
    }
}

/// Parses an HTTP/1.1 DoH response (`200 OK` + body).
pub fn parse_http_dns_body(raw: &[u8]) -> Result<Vec<u8>, EngineError> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| EngineError::OutboundFailed("malformed DoH HTTP response".to_string()))?;
    let head_bytes = raw.get(..sep).unwrap_or(&[]);
    let head = std::str::from_utf8(head_bytes)
        .map_err(|_| EngineError::OutboundFailed("non-UTF8 DoH HTTP headers".to_string()))?;
    let status_line = head.lines().next().unwrap_or("");
    if !status_line.contains(" 200 ") && !status_line.ends_with(" 200") {
        return Err(EngineError::OutboundFailed(format!(
            "DoH HTTP error: {status_line}"
        )));
    }
    let body = raw.get(sep + 4..).unwrap_or(&[]);
    Ok(body.to_vec())
}

/// Outcome of handling a local DNS query packet inside the TUN engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsHandleOutcome {
    /// Synthetic response (Fake-IP or blocked AAAA) ready to send back immediately.
    Synthetic(Vec<u8>),
    /// Query needs upstream resolution via either direct or proxy DNS servers.
    NeedsUpstream { use_proxy_dns: bool, qname: String },
}

/// High-level DNS & Fake-IP engine implementing SPEC §5.3.3.
pub struct DnsEngine {
    pub fake_ip: FakeIpPool,
    tls_config: Option<Arc<rustls::ClientConfig>>,
}

impl DnsEngine {
    #[must_use]
    pub fn new() -> Self {
        Self {
            fake_ip: FakeIpPool::new(),
            tls_config: default_tls_config().ok(),
        }
    }

    /// Evaluates a raw DNS query packet against IPv6 policy, Captive Portal bypass,
    /// Fake-IP, and split-DNS rules.
    #[must_use]
    pub fn classify_query(
        &self,
        query_packet: &[u8],
        matcher: Option<&RuleMatcher>,
        cfg: &RuntimeDnsConfig,
    ) -> Option<DnsHandleOutcome> {
        let q = parse_question(query_packet)?;

        // 1. Block AAAA when IPv6 proxy is disabled (SPEC §5.3.3).
        if !cfg.ipv6_enabled && q.qtype == QTYPE_AAAA {
            return build_empty_noerror_response(query_packet).map(DnsHandleOutcome::Synthetic);
        }

        // 2. Captive Portal domains bypass Fake-IP and resolve directly (SPEC §5.3.3).
        if is_captive_portal_domain(&q.qname) {
            return Some(DnsHandleOutcome::NeedsUpstream {
                use_proxy_dns: false,
                qname: q.qname,
            });
        }

        // 3. Fake-IP synthesis for A (and AAAA when IPv6 enabled).
        // Also answer iOS/macOS HTTPS (65) / SVCB (64) queries immediately with empty NOERROR
        // so mDNSResponder never stalls waiting for SVCB/HTTPS records.
        if cfg.fake_ip_enabled {
            if q.qtype == QTYPE_A {
                let ip = self.fake_ip.allocate_v4(&q.qname);
                return build_a_response(query_packet, ip, FAKE_IP_TTL_SECS)
                    .map(DnsHandleOutcome::Synthetic);
            }
            if q.qtype == QTYPE_AAAA && cfg.ipv6_enabled {
                let ip = self.fake_ip.allocate_v6(&q.qname);
                return build_aaaa_response(query_packet, ip, FAKE_IP_TTL_SECS)
                    .map(DnsHandleOutcome::Synthetic);
            }
            if q.qtype == 65 || q.qtype == 64 {
                return build_empty_noerror_response(query_packet).map(DnsHandleOutcome::Synthetic);
            }
        }

        // 4. Split-DNS routing via rule matcher.
        let use_proxy_dns = match matcher {
            // Only the name is known here: port / network / User-Agent leaves
            // of complex rules are unknown and do not match (ARULE_FORMAT §4.1).
            Some(m) => match m.decide(Some(&q.qname), None) {
                MatchDecision::Decided(hit) | MatchDecision::NeedResolve(hit) => {
                    matches!(hit.action, Action::ProxyGroup(_))
                }
            },
            None => false,
        };

        Some(DnsHandleOutcome::NeedsUpstream {
            use_proxy_dns,
            qname: q.qname,
        })
    }

    /// Resolves a DNS wire query against the first working configured upstream.
    pub async fn resolve_upstream(
        &self,
        query_wire: &[u8],
        servers: &[String],
        outbound: Option<&dyn Outbound>,
    ) -> Result<Vec<u8>, EngineError> {
        let direct = DirectOutbound;
        let ob: &dyn Outbound = outbound.unwrap_or(&direct);
        let mut last_err = EngineError::OutboundFailed("no valid DNS upstream configured".into());

        let tls_cfg = match &self.tls_config {
            Some(c) => Arc::clone(c),
            None => default_tls_config()?,
        };
        for raw in servers {
            let Some(upstream) = DnsUpstream::parse(raw) else {
                continue;
            };
            match exchange_dns(&upstream, query_wire, ob, Arc::clone(&tls_cfg)).await {
                Ok(resp) => return Ok(resp),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }
}

impl Default for DnsEngine {
    fn default() -> Self {
        Self::new()
    }
}
