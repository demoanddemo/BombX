//! Lightweight DoH (RFC 8484), DoT (RFC 7858), DoQ (RFC 9250) and UDP DNS client
//! (ADR-0007, ADR-0016).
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
use crate::dns::policy::{
    fake_ip_filtered, is_captive_portal_domain, lookup_hosts, policy_servers,
};
use crate::dns::wire::{
    QTYPE_A, QTYPE_AAAA, build_a_response, build_aaaa_response, build_empty_noerror_response,
    parse_question,
};
use crate::outbound::{DirectOutbound, Outbound, TargetAddr};

const DNS_TIMEOUT: Duration = Duration::from_secs(5);
const FAKE_IP_TTL_SECS: u32 = 1;
const HOSTS_TTL_SECS: u32 = 60;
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
    /// DNS over dedicated QUIC connections (RFC 9250). Always sent directly.
    DoQ {
        server: TargetAddr,
        server_name: String,
    },
}

impl DnsUpstream {
    /// Parses a DNS server string (`https://...`, `tls://...`, `quic://...`,
    /// `ip`, `ip:port`).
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
        if let Some(rest) = s.strip_prefix("quic://") {
            let host_port = rest.split_once('/').map_or(rest, |(hp, _)| hp);
            let (host, port) = split_host_default_port(host_port, 853)?;
            let server = to_target_addr(&host, port);
            return Some(Self::DoQ {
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
        DnsUpstream::DoQ {
            server,
            server_name,
        } => doq::exchange(server, server_name, query_wire, tls_config).await,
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

        // 1b. Static hosts answers (ADR-0016).
        if let Some(ip) = lookup_hosts(&cfg.hosts, &q.qname) {
            let resp = match (q.qtype, ip) {
                (QTYPE_A, IpAddr::V4(v4)) => build_a_response(query_packet, v4, HOSTS_TTL_SECS),
                (QTYPE_AAAA, IpAddr::V6(v6)) => {
                    build_aaaa_response(query_packet, v6, HOSTS_TTL_SECS)
                }
                _ => build_empty_noerror_response(query_packet),
            };
            return resp.map(DnsHandleOutcome::Synthetic);
        }

        // 1c. Fuse mesh `<device>.fuse` internal DNS resolution (M4.16, ADR-0027).
        if let Some(vip) = crate::fuse::FuseRuntime::global().resolve_fuse_domain(&q.qname) {
            let resp = match q.qtype {
                QTYPE_A => build_a_response(query_packet, vip, HOSTS_TTL_SECS),
                _ => build_empty_noerror_response(query_packet),
            };
            return resp.map(DnsHandleOutcome::Synthetic);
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
        if cfg.fake_ip_enabled && !fake_ip_filtered(&cfg.fake_ip_filter, &q.qname) {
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

    /// Upstreams for `qname`: a matching nameserver policy wins, otherwise the
    /// direct or proxy list chosen by the rules (ADR-0016).
    #[must_use]
    pub fn upstream_servers(
        cfg: &RuntimeDnsConfig,
        qname: &str,
        use_proxy_dns: bool,
    ) -> Vec<String> {
        if let Some(servers) = policy_servers(&cfg.nameserver_policy, qname) {
            return servers.to_vec();
        }
        if use_proxy_dns {
            cfg.proxy_servers.clone()
        } else {
            cfg.direct_servers.clone()
        }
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

/// DNS over QUIC (RFC 9250): one bidirectional stream per query, 2-byte
/// length prefix, message ID sent as 0. Connections are cached per server and
/// reused until the server closes them.
mod doq {
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
    use std::sync::{Arc, OnceLock};

    use quinn::crypto::rustls::QuicClientConfig;
    use quinn::{ClientConfig, Connection, Endpoint, TransportConfig, VarInt};

    use crate::EngineError;
    use crate::outbound::TargetAddr;

    /// Most cached DoQ connections (one per server).
    const MAX_CACHED: usize = 4;

    type Cache = tokio::sync::Mutex<HashMap<String, (Endpoint, Connection)>>;

    fn cache() -> &'static Cache {
        static CACHE: OnceLock<Cache> = OnceLock::new();
        CACHE.get_or_init(|| tokio::sync::Mutex::new(HashMap::new()))
    }

    fn err(msg: impl std::fmt::Display) -> EngineError {
        EngineError::OutboundFailed(format!("DoQ: {msg}"))
    }

    async fn connect(
        server: &TargetAddr,
        server_name: &str,
        tls_config: &rustls::ClientConfig,
    ) -> Result<(Endpoint, Connection), EngineError> {
        let remote: SocketAddr = match server {
            TargetAddr::Ip(sa) => *sa,
            TargetAddr::Domain(host, port) => {
                let ip = crate::outbound::resolve_bootstrap(host).await?;
                SocketAddr::new(ip, *port)
            }
        };
        let mut tls = tls_config.clone();
        tls.alpn_protocols = vec![b"doq".to_vec()];
        let crypto = QuicClientConfig::try_from(tls).map_err(err)?;
        let mut transport = TransportConfig::default();
        // DNS messages are small: keep QUIC windows tiny for the iOS tunnel.
        transport.stream_receive_window(VarInt::from_u32(64 * 1024));
        transport.receive_window(VarInt::from_u32(128 * 1024));
        transport.send_window(64 * 1024);
        transport.datagram_receive_buffer_size(None);
        if let Ok(idle) = std::time::Duration::from_secs(30).try_into() {
            transport.max_idle_timeout(Some(idle));
        }
        let mut client = ClientConfig::new(Arc::new(crypto));
        client.transport_config(Arc::new(transport));
        let bind = match remote {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let mut endpoint = Endpoint::client(bind).map_err(err)?;
        endpoint.set_default_client_config(client);
        let conn = endpoint
            .connect(remote, server_name)
            .map_err(err)?
            .await
            .map_err(err)?;
        Ok((endpoint, conn))
    }

    pub(super) async fn exchange(
        server: &TargetAddr,
        server_name: &str,
        query_wire: &[u8],
        tls_config: Arc<rustls::ClientConfig>,
    ) -> Result<Vec<u8>, EngineError> {
        if query_wire.len() < 12 {
            return Err(err("query too short"));
        }
        let key = format!("{server_name}|{server:?}");
        let conn = {
            let mut guard = cache().lock().await;
            let reusable = guard
                .get(&key)
                .filter(|(_, c)| c.close_reason().is_none())
                .map(|(_, c)| c.clone());
            match reusable {
                Some(c) => c,
                None => {
                    let (endpoint, conn) = connect(server, server_name, &tls_config).await?;
                    if guard.len() >= MAX_CACHED {
                        guard.retain(|_, (_, c)| c.close_reason().is_none());
                        if guard.len() >= MAX_CACHED {
                            guard.clear();
                        }
                    }
                    guard.insert(key, (endpoint, conn.clone()));
                    conn
                }
            }
        };

        let (mut send, mut recv) = conn.open_bi().await.map_err(err)?;
        let len = u16::try_from(query_wire.len()).map_err(|_| err("query too large"))?;
        let mut msg = Vec::with_capacity(query_wire.len() + 2);
        msg.extend_from_slice(&len.to_be_bytes());
        msg.extend_from_slice(&[0, 0]);
        msg.extend_from_slice(query_wire.get(2..).unwrap_or_default());
        send.write_all(&msg).await.map_err(err)?;
        send.finish().map_err(err)?;

        let mut len_buf = [0u8; 2];
        recv.read_exact(&mut len_buf).await.map_err(err)?;
        let resp_len = usize::from(u16::from_be_bytes(len_buf));
        if resp_len < 12 {
            return Err(err("short response"));
        }
        let mut resp = vec![0u8; resp_len];
        recv.read_exact(&mut resp).await.map_err(err)?;
        // Restore the caller's message ID.
        if let (Some(dst), Some(src)) = (resp.get_mut(..2), query_wire.get(..2)) {
            dst.copy_from_slice(src);
        }
        Ok(resp)
    }
}
