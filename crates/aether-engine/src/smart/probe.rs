//! Active probes (spec "测速细节"): TCP handshake to the proxy server and
//! the full latency of an HTTP request to the test URL through the proxy.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::limits;
use crate::outbound::{Outbound, TargetAddr, resolve_domain_direct};

/// Result of one probe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProbeResult {
    /// TCP connect to the proxy server, ms (`None` = unreachable).
    pub handshake_ms: Option<u32>,
    /// Test URL through the proxy until the response status line, ms.
    pub full_ms: Option<u32>,
}

impl ProbeResult {
    #[must_use]
    pub fn ok(&self) -> bool {
        self.full_ms.is_some()
    }
}

fn ms(d: Duration) -> u32 {
    u32::try_from(d.as_millis()).unwrap_or(u32::MAX)
}

/// Splits `http(s)://host[:port]/path` into (host, port, path, tls).
#[must_use]
pub fn parse_test_url(url: &str) -> Option<(String, u16, String, bool)> {
    let (tls, rest) = match url.strip_prefix("https://") {
        Some(r) => (true, r),
        None => (false, url.strip_prefix("http://")?),
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.contains(']') || h.ends_with(']') => (h, p.parse().ok()?),
        _ => (authority, if tls { 443 } else { 80 }),
    };
    if host.is_empty() {
        return None;
    }
    Some((
        host.trim_matches(['[', ']']).to_string(),
        port,
        path.to_string(),
        tls,
    ))
}

/// TCP handshake time to `server:port`.
pub async fn handshake(server: &str, port: u16) -> Option<u32> {
    let timeout = Duration::from_millis(limits::SMART_CONNECT_TIMEOUT_MAX_MS);
    let ip = match server.parse() {
        Ok(ip) => ip,
        Err(_) => tokio::time::timeout(timeout, resolve_domain_direct(server))
            .await
            .ok()?
            .ok()?,
    };
    let start_connect = Instant::now();
    tokio::time::timeout(timeout, tokio::net::TcpStream::connect((ip, port)))
        .await
        .ok()?
        .ok()?;
    Some(ms(start_connect.elapsed()))
}

/// Full latency of the test URL through `ob`. HTTPS test URLs are probed on
/// port 80 with the same host and path: what is measured is the proxy path,
/// and a plain request avoids a TLS client in the probe (the default
/// `generate_204` answers on both).
pub async fn full(ob: &Arc<dyn Outbound>, test_url: &str) -> Option<u32> {
    let (host, port, path, tls) = parse_test_url(test_url)?;
    let port = if tls && port == 443 { 80 } else { port };
    let timeout = Duration::from_millis(2 * limits::SMART_CONNECT_TIMEOUT_MAX_MS);
    let start = Instant::now();
    tokio::time::timeout(timeout, async {
        let mut s = ob.dial_tcp(&TargetAddr::Domain(host.clone(), port), None).await.ok()?;
        let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: BombX-probe\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.ok()?;
        let mut buf = [0u8; 16];
        let n = s.read(&mut buf).await.ok()?;
        (n >= 12 && buf.starts_with(b"HTTP/")).then_some(())
    })
    .await
    .ok()
    .flatten()?;
    Some(ms(start.elapsed()))
}

/// Both measurements.
pub async fn probe(ob: &Arc<dyn Outbound>, server: &str, port: u16, test_url: &str) -> ProbeResult {
    let (handshake_ms, full_ms) = tokio::join!(handshake(server, port), full(ob, test_url));
    ProbeResult {
        handshake_ms,
        full_ms,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_url_parsing() {
        assert_eq!(
            parse_test_url("https://www.gstatic.com/generate_204"),
            Some(("www.gstatic.com".into(), 443, "/generate_204".into(), true))
        );
        assert_eq!(
            parse_test_url("http://10.0.0.1:8080/health"),
            Some(("10.0.0.1".into(), 8080, "/health".into(), false))
        );
        assert_eq!(
            parse_test_url("http://example.com"),
            Some(("example.com".into(), 80, "/".into(), false))
        );
        assert_eq!(parse_test_url("ftp://x"), None);
    }
}
