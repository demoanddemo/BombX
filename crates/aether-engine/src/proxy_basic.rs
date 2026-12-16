//! SOCKS5 (RFC 1928 / RFC 1929) and HTTP CONNECT outbound implementations (M4 T1).

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::EngineError;
use crate::outbound::{BoxedStream, DirectOutbound, Outbound, TargetAddr, UdpOutboundSocket};
use crate::ss2022::{decode_socks5_addr, encode_socks5_addr};
use crate::transport::wrap_tls;

/// RFC 1928 SOCKS5 TCP/UDP outbound.
pub struct Socks5Outbound {
    id: String,
    server: TargetAddr,
    username: Option<String>,
    password: Option<String>,
    detour: Option<String>,
}

impl Socks5Outbound {
    #[must_use]
    pub fn new(
        id: String,
        server: TargetAddr,
        username: Option<String>,
        password: Option<String>,
        detour: Option<String>,
    ) -> Self {
        Self {
            id,
            server,
            username,
            password,
            detour,
        }
    }
}

#[async_trait]
impl Outbound for Socks5Outbound {
    fn id(&self) -> &str {
        &self.id
    }

    fn detour_id(&self) -> Option<&str> {
        self.detour.as_deref()
    }

    fn server_addr(&self) -> Option<TargetAddr> {
        Some(self.server.clone())
    }

    async fn dial_tcp(
        &self,
        target: &TargetAddr,
        via: Option<BoxedStream>,
    ) -> Result<BoxedStream, EngineError> {
        let mut stream = match via {
            Some(s) => s,
            None => DirectOutbound.dial_tcp(&self.server, None).await?,
        };

        let has_auth = self.username.is_some() || self.password.is_some();
        let greeting: &[u8] = if has_auth {
            &[0x05, 0x02, 0x00, 0x02]
        } else {
            &[0x05, 0x01, 0x00]
        };
        stream.write_all(greeting).await?;

        let mut resp = [0u8; 2];
        stream.read_exact(&mut resp).await?;
        if resp[0] != 0x05 {
            return Err(EngineError::OutboundFailed("invalid SOCKS5 version".into()));
        }
        match resp[1] {
            0x00 => {}
            0x02 => {
                let u = self.username.as_deref().unwrap_or("").as_bytes();
                let p = self.password.as_deref().unwrap_or("").as_bytes();
                let ulen = u8::try_from(u.len()).map_err(|_| {
                    EngineError::OutboundFailed("SOCKS5 username exceeds 255 bytes".into())
                })?;
                let plen = u8::try_from(p.len()).map_err(|_| {
                    EngineError::OutboundFailed("SOCKS5 password exceeds 255 bytes".into())
                })?;
                let mut auth = Vec::with_capacity(3 + u.len() + p.len());
                auth.push(0x01);
                auth.push(ulen);
                auth.extend_from_slice(u);
                auth.push(plen);
                auth.extend_from_slice(p);
                stream.write_all(&auth).await?;
                let mut auth_resp = [0u8; 2];
                stream.read_exact(&mut auth_resp).await?;
                if auth_resp[1] != 0x00 {
                    return Err(EngineError::OutboundFailed(
                        "SOCKS5 username/password auth rejected".into(),
                    ));
                }
            }
            other => {
                return Err(EngineError::OutboundFailed(format!(
                    "SOCKS5 unsupported auth method 0x{other:02x}"
                )));
            }
        }

        let mut req = Vec::with_capacity(64);
        req.extend_from_slice(&[0x05, 0x01, 0x00]); // VER=5, CMD=CONNECT, RSV=0
        encode_socks5_addr(target, &mut req)?;
        stream.write_all(&req).await?;

        let mut hdr = [0u8; 4];
        stream.read_exact(&mut hdr).await?;
        if hdr[0] != 0x05 || hdr[1] != 0x00 {
            return Err(EngineError::OutboundFailed(format!(
                "SOCKS5 CONNECT failed with reply 0x{:02x}",
                hdr[1]
            )));
        }
        match hdr[3] {
            0x01 => {
                let mut skip = [0u8; 6];
                stream.read_exact(&mut skip).await?;
            }
            0x04 => {
                let mut skip = [0u8; 18];
                stream.read_exact(&mut skip).await?;
            }
            0x03 => {
                let mut dlen = [0u8; 1];
                stream.read_exact(&mut dlen).await?;
                let mut skip = vec![0u8; usize::from(dlen[0]) + 2];
                stream.read_exact(&mut skip).await?;
            }
            _ => {
                return Err(EngineError::OutboundFailed(
                    "SOCKS5 CONNECT invalid bind ATYP".into(),
                ));
            }
        }

        Ok(stream)
    }

    async fn dial_udp(
        &self,
        _target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        let mut ctrl = DirectOutbound.dial_tcp(&self.server, None).await?;
        ctrl.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut r = [0u8; 2];
        ctrl.read_exact(&mut r).await?;
        if r != [0x05, 0x00] {
            return Err(EngineError::OutboundFailed(
                "SOCKS5 UDP ASSOCIATE greeting failed".into(),
            ));
        }
        ctrl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        let mut hdr = [0u8; 4];
        ctrl.read_exact(&mut hdr).await?;
        if hdr[1] != 0x00 {
            return Err(EngineError::OutboundFailed(
                "SOCKS5 UDP ASSOCIATE rejected".into(),
            ));
        }
        let mut addr_buf = vec![hdr[3]];
        match hdr[3] {
            0x01 => {
                let mut b = [0u8; 6];
                ctrl.read_exact(&mut b).await?;
                addr_buf.extend_from_slice(&b);
            }
            0x04 => {
                let mut b = [0u8; 18];
                ctrl.read_exact(&mut b).await?;
                addr_buf.extend_from_slice(&b);
            }
            0x03 => {
                let mut l = [0u8; 1];
                ctrl.read_exact(&mut l).await?;
                addr_buf.push(l[0]);
                let mut b = vec![0u8; usize::from(l[0]) + 2];
                ctrl.read_exact(&mut b).await?;
                addr_buf.extend_from_slice(&b);
            }
            _ => {
                return Err(EngineError::OutboundFailed(
                    "SOCKS5 UDP ASSOCIATE invalid bind ATYP".into(),
                ));
            }
        }
        let (relay_addr, _) = decode_socks5_addr(&addr_buf)?;
        let sock = DirectOutbound.dial_udp(&relay_addr).await?;
        Ok(Box::new(Socks5UdpSocket {
            _ctrl: std::sync::Mutex::new(ctrl),
            inner: sock,
            relay: relay_addr,
        }))
    }
}

struct Socks5UdpSocket {
    _ctrl: std::sync::Mutex<BoxedStream>,
    inner: Box<dyn UdpOutboundSocket>,
    relay: TargetAddr,
}

#[async_trait]
impl UdpOutboundSocket for Socks5UdpSocket {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<usize, EngineError> {
        let mut pkt = Vec::with_capacity(16 + payload.len());
        pkt.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV(2), FRAG(1)
        encode_socks5_addr(target, &mut pkt)?;
        pkt.extend_from_slice(payload);
        self.inner.send_to(&pkt, &self.relay).await?;
        Ok(payload.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr), EngineError> {
        let mut raw = vec![0u8; 65_535];
        let (n, _) = self.inner.recv_from(&mut raw).await?;
        if n <= 4 {
            return Err(EngineError::OutboundFailed(
                "truncated SOCKS5 UDP packet".into(),
            ));
        }
        let (addr, hdr_len) = decode_socks5_addr(&raw[3..n])?;
        let body = &raw[3 + hdr_len..n];
        let copy = body.len().min(buf.len());
        buf[..copy].copy_from_slice(&body[..copy]);
        Ok((copy, addr))
    }
}

/// HTTP/1.1 `CONNECT` (and optional HTTPS) proxy outbound.
pub struct HttpProxyOutbound {
    id: String,
    server: TargetAddr,
    username: Option<String>,
    password: Option<String>,
    tls: Option<aether_runtime::TlsConfig>,
    detour: Option<String>,
}

impl HttpProxyOutbound {
    #[must_use]
    pub fn new(
        id: String,
        server: TargetAddr,
        username: Option<String>,
        password: Option<String>,
        tls: Option<aether_runtime::TlsConfig>,
        detour: Option<String>,
    ) -> Self {
        Self {
            id,
            server,
            username,
            password,
            tls,
            detour,
        }
    }
}

#[async_trait]
impl Outbound for HttpProxyOutbound {
    fn id(&self) -> &str {
        &self.id
    }

    fn detour_id(&self) -> Option<&str> {
        self.detour.as_deref()
    }

    fn server_addr(&self) -> Option<TargetAddr> {
        Some(self.server.clone())
    }

    async fn dial_tcp(
        &self,
        target: &TargetAddr,
        via: Option<BoxedStream>,
    ) -> Result<BoxedStream, EngineError> {
        let base = match via {
            Some(s) => s,
            None => DirectOutbound.dial_tcp(&self.server, None).await?,
        };
        let mut stream = if let Some(tls_cfg) = &self.tls {
            let host = match &self.server {
                TargetAddr::Domain(h, _) => h.clone(),
                TargetAddr::Ip(sa) => sa.ip().to_string(),
            };
            wrap_tls(base, &host, tls_cfg).await?
        } else {
            base
        };

        let host_port = match target {
            TargetAddr::Domain(h, p) => format!("{h}:{p}"),
            TargetAddr::Ip(sa) => sa.to_string(),
        };

        let mut req = format!("CONNECT {host_port} HTTP/1.1\r\nHost: {host_port}\r\n");
        if let Some(user) = &self.username {
            let creds = format!("{user}:{}", self.password.as_deref().unwrap_or(""));
            let b64 = encode_base64_std(creds.as_bytes());
            req.push_str(&format!("Proxy-Authorization: Basic {b64}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await?;

        let mut resp = Vec::with_capacity(256);
        let mut b = [0u8; 1];
        while resp.len() < 4096 {
            let n = stream.read(&mut b).await?;
            if n == 0 {
                break;
            }
            resp.push(b[0]);
            if resp.ends_with(b"\r\n\r\n") {
                break;
            }
        }
        let header = std::str::from_utf8(&resp).unwrap_or("");
        let status = header
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        if !(200..300).contains(&status) {
            return Err(EngineError::OutboundFailed(format!(
                "HTTP CONNECT rejected with status {status}"
            )));
        }
        Ok(stream)
    }

    async fn dial_udp(
        &self,
        _target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        Err(EngineError::OutboundFailed(
            "HTTP CONNECT proxy does not support UDP".into(),
        ))
    }
}

pub(crate) fn encode_base64_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
