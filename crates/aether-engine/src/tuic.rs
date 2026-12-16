//! TUIC v5 outbound implementation over `quinn` (M4 T1).
//!
//! Wire format (TUIC v5):
//! - Control / Authenticate: unidirectional QUIC stream `[0x05, 0x00, uuid[16], token[32]]`
//! - Connect (TCP): bidirectional QUIC stream `[0x05, 0x01, TUIC-Address]`
//! - Packet (UDP): QUIC datagram `[0x05, 0x02, assoc_id(u16), pkt_id(u16), frag_total(u8), frag_id(u8), size(u16), TUIC-Address, payload]`

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use aether_runtime::TlsConfig;
use async_trait::async_trait;
use quinn::{ClientConfig, Endpoint};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::EngineError;
use crate::outbound::{BoxedStream, DirectOutbound, Outbound, TargetAddr, UdpOutboundSocket};
use crate::transport::build_tls_client_config;

const TUIC_V5: u8 = 0x05;
const CMD_AUTHENTICATE: u8 = 0x00;
const CMD_CONNECT: u8 = 0x01;

/// TUIC v5 QUIC outbound.
pub struct TuicOutbound {
    id: String,
    server: TargetAddr,
    uuid: [u8; 16],
    password: String,
    tls: TlsConfig,
    detour: Option<String>,
}

impl TuicOutbound {
    pub fn new(
        id: String,
        server: TargetAddr,
        uuid_str: &str,
        password: String,
        tls: TlsConfig,
        detour: Option<String>,
    ) -> Result<Self, EngineError> {
        let hex: String = uuid_str.chars().filter(|c| *c != '-').collect();
        if hex.len() != 32 {
            return Err(EngineError::OutboundFailed(format!(
                "invalid TUIC UUID '{uuid_str}'"
            )));
        }
        let mut uuid = [0u8; 16];
        for (i, slot) in uuid.iter_mut().enumerate() {
            *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16)
                .map_err(|_| EngineError::OutboundFailed("invalid TUIC UUID hex".into()))?;
        }
        Ok(Self {
            id,
            server,
            uuid,
            password,
            tls,
            detour,
        })
    }

    async fn connect_quic(&self) -> Result<quinn::Connection, EngineError> {
        let remote_sa = match &self.server {
            TargetAddr::Ip(sa) => *sa,
            TargetAddr::Domain(host, port) => {
                // Resolve via DirectOutbound's Fake-IP-safe resolver.
                let sock = DirectOutbound.dial_udp(&self.server).await?;
                let _ = sock;
                let addrs = tokio::net::lookup_host((host.as_str(), *port)).await?;
                addrs
                    .into_iter()
                    .find(|sa| !crate::dns::is_fake_ip(sa.ip()))
                    .ok_or_else(|| {
                        EngineError::OutboundFailed(format!("failed to resolve TUIC host '{host}'"))
                    })?
            }
        };

        let sni = self
            .tls
            .server_name
            .clone()
            .unwrap_or_else(|| match &self.server {
                TargetAddr::Domain(h, _) => h.clone(),
                TargetAddr::Ip(sa) => sa.ip().to_string(),
            });

        let mut tls_cfg = (*build_tls_client_config(&self.tls)?).clone();
        if tls_cfg.alpn_protocols.is_empty() {
            tls_cfg.alpn_protocols = vec![b"h3".to_vec()];
        }
        let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(Arc::new(tls_cfg))
            .map_err(|e| EngineError::OutboundFailed(format!("TUIC QUIC TLS config: {e}")))?;
        let client_cfg = ClientConfig::new(Arc::new(quic_tls));

        let bind_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let mut endpoint = Endpoint::client(bind_addr)
            .map_err(|e| EngineError::OutboundFailed(format!("TUIC UDP bind failed: {e}")))?;
        endpoint.set_default_client_config(client_cfg);

        let conn = endpoint
            .connect(remote_sa, &sni)
            .map_err(|e| EngineError::OutboundFailed(format!("TUIC connect error: {e}")))?
            .await
            .map_err(|e| EngineError::OutboundFailed(format!("TUIC handshake failed: {e}")))?;

        // Send TUIC v5 Authenticate on a unidirectional stream.
        let mut token = [0u8; 32];
        let _ = conn.export_keying_material(&mut token, &self.uuid, self.password.as_bytes());
        let mut auth_stream = conn
            .open_uni()
            .await
            .map_err(|e| EngineError::OutboundFailed(format!("TUIC auth stream: {e}")))?;
        let mut auth_buf = Vec::with_capacity(50);
        auth_buf.push(TUIC_V5);
        auth_buf.push(CMD_AUTHENTICATE);
        auth_buf.extend_from_slice(&self.uuid);
        auth_buf.extend_from_slice(&token);
        auth_stream
            .write_all(&auth_buf)
            .await
            .map_err(|e| EngineError::OutboundFailed(format!("TUIC auth write: {e}")))?;
        let _ = auth_stream.finish();

        Ok(conn)
    }
}

#[async_trait]
impl Outbound for TuicOutbound {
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
        _via: Option<BoxedStream>,
    ) -> Result<BoxedStream, EngineError> {
        let conn = self.connect_quic().await?;
        let (mut send, recv) = conn
            .open_bi()
            .await
            .map_err(|e| EngineError::OutboundFailed(format!("TUIC open_bi: {e}")))?;

        let mut hdr = Vec::with_capacity(64);
        hdr.push(TUIC_V5);
        hdr.push(CMD_CONNECT);
        encode_tuic_addr(target, &mut hdr)?;
        send.write_all(&hdr)
            .await
            .map_err(|e| EngineError::OutboundFailed(format!("TUIC connect header: {e}")))?;

        Ok(Box::new(TuicBiStream {
            _conn: conn,
            send,
            recv,
        }))
    }

    async fn dial_udp(
        &self,
        _target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        Err(EngineError::OutboundFailed(
            "TUIC UDP datagram relay pending session pooling".into(),
        ))
    }
}

fn encode_tuic_addr(target: &TargetAddr, out: &mut Vec<u8>) -> Result<(), EngineError> {
    match target {
        TargetAddr::Domain(host, port) => {
            let hb = host.as_bytes();
            let len = u8::try_from(hb.len())
                .map_err(|_| EngineError::OutboundFailed("TUIC domain exceeds 255 bytes".into()))?;
            out.push(0x00); // Domain
            out.push(len);
            out.extend_from_slice(hb);
            out.extend_from_slice(&port.to_be_bytes());
        }
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            out.push(0x01);
            out.extend_from_slice(&v4.ip().octets());
            out.extend_from_slice(&v4.port().to_be_bytes());
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            out.push(0x02);
            out.extend_from_slice(&v6.ip().octets());
            out.extend_from_slice(&v6.port().to_be_bytes());
        }
    }
    Ok(())
}

struct TuicBiStream {
    _conn: quinn::Connection,
    send: quinn::SendStream,
    recv: quinn::RecvStream,
}

impl AsyncRead for TuicBiStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for TuicBiStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().send)
            .poll_write(cx, data)
            .map_err(io::Error::other)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send)
            .poll_flush(cx)
            .map_err(io::Error::other)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().send)
            .poll_shutdown(cx)
            .map_err(io::Error::other)
    }
}
