//! Trojan TCP & UDP outbound over TLS / WebSocket (M2b T2).
//!
//! Wire format:
//! - TCP: `[hex(SHA-224(password)) (56B)][\r\n][0x01][SOCKS5 addr][\r\n][stream]`
//! - UDP: `[hex(SHA-224(password)) (56B)][\r\n][0x03][SOCKS5 addr][\r\n]` followed
//!   by `[SOCKS5 addr][len: u16 BE][\r\n][payload]` frames in both directions.

use std::sync::Arc;

use aether_runtime::{TlsConfig, TransportConfig};
use async_trait::async_trait;
use sha2::{Digest, Sha224};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Mutex;

use crate::EngineError;
use crate::outbound::{BoxedStream, Outbound, TargetAddr, UdpOutboundSocket};
use crate::ss2022::{decode_socks5_addr, encode_socks5_addr};
use crate::transport::dial_transport;

const CMD_CONNECT: u8 = 0x01;
const CMD_UDP_ASSOCIATE: u8 = 0x03;
const CRLF: &[u8; 2] = b"\r\n";

/// Computes the 56-byte lowercase ASCII hex SHA-224 digest of a Trojan password.
#[must_use]
pub fn trojan_password_hash(password: &str) -> [u8; 56] {
    let digest = Sha224::digest(password.as_bytes());
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0u8; 56];
    for (i, &b) in digest.iter().enumerate() {
        out[i * 2] = HEX[usize::from(b >> 4)];
        out[i * 2 + 1] = HEX[usize::from(b & 0x0F)];
    }
    out
}

/// Trojan outbound implementing [`Outbound`] with optional WebSocket and `detour`.
#[derive(Debug, Clone)]
pub struct TrojanOutbound {
    pub id: String,
    pub server: TargetAddr,
    pub password_hash: [u8; 56],
    pub transport: TransportConfig,
    pub tls: TlsConfig,
    pub detour: Option<String>,
}

impl TrojanOutbound {
    #[must_use]
    pub fn new(
        id: String,
        server: TargetAddr,
        password: &str,
        transport: TransportConfig,
        tls: TlsConfig,
        detour: Option<String>,
    ) -> Self {
        Self {
            id,
            server,
            password_hash: trojan_password_hash(password),
            transport,
            tls,
            detour,
        }
    }

    fn build_request_header(&self, cmd: u8, target: &TargetAddr) -> Result<Vec<u8>, EngineError> {
        let mut hdr = Vec::with_capacity(56 + 2 + 1 + 32 + 2);
        hdr.extend_from_slice(&self.password_hash);
        hdr.extend_from_slice(CRLF);
        hdr.push(cmd);
        encode_socks5_addr(target, &mut hdr)?;
        hdr.extend_from_slice(CRLF);
        Ok(hdr)
    }
}

/// Trojan UDP-over-TLS framed socket (`[SOCKS5 addr][len BE][\r\n][payload]`).
pub struct TrojanUdpSocket {
    stream: Arc<Mutex<BoxedStream>>,
}

#[async_trait]
impl UdpOutboundSocket for TrojanUdpSocket {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<usize, EngineError> {
        let len = u16::try_from(payload.len())
            .map_err(|_| EngineError::OutboundFailed("trojan udp payload > 65535".into()))?;
        let mut frame = Vec::with_capacity(32 + payload.len());
        encode_socks5_addr(target, &mut frame)?;
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(CRLF);
        frame.extend_from_slice(payload);

        let mut guard = self.stream.lock().await;
        guard.write_all(&frame).await?;
        guard.flush().await?;
        Ok(payload.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr), EngineError> {
        let mut guard = self.stream.lock().await;
        // Read SOCKS5 address incrementally.
        let mut addr_buf = Vec::with_capacity(32);
        let mut atyp = [0u8; 1];
        guard.read_exact(&mut atyp).await?;
        addr_buf.push(atyp[0]);
        match atyp[0] {
            0x01 => {
                let mut rest = [0u8; 6];
                guard.read_exact(&mut rest).await?;
                addr_buf.extend_from_slice(&rest);
            }
            0x04 => {
                let mut rest = [0u8; 18];
                guard.read_exact(&mut rest).await?;
                addr_buf.extend_from_slice(&rest);
            }
            0x03 => {
                let mut dlen = [0u8; 1];
                guard.read_exact(&mut dlen).await?;
                addr_buf.push(dlen[0]);
                let mut rest = vec![0u8; usize::from(dlen[0]) + 2];
                guard.read_exact(&mut rest).await?;
                addr_buf.extend_from_slice(&rest);
            }
            other => {
                return Err(EngineError::OutboundFailed(format!(
                    "trojan udp invalid atyp 0x{other:02x}"
                )));
            }
        }
        let (target, _) = decode_socks5_addr(&addr_buf)?;

        let mut len_crlf = [0u8; 4];
        guard.read_exact(&mut len_crlf).await?;
        let payload_len = usize::from(u16::from_be_bytes([len_crlf[0], len_crlf[1]]));
        if &len_crlf[2..4] != CRLF {
            return Err(EngineError::OutboundFailed(
                "trojan udp frame missing CRLF".into(),
            ));
        }

        let mut payload = vec![0u8; payload_len];
        guard.read_exact(&mut payload).await?;
        let copy_len = payload.len().min(buf.len());
        buf[..copy_len].copy_from_slice(&payload[..copy_len]);
        Ok((copy_len, target))
    }
}

#[async_trait]
impl Outbound for TrojanOutbound {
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
        let mut stream =
            dial_transport(&self.server, via, &self.transport, Some(&self.tls)).await?;
        let hdr = self.build_request_header(CMD_CONNECT, target)?;
        stream.write_all(&hdr).await?;
        stream.flush().await?;
        Ok(stream)
    }

    async fn dial_udp(
        &self,
        target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        let mut stream =
            dial_transport(&self.server, None, &self.transport, Some(&self.tls)).await?;
        let hdr = self.build_request_header(CMD_UDP_ASSOCIATE, target)?;
        stream.write_all(&hdr).await?;
        stream.flush().await?;
        Ok(Box::new(TrojanUdpSocket {
            stream: Arc::new(Mutex::new(stream)),
        }))
    }
}
