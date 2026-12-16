//! AnyTLS outbound implementation over `tokio-rustls` (M4 T1).
//!
//! Wire framing:
//! - TLS stream (`tokio-rustls`)
//! - Auth header: `SHA256(password)[32] || pad_len(u16 BE) || padding`
//! - Frame: `cmd(u8=1 SYN) || stream_id(u32 BE) || len(u16 BE) || SOCKS5-TargetAddr`

use aether_runtime::{TlsConfig, TransportConfig};
use async_trait::async_trait;
use sha2::{Digest, Sha256};
use tokio::io::AsyncWriteExt;

use crate::EngineError;
use crate::outbound::{BoxedStream, Outbound, TargetAddr, UdpOutboundSocket};
use crate::ss2022::encode_socks5_addr;
use crate::transport::dial_transport;

/// AnyTLS TLS-wrapped proxy outbound.
pub struct AnyTlsOutbound {
    id: String,
    server: TargetAddr,
    password_hash: [u8; 32],
    tls: TlsConfig,
    detour: Option<String>,
}

impl AnyTlsOutbound {
    #[must_use]
    pub fn new(
        id: String,
        server: TargetAddr,
        password: &str,
        tls: TlsConfig,
        detour: Option<String>,
    ) -> Self {
        let digest = Sha256::digest(password.as_bytes());
        let mut password_hash = [0u8; 32];
        password_hash.copy_from_slice(&digest);
        Self {
            id,
            server,
            password_hash,
            tls,
            detour,
        }
    }
}

#[async_trait]
impl Outbound for AnyTlsOutbound {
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
            dial_transport(&self.server, via, &TransportConfig::Tcp, Some(&self.tls)).await?;

        let mut addr = Vec::with_capacity(64);
        encode_socks5_addr(target, &mut addr)?;

        let mut handshake = Vec::with_capacity(32 + 2 + 7 + addr.len());
        handshake.extend_from_slice(&self.password_hash);
        handshake.extend_from_slice(&0u16.to_be_bytes()); // 0 padding bytes
        handshake.push(0x01); // cmdSyn
        handshake.extend_from_slice(&1u32.to_be_bytes()); // stream id = 1
        handshake.extend_from_slice(&(addr.len() as u16).to_be_bytes());
        handshake.extend_from_slice(&addr);

        stream.write_all(&handshake).await?;
        Ok(stream)
    }

    async fn dial_udp(
        &self,
        _target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        Err(EngineError::OutboundFailed(
            "AnyTLS UDP is not supported".into(),
        ))
    }
}
