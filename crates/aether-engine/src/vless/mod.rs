//! VLESS v0 TCP & UDP outbound over TLS / WebSocket (M2b T3).
//!
//! Wire format (VLESS v0):
//! - Request: `[0x00][uuid 16B][addons_len=0][cmd: 0x01 TCP | 0x02 UDP][port BE][atyp: 1=v4, 2=domain, 3=v6][addr]`
//! - Response: `[0x00][addons_len][addons...]` followed by raw stream (TCP) or
//!   `[len: u16 BE][payload]` frames (UDP).

pub mod vision;

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use aether_runtime::{TlsConfig, TransportConfig};
use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::Mutex;

use crate::EngineError;
use crate::outbound::{BoxedStream, Outbound, TargetAddr, UdpOutboundSocket};
use crate::transport::{connect_reality, dial_transport};
use vision::VisionStream;

const VLESS_VERSION: u8 = 0x00;
const CMD_TCP: u8 = 0x01;
const CMD_UDP: u8 = 0x02;

/// Parses a standard hyphenated or compact 32-hex-char UUID into 16 bytes.
pub fn parse_uuid_bytes(uuid_str: &str) -> Result<[u8; 16], EngineError> {
    let hex_only: Vec<u8> = uuid_str.bytes().filter(|&b| b != b'-').collect();
    if hex_only.len() != 32 {
        return Err(EngineError::OutboundFailed(format!(
            "invalid VLESS UUID length: {}",
            hex_only.len()
        )));
    }
    let mut out = [0u8; 16];
    for (i, pair) in hex_only.chunks_exact(2).enumerate() {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_nibble(b: u8) -> Result<u8, EngineError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(EngineError::OutboundFailed(
            "invalid hex char in UUID".into(),
        )),
    }
}

/// Encodes VLESS v0 request header: `[ver][uuid][addons_len][addons][cmd][port BE][vless addr]`.
pub fn encode_vless_request_header(
    uuid: &[u8; 16],
    cmd: u8,
    target: &TargetAddr,
) -> Result<Vec<u8>, EngineError> {
    encode_vless_request_header_with_flow(uuid, cmd, target, None)
}

/// Encodes VLESS v0 request header with optional protobuf `Addons { Flow = 1 }`.
pub fn encode_vless_request_header_with_flow(
    uuid: &[u8; 16],
    cmd: u8,
    target: &TargetAddr,
    flow: Option<&str>,
) -> Result<Vec<u8>, EngineError> {
    let mut addons = Vec::new();
    if let Some(f) = flow.map(str::trim).filter(|s| !s.is_empty()) {
        let fb = f.as_bytes();
        let flen = u8::try_from(fb.len())
            .map_err(|_| EngineError::OutboundFailed("VLESS flow string too long".into()))?;
        // Protobuf field 1 (string Flow): tag 0x0a, length varint (<= 127), bytes.
        addons.push(0x0a);
        addons.push(flen);
        addons.extend_from_slice(fb);
    }
    let addons_len = u8::try_from(addons.len())
        .map_err(|_| EngineError::OutboundFailed("VLESS addons too long".into()))?;

    let mut hdr = Vec::with_capacity(64 + addons.len());
    hdr.push(VLESS_VERSION);
    hdr.extend_from_slice(uuid);
    hdr.push(addons_len);
    hdr.extend_from_slice(&addons);
    hdr.push(cmd);
    hdr.extend_from_slice(&target.port().to_be_bytes());
    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => {
            hdr.push(0x01);
            hdr.extend_from_slice(&v4.ip().octets());
        }
        TargetAddr::Domain(host, _) => {
            let bytes = host.as_bytes();
            let len = u8::try_from(bytes.len())
                .map_err(|_| EngineError::OutboundFailed("VLESS domain > 255 bytes".into()))?;
            hdr.push(0x02);
            hdr.push(len);
            hdr.extend_from_slice(bytes);
        }
        TargetAddr::Ip(SocketAddr::V6(v6)) => {
            hdr.push(0x03);
            hdr.extend_from_slice(&v6.ip().octets());
        }
    }
    Ok(hdr)
}

enum VlessRxHeaderState {
    ReadingHead { buf: [u8; 2], pos: usize },
    SkippingAddons { remaining: usize },
    Ready,
}

/// VLESS v0 TCP stream that transparently strips the `[ver][addons_len][addons]` response header.
pub struct VlessStream {
    inner: BoxedStream,
    rx_state: VlessRxHeaderState,
}

impl VlessStream {
    pub fn new(inner: BoxedStream) -> Self {
        Self {
            inner,
            rx_state: VlessRxHeaderState::ReadingHead {
                buf: [0u8; 2],
                pos: 0,
            },
        }
    }
}

impl AsyncRead for VlessStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            match &mut this.rx_state {
                VlessRxHeaderState::Ready => {
                    return Pin::new(&mut this.inner).poll_read(cx, buf);
                }
                VlessRxHeaderState::ReadingHead { buf: hbuf, pos } => {
                    while *pos < 2 {
                        let mut rb = ReadBuf::new(&mut hbuf[*pos..]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "VLESS server closed before response header",
                                    )));
                                }
                                *pos += n;
                            }
                        }
                    }
                    if hbuf[0] != VLESS_VERSION {
                        return Poll::Ready(Err(io::Error::other(format!(
                            "unexpected VLESS response version {}",
                            hbuf[0]
                        ))));
                    }
                    let addons_len = usize::from(hbuf[1]);
                    this.rx_state = if addons_len == 0 {
                        VlessRxHeaderState::Ready
                    } else {
                        VlessRxHeaderState::SkippingAddons {
                            remaining: addons_len,
                        }
                    };
                }
                VlessRxHeaderState::SkippingAddons { remaining } => {
                    let mut scratch = [0u8; 256];
                    while *remaining > 0 {
                        let to_read = (*remaining).min(scratch.len());
                        let mut rb = ReadBuf::new(&mut scratch[..to_read]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "VLESS server closed mid-addons",
                                    )));
                                }
                                *remaining -= n;
                            }
                        }
                    }
                    this.rx_state = VlessRxHeaderState::Ready;
                }
            }
        }
    }
}

impl AsyncWrite for VlessStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

/// VLESS v0 UDP socket (`[len: u16 BE][payload]` framing bound to target).
pub struct VlessUdpSocket {
    stream: Arc<Mutex<VlessStream>>,
    target: TargetAddr,
}

#[async_trait]
impl UdpOutboundSocket for VlessUdpSocket {
    async fn send_to(&self, payload: &[u8], _target: &TargetAddr) -> Result<usize, EngineError> {
        let len = u16::try_from(payload.len())
            .map_err(|_| EngineError::OutboundFailed("VLESS udp payload > 65535".into()))?;
        let mut frame = Vec::with_capacity(2 + payload.len());
        frame.extend_from_slice(&len.to_be_bytes());
        frame.extend_from_slice(payload);
        let mut guard = self.stream.lock().await;
        guard.write_all(&frame).await?;
        guard.flush().await?;
        Ok(payload.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr), EngineError> {
        let mut guard = self.stream.lock().await;
        let mut len_buf = [0u8; 2];
        guard.read_exact(&mut len_buf).await?;
        let plen = usize::from(u16::from_be_bytes(len_buf));
        let mut payload = vec![0u8; plen];
        guard.read_exact(&mut payload).await?;
        let copy_len = payload.len().min(buf.len());
        buf[..copy_len].copy_from_slice(&payload[..copy_len]);
        Ok((copy_len, self.target.clone()))
    }
}

/// VLESS (TLS / REALITY / WebSocket / XTLS-Vision) outbound implementing [`Outbound`].
#[derive(Debug, Clone)]
pub struct VlessOutbound {
    pub id: String,
    pub server: TargetAddr,
    pub uuid: [u8; 16],
    pub flow: Option<String>,
    pub transport: TransportConfig,
    pub tls: Option<TlsConfig>,
    pub detour: Option<String>,
}

impl VlessOutbound {
    pub fn new(
        id: String,
        server: TargetAddr,
        uuid_str: &str,
        transport: TransportConfig,
        tls: Option<TlsConfig>,
        detour: Option<String>,
    ) -> Result<Self, EngineError> {
        let uuid = parse_uuid_bytes(uuid_str)?;
        Ok(Self {
            id,
            server,
            uuid,
            flow: None,
            transport,
            tls,
            detour,
        })
    }

    /// Attaches an optional VLESS flow (e.g. `"xtls-rprx-vision"`).
    #[must_use]
    pub fn with_flow(mut self, flow: Option<String>) -> Self {
        self.flow = flow;
        self
    }

    fn is_vision(&self) -> bool {
        matches!(
            self.flow.as_deref().map(str::trim),
            Some("xtls-rprx-vision" | "xtls-rprx-vision-udp443")
        )
    }
}

#[async_trait]
impl Outbound for VlessOutbound {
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
        if self.is_vision() && matches!(self.transport, TransportConfig::Tcp) {
            let hdr = encode_vless_request_header_with_flow(
                &self.uuid,
                CMD_TCP,
                target,
                self.flow.as_deref(),
            )?;
            if let Some(tls_cfg) = &self.tls {
                if let Some(reality_cfg) = &tls_cfg.reality {
                    let base: BoxedStream = match via {
                        Some(s) => s,
                        None => {
                            let tcp = match &self.server {
                                TargetAddr::Ip(sa) => TcpStream::connect(sa).await?,
                                TargetAddr::Domain(h, p) => {
                                    TcpStream::connect((h.as_str(), *p)).await?
                                }
                            };
                            let _ = tcp.set_nodelay(true);
                            Box::new(tcp)
                        }
                    };
                    let host = match &self.server {
                        TargetAddr::Ip(sa) => sa.ip().to_string(),
                        TargetAddr::Domain(h, _) => h.clone(),
                    };
                    let mut reality = connect_reality(base, &host, tls_cfg, reality_cfg).await?;
                    reality.write_all(&hdr).await?;
                    reality.flush().await?;
                    return Ok(Box::new(VisionStream::new(reality, self.uuid)));
                }
            }
            let mut stream =
                dial_transport(&self.server, via, &self.transport, self.tls.as_ref()).await?;
            stream.write_all(&hdr).await?;
            stream.flush().await?;
            return Ok(Box::new(VisionStream::new(stream, self.uuid)));
        }

        let mut stream =
            dial_transport(&self.server, via, &self.transport, self.tls.as_ref()).await?;
        let hdr = encode_vless_request_header(&self.uuid, CMD_TCP, target)?;
        stream.write_all(&hdr).await?;
        stream.flush().await?;
        Ok(Box::new(VlessStream::new(stream)))
    }

    async fn dial_udp(
        &self,
        target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        let mut stream =
            dial_transport(&self.server, None, &self.transport, self.tls.as_ref()).await?;
        let hdr = encode_vless_request_header(&self.uuid, CMD_UDP, target)?;
        stream.write_all(&hdr).await?;
        stream.flush().await?;
        Ok(Box::new(VlessUdpSocket {
            stream: Arc::new(Mutex::new(VlessStream::new(stream))),
            target: target.clone(),
        }))
    }
}
