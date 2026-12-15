//! Hysteria2 QUIC wire protocol: RFC 9000 VarInt, minimal HTTP/3 `/auth`
//! handshake, TCP proxy framing (`0x401`), UDP datagram framing, and
//! [`Hysteria2Outbound`] (ADR-0009, M2d T2).

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use aether_runtime::TlsConfig;
use async_trait::async_trait;
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{ClientConfig, Connection, Endpoint, RecvStream, SendStream, TransportConfig, VarInt};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::UdpSocket;
use tokio::sync::Mutex;

use crate::EngineError;
use crate::hysteria2::{SalamanderUdpSocket, build_congestion_factory};
use crate::outbound::{BoxedStream, Outbound, TargetAddr, UdpOutboundSocket};
use crate::transport::build_tls_client_config;

pub const HY2_TCP_REQUEST_TYPE: u64 = 0x401;
pub const HY2_AUTH_SUCCESS_STATUS: &str = "233";

// iOS PacketTunnel safe QUIC buffer bounds (ADR-0009)
const HY2_STREAM_RECV_WINDOW: u32 = 256 * 1024;
const HY2_CONN_RECV_WINDOW: u32 = 1024 * 1024;
const HY2_SEND_WINDOW: u64 = 1024 * 1024;
const HY2_DATAGRAM_RECV_BUF: usize = 64 * 1024;

// ---------------------------------------------------------------------------
// RFC 9000 VarInt helpers
// ---------------------------------------------------------------------------

/// Encodes a QUIC variable-length integer (RFC 9000 §16).
pub fn encode_varint(val: u64, out: &mut Vec<u8>) -> Result<(), EngineError> {
    if val < (1 << 6) {
        out.push(val as u8);
    } else if val < (1 << 14) {
        let v = (val as u16) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < (1 << 30) {
        let v = (val as u32) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < (1 << 62) {
        let v = val | 0xc000_0000_0000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        return Err(EngineError::OutboundFailed(
            "QUIC varint exceeds 2^62 - 1".into(),
        ));
    }
    Ok(())
}

/// Decodes a QUIC variable-length integer from `buf`, returning `(value, consumed)`.
pub fn decode_varint(buf: &[u8]) -> Result<(u64, usize), EngineError> {
    let first = *buf
        .first()
        .ok_or_else(|| EngineError::OutboundFailed("unexpected EOF reading varint".into()))?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        return Err(EngineError::OutboundFailed("truncated QUIC varint".into()));
    }
    let mut val = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Ok((val, len))
}

/// Reads a QUIC varint asynchronously from an `AsyncRead` stream.
pub async fn read_varint_async<R: AsyncRead + Unpin>(r: &mut R) -> Result<u64, EngineError> {
    let mut first = [0u8; 1];
    r.read_exact(&mut first).await?;
    let len = 1usize << (first[0] >> 6);
    let mut val = u64::from(first[0] & 0x3f);
    if len > 1 {
        let mut rest = [0u8; 7];
        r.read_exact(&mut rest[..len - 1]).await?;
        for &b in &rest[..len - 1] {
            val = (val << 8) | u64::from(b);
        }
    }
    Ok(val)
}

// ---------------------------------------------------------------------------
// Minimal HTTP/3 QPACK `/auth` frame encoder & decoder
// ---------------------------------------------------------------------------

fn encode_qpack_prefixed_int(prefix_bits: u8, mask: u8, val: usize, out: &mut Vec<u8>) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(mask | (val as u8));
    } else {
        out.push(mask | (max_prefix as u8));
        let mut rem = val - max_prefix;
        while rem >= 128 {
            out.push(((rem & 0x7f) as u8) | 0x80);
            rem >>= 7;
        }
        out.push(rem as u8);
    }
}

fn encode_qpack_literal_name_ref(static_idx: u8, value: &[u8], out: &mut Vec<u8>) {
    // 0101xxxx (N=0, T=1 static table, 4-bit prefix)
    encode_qpack_prefixed_int(4, 0x50, usize::from(static_idx), out);
    // H=0 (uncompressed), 7-bit length
    encode_qpack_prefixed_int(7, 0x00, value.len(), out);
    out.extend_from_slice(value);
}

fn encode_qpack_literal_header(name: &[u8], value: &[u8], out: &mut Vec<u8>) {
    // 0010xxxx (N=0, H=0, 3-bit name length prefix)
    encode_qpack_prefixed_int(3, 0x20, name.len(), out);
    out.extend_from_slice(name);
    encode_qpack_prefixed_int(7, 0x00, value.len(), out);
    out.extend_from_slice(value);
}

/// Builds an HTTP/3 `HEADERS` frame for Hysteria2 `POST /auth`.
pub fn build_h3_auth_request_frame(password: &str, rx_bps: u64) -> Result<Vec<u8>, EngineError> {
    let mut block = Vec::with_capacity(128);
    // QPACK Header Block Prefix: Required Insert Count = 0, Delta Base = 0
    block.push(0x00);
    block.push(0x00);
    // :method = POST (static index 20 -> 0xc0 | 20 = 0xd4)
    block.push(0xd4);
    // :scheme = https (static index 23 -> 0xc0 | 23 = 0xd7)
    block.push(0xd7);
    // :authority = hysteria (static index 0)
    encode_qpack_literal_name_ref(0, b"hysteria", &mut block);
    // :path = /auth (static index 1)
    encode_qpack_literal_name_ref(1, b"/auth", &mut block);
    // Hysteria2 headers
    encode_qpack_literal_header(b"hysteria-auth", password.as_bytes(), &mut block);
    let rx_str = rx_bps.to_string();
    encode_qpack_literal_header(b"hysteria-cc-rx", rx_str.as_bytes(), &mut block);
    encode_qpack_literal_header(b"hysteria-padding", b"aether-hy2-pad", &mut block);

    let mut frame = Vec::with_capacity(block.len() + 8);
    encode_varint(0x01, &mut frame)?; // HEADERS frame type
    encode_varint(block.len() as u64, &mut frame)?;
    frame.extend_from_slice(&block);
    Ok(frame)
}

/// Builds an HTTP/3 `HEADERS` response frame with `:status` (e.g. `"233"`),
/// useful for testing and loopback servers.
pub fn build_h3_auth_response_frame(
    status: &str,
    udp_enabled: bool,
) -> Result<Vec<u8>, EngineError> {
    let mut block = Vec::with_capacity(64);
    block.push(0x00);
    block.push(0x00);
    // :status literal with static name ref index 24 (`:status`)
    encode_qpack_literal_name_ref(24, status.as_bytes(), &mut block);
    encode_qpack_literal_header(
        b"hysteria-udp",
        if udp_enabled { b"true" } else { b"false" },
        &mut block,
    );
    encode_qpack_literal_header(b"hysteria-cc-rx", b"0", &mut block);

    let mut frame = Vec::with_capacity(block.len() + 8);
    encode_varint(0x01, &mut frame)?;
    encode_varint(block.len() as u64, &mut frame)?;
    frame.extend_from_slice(&block);
    Ok(frame)
}

/// Checks whether a received HTTP/3 `HEADERS` frame payload contains status `233`.
pub fn parse_h3_auth_status_ok(frame_payload: &[u8]) -> bool {
    // Look for literal `"233"` in the QPACK header block (encoded as length 3 + "233").
    frame_payload
        .windows(4)
        .any(|w| w == [0x03, b'2', b'3', b'3'])
}

// ---------------------------------------------------------------------------
// Hysteria2 TCP & UDP wire codecs
// ---------------------------------------------------------------------------

/// Encodes a Hysteria2 TCP proxy request header (`0x401` + addr + padding).
pub fn encode_hy2_tcp_request(target: &TargetAddr) -> Result<Vec<u8>, EngineError> {
    let addr = target.to_string();
    let addr_bytes = addr.as_bytes();
    let mut out = Vec::with_capacity(16 + addr_bytes.len());
    encode_varint(HY2_TCP_REQUEST_TYPE, &mut out)?;
    encode_varint(addr_bytes.len() as u64, &mut out)?;
    out.extend_from_slice(addr_bytes);
    encode_varint(0, &mut out)?; // padding len = 0
    Ok(out)
}

/// Encodes a Hysteria2 UDP datagram packet (`FragID=0, FragCount=1`).
pub fn encode_hy2_udp_datagram(
    session_id: u32,
    packet_id: u16,
    target: &TargetAddr,
    payload: &[u8],
) -> Result<Vec<u8>, EngineError> {
    let addr = target.to_string();
    let addr_bytes = addr.as_bytes();
    let mut out = Vec::with_capacity(16 + addr_bytes.len() + payload.len());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(0); // frag_id = 0
    out.push(1); // frag_count = 1
    encode_varint(addr_bytes.len() as u64, &mut out)?;
    out.extend_from_slice(addr_bytes);
    out.extend_from_slice(payload);
    Ok(out)
}

/// Decoded Hysteria2 UDP datagram header + payload slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hy2UdpPacket {
    pub session_id: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub addr: TargetAddr,
    pub payload: Vec<u8>,
}

/// Decodes a Hysteria2 UDP datagram.
pub fn decode_hy2_udp_datagram(buf: &[u8]) -> Result<Hy2UdpPacket, EngineError> {
    if buf.len() < 9 {
        return Err(EngineError::OutboundFailed(
            "Hysteria2 UDP datagram too short".into(),
        ));
    }
    let session_id = u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let packet_id = u16::from_be_bytes([buf[4], buf[5]]);
    let frag_id = buf[6];
    let frag_count = buf[7];
    let (addr_len_u64, varint_len) = decode_varint(&buf[8..])?;
    let addr_len = usize::try_from(addr_len_u64)
        .map_err(|_| EngineError::OutboundFailed("Hysteria2 UDP addr_len overflow".into()))?;
    let addr_start = 8 + varint_len;
    let addr_end = addr_start + addr_len;
    let addr_slice = buf
        .get(addr_start..addr_end)
        .ok_or_else(|| EngineError::OutboundFailed("truncated Hysteria2 UDP addr".into()))?;
    let addr_str = std::str::from_utf8(addr_slice)
        .map_err(|_| EngineError::OutboundFailed("invalid UTF-8 in Hysteria2 UDP addr".into()))?;
    let addr = parse_host_port(addr_str)?;
    let payload = buf[addr_end..].to_vec();
    Ok(Hy2UdpPacket {
        session_id,
        packet_id,
        frag_id,
        frag_count,
        addr,
        payload,
    })
}

fn parse_host_port(s: &str) -> Result<TargetAddr, EngineError> {
    if let Ok(sa) = s.parse::<SocketAddr>() {
        return Ok(TargetAddr::Ip(sa));
    }
    let (host, port_str) = s
        .rsplit_once(':')
        .ok_or_else(|| EngineError::OutboundFailed(format!("invalid host:port '{s}'")))?;
    let port = port_str
        .parse::<u16>()
        .map_err(|_| EngineError::OutboundFailed(format!("invalid port in '{s}'")))?;
    let clean_host = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        Ok(TargetAddr::Ip(SocketAddr::new(ip, port)))
    } else {
        Ok(TargetAddr::Domain(clean_host.to_string(), port))
    }
}

/// Parses Hysteria2 port-hopping spec (e.g. `"20000-20010,30000"`) into a bounded port list.
#[must_use]
pub fn parse_hop_ports(spec: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for part in spec.split(',') {
        let trimmed = part.trim();
        if let Some((a, b)) = trimmed.split_once('-') {
            if let (Ok(start), Ok(end)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) {
                if start <= end {
                    for p in start..=end {
                        ports.push(p);
                        if ports.len() >= 1024 {
                            return ports;
                        }
                    }
                }
            }
        } else if let Ok(p) = trimmed.parse::<u16>() {
            ports.push(p);
            if ports.len() >= 1024 {
                return ports;
            }
        }
    }
    ports
}

// ---------------------------------------------------------------------------
// QUIC bidirectional stream wrapper implementing AsyncRead + AsyncWrite
// ---------------------------------------------------------------------------

struct QuicBidiStream {
    send: SendStream,
    recv: RecvStream,
}

impl AsyncRead for QuicBidiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.recv).poll_read(cx, buf)
    }
}

impl AsyncWrite for QuicBidiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.send)
            .poll_write(cx, buf)
            .map_err(io::Error::from)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.send).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// Hysteria2 UDP socket over QUIC datagrams
// ---------------------------------------------------------------------------

pub struct Hysteria2UdpSocket {
    conn: Connection,
    session_id: u32,
    next_pkt_id: AtomicU16,
}

#[async_trait]
impl UdpOutboundSocket for Hysteria2UdpSocket {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<usize, EngineError> {
        let pkt_id = self.next_pkt_id.fetch_add(1, Ordering::Relaxed);
        let dgram = encode_hy2_udp_datagram(self.session_id, pkt_id, target, payload)?;
        self.conn
            .send_datagram(dgram.into())
            .map_err(|e| EngineError::OutboundFailed(format!("Hysteria2 send_datagram: {e}")))?;
        Ok(payload.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr), EngineError> {
        loop {
            let dgram = self.conn.read_datagram().await.map_err(|e| {
                EngineError::OutboundFailed(format!("Hysteria2 read_datagram: {e}"))
            })?;
            let pkt = decode_hy2_udp_datagram(&dgram)?;
            if pkt.session_id != self.session_id {
                continue;
            }
            let copy_len = pkt.payload.len().min(buf.len());
            buf[..copy_len].copy_from_slice(&pkt.payload[..copy_len]);
            return Ok((copy_len, pkt.addr));
        }
    }
}

// ---------------------------------------------------------------------------
// Hysteria2Outbound
// ---------------------------------------------------------------------------

/// Hysteria2 QUIC outbound implementing [`Outbound`] with Brutal/BBR congestion
/// control, optional Salamander UDP obfuscation, and constrained iOS QUIC buffers.
#[derive(Clone)]
pub struct Hysteria2Outbound {
    pub id: String,
    pub server: TargetAddr,
    pub password: String,
    pub obfs_password: Option<String>,
    pub up_mbps: Option<u32>,
    pub down_mbps: Option<u32>,
    pub hop_ports: Vec<u16>,
    pub tls: TlsConfig,
    pub detour: Option<String>,
    conn: Arc<Mutex<Option<Connection>>>,
    next_session_id: Arc<AtomicU32>,
}

impl Hysteria2Outbound {
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn new(
        id: String,
        server: TargetAddr,
        password: String,
        obfs_password: Option<String>,
        up_mbps: Option<u32>,
        down_mbps: Option<u32>,
        hop_ports_spec: Option<&str>,
        tls: TlsConfig,
        detour: Option<String>,
    ) -> Self {
        let hop_ports = hop_ports_spec.map(parse_hop_ports).unwrap_or_default();
        Self {
            id,
            server,
            password,
            obfs_password,
            up_mbps,
            down_mbps,
            hop_ports,
            tls,
            detour,
            conn: Arc::new(Mutex::new(None)),
            next_session_id: Arc::new(AtomicU32::new(1)),
        }
    }

    async fn resolve_server_addr(&self) -> Result<(SocketAddr, String), EngineError> {
        let mut sa = match &self.server {
            TargetAddr::Ip(sa) => *sa,
            TargetAddr::Domain(host, port) => tokio::net::lookup_host((host.as_str(), *port))
                .await?
                .next()
                .ok_or_else(|| {
                    EngineError::OutboundFailed(format!("DNS resolve failed for {host}"))
                })?,
        };
        if !self.hop_ports.is_empty() {
            let mut r = [0u8; 2];
            let _ = getrandom::getrandom(&mut r);
            let idx = usize::from(u16::from_be_bytes(r)) % self.hop_ports.len();
            sa.set_port(self.hop_ports[idx]);
        }
        let sni = self
            .tls
            .server_name
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| match &self.server {
                TargetAddr::Ip(addr) => addr.ip().to_string(),
                TargetAddr::Domain(h, _) => h.clone(),
            });
        Ok((sa, sni))
    }

    fn build_quinn_client_config(&self) -> Result<ClientConfig, EngineError> {
        let mut tls_cfg = self.tls.clone();
        if tls_cfg.alpn.is_empty() {
            tls_cfg.alpn = vec!["h3".into()];
        }
        let rustls_cfg = build_tls_client_config(&tls_cfg)?;
        let quic_crypto = QuicClientConfig::try_from(rustls_cfg)
            .map_err(|e| EngineError::OutboundFailed(format!("QUIC TLS config error: {e}")))?;

        let mut transport = TransportConfig::default();
        transport.congestion_controller_factory(build_congestion_factory(self.up_mbps));
        transport.stream_receive_window(VarInt::from_u32(HY2_STREAM_RECV_WINDOW));
        transport.receive_window(VarInt::from_u32(HY2_CONN_RECV_WINDOW));
        transport.send_window(HY2_SEND_WINDOW);
        transport.datagram_receive_buffer_size(Some(HY2_DATAGRAM_RECV_BUF));
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
        if let Ok(idle) = Duration::from_secs(30).try_into() {
            transport.max_idle_timeout(Some(idle));
        }

        let mut client_cfg = ClientConfig::new(Arc::new(quic_crypto));
        client_cfg.transport_config(Arc::new(transport));
        Ok(client_cfg)
    }

    async fn get_or_connect(&self) -> Result<Connection, EngineError> {
        let mut guard = self.conn.lock().await;
        if let Some(existing) = guard.as_ref() {
            if existing.close_reason().is_none() {
                return Ok(existing.clone());
            }
        }

        let (remote_addr, sni) = self.resolve_server_addr().await?;
        let bind_addr = match remote_addr {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let client_cfg = self.build_quinn_client_config()?;

        let endpoint = if let Some(obfs_pass) = &self.obfs_password {
            let udp = UdpSocket::bind(bind_addr).await?;
            let wrapped = SalamanderUdpSocket::new(udp, obfs_pass.clone());
            let mut ep = Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                Arc::new(wrapped),
                Arc::new(quinn::TokioRuntime),
            )
            .map_err(|e| EngineError::OutboundFailed(format!("QUIC salamander endpoint: {e}")))?;
            ep.set_default_client_config(client_cfg);
            ep
        } else {
            let mut ep = Endpoint::client(bind_addr)
                .map_err(|e| EngineError::OutboundFailed(format!("QUIC client endpoint: {e}")))?;
            ep.set_default_client_config(client_cfg);
            ep
        };

        let conn = endpoint
            .connect(remote_addr, &sni)
            .map_err(|e| EngineError::OutboundFailed(format!("QUIC connect error: {e}")))?
            .await
            .map_err(|e| EngineError::OutboundFailed(format!("QUIC handshake failed: {e}")))?;

        // Open HTTP/3 control stream (type 0x00 + empty SETTINGS frame 0x04 0x00).
        if let Ok(mut ctrl) = conn.open_uni().await {
            let _ = ctrl.write_all(&[0x00, 0x04, 0x00]).await;
        }

        // Perform Hysteria2 HTTP/3 `POST /auth` handshake.
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| EngineError::OutboundFailed(format!("Hysteria2 open auth stream: {e}")))?;
        let rx_bps = self
            .down_mbps
            .map(|m| u64::from(m) * 1_000_000 / 8)
            .unwrap_or(0);
        let auth_frame = build_h3_auth_request_frame(&self.password, rx_bps)?;
        send.write_all(&auth_frame)
            .await
            .map_err(|e| EngineError::OutboundFailed(format!("Hysteria2 write auth: {e}")))?;
        send.finish()
            .map_err(|e| EngineError::OutboundFailed(format!("Hysteria2 finish auth: {e}")))?;

        let frame_type = read_varint_async(&mut recv).await?;
        let frame_len = usize::try_from(read_varint_async(&mut recv).await?)
            .map_err(|_| EngineError::OutboundFailed("Hysteria2 auth response too large".into()))?;
        if frame_type != 0x01 || frame_len > 16_384 {
            return Err(EngineError::OutboundFailed(format!(
                "unexpected Hysteria2 auth response frame type={frame_type} len={frame_len}"
            )));
        }
        let mut resp_payload = vec![0u8; frame_len];
        recv.read_exact(&mut resp_payload)
            .await
            .map_err(|e| EngineError::OutboundFailed(format!("Hysteria2 auth recv: {e}")))?;
        if !parse_h3_auth_status_ok(&resp_payload) {
            return Err(EngineError::OutboundFailed(
                "Hysteria2 authentication rejected (expected HTTP/3 status 233)".into(),
            ));
        }

        *guard = Some(conn.clone());
        Ok(conn)
    }
}

#[async_trait]
impl Outbound for Hysteria2Outbound {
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
        let conn = self.get_or_connect().await?;
        let (mut send, mut recv) = conn
            .open_bi()
            .await
            .map_err(|e| EngineError::OutboundFailed(format!("Hysteria2 open TCP stream: {e}")))?;

        let req = encode_hy2_tcp_request(target)?;
        send.write_all(&req)
            .await
            .map_err(|e| EngineError::OutboundFailed(format!("Hysteria2 write TCP req: {e}")))?;

        // Read TCP proxy response: [status: u8][varint msg_len][msg][varint pad_len][pad]
        let mut status = [0u8; 1];
        recv.read_exact(&mut status)
            .await
            .map_err(|e| EngineError::OutboundFailed(format!("Hysteria2 TCP status recv: {e}")))?;
        let msg_len = usize::try_from(read_varint_async(&mut recv).await?)
            .map_err(|_| EngineError::OutboundFailed("Hysteria2 TCP msg_len overflow".into()))?;
        let mut msg = vec![0u8; msg_len.min(4096)];
        if msg_len > 0 {
            recv.read_exact(&mut msg)
                .await
                .map_err(|e| EngineError::OutboundFailed(format!("Hysteria2 TCP msg recv: {e}")))?;
        }
        let pad_len = usize::try_from(read_varint_async(&mut recv).await?)
            .map_err(|_| EngineError::OutboundFailed("Hysteria2 TCP pad_len overflow".into()))?;
        if pad_len > 0 {
            let mut pad = vec![0u8; pad_len.min(4096)];
            recv.read_exact(&mut pad)
                .await
                .map_err(|e| EngineError::OutboundFailed(format!("Hysteria2 TCP pad recv: {e}")))?;
        }

        if status[0] != 0x00 {
            let err_msg = String::from_utf8_lossy(&msg);
            return Err(EngineError::OutboundFailed(format!(
                "Hysteria2 TCP proxy rejected (status {}): {err_msg}",
                status[0]
            )));
        }

        Ok(Box::new(QuicBidiStream { send, recv }))
    }

    async fn dial_udp(
        &self,
        _target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        let conn = self.get_or_connect().await?;
        let session_id = self.next_session_id.fetch_add(1, Ordering::Relaxed);
        Ok(Box::new(Hysteria2UdpSocket {
            conn,
            session_id,
            next_pkt_id: AtomicU16::new(1),
        }))
    }
}
