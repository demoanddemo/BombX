//! Pure-Rust Tailscale DERP-over-TLS Relay Client (ADR-0011).
//!
//! Speaks Tailscale's DERP v2 protocol (`Upgrade: DERP` over TLS 443) using
//! `crypto_box` (XSalsa20-Poly1305 NaCl Box) so BombX can tunnel WireGuard
//! packets through Tailscale DERP relays even behind strict cellular CGNAT.

use std::sync::Arc;
use std::time::Duration;

use crypto_box::aead::Aead;
use crypto_box::{PublicKey as BoxPublicKey, SalsaBox, SecretKey as BoxSecretKey};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_rustls::TlsConnector;

use crate::EngineError;

/// 8-byte DERP server magic: `"DERP"` + UTF-8 key emoji `🔑` (`F0 9F 94 91`).
pub const DERP_MAGIC: &[u8; 8] = b"DERP\xF0\x9F\x94\x91";

pub const FRAME_SERVER_KEY: u8 = 0x01;
pub const FRAME_CLIENT_INFO: u8 = 0x02;
pub const FRAME_SERVER_INFO: u8 = 0x03;
pub const FRAME_SEND_PACKET: u8 = 0x04;
pub const FRAME_RECV_PACKET: u8 = 0x05;
pub const FRAME_KEEP_ALIVE: u8 = 0x06;
pub const FRAME_NOTE_PREFERRED: u8 = 0x07;
pub const FRAME_PING: u8 = 0x12;
pub const FRAME_PONG: u8 = 0x13;

const MAX_DERP_FRAME_LEN: usize = 64 * 1024;

pub async fn write_derp_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    frame_type: u8,
    payload: &[u8],
) -> Result<(), EngineError> {
    let mut frame = Vec::with_capacity(5 + payload.len());
    frame.push(frame_type);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    w.write_all(&frame).await.map_err(EngineError::Io)?;
    w.flush().await.map_err(EngineError::Io)?;
    Ok(())
}

pub async fn read_derp_frame<R: AsyncRead + Unpin>(
    r: &mut R,
) -> Result<(u8, Vec<u8>), EngineError> {
    let mut hdr = [0u8; 5];
    r.read_exact(&mut hdr).await.map_err(EngineError::Io)?;
    let frame_type = hdr[0];
    let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if len > MAX_DERP_FRAME_LEN {
        return Err(EngineError::OutboundFailed(format!(
            "DERP frame too large: {len} bytes"
        )));
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut body).await.map_err(EngineError::Io)?;
    }
    Ok((frame_type, body))
}

/// Active DERP relay session handle (send/recv WireGuard frames keyed by 32-byte NodeKey).
pub struct DerpClient {
    tx_out: mpsc::Sender<([u8; 32], Vec<u8>)>,
    rx_in: tokio::sync::Mutex<mpsc::Receiver<([u8; 32], Vec<u8>)>>,
}

impl DerpClient {
    /// Connects to a Tailscale DERP server over TLS (`Upgrade: DERP`), completes the
    /// NaCl Box handshake, and spawns the background frame reader/writer tasks.
    pub async fn connect(
        host: &str,
        port: u16,
        node_priv: [u8; 32],
        node_pub: [u8; 32],
    ) -> Result<Self, EngineError> {
        let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host, port)))
            .await
            .map_err(|_| EngineError::OutboundFailed("DERP TCP connect timeout".into()))?
            .map_err(EngineError::Io)?;
        let _ = tcp.set_nodelay(true);

        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| EngineError::OutboundFailed(e.to_string()))?
            .with_root_certificates(root_store)
            .with_no_client_auth();
        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let sni = ServerName::try_from(host.to_string())
            .map_err(|_| EngineError::OutboundFailed("invalid DERP hostname".into()))?;
        let mut tls = tokio::time::timeout(Duration::from_secs(10), connector.connect(sni, tcp))
            .await
            .map_err(|_| EngineError::OutboundFailed("DERP TLS handshake timeout".into()))?
            .map_err(EngineError::Io)?;

        let req = format!(
            "GET /derp HTTP/1.1\r\n\
             Host: {host}\r\n\
             Upgrade: DERP\r\n\
             Connection: Upgrade\r\n\
             User-Agent: BombX-DERP/1.0\r\n\r\n"
        );
        tls.write_all(req.as_bytes())
            .await
            .map_err(EngineError::Io)?;

        let mut hdr = Vec::with_capacity(256);
        let mut b = [0u8; 1];
        loop {
            tls.read_exact(&mut b).await.map_err(EngineError::Io)?;
            hdr.push(b[0]);
            if hdr.ends_with(b"\r\n\r\n") {
                break;
            }
            if hdr.len() > 8192 {
                return Err(EngineError::OutboundFailed(
                    "DERP upgrade header too large".into(),
                ));
            }
        }
        let hdr_str = String::from_utf8_lossy(&hdr);
        if !hdr_str.contains(" 101 ") {
            return Err(EngineError::OutboundFailed(format!(
                "DERP upgrade rejected: {}",
                hdr_str.lines().next().unwrap_or("unknown")
            )));
        }

        Self::handshake_stream(tls, node_priv, node_pub).await
    }

    pub async fn handshake_stream<S>(
        mut stream: S,
        node_priv: [u8; 32],
        node_pub: [u8; 32],
    ) -> Result<Self, EngineError>
    where
        S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        // 1. Read FrameServerKey (magic + 32-byte server pubkey)
        let (ft, body) = read_derp_frame(&mut stream).await?;
        if ft != FRAME_SERVER_KEY || body.len() < 40 || &body[..8] != DERP_MAGIC {
            return Err(EngineError::OutboundFailed(
                "invalid DERP FrameServerKey".into(),
            ));
        }
        let mut srv_pub_bytes = [0u8; 32];
        srv_pub_bytes.copy_from_slice(&body[8..40]);

        // 2. Send FrameClientInfo (node_pub + 24-byte nonce + NaCl Box({"version":2}))
        let mut nonce_bytes = [0u8; 24];
        getrandom::getrandom(&mut nonce_bytes)
            .map_err(|e| EngineError::Io(std::io::Error::other(e.to_string())))?;
        let sbox = SalsaBox::new(
            &BoxPublicKey::from(srv_pub_bytes),
            &BoxSecretKey::from(node_priv),
        );
        let ct = sbox
            .encrypt((&nonce_bytes).into(), b"{\"version\":2}".as_ref())
            .map_err(|_| {
                EngineError::OutboundFailed("DERP client info box encrypt failed".into())
            })?;

        let mut client_info = Vec::with_capacity(32 + 24 + ct.len());
        client_info.extend_from_slice(&node_pub);
        client_info.extend_from_slice(&nonce_bytes);
        client_info.extend_from_slice(&ct);
        write_derp_frame(&mut stream, FRAME_CLIENT_INFO, &client_info).await?;

        // 3. Read FrameServerInfo
        let (sft, _sbody) = read_derp_frame(&mut stream).await?;
        if sft != FRAME_SERVER_INFO {
            return Err(EngineError::OutboundFailed(format!(
                "expected DERP FrameServerInfo (3), got {sft}"
            )));
        }

        // Mark as preferred home DERP
        let _ = write_derp_frame(&mut stream, FRAME_NOTE_PREFERRED, &[1u8]).await;

        let (mut rd, mut wr) = tokio::io::split(stream);
        let (tx_out, mut rx_out) = mpsc::channel::<([u8; 32], Vec<u8>)>(64);
        let (tx_in, rx_in) = mpsc::channel::<([u8; 32], Vec<u8>)>(64);
        let (tx_pong, mut rx_pong) = mpsc::channel::<Vec<u8>>(8);

        tokio::spawn(async move {
            let mut keepalive = tokio::time::interval(Duration::from_secs(15));
            keepalive.tick().await;
            let mut ping_seq: u64 = 1;
            loop {
                tokio::select! {
                    maybe_pkt = rx_out.recv() => {
                        let Some((dst_key, pkt)) = maybe_pkt else { break };
                        let mut payload = Vec::with_capacity(32 + pkt.len());
                        payload.extend_from_slice(&dst_key);
                        payload.extend_from_slice(&pkt);
                        if write_derp_frame(&mut wr, FRAME_SEND_PACKET, &payload).await.is_err() {
                            break;
                        }
                    }
                    maybe_pong = rx_pong.recv() => {
                        let Some(ping_data) = maybe_pong else { break };
                        if write_derp_frame(&mut wr, FRAME_PONG, &ping_data).await.is_err() {
                            break;
                        }
                    }
                    _ = keepalive.tick() => {
                        let ping_data = ping_seq.to_be_bytes();
                        ping_seq = ping_seq.wrapping_add(1);
                        if write_derp_frame(&mut wr, FRAME_PING, &ping_data).await.is_err() {
                            break;
                        }
                    }
                }
            }
        });

        tokio::spawn(async move {
            while let Ok((ft, body)) = read_derp_frame(&mut rd).await {
                match ft {
                    FRAME_RECV_PACKET if body.len() > 32 => {
                        let mut src = [0u8; 32];
                        src.copy_from_slice(&body[..32]);
                        if tx_in.send((src, body[32..].to_vec())).await.is_err() {
                            break;
                        }
                    }
                    FRAME_PING if body.len() == 8 => {
                        let _ = tx_pong.try_send(body);
                    }
                    FRAME_KEEP_ALIVE => {}
                    _ => {}
                }
            }
        });

        Ok(Self {
            tx_out,
            rx_in: tokio::sync::Mutex::new(rx_in),
        })
    }

    pub async fn send_packet(
        &self,
        dst_pubkey: [u8; 32],
        wg_packet: Vec<u8>,
    ) -> Result<(), EngineError> {
        self.tx_out
            .send((dst_pubkey, wg_packet))
            .await
            .map_err(|_| EngineError::OutboundFailed("DERP relay send channel closed".into()))
    }

    pub async fn recv_packet(&self) -> Option<([u8; 32], Vec<u8>)> {
        self.rx_in.lock().await.recv().await
    }

    pub fn try_recv_packet(&self) -> Option<([u8; 32], Vec<u8>)> {
        self.rx_in.try_lock().ok()?.try_recv().ok()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use x25519_dalek::{PublicKey, StaticSecret};

    #[tokio::test]
    async fn derp_handshake_and_packet_relay_roundtrip() {
        let (client_io, mut server_io) = tokio::io::duplex(16 * 1024);
        let mut s_priv = [0u8; 32];
        let mut c_priv = [0u8; 32];
        getrandom::getrandom(&mut s_priv).unwrap();
        getrandom::getrandom(&mut c_priv).unwrap();
        let s_pub = *PublicKey::from(&StaticSecret::from(s_priv)).as_bytes();
        let c_pub = *PublicKey::from(&StaticSecret::from(c_priv)).as_bytes();
        let peer_pub = [0x42u8; 32];

        let srv = tokio::spawn(async move {
            let mut sk = Vec::with_capacity(40);
            sk.extend_from_slice(DERP_MAGIC);
            sk.extend_from_slice(&s_pub);
            write_derp_frame(&mut server_io, FRAME_SERVER_KEY, &sk)
                .await
                .unwrap();

            let (ft, ci) = read_derp_frame(&mut server_io).await.unwrap();
            assert_eq!(ft, FRAME_CLIENT_INFO);
            assert_eq!(&ci[..32], &c_pub);

            write_derp_frame(&mut server_io, FRAME_SERVER_INFO, &[0u8; 24])
                .await
                .unwrap();

            // Read NotePreferred + SendPacket
            let (ft_pref, _) = read_derp_frame(&mut server_io).await.unwrap();
            assert_eq!(ft_pref, FRAME_NOTE_PREFERRED);
            let (ft_send, sp) = read_derp_frame(&mut server_io).await.unwrap();
            assert_eq!(ft_send, FRAME_SEND_PACKET);
            assert_eq!(&sp[..32], &peer_pub);
            assert_eq!(&sp[32..], b"wg-encrypted-frame");

            // Echo back as FrameRecvPacket
            let mut rp = Vec::new();
            rp.extend_from_slice(&peer_pub);
            rp.extend_from_slice(b"wg-reply-frame");
            write_derp_frame(&mut server_io, FRAME_RECV_PACKET, &rp)
                .await
                .unwrap();
        });

        let client = DerpClient::handshake_stream(client_io, c_priv, c_pub)
            .await
            .unwrap();
        client
            .send_packet(peer_pub, b"wg-encrypted-frame".to_vec())
            .await
            .unwrap();
        let (src, data) = client.recv_packet().await.unwrap();
        assert_eq!(src, peer_pub);
        assert_eq!(data, b"wg-reply-frame");
        srv.await.unwrap();
    }
}
