//! SIP022 Shadowsocks AEAD-2022 UDP packet socket (`UdpOutboundSocket`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};

use async_trait::async_trait;
use tokio::net::UdpSocket;

use crate::EngineError;
use crate::outbound::{TargetAddr, UdpOutboundSocket};
use crate::ss2022::{
    HEADER_TYPE_CLIENT, HEADER_TYPE_SERVER, MAX_TIMESTAMP_DIFF_SECS, Ss2022Cipher, aead_decrypt,
    aead_encrypt, aes_ecb_decrypt_block, aes_ecb_encrypt_block, decode_socks5_addr,
    derive_session_subkey, encode_socks5_addr, fill_random, unix_timestamp_secs, xchacha_decrypt,
    xchacha_encrypt,
};

/// SIP022 Shadowsocks AEAD-2022 UDP socket.
pub struct Ss2022UdpSocket {
    socket: UdpSocket,
    server: TargetAddr,
    cipher: Ss2022Cipher,
    psk: Vec<u8>,
    client_session_id: u64,
    next_packet_id: AtomicU64,
}

impl Ss2022UdpSocket {
    pub async fn connect(
        server: TargetAddr,
        cipher: Ss2022Cipher,
        psk: Vec<u8>,
    ) -> Result<Self, EngineError> {
        let bind_addr = match &server {
            TargetAddr::Ip(SocketAddr::V6(_)) => {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            }
            _ => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        };
        let socket = UdpSocket::bind(bind_addr).await?;
        let mut sid_bytes = [0u8; 8];
        fill_random(&mut sid_bytes)?;
        let client_session_id = u64::from_be_bytes(sid_bytes);

        Ok(Self {
            socket,
            server,
            cipher,
            psk,
            client_session_id,
            next_packet_id: AtomicU64::new(0),
        })
    }

    /// Encodes a client-to-server SIP022 UDP datagram.
    pub fn encrypt_client_packet(
        &self,
        target: &TargetAddr,
        payload: &[u8],
    ) -> Result<Vec<u8>, EngineError> {
        let packet_id = self.next_packet_id.fetch_add(1, Ordering::Relaxed);
        let ts = unix_timestamp_secs();

        if self.cipher == Ss2022Cipher::Blake3ChaCha20Poly1305 {
            let mut nonce = [0u8; 24];
            fill_random(&mut nonce)?;
            let mut body = Vec::with_capacity(64 + payload.len());
            body.extend_from_slice(&self.client_session_id.to_be_bytes());
            body.extend_from_slice(&packet_id.to_be_bytes());
            body.push(HEADER_TYPE_CLIENT);
            body.extend_from_slice(&ts.to_be_bytes());
            body.extend_from_slice(&0u16.to_be_bytes()); // padding_len = 0
            encode_socks5_addr(target, &mut body)?;
            body.extend_from_slice(payload);

            let ct = xchacha_encrypt(&self.psk, &nonce, &body)?;
            let mut out = Vec::with_capacity(24 + ct.len());
            out.extend_from_slice(&nonce);
            out.extend_from_slice(&ct);
            return Ok(out);
        }

        // AES-128-GCM / AES-256-GCM: 16B AES-ECB separate header + AEAD body.
        let sid_be = self.client_session_id.to_be_bytes();
        let pid_be = packet_id.to_be_bytes();
        let mut sep_header = [0u8; 16];
        sep_header[..8].copy_from_slice(&sid_be);
        sep_header[8..16].copy_from_slice(&pid_be);

        let mut nonce = [0u8; 12];
        nonce[..4].copy_from_slice(&sid_be[4..8]);
        nonce[4..12].copy_from_slice(&pid_be);

        aes_ecb_encrypt_block(self.cipher, &self.psk, &mut sep_header)?;
        let subkey = derive_session_subkey(self.cipher, &self.psk, &sid_be);

        let mut body = Vec::with_capacity(32 + payload.len());
        body.push(HEADER_TYPE_CLIENT);
        body.extend_from_slice(&ts.to_be_bytes());
        body.extend_from_slice(&0u16.to_be_bytes()); // padding_len = 0
        encode_socks5_addr(target, &mut body)?;
        body.extend_from_slice(payload);

        let ct = aead_encrypt(self.cipher, &subkey, &nonce, &body)?;
        let mut out = Vec::with_capacity(16 + ct.len());
        out.extend_from_slice(&sep_header);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypts a server-to-client SIP022 UDP datagram into `(source_target, payload)`.
    pub fn decrypt_server_packet(
        &self,
        packet: &[u8],
    ) -> Result<(TargetAddr, Vec<u8>), EngineError> {
        let plain = if self.cipher == Ss2022Cipher::Blake3ChaCha20Poly1305 {
            if packet.len() < 24 + 16 {
                return Err(EngineError::OutboundFailed("truncated xchacha udp".into()));
            }
            let mut nonce = [0u8; 24];
            nonce.copy_from_slice(&packet[..24]);
            let full = xchacha_decrypt(&self.psk, &nonce, &packet[24..])?;
            if full.len() < 16 {
                return Err(EngineError::OutboundFailed("truncated xchacha body".into()));
            }
            full[16..].to_vec()
        } else {
            if packet.len() < 16 + 16 {
                return Err(EngineError::OutboundFailed("truncated aes udp".into()));
            }
            let mut sep = [0u8; 16];
            sep.copy_from_slice(&packet[..16]);
            aes_ecb_decrypt_block(self.cipher, &self.psk, &mut sep)?;
            let sid_be = &sep[..8];
            let pid_be = &sep[8..16];
            let mut nonce = [0u8; 12];
            nonce[..4].copy_from_slice(&sid_be[4..8]);
            nonce[4..12].copy_from_slice(pid_be);
            let subkey = derive_session_subkey(self.cipher, &self.psk, sid_be);
            aead_decrypt(self.cipher, &subkey, &nonce, &packet[16..])?
        };

        // Server body: [type=1 (1)][ts (8)][client_session_id (8)][padding_len (2)][padding][addr][payload]
        if plain.len() < 19 || plain[0] != HEADER_TYPE_SERVER {
            return Err(EngineError::OutboundFailed(
                "invalid ss2022 udp server header".into(),
            ));
        }
        let ts = u64::from_be_bytes(
            plain[1..9]
                .try_into()
                .map_err(|_| EngineError::OutboundFailed("bad udp ts".into()))?,
        );
        if unix_timestamp_secs().abs_diff(ts) > MAX_TIMESTAMP_DIFF_SECS {
            return Err(EngineError::OutboundFailed(
                "ss2022 udp timestamp expired".into(),
            ));
        }
        let echoed_sid = u64::from_be_bytes(
            plain[9..17]
                .try_into()
                .map_err(|_| EngineError::OutboundFailed("bad echoed sid".into()))?,
        );
        if echoed_sid != self.client_session_id {
            return Err(EngineError::OutboundFailed(
                "ss2022 udp wrong session id".into(),
            ));
        }
        let pad_len = usize::from(u16::from_be_bytes([plain[17], plain[18]]));
        let addr_start = 19 + pad_len;
        let rest = plain
            .get(addr_start..)
            .ok_or_else(|| EngineError::OutboundFailed("truncated udp padding".into()))?;
        let (addr, consumed) = decode_socks5_addr(rest)?;
        let payload = rest
            .get(consumed..)
            .ok_or_else(|| EngineError::OutboundFailed("truncated udp payload".into()))?
            .to_vec();
        Ok((addr, payload))
    }
}

#[async_trait]
impl UdpOutboundSocket for Ss2022UdpSocket {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<usize, EngineError> {
        let pkt = self.encrypt_client_packet(target, payload)?;
        match &self.server {
            TargetAddr::Ip(sa) => {
                self.socket.send_to(&pkt, sa).await?;
            }
            TargetAddr::Domain(host, port) => {
                self.socket.send_to(&pkt, (host.as_str(), *port)).await?;
            }
        }
        Ok(payload.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr), EngineError> {
        let mut raw = vec![0u8; 65_535];
        let (n, _) = self.socket.recv_from(&mut raw).await?;
        let (addr, payload) = self.decrypt_server_packet(&raw[..n])?;
        let copy_len = payload.len().min(buf.len());
        buf[..copy_len].copy_from_slice(&payload[..copy_len]);
        Ok((copy_len, addr))
    }
}
