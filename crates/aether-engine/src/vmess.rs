//! VMess AEAD (`alterId == 0`) outbound implementation (M4 T1).
//!
//! Implements the modern VMess AEAD wire protocol (v2fly/xray/sing-box):
//! - AuthID: AES-128-ECB(KDF(cmd_key, "AES Auth ID Encryption"), timestamp || rand || crc32)
//! - AEAD header length + header payload encrypted with AES-128-GCM
//! - Payload chunks framed with 2-byte length + AEAD tag (AES-128-GCM or ChaCha20-Poly1305)
//! - Runs over shared `transport::dial_transport` (TCP / TLS / WebSocket).

use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use aes::cipher::{BlockEncrypt, KeyInit as BlockKeyInit};
use aes_gcm::{Aes128Gcm, Nonce, aead::Aead, aead::Payload};
use aether_runtime::{TlsConfig, TransportConfig};
use async_trait::async_trait;
use chacha20poly1305::ChaCha20Poly1305;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::EngineError;
use crate::outbound::{BoxedStream, Outbound, TargetAddr, UdpOutboundSocket};
use crate::ss2022::{AEAD_TAG_LEN, fill_random, unix_timestamp_secs};
use crate::transport::dial_transport;

const VMESS_UUID_MAGIC: &[u8] = b"c48619fe-8f02-49e0-b9e9-edf763e17e21";
const KDF_SALT_CONST_AUTH_ID: &[u8] = b"AES Auth ID Encryption";
const KDF_SALT_CONST_HEADER_LEN_KEY: &[u8] = b"VMess Header AEAD Key_Length";
const KDF_SALT_CONST_HEADER_LEN_IV: &[u8] = b"VMess Header AEAD Nonce_Length";
const KDF_SALT_CONST_HEADER_KEY: &[u8] = b"VMess Header AEAD Key";
const KDF_SALT_CONST_HEADER_IV: &[u8] = b"VMess Header AEAD Nonce";
const KDF_SALT_CONST_RESP_LEN_KEY: &[u8] = b"AEAD Resp Header Len Key";
const KDF_SALT_CONST_RESP_LEN_IV: &[u8] = b"AEAD Resp Header Len IV";
const KDF_SALT_CONST_RESP_KEY: &[u8] = b"AEAD Resp Header Key";
const KDF_SALT_CONST_RESP_IV: &[u8] = b"AEAD Resp Header IV";

const SEC_AES_128_GCM: u8 = 0x03;
const SEC_CHACHA20_POLY1305: u8 = 0x04;
const MAX_VMESS_CHUNK: usize = 16 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VmessSecurity {
    Aes128Gcm,
    ChaCha20Poly1305,
}

impl VmessSecurity {
    fn from_str_opt(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "chacha20-poly1305" => Self::ChaCha20Poly1305,
            _ => Self::Aes128Gcm,
        }
    }

    const fn wire_byte(self) -> u8 {
        match self {
            Self::Aes128Gcm => SEC_AES_128_GCM,
            Self::ChaCha20Poly1305 => SEC_CHACHA20_POLY1305,
        }
    }
}

/// Modern VMess AEAD outbound.
pub struct VmessOutbound {
    id: String,
    server: TargetAddr,
    cmd_key: [u8; 16],
    security: VmessSecurity,
    transport: TransportConfig,
    tls: Option<TlsConfig>,
    detour: Option<String>,
}

impl VmessOutbound {
    pub fn new(
        id: String,
        server: TargetAddr,
        uuid_str: &str,
        security: &str,
        transport: TransportConfig,
        tls: Option<TlsConfig>,
        detour: Option<String>,
    ) -> Result<Self, EngineError> {
        let uuid_bytes = parse_uuid_bytes(uuid_str)?;
        let mut md5_in = Vec::with_capacity(16 + VMESS_UUID_MAGIC.len());
        md5_in.extend_from_slice(&uuid_bytes);
        md5_in.extend_from_slice(VMESS_UUID_MAGIC);
        let cmd_key = md5_16(&md5_in);

        Ok(Self {
            id,
            server,
            cmd_key,
            security: VmessSecurity::from_str_opt(security),
            transport,
            tls,
            detour,
        })
    }
}

#[async_trait]
impl Outbound for VmessOutbound {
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
            dial_transport(&self.server, via, &self.transport, self.tls.as_ref()).await?;

        let mut req_iv = [0u8; 16];
        let mut req_key = [0u8; 16];
        let mut resp_v = [0u8; 1];
        let mut conn_nonce = [0u8; 8];
        fill_random(&mut req_iv)?;
        fill_random(&mut req_key)?;
        fill_random(&mut resp_v)?;
        fill_random(&mut conn_nonce)?;

        let auth_id = create_auth_id(&self.cmd_key, unix_timestamp_secs())?;

        // Build VMess command header plaintext
        let mut hdr = Vec::with_capacity(96);
        hdr.push(1); // Version 1
        hdr.extend_from_slice(&req_iv);
        hdr.extend_from_slice(&req_key);
        hdr.push(resp_v[0]);
        hdr.push(0x01); // Opt: Standard ChunkStream
        hdr.push(self.security.wire_byte()); // P=0 (high nibble), Sec (low nibble)
        hdr.push(0x00); // Reserved
        hdr.push(0x01); // Cmd: TCP
        match target {
            TargetAddr::Ip(SocketAddr::V4(v4)) => {
                hdr.extend_from_slice(&v4.port().to_be_bytes());
                hdr.push(0x01);
                hdr.extend_from_slice(&v4.ip().octets());
            }
            TargetAddr::Ip(SocketAddr::V6(v6)) => {
                hdr.extend_from_slice(&v6.port().to_be_bytes());
                hdr.push(0x03);
                hdr.extend_from_slice(&v6.ip().octets());
            }
            TargetAddr::Domain(host, port) => {
                hdr.extend_from_slice(&port.to_be_bytes());
                hdr.push(0x02);
                let hb = host.as_bytes();
                let hlen = u8::try_from(hb.len()).map_err(|_| {
                    EngineError::OutboundFailed("VMess domain exceeds 255 bytes".into())
                })?;
                hdr.push(hlen);
                hdr.extend_from_slice(hb);
            }
        }
        let fnv = fnv1a_32(&hdr);
        hdr.extend_from_slice(&fnv.to_be_bytes());

        // Encrypt AEAD header length + header
        let hdr_len_bytes = (hdr.len() as u16).to_be_bytes();
        let len_key = kdf_16(
            &self.cmd_key,
            &[KDF_SALT_CONST_HEADER_LEN_KEY, &auth_id, &conn_nonce],
        );
        let len_iv = kdf_12(
            &self.cmd_key,
            &[KDF_SALT_CONST_HEADER_LEN_IV, &auth_id, &conn_nonce],
        );
        let enc_len = aes128_gcm_seal(&len_key, &len_iv, &auth_id, &hdr_len_bytes)?;

        let pay_key = kdf_16(
            &self.cmd_key,
            &[KDF_SALT_CONST_HEADER_KEY, &auth_id, &conn_nonce],
        );
        let pay_iv = kdf_12(
            &self.cmd_key,
            &[KDF_SALT_CONST_HEADER_IV, &auth_id, &conn_nonce],
        );
        let enc_hdr = aes128_gcm_seal(&pay_key, &pay_iv, &auth_id, &hdr)?;

        let mut init_msg = Vec::with_capacity(16 + enc_len.len() + 8 + enc_hdr.len());
        init_msg.extend_from_slice(&auth_id);
        init_msg.extend_from_slice(&enc_len);
        init_msg.extend_from_slice(&conn_nonce);
        init_msg.extend_from_slice(&enc_hdr);
        stream.write_all(&init_msg).await?;

        let resp_key_full = Sha256::digest(req_key);
        let resp_iv_full = Sha256::digest(req_iv);
        let mut resp_key = [0u8; 16];
        let mut resp_iv = [0u8; 16];
        resp_key.copy_from_slice(&resp_key_full[..16]);
        resp_iv.copy_from_slice(&resp_iv_full[..16]);

        Ok(Box::new(VmessStream {
            inner: stream,
            security: self.security,
            req_key,
            req_iv,
            req_count: 0,
            resp_key,
            resp_iv,
            resp_count: 0,
            resp_v: resp_v[0],
            resp_hdr_parsed: false,
            tx_buf: Vec::new(),
            tx_pos: 0,
            rx_raw: Vec::new(),
            rx_plain: Vec::new(),
            rx_plain_pos: 0,
        }))
    }

    async fn dial_udp(
        &self,
        _target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        Err(EngineError::OutboundFailed(
            "VMess UDP over AEAD not yet enabled".into(),
        ))
    }
}

struct VmessStream {
    inner: BoxedStream,
    security: VmessSecurity,
    req_key: [u8; 16],
    req_iv: [u8; 16],
    req_count: u16,
    resp_key: [u8; 16],
    resp_iv: [u8; 16],
    resp_count: u16,
    resp_v: u8,
    resp_hdr_parsed: bool,
    tx_buf: Vec<u8>,
    tx_pos: usize,
    rx_raw: Vec<u8>,
    rx_plain: Vec<u8>,
    rx_plain_pos: usize,
}

fn build_vmess_nonce(count: u16, iv: &[u8; 16]) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0..2].copy_from_slice(&count.to_be_bytes());
    n[2..12].copy_from_slice(&iv[2..12]);
    n
}

fn chacha_key_from_16(k16: &[u8; 16]) -> [u8; 32] {
    let first = md5_16(k16);
    let second = md5_16(&first);
    let mut out = [0u8; 32];
    out[..16].copy_from_slice(&first);
    out[16..].copy_from_slice(&second);
    out
}

fn vmess_aead_seal(
    sec: VmessSecurity,
    key16: &[u8; 16],
    nonce: &[u8; 12],
    plain: &[u8],
) -> Result<Vec<u8>, EngineError> {
    match sec {
        VmessSecurity::Aes128Gcm => aes128_gcm_seal(key16, nonce, &[], plain),
        VmessSecurity::ChaCha20Poly1305 => {
            let k32 = chacha_key_from_16(key16);
            let c = ChaCha20Poly1305::new_from_slice(&k32)
                .map_err(|_| EngineError::OutboundFailed("invalid chacha key".into()))?;
            c.encrypt(Nonce::from_slice(nonce), plain)
                .map_err(|_| EngineError::OutboundFailed("vmess chacha encrypt failed".into()))
        }
    }
}

fn vmess_aead_open(
    sec: VmessSecurity,
    key16: &[u8; 16],
    nonce: &[u8; 12],
    ct: &[u8],
) -> Result<Vec<u8>, EngineError> {
    match sec {
        VmessSecurity::Aes128Gcm => aes128_gcm_open(key16, nonce, &[], ct),
        VmessSecurity::ChaCha20Poly1305 => {
            let k32 = chacha_key_from_16(key16);
            let c = ChaCha20Poly1305::new_from_slice(&k32)
                .map_err(|_| EngineError::OutboundFailed("invalid chacha key".into()))?;
            c.decrypt(Nonce::from_slice(nonce), ct)
                .map_err(|_| EngineError::OutboundFailed("vmess chacha decrypt failed".into()))
        }
    }
}

impl AsyncRead for VmessStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.rx_plain_pos < this.rx_plain.len() {
                let avail = &this.rx_plain[this.rx_plain_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.rx_plain_pos += n;
                if this.rx_plain_pos >= this.rx_plain.len() {
                    this.rx_plain.clear();
                    this.rx_plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            if !this.resp_hdr_parsed {
                if this.rx_raw.len() >= 2 + AEAD_TAG_LEN {
                    let len_key = kdf_16(&this.resp_key, &[KDF_SALT_CONST_RESP_LEN_KEY]);
                    let len_iv = kdf_12(&this.resp_iv, &[KDF_SALT_CONST_RESP_LEN_IV]);
                    let dec_len = aes128_gcm_open(&len_key, &len_iv, &[], &this.rx_raw[..18])
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    let hdr_len = usize::from(u16::from_be_bytes([dec_len[0], dec_len[1]]));
                    let total = 18 + hdr_len + AEAD_TAG_LEN;
                    if this.rx_raw.len() >= total {
                        let hdr_ct: Vec<u8> = this.rx_raw.drain(..total).skip(18).collect();
                        let pay_key = kdf_16(&this.resp_key, &[KDF_SALT_CONST_RESP_KEY]);
                        let pay_iv = kdf_12(&this.resp_iv, &[KDF_SALT_CONST_RESP_IV]);
                        let hdr_plain =
                            aes128_gcm_open(&pay_key, &pay_iv, &[], &hdr_ct).map_err(|e| {
                                io::Error::new(io::ErrorKind::InvalidData, e.to_string())
                            })?;
                        if hdr_plain.first().copied() != Some(this.resp_v) {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "VMess response header V mismatch",
                            )));
                        }
                        this.resp_hdr_parsed = true;
                        continue;
                    }
                }
            } else if this.rx_raw.len() >= 2 {
                let frame_len = usize::from(u16::from_be_bytes([this.rx_raw[0], this.rx_raw[1]]));
                if frame_len == 0 || frame_len == AEAD_TAG_LEN {
                    if this.rx_raw.len() >= 2 + frame_len {
                        let _ = this.rx_raw.drain(..2 + frame_len);
                        return Poll::Ready(Ok(()));
                    }
                } else if this.rx_raw.len() >= 2 + frame_len {
                    let ct: Vec<u8> = this.rx_raw.drain(..2 + frame_len).skip(2).collect();
                    let nonce = build_vmess_nonce(this.resp_count, &this.resp_iv);
                    this.resp_count = this.resp_count.wrapping_add(1);
                    let plain = vmess_aead_open(this.security, &this.resp_key, &nonce, &ct)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    this.rx_plain = plain;
                    this.rx_plain_pos = 0;
                    continue;
                }
            }

            let mut tmp = [0u8; 8192];
            let mut rb = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rb.filled().len();
                    if n == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    this.rx_raw.extend_from_slice(&tmp[..n]);
                }
            }
        }
    }
}

impl AsyncWrite for VmessStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "vmess write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        this.tx_buf.clear();
        this.tx_pos = 0;

        if data.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let take = data.len().min(MAX_VMESS_CHUNK);
        let nonce = build_vmess_nonce(this.req_count, &this.req_iv);
        this.req_count = this.req_count.wrapping_add(1);
        let ct = vmess_aead_seal(this.security, &this.req_key, &nonce, &data[..take])
            .map_err(|e| io::Error::other(e.to_string()))?;
        let frame_len = (ct.len() as u16).to_be_bytes();
        this.tx_buf.extend_from_slice(&frame_len);
        this.tx_buf.extend_from_slice(&ct);

        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        if this.tx_pos >= this.tx_buf.len() {
            this.tx_buf.clear();
            this.tx_pos = 0;
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => break,
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        this.tx_buf.clear();
        this.tx_pos = 0;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

// ---------------------------------------------------------------------------
// VMess AEAD KDF & Crypto Helpers
// ---------------------------------------------------------------------------

fn vmess_kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    type HmacSha256 = Hmac<Sha256>;
    // Nested HMAC-SHA256 KDF per VMess AEAD specification.
    fn recursive_mac(base_key: &[u8], paths: &[&[u8]], data: &[u8]) -> [u8; 32] {
        if let Some((&last, rest)) = paths.split_last() {
            let mut k_pad = [0u8; 64];
            if last.len() <= 64 {
                k_pad[..last.len()].copy_from_slice(last);
            } else {
                let h = Sha256::digest(last);
                k_pad[..32].copy_from_slice(&h);
            }
            let mut inner = Vec::with_capacity(64 + data.len());
            for b in k_pad {
                inner.push(b ^ 0x36);
            }
            inner.extend_from_slice(data);
            let inner_mac = recursive_mac(base_key, rest, &inner);

            let mut outer = Vec::with_capacity(64 + 32);
            for b in k_pad {
                outer.push(b ^ 0x5c);
            }
            outer.extend_from_slice(&inner_mac);
            recursive_mac(base_key, rest, &outer)
        } else {
            let Ok(mut mac) = <HmacSha256 as Mac>::new_from_slice(b"VMess AEAD KDF") else {
                return [0u8; 32];
            };
            mac.update(data);
            let _ = base_key;
            let mut out = [0u8; 32];
            out.copy_from_slice(&mac.finalize().into_bytes());
            out
        }
    }
    recursive_mac(key, path, key)
}

fn kdf_16(key: &[u8], path: &[&[u8]]) -> [u8; 16] {
    let full = vmess_kdf(key, path);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

fn kdf_12(key: &[u8], path: &[&[u8]]) -> [u8; 12] {
    let full = vmess_kdf(key, path);
    let mut out = [0u8; 12];
    out.copy_from_slice(&full[..12]);
    out
}

fn create_auth_id(cmd_key: &[u8; 16], timestamp: u64) -> Result<[u8; 16], EngineError> {
    let mut rand4 = [0u8; 4];
    fill_random(&mut rand4)?;
    let mut plain = [0u8; 16];
    plain[0..8].copy_from_slice(&timestamp.to_be_bytes());
    plain[8..12].copy_from_slice(&rand4);
    let crc = crc32_ieee(&plain[0..12]);
    plain[12..16].copy_from_slice(&crc.to_be_bytes());

    let auth_key = kdf_16(cmd_key, &[KDF_SALT_CONST_AUTH_ID]);
    let cipher = aes::Aes128::new_from_slice(&auth_key)
        .map_err(|_| EngineError::OutboundFailed("invalid auth_id key".into()))?;
    let mut block = aes::Block::from(plain);
    cipher.encrypt_block(&mut block);
    let mut out = [0u8; 16];
    out.copy_from_slice(&block);
    Ok(out)
}

fn aes128_gcm_seal(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    plain: &[u8],
) -> Result<Vec<u8>, EngineError> {
    let c = Aes128Gcm::new_from_slice(key)
        .map_err(|_| EngineError::OutboundFailed("invalid aes-128-gcm key".into()))?;
    c.encrypt(Nonce::from_slice(nonce), Payload { msg: plain, aad })
        .map_err(|_| EngineError::OutboundFailed("vmess aes-128-gcm encrypt failed".into()))
}

fn aes128_gcm_open(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>, EngineError> {
    let c = Aes128Gcm::new_from_slice(key)
        .map_err(|_| EngineError::OutboundFailed("invalid aes-128-gcm key".into()))?;
    c.decrypt(Nonce::from_slice(nonce), Payload { msg: ct, aad })
        .map_err(|_| EngineError::OutboundFailed("vmess aes-128-gcm decrypt failed".into()))
}

fn parse_uuid_bytes(uuid_str: &str) -> Result<[u8; 16], EngineError> {
    let hex: String = uuid_str.chars().filter(|c| *c != '-').collect();
    if hex.len() != 32 {
        return Err(EngineError::OutboundFailed(format!(
            "invalid VMess UUID '{uuid_str}'"
        )));
    }
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        let byte_str = &hex[i * 2..i * 2 + 2];
        *slot = u8::from_str_radix(byte_str, 16)
            .map_err(|_| EngineError::OutboundFailed(format!("invalid VMess UUID '{uuid_str}'")))?;
    }
    Ok(out)
}

fn fnv1a_32(data: &[u8]) -> u32 {
    let mut h: u32 = 0x811c_9dc5;
    for &b in data {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    h
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

fn md5_16(input: &[u8]) -> [u8; 16] {
    let key = crate::ss2022::classic::evp_bytes_to_key(input, 16);
    let mut out = [0u8; 16];
    out.copy_from_slice(&key[..16]);
    out
}
