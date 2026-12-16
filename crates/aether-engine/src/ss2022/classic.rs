//! Classic Shadowsocks AEAD (SIP002) outbound:
//! - `aes-128-gcm`
//! - `aes-256-gcm`
//! - `chacha20-ietf-poly1305`
//!
//! Pure Rust with zero extra crate dependencies (reuses `aes_gcm` and
//! `chacha20poly1305` from `ss2022`, plus minimal RFC 1321 MD5 for
//! `EVP_BytesToKey` and RFC 3174 SHA-1 for HKDF-SHA1 `"ss-subkey"`).

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::EngineError;
use crate::outbound::{BoxedStream, DirectOutbound, Outbound, TargetAddr, UdpOutboundSocket};
use crate::ss2022::{
    AEAD_TAG_LEN, MAX_CHUNK_LEN, Ss2022Cipher, aead_decrypt, aead_encrypt, decode_socks5_addr,
    encode_socks5_addr, fill_random, increment_nonce,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClassicSsCipher {
    Aes128Gcm,
    Aes256Gcm,
    ChaCha20IetfPoly1305,
}

impl ClassicSsCipher {
    pub fn from_method(method: &str) -> Result<Self, EngineError> {
        match method.trim().to_ascii_lowercase().as_str() {
            "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "aes-256-gcm" => Ok(Self::Aes256Gcm),
            "chacha20-ietf-poly1305" | "chacha20-poly1305" => Ok(Self::ChaCha20IetfPoly1305),
            other => Err(EngineError::OutboundFailed(format!(
                "unsupported classic SS AEAD method '{other}'"
            ))),
        }
    }

    const fn key_len(self) -> usize {
        match self {
            Self::Aes128Gcm => 16,
            Self::Aes256Gcm | Self::ChaCha20IetfPoly1305 => 32,
        }
    }

    const fn as_ss2022(self) -> Ss2022Cipher {
        match self {
            Self::Aes128Gcm => Ss2022Cipher::Blake3Aes128Gcm,
            Self::Aes256Gcm => Ss2022Cipher::Blake3Aes256Gcm,
            Self::ChaCha20IetfPoly1305 => Ss2022Cipher::Blake3ChaCha20Poly1305,
        }
    }
}

/// OpenSSL `EVP_BytesToKey` with MD5 (Shadowsocks master key derivation).
pub fn evp_bytes_to_key(password: &[u8], key_len: usize) -> Vec<u8> {
    let mut key = Vec::with_capacity(key_len + 16);
    let mut prev: Option<[u8; 16]> = None;
    while key.len() < key_len {
        let mut input = Vec::with_capacity(password.len() + 16);
        if let Some(p) = prev {
            input.extend_from_slice(&p);
        }
        input.extend_from_slice(password);
        let digest = md5_digest(&input);
        key.extend_from_slice(&digest);
        prev = Some(digest);
    }
    key.truncate(key_len);
    key
}

/// HKDF-SHA1 with info = `b"ss-subkey"` per Shadowsocks AEAD specification.
pub fn derive_classic_subkey(master_key: &[u8], salt: &[u8], out_len: usize) -> Vec<u8> {
    let prk = hmac_sha1(salt, master_key);
    let mut okm = Vec::with_capacity(out_len + 20);
    let mut t: Vec<u8> = Vec::new();
    let mut counter: u8 = 1;
    while okm.len() < out_len {
        let mut msg = Vec::with_capacity(t.len() + 10);
        msg.extend_from_slice(&t);
        msg.extend_from_slice(b"ss-subkey");
        msg.push(counter);
        let block = hmac_sha1(&prk, &msg);
        okm.extend_from_slice(&block);
        t = block.to_vec();
        counter = counter.saturating_add(1);
    }
    okm.truncate(out_len);
    okm
}

/// Classic Shadowsocks AEAD outbound.
pub struct ClassicSsOutbound {
    id: String,
    server: TargetAddr,
    cipher: ClassicSsCipher,
    master_key: Arc<[u8]>,
    detour: Option<String>,
}

impl ClassicSsOutbound {
    pub fn new(
        id: String,
        server: TargetAddr,
        method: &str,
        password: &str,
        detour: Option<String>,
    ) -> Result<Self, EngineError> {
        let cipher = ClassicSsCipher::from_method(method)?;
        let master_key = evp_bytes_to_key(password.as_bytes(), cipher.key_len());
        Ok(Self {
            id,
            server,
            cipher,
            master_key: Arc::from(master_key),
            detour,
        })
    }
}

#[async_trait]
impl Outbound for ClassicSsOutbound {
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

        let key_len = self.cipher.key_len();
        let mut salt = vec![0u8; key_len];
        fill_random(&mut salt)?;
        let tx_subkey = derive_classic_subkey(&self.master_key, &salt, key_len);
        let mut tx_nonce = [0u8; 12];

        let mut addr_payload = Vec::with_capacity(64);
        encode_socks5_addr(target, &mut addr_payload)?;

        let mut first_msg =
            Vec::with_capacity(salt.len() + 2 + AEAD_TAG_LEN + addr_payload.len() + AEAD_TAG_LEN);
        first_msg.extend_from_slice(&salt);
        encrypt_chunk(
            self.cipher,
            &tx_subkey,
            &mut tx_nonce,
            &addr_payload,
            &mut first_msg,
        )?;

        stream.write_all(&first_msg).await.map_err(|e| {
            EngineError::OutboundFailed(format!("classic SS write header failed: {e}"))
        })?;

        Ok(Box::new(ClassicSsStream {
            inner: stream,
            cipher: self.cipher,
            master_key: Arc::clone(&self.master_key),
            tx_subkey,
            tx_nonce,
            tx_buf: Vec::new(),
            tx_pos: 0,
            rx_subkey: None,
            rx_nonce: [0u8; 12],
            rx_raw: Vec::new(),
            rx_plain: Vec::new(),
            rx_plain_pos: 0,
            rx_expected_len: None,
        }))
    }

    async fn dial_udp(
        &self,
        _target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        let sock = DirectOutbound.dial_udp(&self.server).await?;
        Ok(Box::new(ClassicSsUdpSocket {
            inner: sock,
            server: self.server.clone(),
            cipher: self.cipher,
            master_key: Arc::clone(&self.master_key),
        }))
    }
}

fn encrypt_chunk(
    cipher: ClassicSsCipher,
    subkey: &[u8],
    nonce: &mut [u8; 12],
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> Result<(), EngineError> {
    let len_bytes = u16::try_from(plaintext.len())
        .map_err(|_| EngineError::OutboundFailed("chunk exceeds u16".into()))?
        .to_be_bytes();
    let enc_len = aead_encrypt(cipher.as_ss2022(), subkey, nonce, &len_bytes)?;
    increment_nonce(nonce);
    let enc_body = aead_encrypt(cipher.as_ss2022(), subkey, nonce, plaintext)?;
    increment_nonce(nonce);
    out.extend_from_slice(&enc_len);
    out.extend_from_slice(&enc_body);
    Ok(())
}

struct ClassicSsStream {
    inner: BoxedStream,
    cipher: ClassicSsCipher,
    master_key: Arc<[u8]>,
    tx_subkey: Vec<u8>,
    tx_nonce: [u8; 12],
    tx_buf: Vec<u8>,
    tx_pos: usize,
    rx_subkey: Option<Vec<u8>>,
    rx_nonce: [u8; 12],
    rx_raw: Vec<u8>,
    rx_plain: Vec<u8>,
    rx_plain_pos: usize,
    rx_expected_len: Option<usize>,
}

impl AsyncRead for ClassicSsStream {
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

            let key_len = this.cipher.key_len();
            if this.rx_subkey.is_none() && this.rx_raw.len() >= key_len {
                let salt: Vec<u8> = this.rx_raw.drain(..key_len).collect();
                this.rx_subkey = Some(derive_classic_subkey(&this.master_key, &salt, key_len));
            }

            if let Some(subkey) = &this.rx_subkey {
                if this.rx_expected_len.is_none() && this.rx_raw.len() >= 2 + AEAD_TAG_LEN {
                    let enc_len: Vec<u8> = this.rx_raw.drain(..2 + AEAD_TAG_LEN).collect();
                    let dec_len =
                        aead_decrypt(this.cipher.as_ss2022(), subkey, &this.rx_nonce, &enc_len)
                            .map_err(|e| {
                                io::Error::new(io::ErrorKind::InvalidData, e.to_string())
                            })?;
                    increment_nonce(&mut this.rx_nonce);
                    let chunk_len =
                        usize::from(u16::from_be_bytes([dec_len[0], dec_len[1]])) & MAX_CHUNK_LEN;
                    this.rx_expected_len = Some(chunk_len);
                }

                if let Some(chunk_len) = this.rx_expected_len {
                    let needed = chunk_len + AEAD_TAG_LEN;
                    if this.rx_raw.len() >= needed {
                        let enc_body: Vec<u8> = this.rx_raw.drain(..needed).collect();
                        let plain = aead_decrypt(
                            this.cipher.as_ss2022(),
                            subkey,
                            &this.rx_nonce,
                            &enc_body,
                        )
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                        increment_nonce(&mut this.rx_nonce);
                        this.rx_expected_len = None;
                        this.rx_plain = plain;
                        this.rx_plain_pos = 0;
                        continue;
                    }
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

impl AsyncWrite for ClassicSsStream {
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
                        "classic SS write zero",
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

        let take = data.len().min(MAX_CHUNK_LEN);
        encrypt_chunk(
            this.cipher,
            &this.tx_subkey,
            &mut this.tx_nonce,
            &data[..take],
            &mut this.tx_buf,
        )
        .map_err(|e| io::Error::other(e.to_string()))?;

        // Best-effort immediate flush.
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

struct ClassicSsUdpSocket {
    inner: Box<dyn UdpOutboundSocket>,
    server: TargetAddr,
    cipher: ClassicSsCipher,
    master_key: Arc<[u8]>,
}

#[async_trait]
impl UdpOutboundSocket for ClassicSsUdpSocket {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<usize, EngineError> {
        let key_len = self.cipher.key_len();
        let mut salt = vec![0u8; key_len];
        fill_random(&mut salt)?;
        let subkey = derive_classic_subkey(&self.master_key, &salt, key_len);
        let mut plain = Vec::with_capacity(64 + payload.len());
        encode_socks5_addr(target, &mut plain)?;
        plain.extend_from_slice(payload);
        let ct = aead_encrypt(self.cipher.as_ss2022(), &subkey, &[0u8; 12], &plain)?;
        let mut pkt = Vec::with_capacity(salt.len() + ct.len());
        pkt.extend_from_slice(&salt);
        pkt.extend_from_slice(&ct);
        self.inner.send_to(&pkt, &self.server).await?;
        Ok(payload.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr), EngineError> {
        let mut raw = vec![0u8; 65_535];
        let (n, _) = self.inner.recv_from(&mut raw).await?;
        let key_len = self.cipher.key_len();
        if n <= key_len + AEAD_TAG_LEN {
            return Err(EngineError::OutboundFailed(
                "truncated classic SS UDP packet".into(),
            ));
        }
        let salt = &raw[..key_len];
        let ct = &raw[key_len..n];
        let subkey = derive_classic_subkey(&self.master_key, salt, key_len);
        let plain = aead_decrypt(self.cipher.as_ss2022(), &subkey, &[0u8; 12], ct)?;
        let (addr, hdr_len) = decode_socks5_addr(&plain)?;
        let body = &plain[hdr_len..];
        let copy_len = body.len().min(buf.len());
        buf[..copy_len].copy_from_slice(&body[..copy_len]);
        Ok((copy_len, addr))
    }
}

// ---------------------------------------------------------------------------
// Minimal RFC 1321 MD5 & RFC 3174 SHA-1 / HMAC-SHA1 (zero external crates)
// ---------------------------------------------------------------------------

fn md5_digest(input: &[u8]) -> [u8; 16] {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 5, 9, 14, 20, 5, 9, 14, 20, 5,
        9, 14, 20, 5, 9, 14, 20, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 6, 10,
        15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613,
        0xfd469501, 0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193,
        0xa679438e, 0x49b40821, 0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d,
        0x02441453, 0xd8a1e681, 0xe7d3fbc8, 0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a, 0xfffa3942, 0x8771f681, 0x6d9d6122,
        0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70, 0x289b7ec6, 0xeaa127fa,
        0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665, 0xf4292244,
        0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb,
        0xeb86d391,
    ];

    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let (mut a0, mut b0, mut c0, mut d0): (u32, u32, u32, u32) =
        (0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476);

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, word) in m.iter_mut().enumerate() {
            let o = i * 4;
            *word = u32::from_le_bytes([chunk[o], chunk[o + 1], chunk[o + 2], chunk[o + 3]]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let f = f.wrapping_add(a).wrapping_add(K[i]).wrapping_add(m[g]);
            a = d;
            d = c;
            c = b;
            b = b.wrapping_add(f.rotate_left(S[i]));
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    out
}

fn sha1_digest(input: &[u8]) -> [u8; 20] {
    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    let (mut h0, mut h1, mut h2, mut h3, mut h4): (u32, u32, u32, u32, u32) =
        (0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0);

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, slot) in w.iter_mut().enumerate().take(16) {
            let o = i * 4;
            *slot = u32::from_be_bytes([chunk[o], chunk[o + 1], chunk[o + 2], chunk[o + 3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a827999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1bbcdcu32),
                _ => (b ^ c ^ d, 0xca62c1d6u32),
            };
            let temp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = temp;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }

    let mut out = [0u8; 20];
    out[0..4].copy_from_slice(&h0.to_be_bytes());
    out[4..8].copy_from_slice(&h1.to_be_bytes());
    out[8..12].copy_from_slice(&h2.to_be_bytes());
    out[12..16].copy_from_slice(&h3.to_be_bytes());
    out[16..20].copy_from_slice(&h4.to_be_bytes());
    out
}

fn hmac_sha1(key: &[u8], data: &[u8]) -> [u8; 20] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha1_digest(key);
        k_block[..20].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(64 + data.len());
    for b in k_block {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_hash = sha1_digest(&inner);

    let mut outer = Vec::with_capacity(64 + 20);
    for b in k_block {
        outer.push(b ^ 0x5c);
    }
    outer.extend_from_slice(&inner_hash);
    sha1_digest(&outer)
}
