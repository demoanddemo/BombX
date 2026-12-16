//! Pure-Rust Tailscale `ts2021` `Noise_IK_25519_ChaChaPoly_BLAKE2s` transport (ADR-0011).
//!
//! Implements the exact Noise IK handshake and encrypted record stream used by
//! `tailscale.com/control/controlbase` so an HTTP/2 (`h2`) client can talk to
//! `controlplane.tailscale.com` or self-hosted Headscale over `POST /ts2021`.

use std::pin::Pin;
use std::task::{Context, Poll};

use blake2::{Blake2s256, Digest};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, KeyInit, Nonce};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::EngineError;

const PROTOCOL_NAME: &[u8] = b"Noise_IK_25519_ChaChaPoly_BLAKE2s";
const PROLOGUE_V1: &[u8] = b"Tailscale Control Protocol v1";
const PROTOCOL_VERSION: u16 = 1;

const MSG_TYPE_INITIATION: u8 = 1;
const MSG_TYPE_RESPONSE: u8 = 2;
const MSG_TYPE_RECORD: u8 = 4;
const MAX_PLAINTEXT_CHUNK: usize = 4096;
const AEAD_TAG_LEN: usize = 16;

fn blake2s_hash(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(data);
    let out = h.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let kh = blake2s_hash(key);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k_block[i];
        opad[i] ^= k_block[i];
    }
    let mut inner = Blake2s256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_hash = inner.finalize();

    let mut outer = Blake2s256::new();
    outer.update(opad);
    outer.update(inner_hash);
    let out = outer.finalize();
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&out);
    arr
}

fn hkdf2(chaining_key: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let temp = hmac_blake2s(chaining_key, ikm);
    let out1 = hmac_blake2s(&temp, &[1u8]);
    let mut buf2 = [0u8; 33];
    buf2[..32].copy_from_slice(&out1);
    buf2[32] = 2u8;
    let out2 = hmac_blake2s(&temp, &buf2);
    (out1, out2)
}

fn noise_nonce(n: u64) -> [u8; 12] {
    // Tailscale `controlbase` uses big-endian 64-bit nonce counter in bytes 4..12.
    let mut out = [0u8; 12];
    out[4..12].copy_from_slice(&n.to_be_bytes());
    out
}

fn aead_encrypt(key: &[u8; 32], n: u64, ad: &[u8], pt: &[u8]) -> Result<Vec<u8>, EngineError> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let nonce_bytes = noise_nonce(n);
    cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload { msg: pt, aad: ad },
        )
        .map_err(|_| EngineError::OutboundFailed("noise AEAD encrypt failed".into()))
}

fn aead_decrypt(key: &[u8; 32], n: u64, ad: &[u8], ct: &[u8]) -> Result<Vec<u8>, EngineError> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let nonce_bytes = noise_nonce(n);
    cipher
        .decrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload { msg: ct, aad: ad },
        )
        .map_err(|_| EngineError::OutboundFailed("noise AEAD decrypt failed".into()))
}

struct SymmetricState {
    ck: [u8; 32],
    h: [u8; 32],
    k: Option<[u8; 32]>,
    n: u64,
}

impl SymmetricState {
    fn new(protocol_name: &[u8]) -> Self {
        let h = if protocol_name.len() <= 32 {
            let mut arr = [0u8; 32];
            arr[..protocol_name.len()].copy_from_slice(protocol_name);
            arr
        } else {
            blake2s_hash(protocol_name)
        };
        Self {
            ck: h,
            h,
            k: None,
            n: 0,
        }
    }

    fn mix_hash(&mut self, data: &[u8]) {
        let mut h = Blake2s256::new();
        h.update(self.h);
        h.update(data);
        let out = h.finalize();
        self.h.copy_from_slice(&out);
    }

    fn mix_key(&mut self, ikm: &[u8]) {
        let (ck, temp_k) = hkdf2(&self.ck, ikm);
        self.ck = ck;
        self.k = Some(temp_k);
        self.n = 0;
    }

    fn encrypt_and_hash(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, EngineError> {
        let ct = if let Some(k) = self.k {
            let out = aead_encrypt(&k, self.n, &self.h, plaintext)?;
            self.n = self.n.saturating_add(1);
            out
        } else {
            plaintext.to_vec()
        };
        self.mix_hash(&ct);
        Ok(ct)
    }

    fn decrypt_and_hash(&mut self, ciphertext: &[u8]) -> Result<Vec<u8>, EngineError> {
        let pt = if let Some(k) = self.k {
            let out = aead_decrypt(&k, self.n, &self.h, ciphertext)?;
            self.n = self.n.saturating_add(1);
            out
        } else {
            ciphertext.to_vec()
        };
        self.mix_hash(ciphertext);
        Ok(pt)
    }

    fn split(&self) -> (CipherState, CipherState) {
        let (k1, k2) = hkdf2(&self.ck, &[]);
        (CipherState { k: k1, n: 0 }, CipherState { k: k2, n: 0 })
    }
}

pub struct CipherState {
    k: [u8; 32],
    n: u64,
}

impl CipherState {
    pub fn encrypt(&mut self, pt: &[u8]) -> Result<Vec<u8>, EngineError> {
        let out = aead_encrypt(&self.k, self.n, &[], pt)?;
        self.n = self.n.saturating_add(1);
        Ok(out)
    }

    pub fn decrypt(&mut self, ct: &[u8]) -> Result<Vec<u8>, EngineError> {
        let out = aead_decrypt(&self.k, self.n, &[], ct)?;
        self.n = self.n.saturating_add(1);
        Ok(out)
    }
}

/// Initiator state for Tailscale `ts2021` `Noise_IK_25519_ChaChaPoly_BLAKE2s`.
///
/// Split into `prepare()` (produces the `init_frame` sent base64-encoded in the
/// `X-Tailscale-Handshake` HTTP header on `POST /ts2021`) and `finish(stream)`
/// (reads the server's `msgTypeResponse` immediately after `101 Switching Protocols`).
pub struct PendingClientHandshake {
    ss: SymmetricState,
    eph_priv: StaticSecret,
    s_priv: StaticSecret,
    pub init_frame: Vec<u8>,
}

impl PendingClientHandshake {
    pub fn prepare(
        client_static_priv: [u8; 32],
        server_static_pub: [u8; 32],
    ) -> Result<Self, EngineError> {
        let mut ss = SymmetricState::new(PROTOCOL_NAME);
        ss.mix_hash(PROLOGUE_V1);
        // IK pre-message: <- s (responder static public key)
        ss.mix_hash(&server_static_pub);

        let mut eph_priv_bytes = [0u8; 32];
        getrandom::getrandom(&mut eph_priv_bytes)
            .map_err(|e| EngineError::Io(std::io::Error::other(e.to_string())))?;
        let eph_priv = StaticSecret::from(eph_priv_bytes);
        let eph_pub = *PublicKey::from(&eph_priv).as_bytes();

        let s_priv = StaticSecret::from(client_static_priv);
        let s_pub = *PublicKey::from(&s_priv).as_bytes();
        let rs_pub = PublicKey::from(server_static_pub);

        // -> e, es, s, ss
        let mut init_msg = Vec::with_capacity(96);
        init_msg.extend_from_slice(&eph_pub);
        ss.mix_hash(&eph_pub);

        let es = eph_priv.diffie_hellman(&rs_pub);
        ss.mix_key(es.as_bytes());

        let enc_s = ss.encrypt_and_hash(&s_pub)?;
        init_msg.extend_from_slice(&enc_s);

        let ss_dh = s_priv.diffie_hellman(&rs_pub);
        ss.mix_key(ss_dh.as_bytes());

        let enc_payload = ss.encrypt_and_hash(&[])?;
        init_msg.extend_from_slice(&enc_payload);

        // ts2021 initHeader: [ver_hi, ver_lo, msgTypeInitiation(1), len_hi, len_lo]
        let mut init_frame = Vec::with_capacity(5 + init_msg.len());
        init_frame.extend_from_slice(&PROTOCOL_VERSION.to_be_bytes());
        init_frame.push(MSG_TYPE_INITIATION);
        init_frame.extend_from_slice(&(init_msg.len() as u16).to_be_bytes());
        init_frame.extend_from_slice(&init_msg);

        Ok(Self {
            ss,
            eph_priv,
            s_priv,
            init_frame,
        })
    }

    pub fn init_frame_base64(&self) -> String {
        base64_std_encode(&self.init_frame)
    }

    pub async fn finish<S>(mut self, mut stream: S) -> Result<NoiseStream<S>, EngineError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        // Read server response: [msgTypeResponse(2), len_hi, len_lo, payload...]
        let mut hdr = [0u8; 3];
        stream.read_exact(&mut hdr).await.map_err(EngineError::Io)?;
        if hdr[0] != MSG_TYPE_RESPONSE {
            return Err(EngineError::OutboundFailed(format!(
                "expected ts2021 handshake response (2), got {}",
                hdr[0]
            )));
        }
        let resp_len = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
        if resp_len < 48 {
            return Err(EngineError::OutboundFailed(
                "ts2021 response too short".into(),
            ));
        }
        let mut resp = vec![0u8; resp_len];
        stream
            .read_exact(&mut resp)
            .await
            .map_err(EngineError::Io)?;

        // <- e, ee, se
        let mut re_bytes = [0u8; 32];
        re_bytes.copy_from_slice(&resp[..32]);
        let re_pub = PublicKey::from(re_bytes);
        self.ss.mix_hash(&re_bytes);

        let ee = self.eph_priv.diffie_hellman(&re_pub);
        self.ss.mix_key(ee.as_bytes());

        let se = self.s_priv.diffie_hellman(&re_pub);
        self.ss.mix_key(se.as_bytes());

        let _server_payload = self.ss.decrypt_and_hash(&resp[32..])?;
        let (tx, rx) = self.ss.split();

        Ok(NoiseStream {
            inner: stream,
            tx,
            rx,
            read_plain_buf: Vec::new(),
            read_plain_pos: 0,
            read_frame_hdr: [0u8; 3],
            read_frame_hdr_pos: 0,
            read_frame_body: Vec::new(),
            read_frame_body_pos: 0,
            write_frame_buf: Vec::new(),
            write_frame_pos: 0,
            pending_plain_len: 0,
        })
    }
}

fn base64_std_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Performs the client side of Tailscale `ts2021` `Noise_IK_25519_ChaChaPoly_BLAKE2s`
/// over a raw stream (sends `init_frame` directly, then finishes).
#[allow(dead_code)]
pub async fn client_handshake<S>(
    mut stream: S,
    client_static_priv: [u8; 32],
    server_static_pub: [u8; 32],
) -> Result<NoiseStream<S>, EngineError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let pending = PendingClientHandshake::prepare(client_static_priv, server_static_pub)?;
    stream
        .write_all(&pending.init_frame)
        .await
        .map_err(EngineError::Io)?;
    stream.flush().await.map_err(EngineError::Io)?;
    pending.finish(stream).await
}

/// Encrypted `AsyncRead + AsyncWrite` stream speaking Tailscale `ts2021` Noise records,
/// ready to be passed directly into `h2::client::handshake`.
pub struct NoiseStream<S> {
    inner: S,
    tx: CipherState,
    rx: CipherState,
    read_plain_buf: Vec<u8>,
    read_plain_pos: usize,
    read_frame_hdr: [u8; 3],
    read_frame_hdr_pos: usize,
    read_frame_body: Vec<u8>,
    read_frame_body_pos: usize,
    write_frame_buf: Vec<u8>,
    write_frame_pos: usize,
    pending_plain_len: usize,
}

impl<S: AsyncRead + Unpin> AsyncRead for NoiseStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        loop {
            if this.read_plain_pos < this.read_plain_buf.len() {
                let avail = &this.read_plain_buf[this.read_plain_pos..];
                let to_copy = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..to_copy]);
                this.read_plain_pos += to_copy;
                if this.read_plain_pos >= this.read_plain_buf.len() {
                    this.read_plain_buf.clear();
                    this.read_plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            // Read 3-byte frame header
            while this.read_frame_hdr_pos < 3 {
                let mut rbuf = ReadBuf::new(&mut this.read_frame_hdr[this.read_frame_hdr_pos..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rbuf.filled().len();
                        if n == 0 {
                            return Poll::Ready(Ok(())); // EOF
                        }
                        this.read_frame_hdr_pos += n;
                    }
                }
            }

            let msg_type = this.read_frame_hdr[0];
            let body_len =
                u16::from_be_bytes([this.read_frame_hdr[1], this.read_frame_hdr[2]]) as usize;
            if this.read_frame_body.len() != body_len {
                this.read_frame_body.resize(body_len, 0);
                this.read_frame_body_pos = 0;
            }

            while this.read_frame_body_pos < body_len {
                let mut rbuf = ReadBuf::new(&mut this.read_frame_body[this.read_frame_body_pos..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rbuf.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(std::io::Error::new(
                                std::io::ErrorKind::UnexpectedEof,
                                "truncated ts2021 noise record",
                            )));
                        }
                        this.read_frame_body_pos += n;
                    }
                }
            }

            this.read_frame_hdr_pos = 0;
            this.read_frame_body_pos = 0;

            if msg_type != MSG_TYPE_RECORD {
                this.read_frame_body.clear();
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("unexpected ts2021 record type {msg_type}"),
                )));
            }

            match this.rx.decrypt(&this.read_frame_body) {
                Ok(plain) => {
                    this.read_frame_body.clear();
                    this.read_plain_buf = plain;
                    this.read_plain_pos = 0;
                }
                Err(e) => {
                    this.read_frame_body.clear();
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        e.to_string(),
                    )));
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for NoiseStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if this.write_frame_buf.is_empty() {
            let take = buf.len().min(MAX_PLAINTEXT_CHUNK);
            let ct = match this.tx.encrypt(&buf[..take]) {
                Ok(c) => c,
                Err(e) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        e.to_string(),
                    )));
                }
            };
            let mut frame = Vec::with_capacity(3 + ct.len());
            frame.push(MSG_TYPE_RECORD);
            frame.extend_from_slice(&(ct.len() as u16).to_be_bytes());
            frame.extend_from_slice(&ct);
            this.write_frame_buf = frame;
            this.write_frame_pos = 0;
            this.pending_plain_len = take;
        }

        while this.write_frame_pos < this.write_frame_buf.len() {
            match Pin::new(&mut this.inner)
                .poll_write(cx, &this.write_frame_buf[this.write_frame_pos..])
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::WriteZero,
                        "noise stream write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    this.write_frame_pos += n;
                }
            }
        }

        let written_plain = this.pending_plain_len;
        this.write_frame_buf.clear();
        this.write_frame_pos = 0;
        this.pending_plain_len = 0;
        let _ = AEAD_TAG_LEN;
        Poll::Ready(Ok(written_plain))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// Full Noise_IK responder counterpart in tests to verify client_handshake + NoiseStream roundtrip.
    async fn mock_server_handshake<S>(
        mut stream: S,
        server_static_priv: [u8; 32],
    ) -> (NoiseStream<S>, [u8; 32])
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let s_priv = StaticSecret::from(server_static_priv);
        let s_pub = *PublicKey::from(&s_priv).as_bytes();

        let mut ss = SymmetricState::new(PROTOCOL_NAME);
        ss.mix_hash(PROLOGUE_V1);
        ss.mix_hash(&s_pub);

        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).await.unwrap();
        assert_eq!(u16::from_be_bytes([hdr[0], hdr[1]]), PROTOCOL_VERSION);
        assert_eq!(hdr[2], MSG_TYPE_INITIATION);
        let len = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
        let mut msg = vec![0u8; len];
        stream.read_exact(&mut msg).await.unwrap();

        let mut re_bytes = [0u8; 32];
        re_bytes.copy_from_slice(&msg[..32]);
        let re_pub = PublicKey::from(re_bytes);
        ss.mix_hash(&re_bytes);

        let es = s_priv.diffie_hellman(&re_pub);
        ss.mix_key(es.as_bytes());

        let client_s_bytes = ss.decrypt_and_hash(&msg[32..80]).unwrap();
        let mut rs_arr = [0u8; 32];
        rs_arr.copy_from_slice(&client_s_bytes);
        let rs_pub = PublicKey::from(rs_arr);

        let ss_dh = s_priv.diffie_hellman(&rs_pub);
        ss.mix_key(ss_dh.as_bytes());
        let _ = ss.decrypt_and_hash(&msg[80..]).unwrap();

        // Responder <- e, ee, se
        let mut eph_bytes = [0u8; 32];
        getrandom::getrandom(&mut eph_bytes).unwrap();
        let eph_priv = StaticSecret::from(eph_bytes);
        let eph_pub = *PublicKey::from(&eph_priv).as_bytes();

        let mut resp = Vec::new();
        resp.extend_from_slice(&eph_pub);
        ss.mix_hash(&eph_pub);
        let ee = eph_priv.diffie_hellman(&re_pub);
        ss.mix_key(ee.as_bytes());
        let se = eph_priv.diffie_hellman(&rs_pub);
        ss.mix_key(se.as_bytes());
        resp.extend_from_slice(&ss.encrypt_and_hash(&[]).unwrap());

        let mut frame = Vec::with_capacity(3 + resp.len());
        frame.push(MSG_TYPE_RESPONSE);
        frame.extend_from_slice(&(resp.len() as u16).to_be_bytes());
        frame.extend_from_slice(&resp);
        stream.write_all(&frame).await.unwrap();
        stream.flush().await.unwrap();

        let (rx, tx) = ss.split();
        (
            NoiseStream {
                inner: stream,
                tx,
                rx,
                read_plain_buf: Vec::new(),
                read_plain_pos: 0,
                read_frame_hdr: [0u8; 3],
                read_frame_hdr_pos: 0,
                read_frame_body: Vec::new(),
                read_frame_body_pos: 0,
                write_frame_buf: Vec::new(),
                write_frame_pos: 0,
                pending_plain_len: 0,
            },
            rs_arr,
        )
    }

    #[tokio::test]
    async fn ts2021_noise_ik_handshake_and_bidirectional_stream_roundtrip() {
        let (client_io, server_io) = tokio::io::duplex(16 * 1024);
        let mut c_priv = [0u8; 32];
        let mut s_priv = [0u8; 32];
        getrandom::getrandom(&mut c_priv).unwrap();
        getrandom::getrandom(&mut s_priv).unwrap();
        let s_pub = *PublicKey::from(&StaticSecret::from(s_priv)).as_bytes();
        let c_pub = *PublicKey::from(&StaticSecret::from(c_priv)).as_bytes();

        let srv = tokio::spawn(async move {
            let (mut ns, seen_client) = mock_server_handshake(server_io, s_priv).await;
            assert_eq!(seen_client, c_pub);
            let mut buf = [0u8; 16];
            let n = ns.read(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"hello-ts2021");
            ns.write_all(b"ack-control").await.unwrap();
            ns.flush().await.unwrap();
        });

        let mut c_ns = client_handshake(client_io, c_priv, s_pub).await.unwrap();
        c_ns.write_all(b"hello-ts2021").await.unwrap();
        c_ns.flush().await.unwrap();
        let mut resp = [0u8; 16];
        let n = c_ns.read(&mut resp).await.unwrap();
        assert_eq!(&resp[..n], b"ack-control");
        srv.await.unwrap();
    }
}
