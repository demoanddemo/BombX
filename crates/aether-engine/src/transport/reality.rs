//! Pure-Rust TLS 1.3 + REALITY client handshake & record layer (ADR-0008, M2c T2).
//!
//! Supports:
//! - TLS 1.3 cipher suites: `TLS_AES_128_GCM_SHA256` (`0x1301`),
//!   `TLS_AES_256_GCM_SHA384` (`0x1302`), `TLS_CHACHA20_POLY1305_SHA256` (`0x1303`)
//! - uTLS ClientHello fingerprints via [`crate::transport::utls`]
//! - REALITY SessionId AEAD authentication (`X25519` + `HKDF-SHA256` + `AES-256-GCM`)
//! - REALITY Ed25519 certificate verification via `HMAC-SHA512(auth_key, ed25519_pub)`
//! - Independent `direct_read` / `direct_write` raw passthrough toggles for XTLS-Vision.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use aes_gcm::{
    Aes128Gcm, Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use aether_runtime::{RealityConfig, TlsConfig};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha384, Sha512};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use x25519_dalek::{PublicKey, StaticSecret};

use crate::EngineError;
use crate::outbound::BoxedStream;
use crate::transport::utls::{
    ClientHelloParams, UtlsFingerprint, build_client_hello_handshake, wrap_tls_handshake_record,
};

const MAX_TLS_PLAINTEXT: usize = 16384;
const TLS_RECORD_HEADER_LEN: usize = 5;
const TLS_CONTENT_CHANGE_CIPHER_SPEC: u8 = 0x14;
const TLS_CONTENT_ALERT: u8 = 0x15;
const TLS_CONTENT_HANDSHAKE: u8 = 0x16;
const TLS_CONTENT_APP_DATA: u8 = 0x17;

/// Negotiated TLS 1.3 cipher suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tls13CipherSuite {
    Aes128GcmSha256,
    Aes256GcmSha384,
    ChaCha20Poly1305Sha256,
}

impl Tls13CipherSuite {
    pub fn from_u16(id: u16) -> Result<Self, EngineError> {
        match id {
            0x1301 => Ok(Self::Aes128GcmSha256),
            0x1302 => Ok(Self::Aes256GcmSha384),
            0x1303 => Ok(Self::ChaCha20Poly1305Sha256),
            other => Err(EngineError::OutboundFailed(format!(
                "unsupported TLS 1.3 cipher suite 0x{other:04x}"
            ))),
        }
    }

    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Aes128GcmSha256 => 16,
            Self::Aes256GcmSha384 | Self::ChaCha20Poly1305Sha256 => 32,
        }
    }

    #[must_use]
    pub const fn is_sha384(self) -> bool {
        matches!(self, Self::Aes256GcmSha384)
    }

    #[must_use]
    pub const fn hash_len(self) -> usize {
        if self.is_sha384() { 48 } else { 32 }
    }
}

/// TLS 1.3 record-layer AEAD traffic key + IV + 64-bit sequence number.
#[derive(Clone)]
pub struct RecordKey {
    pub suite: Tls13CipherSuite,
    pub key: Vec<u8>,
    pub iv: [u8; 12],
    pub seq: u64,
}

impl RecordKey {
    pub fn from_traffic_secret(
        suite: Tls13CipherSuite,
        secret: &[u8],
    ) -> Result<Self, EngineError> {
        let key = hkdf_expand_label(suite, secret, b"key", &[], suite.key_len())?;
        let iv_vec = hkdf_expand_label(suite, secret, b"iv", &[], 12)?;
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_vec);
        Ok(Self {
            suite,
            key,
            iv,
            seq: 0,
        })
    }

    fn next_nonce(&mut self) -> [u8; 12] {
        let mut nonce = self.iv;
        let seq_bytes = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq_bytes[i];
        }
        self.seq = self.seq.wrapping_add(1);
        nonce
    }

    /// Encrypts a TLS 1.3 inner plaintext (`plaintext || content_type`) into a
    /// full 5-byte-header TLS ApplicationData record (`0x17 0x03 0x03 <len>`).
    pub fn seal_record(
        &mut self,
        content_type: u8,
        plaintext: &[u8],
    ) -> Result<Vec<u8>, EngineError> {
        let mut inner = Vec::with_capacity(plaintext.len() + 1);
        inner.extend_from_slice(plaintext);
        inner.push(content_type);

        let ct_len = u16::try_from(inner.len() + 16)
            .map_err(|_| EngineError::OutboundFailed("TLS record too large".into()))?;
        let header = [
            TLS_CONTENT_APP_DATA,
            0x03,
            0x03,
            (ct_len >> 8) as u8,
            (ct_len & 0xff) as u8,
        ];
        let nonce_bytes = self.next_nonce();
        let ciphertext = aead_encrypt(self.suite, &self.key, &nonce_bytes, &header, &inner)?;

        let mut out = Vec::with_capacity(TLS_RECORD_HEADER_LEN + ciphertext.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&ciphertext);
        Ok(out)
    }

    /// Decrypts a TLS 1.3 ApplicationData record body given its 5-byte header.
    /// Returns `(inner_content_type, plaintext)`.
    pub fn open_record(
        &mut self,
        header: &[u8; 5],
        ciphertext: &[u8],
    ) -> Result<(u8, Vec<u8>), EngineError> {
        let nonce_bytes = self.next_nonce();
        let mut plain = aead_decrypt(self.suite, &self.key, &nonce_bytes, header, ciphertext)?;
        // Strip trailing zero padding per RFC 8446 §5.4.
        while plain.last() == Some(&0) {
            plain.pop();
        }
        let inner_type = plain
            .pop()
            .ok_or_else(|| EngineError::OutboundFailed("empty TLS 1.3 inner plaintext".into()))?;
        Ok((inner_type, plain))
    }
}

/// Decodes a base64 or base64url (with or without padding) 32-byte X25519 key.
pub fn decode_reality_public_key(encoded: &str) -> Result<[u8; 32], EngineError> {
    let bytes = decode_b64_flexible(encoded.trim())?;
    if bytes.len() != 32 {
        return Err(EngineError::OutboundFailed(format!(
            "REALITY public key must be 32 bytes, got {}",
            bytes.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Decodes an optional hex REALITY short_id (0..=16 hex chars) into an 8-byte zero-padded array.
pub fn decode_short_id(short_id: Option<&str>) -> Result<[u8; 8], EngineError> {
    let mut out = [0u8; 8];
    let Some(raw) = short_id.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(out);
    };
    if raw.len() > 16 || raw.len() % 2 != 0 {
        return Err(EngineError::OutboundFailed(format!(
            "invalid REALITY short_id length: {}",
            raw.len()
        )));
    }
    for (i, pair) in raw.as_bytes().chunks_exact(2).enumerate() {
        let hi = hex_val(pair[0])?;
        let lo = hex_val(pair[1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Derives the 32-byte REALITY `AuthKey` via HKDF-SHA256:
/// `HKDF-SHA256(salt = client_random[0..20], ikm = X25519(priv, pub), info = "REALITY")`.
pub fn derive_reality_auth_key(
    shared_secret: &[u8; 32],
    client_random: &[u8; 32],
) -> Result<[u8; 32], EngineError> {
    let hk = Hkdf::<Sha256>::new(Some(&client_random[..20]), shared_secret);
    let mut auth_key = [0u8; 32];
    hk.expand(b"REALITY", &mut auth_key)
        .map_err(|_| EngineError::OutboundFailed("HKDF REALITY auth_key failed".into()))?;
    Ok(auth_key)
}

/// Computes the 64-byte REALITY certificate authentication HMAC:
/// `HMAC-SHA512(auth_key, ed25519_public_key_32B)`.
pub fn compute_reality_cert_hmac(
    auth_key: &[u8; 32],
    ed25519_pub: &[u8; 32],
) -> Result<[u8; 64], EngineError> {
    type HmacSha512 = Hmac<Sha512>;
    let mut mac = <HmacSha512 as Mac>::new_from_slice(auth_key)
        .map_err(|_| EngineError::OutboundFailed("HMAC-SHA512 init failed".into()))?;
    mac.update(ed25519_pub);
    let bytes = mac.finalize().into_bytes();
    let mut out = [0u8; 64];
    out.copy_from_slice(&bytes);
    Ok(out)
}

/// Verifies a REALITY server leaf certificate DER by extracting its 32-byte Ed25519
/// public key and 64-byte signature and comparing against `HMAC-SHA512(auth_key, pub)`.
pub fn verify_reality_cert(auth_key: &[u8; 32], cert_der: &[u8]) -> Result<(), EngineError> {
    // Ed25519 SubjectPublicKeyInfo prefix in DER: OID 1.3.101.112 (`06 03 2b 65 70`)
    // followed by BIT STRING `03 21 00` + 32-byte public key.
    const ED25519_SPKI_MARKER: &[u8] = &[0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];
    let pos = cert_der
        .windows(ED25519_SPKI_MARKER.len())
        .position(|w| w == ED25519_SPKI_MARKER)
        .ok_or_else(|| {
            EngineError::OutboundFailed("REALITY cert missing Ed25519 public key".into())
        })?;
    let pub_start = pos + ED25519_SPKI_MARKER.len();
    let pub_slice = cert_der
        .get(pub_start..pub_start + 32)
        .ok_or_else(|| EngineError::OutboundFailed("REALITY cert truncated Ed25519 key".into()))?;
    let mut ed25519_pub = [0u8; 32];
    ed25519_pub.copy_from_slice(pub_slice);

    // X.509 Ed25519 signature sits at the tail of the DER certificate (64 bytes).
    if cert_der.len() < 64 {
        return Err(EngineError::OutboundFailed(
            "REALITY cert too short for signature".into(),
        ));
    }
    let sig_slice = &cert_der[cert_der.len() - 64..];
    let expected = compute_reality_cert_hmac(auth_key, &ed25519_pub)?;
    if !constant_time_eq(sig_slice, &expected) {
        return Err(EngineError::OutboundFailed(
            "REALITY certificate HMAC-SHA512 verification failed".into(),
        ));
    }
    Ok(())
}

/// Performs a full TLS 1.3 + REALITY client handshake over `stream` and returns
/// a [`RealityStream`] ready for application data (and optional XTLS-Vision direct splice).
pub async fn connect_reality(
    mut stream: BoxedStream,
    server_host: &str,
    tls_cfg: &TlsConfig,
    reality_cfg: &RealityConfig,
) -> Result<RealityStream, EngineError> {
    let server_reality_pub_bytes = decode_reality_public_key(&reality_cfg.public_key)?;
    let server_reality_pub = PublicKey::from(server_reality_pub_bytes);
    let short_id = decode_short_id(reality_cfg.short_id.as_deref())?;

    // 1. Ephemeral X25519 key pair + 32-byte client random.
    let mut client_random = [0u8; 32];
    let mut eph_priv_bytes = [0u8; 32];
    getrandom::getrandom(&mut client_random)
        .map_err(|e| EngineError::OutboundFailed(format!("getrandom failed: {e}")))?;
    getrandom::getrandom(&mut eph_priv_bytes)
        .map_err(|e| EngineError::OutboundFailed(format!("getrandom failed: {e}")))?;

    let client_secret = StaticSecret::from(eph_priv_bytes);
    let client_pub = PublicKey::from(&client_secret);

    // 1b. Ephemeral ML-KEM-768 key for the hybrid `X25519MLKEM768` share
    // (provisional, ADR-0014): REALITY servers since 2025 reject a hello
    // without it, and real browsers send it.
    let mut mlkem_seed = [0u8; 64];
    getrandom::getrandom(&mut mlkem_seed)
        .map_err(|e| EngineError::OutboundFailed(format!("getrandom failed: {e}")))?;
    let mlkem_dk = ml_kem::ml_kem_768::DecapsulationKey::from_seed(mlkem_seed.into());
    let mlkem_ek = {
        use ml_kem::KeyExport;
        mlkem_dk.encapsulation_key().to_bytes().to_vec()
    };

    // 2. REALITY AuthKey = HKDF-SHA256(salt=random[..20], ikm=X25519(priv, server_pub), info="REALITY")
    let reality_shared = client_secret.diffie_hellman(&server_reality_pub);
    let auth_key = derive_reality_auth_key(reality_shared.as_bytes(), &client_random)?;

    let sni = tls_cfg
        .server_name
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(server_host)
        .to_string();
    let fingerprint = UtlsFingerprint::from_str_opt(tls_cfg.fingerprint.as_deref());

    // 3. Build ClientHello with zeroed session_id first (used as AAD for SessionId AEAD).
    let mut ch_params = ClientHelloParams {
        fingerprint,
        sni,
        alpn: tls_cfg.alpn.clone(),
        random: client_random,
        session_id: [0u8; 32],
        x25519_public_key: *client_pub.as_bytes(),
        mlkem768_encap_key: Some(mlkem_ek),
    };
    let ch_aad_handshake = build_client_hello_handshake(&ch_params)?;

    // 4. Encrypt 16-byte REALITY SessionId plaintext with AES-256-GCM(auth_key, nonce=random[20..32], aad=ch_aad_handshake).
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0);
    let mut sid_plain = [0u8; 16];
    sid_plain[0] = 1; // protocol version major
    sid_plain[1] = 8; // protocol version minor
    sid_plain[2] = 0; // protocol version patch
    sid_plain[3] = 0;
    sid_plain[4..8].copy_from_slice(&now_secs.to_be_bytes());
    sid_plain[8..16].copy_from_slice(&short_id);

    let sid_cipher = Aes256Gcm::new_from_slice(&auth_key)
        .map_err(|_| EngineError::OutboundFailed("AES-256-GCM init failed".into()))?;
    let sid_nonce = Nonce::from_slice(&client_random[20..32]);
    let sid_ct = sid_cipher
        .encrypt(
            sid_nonce,
            Payload {
                msg: &sid_plain,
                aad: &ch_aad_handshake,
            },
        )
        .map_err(|_| EngineError::OutboundFailed("REALITY SessionId encrypt failed".into()))?;
    if sid_ct.len() != 32 {
        return Err(EngineError::OutboundFailed(
            "unexpected REALITY SessionId ciphertext length".into(),
        ));
    }
    ch_params.session_id.copy_from_slice(&sid_ct);

    // 5. Rebuild ClientHello with real ciphertext SessionId and send.
    let client_hello_hs = build_client_hello_handshake(&ch_params)?;
    let ch_record = wrap_tls_handshake_record(&client_hello_hs)?;
    stream.write_all(&ch_record).await?;
    stream.flush().await?;

    // 6. Read ServerHello handshake record.
    let server_hello_hs = read_handshake_plaintext(&mut stream).await?;
    let (suite, server_share) = parse_server_hello(&server_hello_hs)?;

    // 7. Compute TLS 1.3 handshake secrets from Transcript(CH || SH).
    let mut transcript = Vec::with_capacity(4096);
    transcript.extend_from_slice(&client_hello_hs);
    transcript.extend_from_slice(&server_hello_hs);
    let ch_sh_hash = transcript_hash(suite, &transcript);

    let tls_shared: Vec<u8> = match server_share {
        ServerKeyShare::X25519(pubkey) => client_secret
            .diffie_hellman(&PublicKey::from(pubkey))
            .as_bytes()
            .to_vec(),
        ServerKeyShare::X25519MlKem768 { ciphertext, x25519 } => {
            use ml_kem::Decapsulate;
            let ct = ml_kem::ml_kem_768::Ciphertext::try_from(ciphertext.as_slice())
                .map_err(|_| EngineError::OutboundFailed("bad ML-KEM ciphertext".into()))?;
            let mlkem_ss = mlkem_dk.decapsulate(&ct);
            // X25519MLKEM768: shared secret = ML-KEM secret || X25519 secret.
            let mut ss = Vec::with_capacity(64);
            ss.extend_from_slice(mlkem_ss.as_slice());
            ss.extend_from_slice(
                client_secret
                    .diffie_hellman(&PublicKey::from(x25519))
                    .as_bytes(),
            );
            ss
        }
    };
    let zero_key = vec![0u8; suite.hash_len()];
    let early_secret = hkdf_extract(suite, &zero_key, &zero_key);
    let empty_hash = transcript_hash(suite, &[]);
    let derived_hs = hkdf_expand_label(
        suite,
        &early_secret,
        b"derived",
        &empty_hash,
        suite.hash_len(),
    )?;
    let handshake_secret = hkdf_extract(suite, &derived_hs, &tls_shared);

    let client_hs_secret = hkdf_expand_label(
        suite,
        &handshake_secret,
        b"c hs traffic",
        &ch_sh_hash,
        suite.hash_len(),
    )?;
    let server_hs_secret = hkdf_expand_label(
        suite,
        &handshake_secret,
        b"s hs traffic",
        &ch_sh_hash,
        suite.hash_len(),
    )?;

    let mut client_hs_key = RecordKey::from_traffic_secret(suite, &client_hs_secret)?;
    let mut server_hs_key = RecordKey::from_traffic_secret(suite, &server_hs_secret)?;

    // 8. Read encrypted server handshake flight: EncryptedExtensions, Certificate, CertificateVerify, Finished.
    let mut hs_buf = Vec::with_capacity(4096);
    let mut cert_verified = false;
    let mut server_finished_ok = false;

    while !server_finished_ok {
        let (rec_type, header, body) = read_tls_record(&mut stream).await?;
        match rec_type {
            TLS_CONTENT_CHANGE_CIPHER_SPEC => continue,
            TLS_CONTENT_ALERT => {
                return Err(EngineError::OutboundFailed(
                    "TLS alert received during REALITY handshake".into(),
                ));
            }
            TLS_CONTENT_APP_DATA => {
                let (inner_type, plain) = server_hs_key.open_record(&header, &body)?;
                if inner_type == TLS_CONTENT_ALERT {
                    return Err(EngineError::OutboundFailed(
                        "encrypted TLS alert during REALITY handshake".into(),
                    ));
                }
                if inner_type != TLS_CONTENT_HANDSHAKE {
                    continue;
                }
                hs_buf.extend_from_slice(&plain);

                // Parse complete handshake messages from hs_buf.
                while hs_buf.len() >= 4 {
                    let msg_type = hs_buf[0];
                    let msg_len = (usize::from(hs_buf[1]) << 16)
                        | (usize::from(hs_buf[2]) << 8)
                        | usize::from(hs_buf[3]);
                    if hs_buf.len() < 4 + msg_len {
                        break;
                    }
                    let msg: Vec<u8> = hs_buf.drain(..4 + msg_len).collect();
                    let msg_body = &msg[4..];
                    match msg_type {
                        0x0b => {
                            // Certificate
                            let leaf_der = extract_first_cert_der(msg_body)?;
                            verify_reality_cert(&auth_key, leaf_der)?;
                            cert_verified = true;
                            transcript.extend_from_slice(&msg);
                        }
                        0x14 => {
                            // Server Finished
                            let before_fin_hash = transcript_hash(suite, &transcript);
                            let expected = compute_finished_verify_data(
                                suite,
                                &server_hs_secret,
                                &before_fin_hash,
                            )?;
                            if !constant_time_eq(msg_body, &expected) {
                                return Err(EngineError::OutboundFailed(
                                    "TLS 1.3 Server Finished verification failed".into(),
                                ));
                            }
                            transcript.extend_from_slice(&msg);
                            server_finished_ok = true;
                        }
                        _ => {
                            transcript.extend_from_slice(&msg);
                        }
                    }
                }
            }
            other => {
                return Err(EngineError::OutboundFailed(format!(
                    "unexpected TLS record type 0x{other:02x} during handshake"
                )));
            }
        }
    }

    if !cert_verified {
        return Err(EngineError::OutboundFailed(
            "REALITY server sent no Certificate message".into(),
        ));
    }

    // 9. Derive application traffic secrets from Transcript(CH..ServerFinished).
    let sf_hash = transcript_hash(suite, &transcript);
    let derived_app = hkdf_expand_label(
        suite,
        &handshake_secret,
        b"derived",
        &empty_hash,
        suite.hash_len(),
    )?;
    let master_secret = hkdf_extract(suite, &derived_app, &zero_key);
    let client_app_secret = hkdf_expand_label(
        suite,
        &master_secret,
        b"c ap traffic",
        &sf_hash,
        suite.hash_len(),
    )?;
    let server_app_secret = hkdf_expand_label(
        suite,
        &master_secret,
        b"s ap traffic",
        &sf_hash,
        suite.hash_len(),
    )?;

    // 10. Send ChangeCipherSpec + encrypted Client Finished.
    let client_verify_data = compute_finished_verify_data(suite, &client_hs_secret, &sf_hash)?;
    let mut client_fin_hs = Vec::with_capacity(4 + client_verify_data.len());
    client_fin_hs.push(0x14);
    client_fin_hs.push(0);
    client_fin_hs.push(0);
    client_fin_hs.push(client_verify_data.len() as u8);
    client_fin_hs.extend_from_slice(&client_verify_data);

    let ccs = [TLS_CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01];
    let fin_record = client_hs_key.seal_record(TLS_CONTENT_HANDSHAKE, &client_fin_hs)?;
    stream.write_all(&ccs).await?;
    stream.write_all(&fin_record).await?;
    stream.flush().await?;

    let rx_key = RecordKey::from_traffic_secret(suite, &server_app_secret)?;
    let tx_key = RecordKey::from_traffic_secret(suite, &client_app_secret)?;

    Ok(RealityStream::new(stream, rx_key, tx_key))
}

/// Cancel-safe TLS 1.3 / REALITY stream with independent direct-splice toggles for XTLS-Vision.
pub struct RealityStream {
    inner: BoxedStream,
    rx_key: RecordKey,
    tx_key: RecordKey,
    direct_read: bool,
    direct_write: bool,
    // Read state machine
    rx_header: [u8; 5],
    rx_header_pos: usize,
    rx_body: Vec<u8>,
    rx_body_pos: usize,
    rx_plain: Vec<u8>,
    rx_plain_pos: usize,
    // Write buffer (encrypted record in flight)
    tx_buf: Vec<u8>,
    tx_pos: usize,
}

impl RealityStream {
    pub fn new(inner: BoxedStream, rx_key: RecordKey, tx_key: RecordKey) -> Self {
        Self {
            inner,
            rx_key,
            tx_key,
            direct_read: false,
            direct_write: false,
            rx_header: [0u8; 5],
            rx_header_pos: 0,
            rx_body: Vec::new(),
            rx_body_pos: 0,
            rx_plain: Vec::new(),
            rx_plain_pos: 0,
            tx_buf: Vec::new(),
            tx_pos: 0,
        }
    }

    /// Switches the read half to raw TCP passthrough (used by XTLS-Vision).
    pub fn set_direct_read(&mut self) {
        self.direct_read = true;
    }

    /// Switches the write half to raw TCP passthrough (used by XTLS-Vision).
    pub fn set_direct_write(&mut self) {
        self.direct_write = true;
    }

    #[must_use]
    pub const fn is_direct_read(&self) -> bool {
        self.direct_read
    }

    #[must_use]
    pub const fn is_direct_write(&self) -> bool {
        self.direct_write
    }
}

impl AsyncRead for RealityStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            // Drain any buffered decrypted plaintext first (even after direct_read is enabled).
            if this.rx_plain_pos < this.rx_plain.len() {
                let avail = &this.rx_plain[this.rx_plain_pos..];
                let to_copy = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..to_copy]);
                this.rx_plain_pos += to_copy;
                if this.rx_plain_pos == this.rx_plain.len() {
                    this.rx_plain.clear();
                    this.rx_plain_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }

            if this.direct_read {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }

            // Read 5-byte TLS record header.
            while this.rx_header_pos < TLS_RECORD_HEADER_LEN {
                let mut rbuf = ReadBuf::new(&mut this.rx_header[this.rx_header_pos..]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rbuf.filled().len();
                        if n == 0 {
                            if this.rx_header_pos == 0 {
                                return Poll::Ready(Ok(())); // clean EOF
                            }
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated TLS record header",
                            )));
                        }
                        this.rx_header_pos += n;
                    }
                }
            }

            let rec_len = usize::from(u16::from_be_bytes([this.rx_header[3], this.rx_header[4]]));
            if this.rx_body.len() != rec_len {
                this.rx_body.resize(rec_len, 0);
                this.rx_body_pos = 0;
            }

            // Read TLS record body.
            while this.rx_body_pos < rec_len {
                let mut rbuf = ReadBuf::new(&mut this.rx_body[this.rx_body_pos..rec_len]);
                match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Ready(Ok(())) => {
                        let n = rbuf.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated TLS record body",
                            )));
                        }
                        this.rx_body_pos += n;
                    }
                }
            }

            let rec_type = this.rx_header[0];
            let header = this.rx_header;
            this.rx_header_pos = 0;
            this.rx_body_pos = 0;

            match rec_type {
                TLS_CONTENT_CHANGE_CIPHER_SPEC => continue,
                TLS_CONTENT_ALERT => {
                    // CloseNotify -> EOF
                    if this.rx_body.get(1) == Some(&0) {
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io::Error::other("TLS alert received")));
                }
                TLS_CONTENT_APP_DATA => {
                    let (inner_type, plain) = this
                        .rx_key
                        .open_record(&header, &this.rx_body)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    match inner_type {
                        TLS_CONTENT_APP_DATA => {
                            if !plain.is_empty() {
                                this.rx_plain = plain;
                                this.rx_plain_pos = 0;
                            }
                        }
                        TLS_CONTENT_HANDSHAKE => {
                            // Post-handshake NewSessionTicket / KeyUpdate: ignore for client.
                            continue;
                        }
                        TLS_CONTENT_ALERT => {
                            if plain.get(1) == Some(&0) {
                                return Poll::Ready(Ok(()));
                            }
                            return Poll::Ready(Err(io::Error::other("encrypted TLS alert")));
                        }
                        _ => continue,
                    }
                }
                _ => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("unexpected TLS record type 0x{rec_type:02x}"),
                    )));
                }
            }
        }
    }
}

impl AsyncWrite for RealityStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        // Flush any in-flight encrypted record first (even if direct_write was just toggled).
        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on TLS record",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        this.tx_buf.clear();
        this.tx_pos = 0;

        if this.direct_write {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let take = buf.len().min(MAX_TLS_PLAINTEXT);
        let record = this
            .tx_key
            .seal_record(TLS_CONTENT_APP_DATA, &buf[..take])
            .map_err(|e| io::Error::other(e.to_string()))?;
        this.tx_buf = record;
        this.tx_pos = 0;

        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => return Poll::Ready(Ok(take)),
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero on TLS record",
                    )));
                }
                Poll::Ready(Ok(n)) => this.tx_pos += n,
            }
        }
        this.tx_buf.clear();
        this.tx_pos = 0;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        while this.tx_pos < this.tx_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.tx_buf[this.tx_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero flushing TLS record",
                    )));
                }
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
// TLS 1.3 crypto & handshake parsing helpers
// ---------------------------------------------------------------------------

async fn read_tls_record(stream: &mut BoxedStream) -> Result<(u8, [u8; 5], Vec<u8>), EngineError> {
    let mut header = [0u8; 5];
    stream.read_exact(&mut header).await?;
    let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
    let mut body = vec![0u8; len];
    stream.read_exact(&mut body).await?;
    Ok((header[0], header, body))
}

async fn read_handshake_plaintext(stream: &mut BoxedStream) -> Result<Vec<u8>, EngineError> {
    loop {
        let (rec_type, _, body) = read_tls_record(stream).await?;
        match rec_type {
            TLS_CONTENT_CHANGE_CIPHER_SPEC => continue,
            TLS_CONTENT_HANDSHAKE => return Ok(body),
            TLS_CONTENT_ALERT => {
                return Err(EngineError::OutboundFailed(
                    "TLS alert received before ServerHello".into(),
                ));
            }
            other => {
                return Err(EngineError::OutboundFailed(format!(
                    "expected Handshake record, got 0x{other:02x}"
                )));
            }
        }
    }
}

/// ML-KEM-768 ciphertext size.
const MLKEM768_CIPHERTEXT_LEN: usize = 1088;

/// The server's key share from ServerHello.
enum ServerKeyShare {
    X25519([u8; 32]),
    X25519MlKem768 {
        ciphertext: Vec<u8>,
        x25519: [u8; 32],
    },
}

fn parse_server_hello(hs: &[u8]) -> Result<(Tls13CipherSuite, ServerKeyShare), EngineError> {
    if hs.len() < 4 || hs[0] != 0x02 {
        return Err(EngineError::OutboundFailed(
            "expected ServerHello handshake message".into(),
        ));
    }
    let hs_len = (usize::from(hs[1]) << 16) | (usize::from(hs[2]) << 8) | usize::from(hs[3]);
    let body = hs
        .get(4..4 + hs_len)
        .ok_or_else(|| EngineError::OutboundFailed("truncated ServerHello".into()))?;

    // legacy_version (2) + random (32) + sid_len (1)
    if body.len() < 35 {
        return Err(EngineError::OutboundFailed("ServerHello too short".into()));
    }
    let sid_len = usize::from(body[34]);
    let mut pos = 35 + sid_len;
    if body.len() < pos + 5 {
        return Err(EngineError::OutboundFailed(
            "ServerHello missing cipher/extensions".into(),
        ));
    }
    let suite_id = u16::from_be_bytes([body[pos], body[pos + 1]]);
    let suite = Tls13CipherSuite::from_u16(suite_id)?;
    pos += 3; // cipher_suite (2) + compression (1)

    let ext_len = usize::from(u16::from_be_bytes([body[pos], body[pos + 1]]));
    pos += 2;
    let ext_bytes = body
        .get(pos..pos + ext_len)
        .ok_or_else(|| EngineError::OutboundFailed("truncated ServerHello extensions".into()))?;

    let mut is_tls13 = false;
    let mut server_share: Option<ServerKeyShare> = None;
    let mut epos = 0usize;
    while epos + 4 <= ext_bytes.len() {
        let ext_type = u16::from_be_bytes([ext_bytes[epos], ext_bytes[epos + 1]]);
        let elen = usize::from(u16::from_be_bytes([
            ext_bytes[epos + 2],
            ext_bytes[epos + 3],
        ]));
        epos += 4;
        let data = ext_bytes
            .get(epos..epos + elen)
            .ok_or_else(|| EngineError::OutboundFailed("truncated ServerHello ext".into()))?;
        epos += elen;
        match ext_type {
            0x002b if data == [0x03, 0x04] => is_tls13 = true,
            0x0033 if data.len() >= 36 => {
                let group = u16::from_be_bytes([data[0], data[1]]);
                let klen = usize::from(u16::from_be_bytes([data[2], data[3]]));
                if group == 0x001d && klen == 32 {
                    let mut key = [0u8; 32];
                    key.copy_from_slice(&data[4..36]);
                    server_share = Some(ServerKeyShare::X25519(key));
                } else if group == crate::transport::utls::GROUP_X25519MLKEM768
                    && klen == MLKEM768_CIPHERTEXT_LEN + 32
                    && data.len() >= 4 + klen
                {
                    let mut x25519 = [0u8; 32];
                    x25519.copy_from_slice(&data[4 + MLKEM768_CIPHERTEXT_LEN..4 + klen]);
                    server_share = Some(ServerKeyShare::X25519MlKem768 {
                        ciphertext: data[4..4 + MLKEM768_CIPHERTEXT_LEN].to_vec(),
                        x25519,
                    });
                }
            }
            _ => {}
        }
    }

    if !is_tls13 {
        return Err(EngineError::OutboundFailed(
            "ServerHello did not negotiate TLS 1.3".into(),
        ));
    }
    let share = server_share.ok_or_else(|| {
        EngineError::OutboundFailed("ServerHello missing X25519 / X25519MLKEM768 key_share".into())
    })?;
    Ok((suite, share))
}

fn extract_first_cert_der(cert_msg_body: &[u8]) -> Result<&[u8], EngineError> {
    if cert_msg_body.is_empty() {
        return Err(EngineError::OutboundFailed(
            "empty Certificate message".into(),
        ));
    }
    let ctx_len = usize::from(cert_msg_body[0]);
    let pos = 1 + ctx_len;
    if cert_msg_body.len() < pos + 6 {
        return Err(EngineError::OutboundFailed(
            "truncated Certificate list".into(),
        ));
    }
    // 3-byte total list len, then 3-byte first cert DER len.
    let cert_len = (usize::from(cert_msg_body[pos + 3]) << 16)
        | (usize::from(cert_msg_body[pos + 4]) << 8)
        | usize::from(cert_msg_body[pos + 5]);
    cert_msg_body
        .get(pos + 6..pos + 6 + cert_len)
        .ok_or_else(|| EngineError::OutboundFailed("truncated leaf certificate DER".into()))
}

pub fn transcript_hash(suite: Tls13CipherSuite, data: &[u8]) -> Vec<u8> {
    if suite.is_sha384() {
        Sha384::digest(data).to_vec()
    } else {
        Sha256::digest(data).to_vec()
    }
}

pub fn hkdf_extract(suite: Tls13CipherSuite, salt: &[u8], ikm: &[u8]) -> Vec<u8> {
    if suite.is_sha384() {
        let (prk, _) = Hkdf::<Sha384>::extract(Some(salt), ikm);
        prk.to_vec()
    } else {
        let (prk, _) = Hkdf::<Sha256>::extract(Some(salt), ikm);
        prk.to_vec()
    }
}

pub fn hkdf_expand_label(
    suite: Tls13CipherSuite,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> Result<Vec<u8>, EngineError> {
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    let mut out = vec![0u8; out_len];
    if suite.is_sha384() {
        let hk = Hkdf::<Sha384>::from_prk(secret)
            .map_err(|_| EngineError::OutboundFailed("HKDF-SHA384 PRK invalid".into()))?;
        hk.expand(&info, &mut out)
            .map_err(|_| EngineError::OutboundFailed("HKDF-SHA384 expand failed".into()))?;
    } else {
        let hk = Hkdf::<Sha256>::from_prk(secret)
            .map_err(|_| EngineError::OutboundFailed("HKDF-SHA256 PRK invalid".into()))?;
        hk.expand(&info, &mut out)
            .map_err(|_| EngineError::OutboundFailed("HKDF-SHA256 expand failed".into()))?;
    }
    Ok(out)
}

pub fn compute_finished_verify_data(
    suite: Tls13CipherSuite,
    base_secret: &[u8],
    transcript_hash: &[u8],
) -> Result<Vec<u8>, EngineError> {
    let fin_key = hkdf_expand_label(suite, base_secret, b"finished", &[], suite.hash_len())?;
    if suite.is_sha384() {
        let mut mac = <Hmac<Sha384> as Mac>::new_from_slice(&fin_key)
            .map_err(|_| EngineError::OutboundFailed("HMAC-SHA384 init failed".into()))?;
        mac.update(transcript_hash);
        Ok(mac.finalize().into_bytes().to_vec())
    } else {
        let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&fin_key)
            .map_err(|_| EngineError::OutboundFailed("HMAC-SHA256 init failed".into()))?;
        mac.update(transcript_hash);
        Ok(mac.finalize().into_bytes().to_vec())
    }
}

fn aead_encrypt(
    suite: Tls13CipherSuite,
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, EngineError> {
    let n = Nonce::from_slice(nonce);
    let payload = Payload {
        msg: plaintext,
        aad,
    };
    match suite {
        Tls13CipherSuite::Aes128GcmSha256 => {
            let c = Aes128Gcm::new_from_slice(key)
                .map_err(|_| EngineError::OutboundFailed("invalid AES-128 key".into()))?;
            c.encrypt(n, payload)
                .map_err(|_| EngineError::OutboundFailed("TLS AES-128-GCM encrypt failed".into()))
        }
        Tls13CipherSuite::Aes256GcmSha384 => {
            let c = Aes256Gcm::new_from_slice(key)
                .map_err(|_| EngineError::OutboundFailed("invalid AES-256 key".into()))?;
            c.encrypt(n, payload)
                .map_err(|_| EngineError::OutboundFailed("TLS AES-256-GCM encrypt failed".into()))
        }
        Tls13CipherSuite::ChaCha20Poly1305Sha256 => {
            let c = ChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| EngineError::OutboundFailed("invalid ChaCha20 key".into()))?;
            c.encrypt(n, payload)
                .map_err(|_| EngineError::OutboundFailed("TLS ChaCha20 encrypt failed".into()))
        }
    }
}

fn aead_decrypt(
    suite: Tls13CipherSuite,
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>, EngineError> {
    let n = Nonce::from_slice(nonce);
    let payload = Payload {
        msg: ciphertext,
        aad,
    };
    match suite {
        Tls13CipherSuite::Aes128GcmSha256 => {
            let c = Aes128Gcm::new_from_slice(key)
                .map_err(|_| EngineError::OutboundFailed("invalid AES-128 key".into()))?;
            c.decrypt(n, payload)
                .map_err(|_| EngineError::OutboundFailed("TLS AES-128-GCM decrypt failed".into()))
        }
        Tls13CipherSuite::Aes256GcmSha384 => {
            let c = Aes256Gcm::new_from_slice(key)
                .map_err(|_| EngineError::OutboundFailed("invalid AES-256 key".into()))?;
            c.decrypt(n, payload)
                .map_err(|_| EngineError::OutboundFailed("TLS AES-256-GCM decrypt failed".into()))
        }
        Tls13CipherSuite::ChaCha20Poly1305Sha256 => {
            let c = ChaCha20Poly1305::new_from_slice(key)
                .map_err(|_| EngineError::OutboundFailed("invalid ChaCha20 key".into()))?;
            c.decrypt(n, payload)
                .map_err(|_| EngineError::OutboundFailed("TLS ChaCha20 decrypt failed".into()))
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hex_val(b: u8) -> Result<u8, EngineError> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(EngineError::OutboundFailed(
            "invalid hex char in REALITY short_id".into(),
        )),
    }
}

fn decode_b64_flexible(input: &str) -> Result<Vec<u8>, EngineError> {
    let mut vals = Vec::with_capacity(input.len());
    for b in input.bytes() {
        if b == b'=' || b.is_ascii_whitespace() {
            continue;
        }
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => {
                return Err(EngineError::OutboundFailed(
                    "invalid base64 char in REALITY public key".into(),
                ));
            }
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= vals.len() {
        out.push((vals[i] << 2) | (vals[i + 1] >> 4));
        out.push((vals[i + 1] << 4) | (vals[i + 2] >> 2));
        out.push((vals[i + 2] << 6) | vals[i + 3]);
        i += 4;
    }
    let rem = vals.len() - i;
    if rem == 2 {
        out.push((vals[i] << 2) | (vals[i + 1] >> 4));
    } else if rem == 3 {
        out.push((vals[i] << 2) | (vals[i + 1] >> 4));
        out.push((vals[i + 1] << 4) | (vals[i + 2] >> 2));
    }
    Ok(out)
}
