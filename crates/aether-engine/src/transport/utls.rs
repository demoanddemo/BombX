//! uTLS ClientHello byte-level builder & parser (ADR-0008, M2c T1).
//!
//! Produces authentic TLS 1.3 ClientHello handshake messages matching major
//! browser profiles (`chrome`, `firefox`, `safari`, `ios`, `randomized`) with
//! deterministic GREASE placement, cipher suite ordering, extension ordering,
//! X25519 key share injection, and 32-byte `session_id` injection for REALITY.

use crate::EngineError;

/// Supported browser TLS ClientHello fingerprint profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UtlsFingerprint {
    #[default]
    Chrome,
    Firefox,
    Safari,
    Ios,
    Randomized,
}

impl UtlsFingerprint {
    /// Parses a uTLS fingerprint name from `TlsConfig::fingerprint`.
    #[must_use]
    pub fn from_str_opt(name: Option<&str>) -> Self {
        match name.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            Some("firefox") => Self::Firefox,
            Some("safari") => Self::Safari,
            Some("ios") => Self::Ios,
            Some("random" | "randomized") => Self::Randomized,
            _ => Self::Chrome,
        }
    }
}

/// Parameters for building a uTLS ClientHello handshake message.
#[derive(Debug, Clone)]
pub struct ClientHelloParams {
    pub fingerprint: UtlsFingerprint,
    pub sni: String,
    pub alpn: Vec<String>,
    pub random: [u8; 32],
    pub session_id: [u8; 32],
    pub x25519_public_key: [u8; 32],
    /// ML-KEM-768 encapsulation key (1184 bytes). When set, the hello also
    /// offers the hybrid group `X25519MLKEM768` (listed and key-shared before
    /// X25519, as current Chrome / Firefox / Safari do); its X25519 half is
    /// `x25519_public_key`. Current REALITY servers require this share.
    pub mlkem768_encap_key: Option<Vec<u8>>,
}

/// Parsed fields of a TLS ClientHello for verification and JA3 computation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedClientHello {
    pub legacy_version: u16,
    pub random: [u8; 32],
    pub session_id: Vec<u8>,
    pub cipher_suites: Vec<u16>,
    pub extensions: Vec<(u16, Vec<u8>)>,
    pub sni: Option<String>,
    pub alpn: Vec<String>,
    pub supported_groups: Vec<u16>,
    pub ec_point_formats: Vec<u8>,
    pub supported_versions: Vec<u16>,
    pub x25519_key_share: Option<[u8; 32]>,
    pub has_grease: bool,
}

/// Returns `true` if `v` is an RFC 8701 GREASE value (`0x?a?a` with identical bytes).
#[must_use]
pub const fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && ((v >> 8) == (v & 0x00ff))
}

/// Computes the canonical JA3 string (stripping GREASE values per JA3 spec):
/// `TLSVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats`.
#[must_use]
pub fn ja3_string(parsed: &ParsedClientHello) -> String {
    let ciphers = parsed
        .cipher_suites
        .iter()
        .copied()
        .filter(|&c| !is_grease(c))
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join("-");
    let exts = parsed
        .extensions
        .iter()
        .map(|(t, _)| *t)
        .filter(|&t| !is_grease(t))
        .map(|t| t.to_string())
        .collect::<Vec<_>>()
        .join("-");
    let groups = parsed
        .supported_groups
        .iter()
        .copied()
        .filter(|&g| !is_grease(g))
        .map(|g| g.to_string())
        .collect::<Vec<_>>()
        .join("-");
    let formats = parsed
        .ec_point_formats
        .iter()
        .map(u8::to_string)
        .collect::<Vec<_>>()
        .join("-");
    format!(
        "{},{ciphers},{exts},{groups},{formats}",
        parsed.legacy_version
    )
}

// TLS extension type IDs
const EXT_SERVER_NAME: u16 = 0x0000;
const EXT_STATUS_REQUEST: u16 = 0x0005;
const EXT_SUPPORTED_GROUPS: u16 = 0x000a;
const EXT_EC_POINT_FORMATS: u16 = 0x000b;
const EXT_SIGNATURE_ALGORITHMS: u16 = 0x000d;
const EXT_ALPN: u16 = 0x0010;
const EXT_SCT: u16 = 0x0012;
const EXT_PADDING: u16 = 0x0015;
const EXT_EXTENDED_MASTER_SECRET: u16 = 0x0017;
const EXT_COMPRESS_CERTIFICATE: u16 = 0x001b;
const EXT_RECORD_SIZE_LIMIT: u16 = 0x001c;
const EXT_SESSION_TICKET: u16 = 0x0023;
const EXT_SUPPORTED_VERSIONS: u16 = 0x002b;
const EXT_PSK_KEY_EXCHANGE_MODES: u16 = 0x002d;
const EXT_KEY_SHARE: u16 = 0x0033;
const EXT_APPLICATION_SETTINGS: u16 = 0x4469;
const EXT_RENEGOTIATION_INFO: u16 = 0xff01;

// TLS named groups
const GROUP_X25519: u16 = 0x001d;
/// Hybrid post-quantum group (draft-ietf-tls-ecdhe-mlkem).
pub const GROUP_X25519MLKEM768: u16 = 0x11ec;
/// ML-KEM-768 encapsulation key size.
pub const MLKEM768_ENCAP_KEY_LEN: usize = 1184;
const GROUP_SECP256R1: u16 = 0x0017;
const GROUP_SECP384R1: u16 = 0x0018;
const GROUP_SECP521R1: u16 = 0x0019;

// Deterministic GREASE constants (RFC 8701)
const GREASE_CIPHER: u16 = 0x0a0a;
const GREASE_EXT_1: u16 = 0x2a2a;
const GREASE_EXT_2: u16 = 0x6a6a;
const GREASE_GROUP: u16 = 0x4a4a;
const GREASE_VERSION: u16 = 0x8a8a;

/// Builds a TLS 1.3 ClientHello Handshake message (`[0x01][len 3B][body...]`).
pub fn build_client_hello_handshake(params: &ClientHelloParams) -> Result<Vec<u8>, EngineError> {
    let ciphers = cipher_suites_for(params.fingerprint);
    let mut exts = build_extensions(params)?;
    if let Some(ek) = &params.mlkem768_encap_key {
        add_hybrid_key_share(&mut exts, ek, &params.x25519_public_key)?;
    }

    // Chrome pads ClientHello handshake to 517 bytes (classic BoringSSL/Chrome padding).
    let needs_chrome_padding = matches!(params.fingerprint, UtlsFingerprint::Chrome);
    if needs_chrome_padding {
        // Compute current handshake body size without padding extension.
        let base_body_len = 2 // legacy_version
            + 32 // random
            + 1 + params.session_id.len()
            + 2 + ciphers.len() * 2
            + 2 // compression_methods (1, 0x00)
            + 2 // extensions total len
            + exts.iter().map(|(_, d)| 4 + d.len()).sum::<usize>();
        let handshake_len = 4 + base_body_len;
        if handshake_len < 517 {
            let pad_total = 517 - handshake_len;
            let pad_data_len = pad_total.saturating_sub(4);
            exts.push((EXT_PADDING, vec![0u8; pad_data_len]));
        }
    }

    let mut body = Vec::with_capacity(512);
    // legacy_version = TLS 1.2 (0x0303)
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    // random (32 bytes)
    body.extend_from_slice(&params.random);
    // legacy_session_id (32 bytes; REALITY injects AEAD payload here)
    body.push(32);
    body.extend_from_slice(&params.session_id);
    // cipher_suites
    let cipher_bytes_len = u16::try_from(ciphers.len() * 2)
        .map_err(|_| EngineError::OutboundFailed("cipher suites too long".into()))?;
    body.extend_from_slice(&cipher_bytes_len.to_be_bytes());
    for c in ciphers {
        body.extend_from_slice(&c.to_be_bytes());
    }
    // legacy_compression_methods: [1, 0]
    body.push(1);
    body.push(0);

    // extensions
    let mut ext_buf = Vec::with_capacity(384);
    for (ext_type, ext_data) in &exts {
        let len = u16::try_from(ext_data.len())
            .map_err(|_| EngineError::OutboundFailed("extension too large".into()))?;
        ext_buf.extend_from_slice(&ext_type.to_be_bytes());
        ext_buf.extend_from_slice(&len.to_be_bytes());
        ext_buf.extend_from_slice(ext_data);
    }
    let ext_total_len = u16::try_from(ext_buf.len())
        .map_err(|_| EngineError::OutboundFailed("extensions total too large".into()))?;
    body.extend_from_slice(&ext_total_len.to_be_bytes());
    body.extend_from_slice(&ext_buf);

    // Wrap in Handshake header: type=0x01 (ClientHello), 24-bit BE length.
    let body_len = body.len();
    if body_len > 0x00ff_ffff {
        return Err(EngineError::OutboundFailed("ClientHello too large".into()));
    }
    let mut hs = Vec::with_capacity(4 + body_len);
    hs.push(0x01);
    hs.push(((body_len >> 16) & 0xff) as u8);
    hs.push(((body_len >> 8) & 0xff) as u8);
    hs.push((body_len & 0xff) as u8);
    hs.extend_from_slice(&body);
    Ok(hs)
}

/// Wraps a TLS Handshake message in a TLS 1.0 legacy record (`0x16 0x03 0x01 <len>`).
pub fn wrap_tls_handshake_record(handshake: &[u8]) -> Result<Vec<u8>, EngineError> {
    let len = u16::try_from(handshake.len())
        .map_err(|_| EngineError::OutboundFailed("TLS record exceeds 65535 bytes".into()))?;
    let mut rec = Vec::with_capacity(5 + handshake.len());
    rec.push(0x16); // Handshake
    rec.push(0x03);
    rec.push(0x01); // TLS 1.0 record version for ClientHello compatibility
    rec.extend_from_slice(&len.to_be_bytes());
    rec.extend_from_slice(handshake);
    Ok(rec)
}

fn cipher_suites_for(fp: UtlsFingerprint) -> Vec<u16> {
    match fp {
        UtlsFingerprint::Chrome | UtlsFingerprint::Randomized => vec![
            GREASE_CIPHER,
            0x1301, // TLS_AES_128_GCM_SHA256
            0x1302, // TLS_AES_256_GCM_SHA384
            0x1303, // TLS_CHACHA20_POLY1305_SHA256
            0xc02b, // ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            0xc02f, // ECDHE_RSA_WITH_AES_128_GCM_SHA256
            0xc02c, // ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            0xc030, // ECDHE_RSA_WITH_AES_256_GCM_SHA384
            0xcca9, // ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            0xcca8, // ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
            0xc013, // ECDHE_RSA_WITH_AES_128_CBC_SHA
            0xc014, // ECDHE_RSA_WITH_AES_256_CBC_SHA
            0x009c, // RSA_WITH_AES_128_GCM_SHA256
            0x009d, // RSA_WITH_AES_256_GCM_SHA384
            0x002f, // RSA_WITH_AES_128_CBC_SHA
            0x0035, // RSA_WITH_AES_256_CBC_SHA
        ],
        UtlsFingerprint::Firefox => vec![
            0x1301, // TLS_AES_128_GCM_SHA256
            0x1303, // TLS_CHACHA20_POLY1305_SHA256
            0x1302, // TLS_AES_256_GCM_SHA384
            0xc02b, 0xc02f, 0xcca9, 0xcca8, 0xc02c, 0xc030, 0xc00a, 0xc009, 0xc013, 0xc014, 0x009c,
            0x009d, 0x002f, 0x0035,
        ],
        UtlsFingerprint::Safari | UtlsFingerprint::Ios => vec![
            GREASE_CIPHER,
            0x1301,
            0x1302,
            0x1303,
            0xc02c,
            0xc02b,
            0xcca9,
            0xc030,
            0xc02f,
            0xcca8,
            0xc00a,
            0xc009,
            0xc014,
            0xc013,
            0x009d,
            0x009c,
            0x0035,
            0x002f,
        ],
    }
}

fn build_extensions(params: &ClientHelloParams) -> Result<Vec<(u16, Vec<u8>)>, EngineError> {
    let alpn_list: Vec<String> = if params.alpn.is_empty() {
        vec!["h2".into(), "http/1.1".into()]
    } else {
        params.alpn.clone()
    };

    let sni_ext = encode_sni_ext(&params.sni)?;
    let alpn_ext = encode_alpn_ext(&alpn_list)?;
    let status_req_ext = vec![0x01, 0x00, 0x00, 0x00, 0x00]; // OCSP
    let ec_formats_ext = vec![0x01, 0x00]; // uncompressed
    let psk_modes_ext = vec![0x01, 0x01]; // psk_dhe_ke
    let reneg_ext = vec![0x00];
    let compress_cert_ext = vec![0x02, 0x00, 0x02]; // brotli
    let alps_ext = vec![0x00, 0x03, 0x02, b'h', b'2'];

    match params.fingerprint {
        UtlsFingerprint::Chrome => {
            let groups =
                encode_groups_ext(&[GREASE_GROUP, GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1]);
            let sig_algs = encode_sig_algs_ext(&[
                0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601,
            ]);
            let versions = encode_versions_ext(&[GREASE_VERSION, 0x0304, 0x0303]);
            let key_share = encode_key_share_ext(true, &params.x25519_public_key);
            Ok(vec![
                (GREASE_EXT_1, vec![]),
                (EXT_SERVER_NAME, sni_ext),
                (EXT_EXTENDED_MASTER_SECRET, vec![]),
                (EXT_RENEGOTIATION_INFO, reneg_ext),
                (EXT_SUPPORTED_GROUPS, groups),
                (EXT_EC_POINT_FORMATS, ec_formats_ext),
                (EXT_SESSION_TICKET, vec![]),
                (EXT_ALPN, alpn_ext),
                (EXT_STATUS_REQUEST, status_req_ext),
                (EXT_SIGNATURE_ALGORITHMS, sig_algs),
                (EXT_SCT, vec![]),
                (EXT_KEY_SHARE, key_share),
                (EXT_PSK_KEY_EXCHANGE_MODES, psk_modes_ext),
                (EXT_SUPPORTED_VERSIONS, versions),
                (EXT_COMPRESS_CERTIFICATE, compress_cert_ext),
                (EXT_APPLICATION_SETTINGS, alps_ext),
                (GREASE_EXT_2, vec![0x00]),
            ])
        }
        UtlsFingerprint::Firefox => {
            let groups = encode_groups_ext(&[
                GROUP_X25519,
                GROUP_SECP256R1,
                GROUP_SECP384R1,
                GROUP_SECP521R1,
            ]);
            let sig_algs = encode_sig_algs_ext(&[
                0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0601,
            ]);
            let versions = encode_versions_ext(&[0x0304, 0x0303]);
            let key_share = encode_key_share_ext(false, &params.x25519_public_key);
            let record_size_limit = 16385u16.to_be_bytes().to_vec();
            Ok(vec![
                (EXT_SERVER_NAME, sni_ext),
                (EXT_EXTENDED_MASTER_SECRET, vec![]),
                (EXT_RENEGOTIATION_INFO, reneg_ext),
                (EXT_SUPPORTED_GROUPS, groups),
                (EXT_EC_POINT_FORMATS, ec_formats_ext),
                (EXT_SESSION_TICKET, vec![]),
                (EXT_ALPN, alpn_ext),
                (EXT_STATUS_REQUEST, status_req_ext),
                (EXT_KEY_SHARE, key_share),
                (EXT_SUPPORTED_VERSIONS, versions),
                (EXT_SIGNATURE_ALGORITHMS, sig_algs),
                (EXT_PSK_KEY_EXCHANGE_MODES, psk_modes_ext),
                (EXT_RECORD_SIZE_LIMIT, record_size_limit),
            ])
        }
        UtlsFingerprint::Safari | UtlsFingerprint::Ios => {
            let groups = encode_groups_ext(&[
                GREASE_GROUP,
                GROUP_X25519,
                GROUP_SECP256R1,
                GROUP_SECP384R1,
                GROUP_SECP521R1,
            ]);
            let sig_algs = encode_sig_algs_ext(&[
                0x0403, 0x0804, 0x0401, 0x0503, 0x0203, 0x0805, 0x0501, 0x0806, 0x0601,
            ]);
            let versions = encode_versions_ext(&[GREASE_VERSION, 0x0304, 0x0303]);
            let key_share = encode_key_share_ext(true, &params.x25519_public_key);
            let mut exts = vec![
                (GREASE_EXT_1, vec![]),
                (EXT_SERVER_NAME, sni_ext),
                (EXT_EXTENDED_MASTER_SECRET, vec![]),
                (EXT_RENEGOTIATION_INFO, reneg_ext),
                (EXT_SUPPORTED_GROUPS, groups),
                (EXT_EC_POINT_FORMATS, ec_formats_ext),
                (EXT_ALPN, alpn_ext),
                (EXT_STATUS_REQUEST, status_req_ext),
                (EXT_SIGNATURE_ALGORITHMS, sig_algs),
                (EXT_SCT, vec![]),
                (EXT_KEY_SHARE, key_share),
                (EXT_PSK_KEY_EXCHANGE_MODES, psk_modes_ext),
                (EXT_SUPPORTED_VERSIONS, versions),
                (EXT_COMPRESS_CERTIFICATE, vec![0x02, 0x00, 0x01]), // zlib
            ];
            if matches!(params.fingerprint, UtlsFingerprint::Ios) {
                exts.push((GREASE_EXT_2, vec![0x00]));
            }
            Ok(exts)
        }
        UtlsFingerprint::Randomized => {
            let groups =
                encode_groups_ext(&[GREASE_GROUP, GROUP_X25519, GROUP_SECP256R1, GROUP_SECP384R1]);
            let sig_algs =
                encode_sig_algs_ext(&[0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806]);
            let versions = encode_versions_ext(&[GREASE_VERSION, 0x0304, 0x0303]);
            let key_share = encode_key_share_ext(true, &params.x25519_public_key);
            let mut middle = vec![
                (EXT_SERVER_NAME, sni_ext),
                (EXT_EXTENDED_MASTER_SECRET, vec![]),
                (EXT_RENEGOTIATION_INFO, reneg_ext),
                (EXT_SUPPORTED_GROUPS, groups),
                (EXT_EC_POINT_FORMATS, ec_formats_ext),
                (EXT_ALPN, alpn_ext),
                (EXT_STATUS_REQUEST, status_req_ext),
                (EXT_SIGNATURE_ALGORITHMS, sig_algs),
                (EXT_KEY_SHARE, key_share),
                (EXT_PSK_KEY_EXCHANGE_MODES, psk_modes_ext),
                (EXT_SUPPORTED_VERSIONS, versions),
            ];
            // Fisher-Yates shuffle driven by `params.random`.
            let n = middle.len();
            for i in (1..n).rev() {
                let r = usize::from(params.random[i % 32]);
                let j = r % (i + 1);
                middle.swap(i, j);
            }
            let mut exts = Vec::with_capacity(middle.len() + 2);
            exts.push((GREASE_EXT_1, vec![]));
            exts.extend(middle);
            exts.push((GREASE_EXT_2, vec![0x00]));
            Ok(exts)
        }
    }
}

fn encode_sni_ext(sni: &str) -> Result<Vec<u8>, EngineError> {
    let host_bytes = sni.as_bytes();
    let host_len = u16::try_from(host_bytes.len())
        .map_err(|_| EngineError::OutboundFailed("SNI too long".into()))?;
    let list_len = host_len
        .checked_add(3)
        .ok_or_else(|| EngineError::OutboundFailed("SNI list overflow".into()))?;
    let mut out = Vec::with_capacity(usize::from(list_len) + 2);
    out.extend_from_slice(&list_len.to_be_bytes());
    out.push(0x00); // host_name
    out.extend_from_slice(&host_len.to_be_bytes());
    out.extend_from_slice(host_bytes);
    Ok(out)
}

fn encode_alpn_ext(alpn: &[String]) -> Result<Vec<u8>, EngineError> {
    let mut list = Vec::new();
    for proto in alpn {
        let bytes = proto.as_bytes();
        let len = u8::try_from(bytes.len())
            .map_err(|_| EngineError::OutboundFailed("ALPN protocol too long".into()))?;
        list.push(len);
        list.extend_from_slice(bytes);
    }
    let list_len = u16::try_from(list.len())
        .map_err(|_| EngineError::OutboundFailed("ALPN list too long".into()))?;
    let mut out = Vec::with_capacity(2 + list.len());
    out.extend_from_slice(&list_len.to_be_bytes());
    out.extend_from_slice(&list);
    Ok(out)
}

fn encode_groups_ext(groups: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + groups.len() * 2);
    out.extend_from_slice(&((groups.len() * 2) as u16).to_be_bytes());
    for &g in groups {
        out.extend_from_slice(&g.to_be_bytes());
    }
    out
}

fn encode_sig_algs_ext(algs: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + algs.len() * 2);
    out.extend_from_slice(&((algs.len() * 2) as u16).to_be_bytes());
    for &a in algs {
        out.extend_from_slice(&a.to_be_bytes());
    }
    out
}

fn encode_versions_ext(versions: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + versions.len() * 2);
    out.push((versions.len() * 2) as u8);
    for &v in versions {
        out.extend_from_slice(&v.to_be_bytes());
    }
    out
}

/// Inserts `X25519MLKEM768` before X25519 in `supported_groups` and adds its
/// key share (`ek || x25519_pub`) right before the X25519 share.
fn add_hybrid_key_share(
    exts: &mut [(u16, Vec<u8>)],
    ek: &[u8],
    x25519_pub: &[u8; 32],
) -> Result<(), EngineError> {
    if ek.len() != MLKEM768_ENCAP_KEY_LEN {
        return Err(EngineError::OutboundFailed(
            "bad ML-KEM-768 encapsulation key length".into(),
        ));
    }
    for (ty, data) in exts.iter_mut() {
        if *ty == EXT_SUPPORTED_GROUPS {
            let groups: Vec<u16> = data
                .get(2..)
                .unwrap_or_default()
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            let mut out = Vec::with_capacity(groups.len() + 1);
            for g in groups {
                if g == GROUP_X25519 {
                    out.push(GROUP_X25519MLKEM768);
                }
                out.push(g);
            }
            *data = encode_groups_ext(&out);
        } else if *ty == EXT_KEY_SHARE {
            let include_grease = data.get(2..4) == Some(&GREASE_GROUP.to_be_bytes()[..]);
            let mut entries = Vec::with_capacity(1300);
            if include_grease {
                entries.extend_from_slice(&GREASE_GROUP.to_be_bytes());
                entries.extend_from_slice(&1u16.to_be_bytes());
                entries.push(0x00);
            }
            entries.extend_from_slice(&GROUP_X25519MLKEM768.to_be_bytes());
            entries.extend_from_slice(&((ek.len() + 32) as u16).to_be_bytes());
            entries.extend_from_slice(ek);
            entries.extend_from_slice(x25519_pub);
            entries.extend_from_slice(&GROUP_X25519.to_be_bytes());
            entries.extend_from_slice(&32u16.to_be_bytes());
            entries.extend_from_slice(x25519_pub);
            let mut out = Vec::with_capacity(2 + entries.len());
            out.extend_from_slice(&(entries.len() as u16).to_be_bytes());
            out.extend_from_slice(&entries);
            *data = out;
        }
    }
    Ok(())
}

fn encode_key_share_ext(include_grease: bool, x25519_pub: &[u8; 32]) -> Vec<u8> {
    let mut entries = Vec::with_capacity(44);
    if include_grease {
        entries.extend_from_slice(&GREASE_GROUP.to_be_bytes());
        entries.extend_from_slice(&1u16.to_be_bytes());
        entries.push(0x00);
    }
    entries.extend_from_slice(&GROUP_X25519.to_be_bytes());
    entries.extend_from_slice(&32u16.to_be_bytes());
    entries.extend_from_slice(x25519_pub);

    let mut out = Vec::with_capacity(2 + entries.len());
    out.extend_from_slice(&(entries.len() as u16).to_be_bytes());
    out.extend_from_slice(&entries);
    out
}

/// Parses either a TLS Handshake record (`0x16 ...`) or raw Handshake message (`0x01 ...`)
/// into [`ParsedClientHello`].
pub fn parse_client_hello(input: &[u8]) -> Result<ParsedClientHello, EngineError> {
    let hs = if input.first() == Some(&0x16) {
        if input.len() < 5 {
            return Err(EngineError::OutboundFailed("truncated TLS record".into()));
        }
        let rec_len = usize::from(u16::from_be_bytes([input[3], input[4]]));
        if input.len() < 5 + rec_len {
            return Err(EngineError::OutboundFailed(
                "truncated TLS record payload".into(),
            ));
        }
        &input[5..5 + rec_len]
    } else {
        input
    };

    if hs.len() < 4 || hs[0] != 0x01 {
        return Err(EngineError::OutboundFailed(
            "not a ClientHello handshake message".into(),
        ));
    }
    let hs_len = (usize::from(hs[1]) << 16) | (usize::from(hs[2]) << 8) | usize::from(hs[3]);
    if hs.len() < 4 + hs_len {
        return Err(EngineError::OutboundFailed(
            "truncated ClientHello handshake".into(),
        ));
    }
    let body = &hs[4..4 + hs_len];
    let mut pos = 0usize;

    let legacy_version = read_u16(body, &mut pos)?;
    let random_slice = read_bytes(body, &mut pos, 32)?;
    let mut random = [0u8; 32];
    random.copy_from_slice(random_slice);

    let sid_len = usize::from(read_u8(body, &mut pos)?);
    let session_id = read_bytes(body, &mut pos, sid_len)?.to_vec();

    let cs_len = usize::from(read_u16(body, &mut pos)?);
    if cs_len % 2 != 0 {
        return Err(EngineError::OutboundFailed(
            "odd cipher_suites length".into(),
        ));
    }
    let cs_bytes = read_bytes(body, &mut pos, cs_len)?;
    let mut cipher_suites = Vec::with_capacity(cs_len / 2);
    let mut has_grease = false;
    for chunk in cs_bytes.chunks_exact(2) {
        let c = u16::from_be_bytes([chunk[0], chunk[1]]);
        if is_grease(c) {
            has_grease = true;
        }
        cipher_suites.push(c);
    }

    let comp_len = usize::from(read_u8(body, &mut pos)?);
    let _ = read_bytes(body, &mut pos, comp_len)?;

    let ext_total_len = usize::from(read_u16(body, &mut pos)?);
    let ext_bytes = read_bytes(body, &mut pos, ext_total_len)?;

    let mut extensions = Vec::new();
    let mut sni = None;
    let mut alpn = Vec::new();
    let mut supported_groups = Vec::new();
    let mut ec_point_formats = Vec::new();
    let mut supported_versions = Vec::new();
    let mut x25519_key_share = None;

    let mut epos = 0usize;
    while epos < ext_bytes.len() {
        let ext_type = read_u16(ext_bytes, &mut epos)?;
        let ext_len = usize::from(read_u16(ext_bytes, &mut epos)?);
        let data = read_bytes(ext_bytes, &mut epos, ext_len)?;
        if is_grease(ext_type) {
            has_grease = true;
        }
        match ext_type {
            EXT_SERVER_NAME if data.len() >= 5 => {
                let name_len = usize::from(u16::from_be_bytes([data[3], data[4]]));
                if data.len() >= 5 + name_len {
                    sni = std::str::from_utf8(&data[5..5 + name_len])
                        .ok()
                        .map(str::to_string);
                }
            }
            EXT_ALPN if data.len() >= 2 => {
                let mut apos = 2usize;
                while apos < data.len() {
                    let plen = usize::from(data[apos]);
                    apos += 1;
                    if apos + plen <= data.len() {
                        if let Ok(p) = std::str::from_utf8(&data[apos..apos + plen]) {
                            alpn.push(p.to_string());
                        }
                    }
                    apos += plen;
                }
            }
            EXT_SUPPORTED_GROUPS if data.len() >= 2 => {
                for chunk in data[2..].chunks_exact(2) {
                    let g = u16::from_be_bytes([chunk[0], chunk[1]]);
                    if is_grease(g) {
                        has_grease = true;
                    }
                    supported_groups.push(g);
                }
            }
            EXT_EC_POINT_FORMATS if !data.is_empty() => {
                let flen = usize::from(data[0]);
                if data.len() > flen {
                    ec_point_formats.extend_from_slice(&data[1..1 + flen]);
                }
            }
            EXT_SUPPORTED_VERSIONS if !data.is_empty() => {
                let vlen = usize::from(data[0]);
                if data.len() > vlen {
                    for chunk in data[1..1 + vlen].chunks_exact(2) {
                        let v = u16::from_be_bytes([chunk[0], chunk[1]]);
                        if is_grease(v) {
                            has_grease = true;
                        }
                        supported_versions.push(v);
                    }
                }
            }
            EXT_KEY_SHARE if data.len() >= 2 => {
                let mut kpos = 2usize;
                while kpos + 4 <= data.len() {
                    let group = u16::from_be_bytes([data[kpos], data[kpos + 1]]);
                    let klen = usize::from(u16::from_be_bytes([data[kpos + 2], data[kpos + 3]]));
                    kpos += 4;
                    if kpos + klen <= data.len() && group == GROUP_X25519 && klen == 32 {
                        let mut key = [0u8; 32];
                        key.copy_from_slice(&data[kpos..kpos + 32]);
                        x25519_key_share = Some(key);
                    }
                    kpos += klen;
                }
            }
            _ => {}
        }
        extensions.push((ext_type, data.to_vec()));
    }

    Ok(ParsedClientHello {
        legacy_version,
        random,
        session_id,
        cipher_suites,
        extensions,
        sni,
        alpn,
        supported_groups,
        ec_point_formats,
        supported_versions,
        x25519_key_share,
        has_grease,
    })
}

fn read_u8(buf: &[u8], pos: &mut usize) -> Result<u8, EngineError> {
    let b = *buf
        .get(*pos)
        .ok_or_else(|| EngineError::OutboundFailed("unexpected EOF in ClientHello".into()))?;
    *pos += 1;
    Ok(b)
}

fn read_u16(buf: &[u8], pos: &mut usize) -> Result<u16, EngineError> {
    let bytes = read_bytes(buf, pos, 2)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_bytes<'a>(buf: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8], EngineError> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| EngineError::OutboundFailed("ClientHello offset overflow".into()))?;
    let slice = buf
        .get(*pos..end)
        .ok_or_else(|| EngineError::OutboundFailed("unexpected EOF in ClientHello".into()))?;
    *pos = end;
    Ok(slice)
}
