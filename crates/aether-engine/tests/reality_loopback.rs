//! End-to-end TLS 1.3 + REALITY loopback test (M2c T2).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aes_gcm::{
    Aes256Gcm, KeyInit, Nonce,
    aead::{Aead, Payload},
};
use aether_engine::transport::reality::{
    RecordKey, Tls13CipherSuite, compute_finished_verify_data, compute_reality_cert_hmac,
    connect_reality, derive_reality_auth_key, hkdf_expand_label, hkdf_extract, transcript_hash,
};
use aether_engine::transport::utls::parse_client_hello;
use aether_runtime::{RealityConfig, TlsConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use x25519_dalek::{PublicKey, StaticSecret};

fn encode_b64url_nopad(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let n =
            (u32::from(bytes[i]) << 16) | (u32::from(bytes[i + 1]) << 8) | u32::from(bytes[i + 2]);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = bytes.len() - i;
    if rem == 1 {
        let n = u32::from(bytes[i]) << 16;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
    } else if rem == 2 {
        let n = (u32::from(bytes[i]) << 16) | (u32::from(bytes[i + 1]) << 8);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
    }
    out
}

fn build_server_hello(suite_id: u16, client_sid: &[u8], server_x25519_pub: &[u8; 32]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0x0303u16.to_be_bytes());
    body.extend_from_slice(&[0x55u8; 32]); // server random
    body.push(client_sid.len() as u8);
    body.extend_from_slice(client_sid);
    body.extend_from_slice(&suite_id.to_be_bytes());
    body.push(0x00); // compression

    // extensions: supported_versions (0x0304) + key_share (X25519)
    let mut exts = Vec::new();
    exts.extend_from_slice(&0x002bu16.to_be_bytes());
    exts.extend_from_slice(&2u16.to_be_bytes());
    exts.extend_from_slice(&0x0304u16.to_be_bytes());

    exts.extend_from_slice(&0x0033u16.to_be_bytes());
    exts.extend_from_slice(&36u16.to_be_bytes());
    exts.extend_from_slice(&0x001du16.to_be_bytes());
    exts.extend_from_slice(&32u16.to_be_bytes());
    exts.extend_from_slice(server_x25519_pub);

    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x02);
    hs.push(((body.len() >> 16) & 0xff) as u8);
    hs.push(((body.len() >> 8) & 0xff) as u8);
    hs.push((body.len() & 0xff) as u8);
    hs.extend_from_slice(&body);
    hs
}

fn build_minimal_reality_cert_der(ed25519_pub: &[u8; 32], sig: &[u8; 64]) -> Vec<u8> {
    let mut der = Vec::new();
    // Minimal DER structure containing the Ed25519 SPKI marker + 32B pub + 64B tail sig.
    der.extend_from_slice(&[0x30, 0x81, 0x70]);
    der.extend_from_slice(&[0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00]);
    der.extend_from_slice(ed25519_pub);
    der.extend_from_slice(sig);
    der
}

fn wrap_hs(msg_type: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(msg_type);
    out.push(((body.len() >> 16) & 0xff) as u8);
    out.push(((body.len() >> 8) & 0xff) as u8);
    out.push((body.len() & 0xff) as u8);
    out.extend_from_slice(body);
    out
}

async fn run_mock_reality_server(
    listener: TcpListener,
    server_reality_secret: StaticSecret,
    expected_short_id: [u8; 8],
    suite_id: u16,
    corrupt_cert_sig: bool,
    test_direct_splice: bool,
) {
    let (mut sock, _) = listener.accept().await.unwrap();

    // 1. Read ClientHello record.
    let mut hdr = [0u8; 5];
    sock.read_exact(&mut hdr).await.unwrap();
    let rec_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]]));
    let mut ch_hs = vec![0u8; rec_len];
    sock.read_exact(&mut ch_hs).await.unwrap();

    let parsed = parse_client_hello(&ch_hs).unwrap();
    let client_x25519_pub = parsed.x25519_key_share.unwrap();
    let shared = server_reality_secret.diffie_hellman(&PublicKey::from(client_x25519_pub));
    let auth_key = derive_reality_auth_key(shared.as_bytes(), &parsed.random).unwrap();

    // Zero out session_id inside ch_hs to reconstruct AAD (offset 4 + 2 + 32 + 1 = 39..71).
    let mut ch_aad = ch_hs.clone();
    ch_aad[39..71].fill(0);

    let sid_cipher = Aes256Gcm::new_from_slice(&auth_key).unwrap();
    let sid_plain = sid_cipher
        .decrypt(
            Nonce::from_slice(&parsed.random[20..32]),
            Payload {
                msg: &parsed.session_id,
                aad: &ch_aad,
            },
        )
        .expect("REALITY SessionId AEAD decrypt failed");
    assert_eq!(sid_plain.len(), 16);
    assert_eq!(&sid_plain[8..16], &expected_short_id);

    // 2. Build & send ServerHello.
    let server_eph_secret = StaticSecret::from([0x77u8; 32]);
    let server_eph_pub = PublicKey::from(&server_eph_secret);
    let sh_hs = build_server_hello(suite_id, &parsed.session_id, server_eph_pub.as_bytes());
    let mut sh_rec = vec![0x16, 0x03, 0x03];
    sh_rec.extend_from_slice(&(sh_hs.len() as u16).to_be_bytes());
    sh_rec.extend_from_slice(&sh_hs);
    sock.write_all(&sh_rec).await.unwrap();

    // 3. TLS 1.3 handshake key schedule.
    let suite = Tls13CipherSuite::from_u16(suite_id).unwrap();
    let mut transcript = Vec::new();
    transcript.extend_from_slice(&ch_hs);
    transcript.extend_from_slice(&sh_hs);
    let ch_sh_hash = transcript_hash(suite, &transcript);

    let tls_shared = server_eph_secret.diffie_hellman(&PublicKey::from(client_x25519_pub));
    let zero_key = vec![0u8; suite.hash_len()];
    let early = hkdf_extract(suite, &zero_key, &zero_key);
    let empty_hash = transcript_hash(suite, &[]);
    let derived_hs =
        hkdf_expand_label(suite, &early, b"derived", &empty_hash, suite.hash_len()).unwrap();
    let hs_secret = hkdf_extract(suite, &derived_hs, tls_shared.as_bytes());
    let c_hs_secret = hkdf_expand_label(
        suite,
        &hs_secret,
        b"c hs traffic",
        &ch_sh_hash,
        suite.hash_len(),
    )
    .unwrap();
    let s_hs_secret = hkdf_expand_label(
        suite,
        &hs_secret,
        b"s hs traffic",
        &ch_sh_hash,
        suite.hash_len(),
    )
    .unwrap();

    let mut s_hs_key = RecordKey::from_traffic_secret(suite, &s_hs_secret).unwrap();
    let mut c_hs_key = RecordKey::from_traffic_secret(suite, &c_hs_secret).unwrap();

    // 4. Send EncryptedExtensions + Certificate (REALITY HMAC) + Finished.
    let ee_hs = wrap_hs(0x08, &[0x00, 0x00]);
    let ed25519_pub = [0x99u8; 32];
    let mut cert_sig = compute_reality_cert_hmac(&auth_key, &ed25519_pub).unwrap();
    if corrupt_cert_sig {
        cert_sig[0] ^= 0xff;
    }
    let cert_der = build_minimal_reality_cert_der(&ed25519_pub, &cert_sig);
    let mut cert_body = Vec::new();
    cert_body.push(0); // context len
    let entry_len = 3 + cert_der.len() + 2;
    cert_body.extend_from_slice(&[
        ((entry_len >> 16) & 0xff) as u8,
        ((entry_len >> 8) & 0xff) as u8,
        (entry_len & 0xff) as u8,
    ]);
    cert_body.extend_from_slice(&[
        ((cert_der.len() >> 16) & 0xff) as u8,
        ((cert_der.len() >> 8) & 0xff) as u8,
        (cert_der.len() & 0xff) as u8,
    ]);
    cert_body.extend_from_slice(&cert_der);
    cert_body.extend_from_slice(&[0x00, 0x00]); // cert extensions
    let cert_hs = wrap_hs(0x0b, &cert_body);

    transcript.extend_from_slice(&ee_hs);
    transcript.extend_from_slice(&cert_hs);
    let before_sf_hash = transcript_hash(suite, &transcript);
    let sf_verify = compute_finished_verify_data(suite, &s_hs_secret, &before_sf_hash).unwrap();
    let sf_hs = wrap_hs(0x14, &sf_verify);
    transcript.extend_from_slice(&sf_hs);

    let mut flight = Vec::new();
    flight.extend_from_slice(&ee_hs);
    flight.extend_from_slice(&cert_hs);
    flight.extend_from_slice(&sf_hs);
    let enc_flight = s_hs_key.seal_record(0x16, &flight).unwrap();
    sock.write_all(&enc_flight).await.unwrap();
    sock.flush().await.unwrap();

    if corrupt_cert_sig {
        return;
    }

    // 5. Derive app traffic keys.
    let sf_hash = transcript_hash(suite, &transcript);
    let derived_app =
        hkdf_expand_label(suite, &hs_secret, b"derived", &empty_hash, suite.hash_len()).unwrap();
    let master = hkdf_extract(suite, &derived_app, &zero_key);
    let c_ap_secret =
        hkdf_expand_label(suite, &master, b"c ap traffic", &sf_hash, suite.hash_len()).unwrap();
    let s_ap_secret =
        hkdf_expand_label(suite, &master, b"s ap traffic", &sf_hash, suite.hash_len()).unwrap();
    let mut rx_app = RecordKey::from_traffic_secret(suite, &c_ap_secret).unwrap();
    let mut tx_app = RecordKey::from_traffic_secret(suite, &s_ap_secret).unwrap();

    // 6. Read client CCS + Client Finished.
    loop {
        let mut h = [0u8; 5];
        sock.read_exact(&mut h).await.unwrap();
        let l = usize::from(u16::from_be_bytes([h[3], h[4]]));
        let mut b = vec![0u8; l];
        sock.read_exact(&mut b).await.unwrap();
        if h[0] == 0x14 {
            continue;
        }
        let (inner_type, plain) = c_hs_key.open_record(&h, &b).unwrap();
        assert_eq!(inner_type, 0x16);
        assert_eq!(plain[0], 0x14);
        break;
    }

    // 7. Echo one encrypted application record.
    let mut h = [0u8; 5];
    sock.read_exact(&mut h).await.unwrap();
    let l = usize::from(u16::from_be_bytes([h[3], h[4]]));
    let mut b = vec![0u8; l];
    sock.read_exact(&mut b).await.unwrap();
    let (inner_type, plain) = rx_app.open_record(&h, &b).unwrap();
    assert_eq!(inner_type, 0x17);
    let reply = tx_app.seal_record(0x17, &plain).unwrap();
    sock.write_all(&reply).await.unwrap();
    sock.flush().await.unwrap();

    // 8. Optional raw direct-splice echo test (for XTLS-Vision).
    if test_direct_splice {
        let mut raw = [0u8; 16];
        sock.read_exact(&mut raw).await.unwrap();
        sock.write_all(&raw).await.unwrap();
        sock.flush().await.unwrap();
    }
}

#[tokio::test]
async fn reality_handshake_and_app_data_all_three_tls13_suites_plus_direct_splice() {
    for &suite_id in &[0x1301u16, 0x1302, 0x1303] {
        let server_secret = StaticSecret::from([0x42u8; 32]);
        let server_pub_b64 = encode_b64url_nopad(PublicKey::from(&server_secret).as_bytes());
        let expected_sid = [0xab, 0xcd, 0xef, 0x01, 0x00, 0x00, 0x00, 0x00];

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(run_mock_reality_server(
            listener,
            server_secret,
            expected_sid,
            suite_id,
            false,
            true,
        ));

        let tcp = TcpStream::connect(addr).await.unwrap();
        let tls_cfg = TlsConfig {
            server_name: Some("www.apple.com".into()),
            alpn: vec!["h2".into(), "http/1.1".into()],
            insecure: false,
            fingerprint: Some("chrome".into()),
            reality: None,
        };
        let reality_cfg = RealityConfig {
            public_key: server_pub_b64,
            short_id: Some("abcdef01".into()),
            spider_x: None,
        };

        let mut stream = connect_reality(Box::new(tcp), "www.apple.com", &tls_cfg, &reality_cfg)
            .await
            .expect("REALITY handshake failed");

        stream.write_all(b"hello-reality-tls13").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 32];
        let n = stream.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"hello-reality-tls13");

        // Switch both halves to raw direct splice (simulating XTLS-Vision).
        stream.set_direct_write();
        stream.set_direct_read();
        let raw_payload = b"raw-vision-bytes";
        stream.write_all(raw_payload).await.unwrap();
        stream.flush().await.unwrap();
        let mut raw_back = [0u8; 16];
        stream.read_exact(&mut raw_back).await.unwrap();
        assert_eq!(&raw_back, raw_payload);

        server_task.await.unwrap();
    }
}

#[tokio::test]
async fn reality_rejects_invalid_server_hmac_certificate() {
    let server_secret = StaticSecret::from([0x24u8; 32]);
    let server_pub_b64 = encode_b64url_nopad(PublicKey::from(&server_secret).as_bytes());
    let expected_sid = [0u8; 8];

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_task = tokio::spawn(run_mock_reality_server(
        listener,
        server_secret,
        expected_sid,
        0x1301,
        true,
        false,
    ));

    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls_cfg = TlsConfig {
        server_name: Some("www.apple.com".into()),
        fingerprint: Some("safari".into()),
        ..TlsConfig::default()
    };
    let reality_cfg = RealityConfig {
        public_key: server_pub_b64,
        short_id: None,
        spider_x: None,
    };

    let res = connect_reality(Box::new(tcp), "www.apple.com", &tls_cfg, &reality_cfg).await;
    assert!(res.is_err(), "corrupted REALITY HMAC cert must be rejected");
    server_task.await.unwrap();
}
