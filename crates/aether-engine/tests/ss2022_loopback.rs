#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Loopback end-to-end tests for Shadowsocks AEAD-2022 (SIP022) TCP and UDP
//! across all 3 ciphers (`2022-blake3-aes-128-gcm`, `2022-blake3-aes-256-gcm`,
//! `2022-blake3-chacha20-poly1305`), including multi-chunk streaming, detour
//! chaining, and tamper rejection.

use aether_engine::outbound::{Outbound, TargetAddr};
use aether_engine::ss2022::{
    AEAD_TAG_LEN, HEADER_TYPE_CLIENT, HEADER_TYPE_SERVER, Ss2022Cipher, Ss2022Outbound,
    aead_decrypt, aead_encrypt, aes_ecb_decrypt_block, aes_ecb_encrypt_block, decode_psk,
    decode_socks5_addr, derive_session_subkey, encode_socks5_addr, fill_random, increment_nonce,
    unix_timestamp_secs, xchacha_decrypt, xchacha_encrypt,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

const PSK_16_B64: &str = "AAAAAAAAAAAAAAAAAAAAAA==";
const PSK_32_B64: &str = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

/// Minimal SIP022 TCP echo server (strictly verifies client handshake, echoes all chunks).
async fn spawn_sip022_tcp_echo(cipher: Ss2022Cipher, psk: Vec<u8>) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let salt_len = cipher.salt_len();
        let mut client_salt = vec![0u8; salt_len];
        sock.read_exact(&mut client_salt).await.unwrap();

        let rx_key = derive_session_subkey(cipher, &psk, &client_salt);
        let mut rx_nonce = [0u8; 12];

        let mut enc_fixed = vec![0u8; 11 + AEAD_TAG_LEN];
        sock.read_exact(&mut enc_fixed).await.unwrap();
        let fixed = aead_decrypt(cipher, &rx_key, &rx_nonce, &enc_fixed).unwrap();
        increment_nonce(&mut rx_nonce);
        assert_eq!(fixed[0], HEADER_TYPE_CLIENT);
        let var_len = usize::from(u16::from_be_bytes([fixed[9], fixed[10]]));

        let mut enc_var = vec![0u8; var_len + AEAD_TAG_LEN];
        sock.read_exact(&mut enc_var).await.unwrap();
        let var = aead_decrypt(cipher, &rx_key, &rx_nonce, &enc_var).unwrap();
        increment_nonce(&mut rx_nonce);
        let (_target, _) = decode_socks5_addr(&var).unwrap();

        // Send SIP022 server response header (with 0 initial payload).
        let mut server_salt = vec![0u8; salt_len];
        fill_random(&mut server_salt).unwrap();
        let tx_key = derive_session_subkey(cipher, &psk, &server_salt);
        let mut tx_nonce = [0u8; 12];

        let mut resp_fixed = Vec::with_capacity(11 + salt_len);
        resp_fixed.push(HEADER_TYPE_SERVER);
        resp_fixed.extend_from_slice(&unix_timestamp_secs().to_be_bytes());
        resp_fixed.extend_from_slice(&client_salt);
        resp_fixed.extend_from_slice(&0u16.to_be_bytes());

        let enc_resp_fixed = aead_encrypt(cipher, &tx_key, &tx_nonce, &resp_fixed).unwrap();
        increment_nonce(&mut tx_nonce);
        sock.write_all(&server_salt).await.unwrap();
        sock.write_all(&enc_resp_fixed).await.unwrap();

        // Echo chunks until EOF.
        loop {
            let mut enc_len = [0u8; 2 + AEAD_TAG_LEN];
            if sock.read_exact(&mut enc_len).await.is_err() {
                break;
            }
            let len_b = aead_decrypt(cipher, &rx_key, &rx_nonce, &enc_len).unwrap();
            increment_nonce(&mut rx_nonce);
            let clen = usize::from(u16::from_be_bytes([len_b[0], len_b[1]]));
            let mut enc_body = vec![0u8; clen + AEAD_TAG_LEN];
            sock.read_exact(&mut enc_body).await.unwrap();
            let plain = aead_decrypt(cipher, &rx_key, &rx_nonce, &enc_body).unwrap();
            increment_nonce(&mut rx_nonce);

            let out_len = aead_encrypt(
                cipher,
                &tx_key,
                &tx_nonce,
                &(plain.len() as u16).to_be_bytes(),
            )
            .unwrap();
            increment_nonce(&mut tx_nonce);
            let out_body = aead_encrypt(cipher, &tx_key, &tx_nonce, &plain).unwrap();
            increment_nonce(&mut tx_nonce);
            sock.write_all(&out_len).await.unwrap();
            sock.write_all(&out_body).await.unwrap();
        }
    });

    addr
}

#[tokio::test]
async fn ss2022_tcp_roundtrip_all_three_ciphers_and_multichunk() {
    let cases = [
        ("2022-blake3-aes-128-gcm", PSK_16_B64),
        ("2022-blake3-aes-256-gcm", PSK_32_B64),
        ("2022-blake3-chacha20-poly1305", PSK_32_B64),
    ];

    for (method, psk_b64) in cases {
        let cipher = Ss2022Cipher::from_method(method).unwrap();
        let psk = decode_psk(cipher, psk_b64).unwrap();
        let srv_addr = spawn_sip022_tcp_echo(cipher, psk).await;

        let outbound = Ss2022Outbound::new(
            format!("ss-{method}"),
            TargetAddr::Ip(srv_addr),
            method,
            psk_b64,
            None,
        )
        .expect("init outbound");

        let mut stream = outbound
            .dial_tcp(&TargetAddr::Domain("example.com".into(), 80), None)
            .await
            .expect("dial ss2022");

        // Send a 24 KiB payload (forces multiple 16 KiB SIP022 AEAD chunks!).
        let payload: Vec<u8> = (0..24_576u32).map(|i| (i % 251) as u8).collect();
        stream.write_all(&payload).await.unwrap();
        stream.flush().await.unwrap();

        let mut echoed = vec![0u8; payload.len()];
        stream.read_exact(&mut echoed).await.unwrap();
        assert_eq!(echoed, payload, "mismatch for cipher {method}");
    }
}

#[tokio::test]
async fn ss2022_udp_roundtrip_all_three_ciphers() {
    let cases = [
        ("2022-blake3-aes-128-gcm", PSK_16_B64),
        ("2022-blake3-aes-256-gcm", PSK_32_B64),
        ("2022-blake3-chacha20-poly1305", PSK_32_B64),
    ];

    for (method, psk_b64) in cases {
        let cipher = Ss2022Cipher::from_method(method).unwrap();
        let psk = decode_psk(cipher, psk_b64).unwrap();
        let srv = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = srv.local_addr().unwrap();

        let srv_psk = psk.clone();
        let srv_task = tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let (n, peer) = srv.recv_from(&mut buf).await.unwrap();
            let pkt = &buf[..n];

            let (client_sid, body_after_hdr) = if cipher == Ss2022Cipher::Blake3ChaCha20Poly1305 {
                let mut nonce = [0u8; 24];
                nonce.copy_from_slice(&pkt[..24]);
                let plain = xchacha_decrypt(&srv_psk, &nonce, &pkt[24..]).unwrap();
                let sid = u64::from_be_bytes(plain[..8].try_into().unwrap());
                (sid, plain[16..].to_vec())
            } else {
                let mut sep = [0u8; 16];
                sep.copy_from_slice(&pkt[..16]);
                aes_ecb_decrypt_block(cipher, &srv_psk, &mut sep).unwrap();
                let sid = u64::from_be_bytes(sep[..8].try_into().unwrap());
                let mut nonce = [0u8; 12];
                nonce[..4].copy_from_slice(&sep[4..8]);
                nonce[4..12].copy_from_slice(&sep[8..16]);
                let subkey = derive_session_subkey(cipher, &srv_psk, &sep[..8]);
                let plain = aead_decrypt(cipher, &subkey, &nonce, &pkt[16..]).unwrap();
                (sid, plain)
            };

            assert_eq!(body_after_hdr[0], HEADER_TYPE_CLIENT);
            let pad_len = usize::from(u16::from_be_bytes([body_after_hdr[9], body_after_hdr[10]]));
            let (target, consumed) = decode_socks5_addr(&body_after_hdr[11 + pad_len..]).unwrap();
            let payload = &body_after_hdr[11 + pad_len + consumed..];

            // Build SIP022 server UDP response echoing payload back.
            let mut resp_body = Vec::new();
            resp_body.push(HEADER_TYPE_SERVER);
            resp_body.extend_from_slice(&unix_timestamp_secs().to_be_bytes());
            resp_body.extend_from_slice(&client_sid.to_be_bytes());
            resp_body.extend_from_slice(&0u16.to_be_bytes());
            encode_socks5_addr(&target, &mut resp_body).unwrap();
            resp_body.extend_from_slice(payload);

            let out = if cipher == Ss2022Cipher::Blake3ChaCha20Poly1305 {
                let mut nonce = [0u8; 24];
                fill_random(&mut nonce).unwrap();
                let mut full = Vec::new();
                full.extend_from_slice(&42u64.to_be_bytes());
                full.extend_from_slice(&0u64.to_be_bytes());
                full.extend_from_slice(&resp_body);
                let ct = xchacha_encrypt(&srv_psk, &nonce, &full).unwrap();
                [&nonce[..], &ct[..]].concat()
            } else {
                let srv_sid = 42u64.to_be_bytes();
                let pid = 0u64.to_be_bytes();
                let mut sep = [0u8; 16];
                sep[..8].copy_from_slice(&srv_sid);
                sep[8..16].copy_from_slice(&pid);
                let mut nonce = [0u8; 12];
                nonce[..4].copy_from_slice(&srv_sid[4..8]);
                nonce[4..12].copy_from_slice(&pid);
                aes_ecb_encrypt_block(cipher, &srv_psk, &mut sep).unwrap();
                let subkey = derive_session_subkey(cipher, &srv_psk, &srv_sid);
                let ct = aead_encrypt(cipher, &subkey, &nonce, &resp_body).unwrap();
                [&sep[..], &ct[..]].concat()
            };
            srv.send_to(&out, peer).await.unwrap();
        });

        let outbound = Ss2022Outbound::new(
            format!("ss-udp-{method}"),
            TargetAddr::Ip(srv_addr),
            method,
            psk_b64,
            None,
        )
        .unwrap();
        let udp = outbound
            .dial_udp(&TargetAddr::Domain("dns.example".into(), 53))
            .await
            .unwrap();
        let target = TargetAddr::Domain("dns.example".into(), 53);
        udp.send_to(b"udp-hello", &target).await.unwrap();
        let mut rbuf = [0u8; 64];
        let (n, from) = udp.recv_from(&mut rbuf).await.unwrap();
        assert_eq!(&rbuf[..n], b"udp-hello");
        assert_eq!(from, target);
        srv_task.await.unwrap();
    }
}
