//! uTLS ClientHello fingerprint verification tests (M2c T1).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aether_engine::transport::utls::{
    ClientHelloParams, UtlsFingerprint, build_client_hello_handshake, ja3_string,
    parse_client_hello, wrap_tls_handshake_record,
};

fn sample_params(fp: UtlsFingerprint) -> ClientHelloParams {
    ClientHelloParams {
        fingerprint: fp,
        sni: "www.apple.com".into(),
        alpn: vec!["h2".into(), "http/1.1".into()],
        random: [0x11u8; 32],
        session_id: [0x22u8; 32],
        x25519_public_key: [0x33u8; 32],
        mlkem768_encap_key: None,
    }
}

#[test]
fn chrome_firefox_safari_ios_fingerprints_are_distinct_and_valid() {
    let chrome_hs = build_client_hello_handshake(&sample_params(UtlsFingerprint::Chrome)).unwrap();
    assert_eq!(
        chrome_hs.len(),
        517,
        "Chrome ClientHello must be padded to 517 bytes"
    );
    let chrome_rec = wrap_tls_handshake_record(&chrome_hs).unwrap();
    let chrome = parse_client_hello(&chrome_rec).unwrap();
    assert!(chrome.has_grease);
    assert_eq!(chrome.sni.as_deref(), Some("www.apple.com"));
    assert_eq!(chrome.session_id, vec![0x22u8; 32]);
    assert_eq!(chrome.x25519_key_share, Some([0x33u8; 32]));
    assert!(chrome.supported_versions.contains(&0x0304));
    assert_eq!(chrome.alpn, vec!["h2", "http/1.1"]);

    let ff_hs = build_client_hello_handshake(&sample_params(UtlsFingerprint::Firefox)).unwrap();
    let ff = parse_client_hello(&ff_hs).unwrap();
    assert!(!ff.has_grease, "Firefox profile should not emit GREASE");
    assert_eq!(ff.x25519_key_share, Some([0x33u8; 32]));
    assert!(ff.supported_versions.contains(&0x0304));

    let safari_hs = build_client_hello_handshake(&sample_params(UtlsFingerprint::Safari)).unwrap();
    let safari = parse_client_hello(&safari_hs).unwrap();
    assert!(safari.has_grease);

    let ios_hs = build_client_hello_handshake(&sample_params(UtlsFingerprint::Ios)).unwrap();
    let ios = parse_client_hello(&ios_hs).unwrap();
    assert!(ios.has_grease);

    let ja3_chrome = ja3_string(&chrome);
    let ja3_ff = ja3_string(&ff);
    let ja3_safari = ja3_string(&safari);
    assert_ne!(ja3_chrome, ja3_ff);
    assert_ne!(ja3_chrome, ja3_safari);
    assert_ne!(ja3_ff, ja3_safari);
}

#[test]
fn randomized_fingerprint_shuffles_extensions_and_preserves_tls13_fields() {
    let mut p1 = sample_params(UtlsFingerprint::Randomized);
    p1.random = [0x01u8; 32];
    let mut p2 = sample_params(UtlsFingerprint::Randomized);
    for (i, b) in p2.random.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(7).wrapping_add(3);
    }

    let c1 = parse_client_hello(&build_client_hello_handshake(&p1).unwrap()).unwrap();
    let c2 = parse_client_hello(&build_client_hello_handshake(&p2).unwrap()).unwrap();
    assert_eq!(c1.sni.as_deref(), Some("www.apple.com"));
    assert_eq!(c2.sni.as_deref(), Some("www.apple.com"));
    assert_eq!(c1.x25519_key_share, Some([0x33u8; 32]));
    assert_eq!(c2.x25519_key_share, Some([0x33u8; 32]));
    assert!(c1.supported_versions.contains(&0x0304));
    assert!(c2.supported_versions.contains(&0x0304));
    assert_ne!(
        ja3_string(&c1),
        ja3_string(&c2),
        "different random seeds should shuffle extension order"
    );
}

/// Current REALITY servers (XTLS/REALITY since 2025) only authenticate a
/// hello that carries an `X25519MLKEM768` share placed before the X25519
/// share; its trailing 32 bytes are the X25519 key.
#[test]
fn hybrid_mlkem_share_comes_before_x25519_in_every_fingerprint() {
    for fp in [
        UtlsFingerprint::Chrome,
        UtlsFingerprint::Firefox,
        UtlsFingerprint::Safari,
        UtlsFingerprint::Ios,
        UtlsFingerprint::Randomized,
    ] {
        let mut p = sample_params(fp);
        p.mlkem768_encap_key = Some(vec![0x44u8; 1184]);
        let hs = build_client_hello_handshake(&p).unwrap();
        let rec = wrap_tls_handshake_record(&hs).unwrap();
        let parsed = parse_client_hello(&rec).unwrap();
        let groups = &parsed.supported_groups;
        let hybrid = groups.iter().position(|g| *g == 0x11ec).unwrap();
        let x25519 = groups.iter().position(|g| *g == 0x001d).unwrap();
        assert_eq!(hybrid + 1, x25519, "{fp:?}: {groups:x?}");
        assert_eq!(parsed.x25519_key_share, Some([0x33u8; 32]), "{fp:?}");

        let ks = &parsed
            .extensions
            .iter()
            .find(|(t, _)| *t == 0x0033)
            .unwrap()
            .1;
        // Walk the entries: (group, len) in order.
        let mut pos = 2;
        let mut order = Vec::new();
        while pos + 4 <= ks.len() {
            let g = u16::from_be_bytes([ks[pos], ks[pos + 1]]);
            let l = usize::from(u16::from_be_bytes([ks[pos + 2], ks[pos + 3]]));
            if g == 0x11ec {
                assert_eq!(&ks[pos + 4 + 1184..pos + 4 + l], &[0x33u8; 32], "{fp:?}");
            }
            order.push((g, l));
            pos += 4 + l;
        }
        let order: Vec<_> = order.into_iter().filter(|(g, _)| *g != 0x4a4a).collect();
        assert_eq!(order, vec![(0x11ec, 1216), (0x001d, 32)], "{fp:?}");
    }
}
