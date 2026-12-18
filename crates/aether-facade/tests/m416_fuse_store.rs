//! M4.16 T3: Fuse Keychain X25519 keygen/rotation, SQLite `fuse_peers` &
//! settings persistence, and QR / CloudKit signaling payload codec &
//! integrity verification.
#![cfg(feature = "control-plane")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aether_facade::ErrorCode;
use aether_facade::fuse_store::{
    DEFAULT_FUSE_HOST_PORT, FUSE_QR_PREFIX, FUSE_QR_VERSION, FUSE_SETTINGS_KEY, FuseLocalSettings,
    FuseQrPayload, FuseSignalingRecord, allocate_virtual_ip, decode_public_key_b64,
    decode_qr_pairing_uri, decode_signaling_record, delete_local_keypair, encode_public_key_b64,
    encode_qr_pairing_uri, encode_signaling_record, ensure_local_keypair, format_virtual_ip,
    generate_device_id, has_local_keypair, load_local_settings, peer_from_qr_payload,
    peer_from_signaling_record, rotate_local_keypair, save_local_settings, validate_device_id,
};
use aether_runtime::FuseRole;
use aether_storage::Storage;

/// Keychain lifecycle test (single test function because `test-memory-keystore`
/// is shared process-wide).
#[test]
fn keychain_x25519_keygen_rotation_and_sqlite_isolation() {
    delete_local_keypair().unwrap();
    assert!(!has_local_keypair().unwrap());

    let k1 = ensure_local_keypair().unwrap();
    assert!(has_local_keypair().unwrap());
    assert_eq!(
        decode_public_key_b64(&k1.public_key_b64).unwrap(),
        k1.public_key
    );
    assert_eq!(k1.fingerprint.len(), 19); // xxxx:xxxx:xxxx:xxxx

    // Idempotent on second call.
    let k1_again = ensure_local_keypair().unwrap();
    assert_eq!(k1, k1_again);

    // Rotation produces a distinct valid keypair.
    let k2 = rotate_local_keypair().unwrap();
    assert_ne!(k1.public_key, k2.public_key);
    assert_ne!(k1.fingerprint, k2.fingerprint);
    assert_eq!(ensure_local_keypair().unwrap(), k2);

    // Local settings in SQLite never contain any private key material.
    let storage = Storage::open_in_memory().unwrap();
    let settings = FuseLocalSettings {
        enabled: true,
        device_id: "home-mac".into(),
        display_name: "Home Mac mini".into(),
        role: FuseRole::Host,
        listen_port: DEFAULT_FUSE_HOST_PORT,
        allow_lan_access: true,
        allow_exit_node: false,
        lan_cidrs: vec!["192.168.1.0/24".into()],
        default_relay_group: None,
    };
    save_local_settings(&storage, &settings).unwrap();
    let raw = storage
        .get_setting(FUSE_SETTINGS_KEY)
        .unwrap()
        .expect("saved");
    assert!(!raw.contains("private_key"));
    assert_eq!(load_local_settings(&storage).unwrap(), settings);

    delete_local_keypair().unwrap();
    assert!(!has_local_keypair().unwrap());
}

#[test]
fn qr_pairing_uri_roundtrip_and_tamper_rejection() {
    let pubkey_b64 = encode_public_key_b64(&[7u8; 32]);
    let payload = FuseQrPayload {
        v: FUSE_QR_VERSION,
        device_id: "Home-Mac".into(), // normalized to lowercase
        display_name: "Home Mac mini".into(),
        public_key: pubkey_b64.clone(),
        role: FuseRole::Host,
        allow_lan_access: true,
        allow_exit_node: true,
        lan_cidrs: vec!["192.168.1.0/24".into(), "10.0.0.0/8".into()],
        endpoints: vec!["192.168.1.10:51821".into(), "203.0.113.5:51821".into()],
        created_at_ms: 1_700_000_000_000,
    };

    let uri = encode_qr_pairing_uri(&payload).unwrap();
    assert!(uri.starts_with(FUSE_QR_PREFIX));
    assert!(!uri.contains("private_key"));

    let decoded = decode_qr_pairing_uri(&uri).unwrap();
    assert_eq!(decoded.device_id, "home-mac");
    assert_eq!(decoded.display_name, "Home Mac mini");
    assert_eq!(decoded.public_key, pubkey_b64);
    assert_eq!(decoded.role, FuseRole::Host);
    assert!(decoded.allow_lan_access);
    assert!(decoded.allow_exit_node);
    assert_eq!(decoded.endpoints.len(), 2);

    // Tampering with the last character of `sig` must fail verification.
    let mut bad_sig = uri.clone();
    let last = bad_sig.pop().unwrap();
    bad_sig.push(if last == 'A' { 'B' } else { 'A' });
    let err = decode_qr_pairing_uri(&bad_sig).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);

    // Wrong scheme or version must fail.
    assert_eq!(
        decode_qr_pairing_uri("https://example.com")
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );
    let wrong_ver = uri.replacen("v=1", "v=9", 1);
    assert_eq!(
        decode_qr_pairing_uri(&wrong_ver).unwrap_err().code,
        ErrorCode::InvalidArgument
    );

    // All-zero public key must be rejected.
    let zero_key_payload = FuseQrPayload {
        public_key: encode_public_key_b64(&[0u8; 32]),
        ..payload.clone()
    };
    assert_eq!(
        encode_qr_pairing_uri(&zero_key_payload).unwrap_err().code,
        ErrorCode::InvalidArgument
    );

    // Invalid endpoint must be rejected.
    let bad_ep = FuseQrPayload {
        endpoints: vec!["not-an-ip".into()],
        ..payload.clone()
    };
    assert_eq!(
        encode_qr_pairing_uri(&bad_ep).unwrap_err().code,
        ErrorCode::InvalidArgument
    );

    // Persist decoded peer into SQLite `fuse_peers`.
    let storage = Storage::open_in_memory().unwrap();
    let stored = peer_from_qr_payload(&decoded, &[], None).unwrap();
    storage.upsert_fuse_peer(&stored).unwrap();
    let loaded = storage.get_fuse_peer("home-mac").unwrap().expect("stored");
    assert_eq!(loaded, stored);
    assert!(loaded.virtual_ip.starts_with("100.127."));
}

#[test]
fn signaling_record_roundtrip_and_peer_merge_preserves_relay_and_vip() {
    let pubkey_b64 = encode_public_key_b64(&[9u8; 32]);
    let rec = FuseSignalingRecord {
        v: FUSE_QR_VERSION,
        device_id: "office-mac".into(),
        display_name: "Office Mac".into(),
        public_key: pubkey_b64,
        role: FuseRole::Host,
        allow_lan_access: true,
        allow_exit_node: false,
        lan_cidrs: vec!["10.20.0.0/16".into()],
        lan_endpoints: vec!["10.20.1.5:51821".into()],
        wan_endpoints: vec!["198.51.100.8:51821".into()],
        updated_at_ms: 1_700_000_100_000,
        checksum: String::new(),
    };
    let json = encode_signaling_record(&rec).unwrap();
    let decoded = decode_signaling_record(&json).unwrap();
    assert_eq!(decoded.device_id, "office-mac");
    assert_eq!(decoded.wan_endpoints, vec!["198.51.100.8:51821"]);

    // Tampered JSON field must fail checksum verification.
    let tampered = json.replace("Office Mac", "Evil Mac");
    assert_eq!(
        decode_signaling_record(&tampered).unwrap_err().code,
        ErrorCode::InvalidArgument
    );

    // Merging an updated signaling record preserves existing virtual IP & relay_group.
    let mut existing = peer_from_signaling_record(&decoded, None, &[]).unwrap();
    existing.relay_group = Some("JP-UDP".into());
    let orig_vip = existing.virtual_ip.clone();

    let updated = peer_from_signaling_record(&decoded, Some(&existing), &[]).unwrap();
    assert_eq!(updated.virtual_ip, orig_vip);
    assert_eq!(updated.relay_group.as_deref(), Some("JP-UDP"));
    assert_eq!(updated.source, "cloudkit");
}

#[test]
fn device_id_and_virtual_ip_allocation_are_deterministic_and_collision_safe() {
    assert_eq!(validate_device_id("My_Mac-1").unwrap(), "my_mac-1");
    assert!(validate_device_id("bad.domain").is_err());
    assert!(validate_device_id("").is_err());

    let generated_id = generate_device_id("Mac mini").unwrap();
    assert!(generated_id.starts_with("mac-mini-"));

    let ip1 = allocate_virtual_ip("home-mac", &[]);
    assert_eq!(ip1[0], 100);
    assert_eq!(ip1[1], 127);
    assert_eq!(allocate_virtual_ip("home-mac", &[]), ip1);

    // Collision avoidance picks a different IP in 100.127.0.0/16.
    let ip2 = allocate_virtual_ip("home-mac", &[ip1]);
    assert_ne!(ip1, ip2);
    assert!(format_virtual_ip(ip2).starts_with("100.127."));
}
