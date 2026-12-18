//! SQLite persistence & `LogRedactor` verification tests (M3 T2, SPEC §5.4).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aether_storage::{DailyTraffic, LogRedactor, REDACTED_PLACEHOLDER, Storage, UserOverrideRule};

#[test]
fn sqlite_persists_subscriptions_independent_user_overrides_selections_and_traffic() {
    let dir = std::env::temp_dir().join(format!("aether-storage-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let db_path = dir.join("control.sqlite");

    {
        let store = Storage::open(&db_path).unwrap();
        store
            .save_subscription("prof-1", Some("https://sub.example/a"), 1000, r#"{"v":1}"#)
            .unwrap();
        store
            .insert_user_override_rule(&UserOverrideRule {
                id: "rule-1".into(),
                created_at_ms: 1500,
                match_kind: "DomainSuffix".into(),
                pattern: "ads.example.com".into(),
                action_json: r#""Reject""#.into(),
            })
            .unwrap();
        // Refreshing the subscription MUST NOT overwrite user_override_rules (SPEC §5.4).
        store
            .save_subscription("prof-1", Some("https://sub.example/a"), 2000, r#"{"v":2}"#)
            .unwrap();
        store.set_selection("Proxy", "node-jp", 2100).unwrap();
        store.set_detour("node-us", Some("node-jp")).unwrap();
        store.add_daily_traffic("2026-12-16", 1024, 4096).unwrap();
        store.add_daily_traffic("2026-12-16", 512, 1024).unwrap();
    }

    // Reopen from disk to prove durability.
    let reopened = Storage::open(&db_path).unwrap();
    let sub = reopened.load_latest_subscription().unwrap().unwrap();
    assert_eq!(sub.profile_id, "prof-1");
    assert_eq!(sub.ir_json, r#"{"v":2}"#);

    let rules = reopened.list_user_override_rules().unwrap();
    assert_eq!(rules.len(), 1);
    assert_eq!(rules[0].pattern, "ads.example.com");

    let sels = reopened.list_selections().unwrap();
    assert_eq!(sels.get("Proxy").map(String::as_str), Some("node-jp"));

    let detours = reopened.list_detours().unwrap();
    assert_eq!(detours.get("node-us").map(String::as_str), Some("node-jp"));

    let traffic = reopened.get_daily_traffic("2026-12-16").unwrap();
    assert_eq!(
        traffic,
        DailyTraffic {
            upload_bytes: 1536,
            download_bytes: 5120,
        }
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn log_redactor_leaves_zero_planted_secrets_across_formats() {
    let planted = [
        "SUPER_SECRET_PASS_991",
        "12345678-dead-beef-cafe-999988887777",
        "PRIV_KEY_BASE64_XYZ",
        "PUB_KEY_BASE64_ABC",
        "PSK_VALUE_4455",
        "BEARER_TOK_7788",
        "AUTH_CRED_2233",
        "OBFS_SALAMANDER_PASS",
        "URL_USER_SECRET",
    ];

    let sample = format!(
        r#"
json: {{"password": "{0}", "uuid": "{1}", "private_key": "{2}", "public_key": "{3}", "pre_shared_key": "{4}", "token": "{5}", "auth": "{6}", "obfs-password": "{7}"}}
yaml:
  password: {0}
  obfs-password: {7}
uri1: trojan://{8}@example.com:443?sni=example.com&token={5}&pbk={3}#JP
uri2: vless://{1}@203.0.113.10:443?security=reality&pbk={3}#US
"#,
        planted[0],
        planted[1],
        planted[2],
        planted[3],
        planted[4],
        planted[5],
        planted[6],
        planted[7],
        planted[8],
    );

    let redacted = LogRedactor::redact(&sample);
    assert!(redacted.contains(REDACTED_PLACEHOLDER));
    for secret in planted {
        assert!(
            !redacted.contains(secret),
            "planted secret '{secret}' leaked into redacted output:\n{redacted}"
        );
    }
    // Non-secret metadata remains readable for diagnostics.
    assert!(redacted.contains("example.com:443"));
    assert!(redacted.contains("203.0.113.10:443"));
}

#[test]
fn sqlite_m35_subscription_metadata_list_delete_and_settings() {
    use aether_storage::StoredSubscription;

    let store = Storage::open_in_memory().unwrap();
    let sub1 = StoredSubscription {
        profile_id: "sub-1".into(),
        name: "Provider A".into(),
        source_url: Some("https://provider-a.example/sub".into()),
        user_agent: Some("BombX/1.0".into()),
        updated_at_ms: 1000,
        ir_json: r#"{"nodes":1}"#.into(),
        raw_content: "trojan://pw@a.example:443#A".into(),
        upload_bytes: Some(100),
        download_bytes: Some(200),
        total_bytes: Some(1000),
        expire_unix: Some(1800000000),
    };
    let sub2 = StoredSubscription {
        profile_id: "sub-2".into(),
        name: "Provider B".into(),
        source_url: Some("https://provider-b.example/sub".into()),
        user_agent: None,
        updated_at_ms: 2000,
        ir_json: r#"{"nodes":2}"#.into(),
        raw_content: "trojan://pw@b.example:443#B".into(),
        upload_bytes: None,
        download_bytes: None,
        total_bytes: None,
        expire_unix: None,
    };

    store.save_subscription_full(&sub1).unwrap();
    store.save_subscription_full(&sub2).unwrap();

    let list = store.list_subscriptions().unwrap();
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].profile_id, "sub-2");
    assert_eq!(list[1].profile_id, "sub-1");
    assert_eq!(list[1].name, "Provider A");
    assert_eq!(list[1].upload_bytes, Some(100));
    assert_eq!(list[1].download_bytes, Some(200));
    assert_eq!(list[1].total_bytes, Some(1000));
    assert_eq!(list[1].expire_unix, Some(1800000000));

    assert!(store.delete_subscription("sub-1").unwrap());
    assert!(!store.delete_subscription("sub-1").unwrap());
    assert_eq!(store.list_subscriptions().unwrap().len(), 1);

    assert_eq!(store.get_setting("routing_mode").unwrap(), None);
    store.set_setting("routing_mode", "global").unwrap();
    assert_eq!(
        store.get_setting("routing_mode").unwrap().as_deref(),
        Some("global")
    );
    store.set_setting("routing_mode", "direct").unwrap();
    assert_eq!(
        store.get_setting("routing_mode").unwrap().as_deref(),
        Some("direct")
    );
}

#[test]
fn script_files_keep_the_last_good_body() {
    use aether_storage::StoredScriptFile;
    let dir = std::env::temp_dir().join(format!("aether-script-files-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let path = dir.join("control.sqlite");
    {
        let store = Storage::open(&path).expect("open");
        assert!(
            store
                .load_script_file("https://s.example.com/a.js")
                .unwrap()
                .is_none()
        );
        assert!(
            !store
                .mark_script_file_failed("https://s.example.com/a.js", 5, "timeout")
                .unwrap()
        );
        let f = StoredScriptFile {
            url: "https://s.example.com/a.js".into(),
            sha256: "ab".repeat(32),
            body: b"$done({})".to_vec(),
            fetched_at_ms: 10,
            checked_at_ms: 10,
            last_error: None,
        };
        store.save_script_file(&f).unwrap();
        assert!(
            store
                .mark_script_file_failed(&f.url, 20, "HTTP 503")
                .unwrap()
        );
    }
    // Reopening runs the schema setup again on an existing database.
    let store = Storage::open(&path).expect("reopen");
    let got = store
        .load_script_file("https://s.example.com/a.js")
        .unwrap()
        .expect("kept");
    assert_eq!(got.body, b"$done({})");
    assert_eq!((got.fetched_at_ms, got.checked_at_ms), (10, 20));
    assert_eq!(got.last_error.as_deref(), Some("HTTP 503"));
    assert_eq!(store.list_script_files().unwrap().len(), 1);
    assert!(store.delete_script_file(&got.url).unwrap());
    assert!(store.list_script_files().unwrap().is_empty());
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn fuse_peers_crud_and_endpoint_updates() {
    use aether_storage::StoredFusePeer;
    let store = Storage::open_in_memory().expect("open");
    assert!(store.list_fuse_peers().unwrap().is_empty());

    let peer = StoredFusePeer {
        device_id: "home-mac".into(),
        display_name: "Home Mac mini".into(),
        public_key_b64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=".into(),
        role: "host".into(),
        virtual_ip: "100.127.1.2".into(),
        allow_lan_access: true,
        allow_exit_node: false,
        lan_cidrs_json: r#"["192.168.1.0/24"]"#.into(),
        relay_group: None,
        static_endpoints_json: r#"["192.168.1.10:51821"]"#.into(),
        lan_endpoints_json: r#"["192.168.1.10:51821"]"#.into(),
        wan_endpoints_json: r#"[]"#.into(),
        source: "qr".into(),
        updated_at_ms: 1_700_000_000_000,
    };
    store.upsert_fuse_peer(&peer).unwrap();

    let got = store.get_fuse_peer("home-mac").unwrap().expect("present");
    assert_eq!(got, peer);
    assert_eq!(store.list_fuse_peers().unwrap().len(), 1);

    assert!(
        store
            .update_fuse_peer_endpoints(
                "home-mac",
                r#"["192.168.1.11:51821"]"#,
                r#"["203.0.113.5:51821"]"#,
                1_700_000_005_000,
            )
            .unwrap()
    );
    assert!(
        store
            .set_fuse_peer_relay_group("home-mac", Some("HK-UDP"))
            .unwrap()
    );
    let updated = store.get_fuse_peer("home-mac").unwrap().expect("updated");
    assert_eq!(updated.lan_endpoints_json, r#"["192.168.1.11:51821"]"#);
    assert_eq!(updated.wan_endpoints_json, r#"["203.0.113.5:51821"]"#);
    assert_eq!(updated.relay_group.as_deref(), Some("HK-UDP"));
    assert_eq!(updated.updated_at_ms, 1_700_000_005_000);

    assert!(store.delete_fuse_peer("home-mac").unwrap());
    assert!(!store.delete_fuse_peer("home-mac").unwrap());
    assert!(store.list_fuse_peers().unwrap().is_empty());
}
