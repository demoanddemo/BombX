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
