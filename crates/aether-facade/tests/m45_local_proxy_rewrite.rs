//! M4.5 T2 local proxy config, inbound.conf publishing & URL rewrite facade tests.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "control-plane")]

use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::{ControlPlaneFacade, LocalProxyConfig};

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("aether-m45-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn local_proxy_config_and_url_rewrite_crud_persist_and_publish_inbound_conf() {
    let base = unique_temp_dir("facade");
    let data_dir = base.join("data");
    let shared_dir = base.join("shared");
    let ipc_ep = base.join("ipc.sock");

    let facade = ControlPlaneFacade::init(
        data_dir.to_string_lossy().to_string(),
        shared_dir.to_string_lossy().to_string(),
        ipc_ep.to_string_lossy().to_string(),
    )
    .unwrap();

    // Default MUST be OFF (ADR-0010 zero idle RAM impact).
    let def = facade.get_local_proxy_config().unwrap();
    assert!(!def.enabled);
    assert_eq!(def.port, 7890);
    assert!(!def.allow_lan);

    facade
        .set_local_proxy_config(LocalProxyConfig {
            enabled: true,
            port: 8888,
            allow_lan: true,
        })
        .unwrap();
    let updated = facade.get_local_proxy_config().unwrap();
    assert_eq!(
        updated,
        LocalProxyConfig {
            enabled: true,
            port: 8888,
            allow_lan: true
        }
    );

    let rw_id = facade
        .add_rewrite_rule(
            "http://ads.example.com/*".into(),
            "reject-dict".into(),
            None,
        )
        .unwrap();
    assert_eq!(facade.list_rewrite_rules().unwrap().len(), 1);

    let hit = facade
        .test_rewrite_url("http://ads.example.com/v1/banner".into())
        .unwrap();
    assert!(hit.matched);
    assert_eq!(hit.rule_id.as_deref(), Some(rw_id.as_str()));
    assert_eq!(hit.action, "reject-dict");

    let miss = facade
        .test_rewrite_url("https://safe.example.com/index".into())
        .unwrap();
    assert!(!miss.matched);

    // Verify shared/state/inbound.conf was written atomically for the data plane.
    let conf = std::fs::read_to_string(shared_dir.join("state").join("inbound.conf")).unwrap();
    assert!(conf.contains("enabled=true"));
    assert!(conf.contains("port=8888"));
    assert!(conf.contains("allow_lan=true"));
    assert!(conf.contains("reject-dict"));

    facade.delete_rewrite_rule(rw_id).unwrap();
    assert!(facade.list_rewrite_rules().unwrap().is_empty());

    let _ = std::fs::remove_dir_all(&base);
}
