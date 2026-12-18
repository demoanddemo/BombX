//! Owner's phone check F3: the tunnel takes the Tailscale auth key from its
//! source (the Keychain on Apple) when `tailscale.conf` holds none.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::sync::Arc;

use aether_engine::tailscale::{TailscaleConfig, TailscaleManager};

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("aether-ts-key-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(d.join("state")).unwrap();
    d
}

#[test]
fn the_key_comes_from_the_source_when_the_file_has_none() {
    let d = dir("source");
    std::fs::write(
        d.join("state/tailscale.conf"),
        "enabled=true\ncontrol_url=https://hs.example\nuse_subnets=true\ndevice_id=x\n",
    )
    .unwrap();
    let mgr = TailscaleManager::new(d.clone());
    assert!(mgr.load_config().auth_key.is_empty(), "no source yet");
    mgr.set_auth_key_source(Arc::new(|| Some("tskey-auth-keychain".to_string())));
    let cfg = mgr.load_config();
    assert_eq!(cfg.auth_key, "tskey-auth-keychain");
    assert!(cfg.enabled);
    assert_eq!(cfg.control_url, "https://hs.example");
    let shown = format!("{cfg:?}");
    assert!(!shown.contains("tskey"), "{shown}");

    // A key still in an older file wins until the app moves it.
    std::fs::write(
        d.join("state/tailscale.conf"),
        "enabled=true\nauth_key=tskey-auth-file\n",
    )
    .unwrap();
    assert_eq!(mgr.load_config().auth_key, "tskey-auth-file");

    // No key anywhere: empty, so Tailscale stays off.
    std::fs::write(d.join("state/tailscale.conf"), "enabled=true\n").unwrap();
    mgr.set_auth_key_source(Arc::new(|| None));
    assert_eq!(
        mgr.load_config(),
        TailscaleConfig {
            enabled: true,
            ..TailscaleConfig::default()
        }
    );
    let _ = std::fs::remove_dir_all(&d);
}
