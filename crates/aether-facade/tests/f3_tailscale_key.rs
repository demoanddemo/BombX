//! Owner's phone check F3: the Tailscale auth key lives in the Keychain, not
//! in `UserDefaults` or `shared/state/tailscale.conf`.
//!
//! Runs with the crate's `test-memory-keystore` feature, so the Keychain is
//! one process-wide memory store. One test function only: the store is
//! shared by every test in this binary.
#![cfg(feature = "control-plane")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::ControlPlaneFacade;

struct Env {
    base: PathBuf,
}

impl Env {
    fn new() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base =
            std::env::temp_dir().join(format!("aether-f3-ts-key-{}-{nanos}", std::process::id()));
        Self { base }
    }
    fn facade(&self) -> ControlPlaneFacade {
        ControlPlaneFacade::init(
            self.base.join("data").to_string_lossy().to_string(),
            self.base.join("shared").to_string_lossy().to_string(),
            self.base.join("ipc.sock").to_string_lossy().to_string(),
        )
        .unwrap()
    }
    fn conf(&self) -> PathBuf {
        self.base.join("shared/state/tailscale.conf")
    }
    fn conf_text(&self) -> String {
        std::fs::read_to_string(self.conf()).unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

fn save(f: &ControlPlaneFacade, enabled: bool, key: &str) {
    f.save_tailscale_config(
        enabled,
        key.to_string(),
        "https://hs.example".to_string(),
        String::new(),
        false,
        true,
        "device-1".to_string(),
    )
    .unwrap();
}

#[test]
fn the_auth_key_is_kept_out_of_the_conf_file() {
    // An older install left the key in tailscale.conf: init moves it.
    let env = Env::new();
    std::fs::create_dir_all(env.base.join("shared/state")).unwrap();
    std::fs::write(
        env.conf(),
        "enabled=true\nauth_key=tskey-auth-from-old-file\ncontrol_url=\nexit_node=\nalways_derp=false\nuse_subnets=true\ndevice_id=old\n",
    )
    .unwrap();
    let f = env.facade();
    assert!(!env.conf_text().contains("tskey"), "{}", env.conf_text());
    assert!(env.conf_text().contains("device_id=old"));
    assert!(f.has_tailscale_auth_key().unwrap());

    // A new key replaces it and never reaches the file.
    save(&f, true, "tskey-auth-new-one");
    let text = env.conf_text();
    assert!(
        !text.contains("tskey") && !text.contains("auth_key"),
        "{text}"
    );
    assert!(text.contains("enabled=true"));
    assert!(text.contains("control_url=https://hs.example"));
    assert!(f.has_tailscale_auth_key().unwrap());

    // Toggles save with an empty key: the saved key stays.
    save(&f, false, "");
    assert!(env.conf_text().contains("enabled=false"));
    assert!(f.has_tailscale_auth_key().unwrap());

    // SQLite never holds it either.
    let db = std::fs::read(env.base.join("data/control.sqlite")).unwrap();
    assert!(!db.windows(9).any(|w| w == b"tskey-aut"));

    f.delete_tailscale_auth_key().unwrap();
    assert!(!f.has_tailscale_auth_key().unwrap());
    assert!(
        env.conf_text().contains("device_id=device-1"),
        "settings kept"
    );
}
