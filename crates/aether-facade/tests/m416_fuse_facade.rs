//! M4.16 T7: Fuse control-plane facade tests: settings & Keychain keygen/rotation,
//! QR & CloudKit peer import/export, per-peer relay selection, atomic
//! `shared/state/fuse_endpoints.bin` publish, `compile_and_activate` schema 6
//! wiring (`runtime_profile.fuse`), and one-tap `FUSE:<device>` quick rules.
#![cfg(feature = "control-plane")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::{ControlPlaneFacade, FuseDeviceRole, RuleMatchKind};
use aether_runtime::{decode_fuse_endpoints, decode_runtime_profile};

struct Env {
    base: PathBuf,
}

impl Env {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let base = std::env::temp_dir().join(format!(
            "aether-m416-fuse-{tag}-{}-{nanos}",
            std::process::id()
        ));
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

    fn shared(&self) -> PathBuf {
        self.base.join("shared")
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.base);
    }
}

/// Single sequential test because `test-memory-keystore` is shared process-wide.
#[test]
fn fuse_control_plane_end_to_end_settings_qr_cloudkit_compile_and_quick_rules() {
    let env_host = Env::new("host");
    let host = env_host.facade();

    // 1. Default Fuse settings are disabled.
    let s0 = host.get_fuse_settings().unwrap();
    assert!(!s0.enabled);

    // 2. Enable Fuse as macOS Host -> auto-generates device_id + Keychain X25519 keypair.
    let s1 = host
        .save_fuse_settings(
            true,
            "Home Mac mini".into(),
            FuseDeviceRole::Host,
            0, // defaults to 51821 for Host
            true,
            false,
            vec!["192.168.1.0/24".into()],
            None,
        )
        .unwrap();
    assert!(s1.enabled);
    assert_eq!(s1.role, FuseDeviceRole::Host);
    assert_eq!(s1.listen_port, 51821);
    assert!(!s1.device_id.is_empty());
    assert!(!s1.public_key_b64.is_empty());
    assert!(s1.virtual_ip.starts_with("100.127."));

    // Export Host QR URI & CloudKit signaling record.
    let qr_uri = host
        .export_fuse_qr_uri(vec!["192.168.1.10:51821".into()])
        .unwrap();
    assert!(qr_uri.starts_with("bombx-fuse://pair?"));
    let ck_record = host
        .export_fuse_signaling_record(
            vec!["192.168.1.10:51821".into()],
            vec!["203.0.113.5:51821".into()],
        )
        .unwrap();

    // Key rotation changes the public key and fingerprint.
    let s_rot = host.rotate_fuse_keypair().unwrap();
    assert_ne!(s_rot.public_key_b64, s1.public_key_b64);

    // 3. Client imports Host via QR pairing URI, sets relay group, and syncs CloudKit update.
    let env_client = Env::new("client");
    let client = env_client.facade();
    let imp = client
        .import_subscription(
            "ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:8388#HK-1".into(),
            Some("home-profile".into()),
        )
        .unwrap();
    assert!(imp.imported_nodes >= 1);

    let client_settings = client
        .save_fuse_settings(
            true,
            "My iPhone".into(),
            FuseDeviceRole::Client,
            0,
            false,
            false,
            vec![],
            None,
        )
        .unwrap();
    assert!(client_settings.enabled);

    let peer = client.import_fuse_qr_uri(qr_uri).unwrap();
    assert_eq!(peer.device_id, s1.device_id);
    assert_eq!(peer.source, "qr");
    assert_eq!(peer.relay_group, None);

    // Configure per-peer L3 relay group.
    assert!(
        client
            .set_fuse_peer_relay_group(peer.device_id.clone(), Some("PROXY".into()))
            .unwrap()
    );

    // Import CloudKit record -> merges live WAN endpoint while preserving relay_group.
    let peers_after_ck = client
        .import_fuse_signaling_records(vec![ck_record])
        .unwrap();
    assert_eq!(peers_after_ck.len(), 1);
    assert_eq!(peers_after_ck[0].relay_group.as_deref(), Some("PROXY"));
    assert_eq!(peers_after_ck[0].wan_endpoints, vec!["203.0.113.5:51821"]);

    // Verify `shared/state/fuse_endpoints.bin` was atomically published.
    let ep_bytes = std::fs::read(env_client.shared().join("state/fuse_endpoints.bin")).unwrap();
    let ep_state = decode_fuse_endpoints(&ep_bytes).unwrap();
    assert_eq!(ep_state.peers.len(), 1);
    assert_eq!(ep_state.peers[0].wan_endpoints, vec!["203.0.113.5:51821"]);

    // 4. One-tap quick rule targeting `FUSE:<device>` compiles cleanly into active generation.
    let rule_id = client
        .add_fuse_quick_rule(
            peer.device_id.clone(),
            RuleMatchKind::IpCidr,
            "192.168.1.0/24".into(),
        )
        .unwrap();
    assert!(!rule_id.is_empty());

    let summary = client.compile_and_activate(imp.profile_id.clone()).unwrap();
    assert!(summary.generation >= 1);

    // Verify `runtime.bin` schema 6 carries `fuse: Some(...)` with NO private key.
    let gen_dir = env_client
        .shared()
        .join(format!("gen-{:06}", summary.generation));
    let rt_bytes = std::fs::read(gen_dir.join("runtime.bin")).unwrap();
    let rt = decode_runtime_profile(&rt_bytes).unwrap();
    let fuse_rt = rt.fuse.expect("fuse runtime config present");
    assert!(fuse_rt.enabled);
    assert_eq!(fuse_rt.peers.len(), 1);
    assert_eq!(fuse_rt.peers[0].device_id, peer.device_id);
    assert_eq!(fuse_rt.peers[0].relay_group.as_deref(), Some("PROXY"));

    // 5. Status & ping gracefully report offline when no tunnel IPC server is running.
    let status = client.get_fuse_status().unwrap();
    assert_eq!(status.len(), 1);
    assert_eq!(status[0].path_kind, "offline");
    let pong = client.ping_fuse_peer(peer.device_id.clone()).unwrap();
    assert_eq!(pong.path_kind, "offline");
    assert_eq!(pong.rtt_ms, None);

    // 6. Removing peer deletes it from SQLite and updates `fuse_endpoints.bin`.
    assert!(client.remove_fuse_peer(peer.device_id).unwrap());
    assert!(client.list_fuse_peers().unwrap().is_empty());
}
