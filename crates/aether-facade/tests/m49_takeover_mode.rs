//! M4.9: TUN vs system-proxy takeover. The app picks the mode through the
//! facade; the tunnel reads it back with `read_takeover_config` before it
//! applies its network settings.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "control-plane")]

/// macOS clocks have µs resolution: parallel tests can share `nanos`.
static NEXT_DIR: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::{ControlPlaneFacade, LocalProxyConfig, TakeoverMode, read_takeover_config};

fn setup() -> (ControlPlaneFacade, PathBuf, PathBuf) {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "aether-m49-{}-{nanos}-{}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let data = base.join("data");
    let shared = base.join("shared");
    let facade = ControlPlaneFacade::init(
        data.to_string_lossy().to_string(),
        shared.to_string_lossy().to_string(),
        base.join("ipc.sock").to_string_lossy().to_string(),
    )
    .unwrap();
    (facade, data, shared)
}

fn shared_str(p: &std::path::Path) -> String {
    p.to_string_lossy().to_string()
}

#[test]
fn default_is_tun_even_without_a_file() {
    let (facade, _, shared) = setup();
    assert_eq!(facade.get_takeover_mode().unwrap(), TakeoverMode::Tun);
    let cfg = read_takeover_config(shared_str(&shared));
    assert_eq!(cfg.mode, TakeoverMode::Tun);
}

#[test]
fn system_proxy_turns_on_local_inbound_and_publishes_port() {
    let (facade, data, shared) = setup();
    facade
        .set_local_proxy_config(LocalProxyConfig {
            enabled: false,
            port: 18080,
            allow_lan: false,
        })
        .unwrap();
    facade.set_takeover_mode(TakeoverMode::SystemProxy).unwrap();
    assert_eq!(
        facade.get_takeover_mode().unwrap(),
        TakeoverMode::SystemProxy
    );

    let proxy = facade.get_local_proxy_config().unwrap();
    assert!(proxy.enabled, "system proxy needs the local inbound");
    assert_eq!(proxy.port, 18080, "port kept");
    assert!(!proxy.allow_lan, "LAN setting kept");

    let inbound = std::fs::read_to_string(shared.join("state").join("inbound.conf")).unwrap();
    assert!(inbound.contains("enabled=true"), "{inbound}");

    let cfg = read_takeover_config(shared_str(&shared));
    assert_eq!(cfg.mode, TakeoverMode::SystemProxy);
    assert_eq!(cfg.proxy_port, 18080);

    // A port change is mirrored into takeover.conf.
    facade
        .set_local_proxy_config(LocalProxyConfig {
            enabled: true,
            port: 18181,
            allow_lan: false,
        })
        .unwrap();
    assert_eq!(read_takeover_config(shared_str(&shared)).proxy_port, 18181);

    // Turning the inbound off while it carries the system proxy is refused.
    assert!(
        facade
            .set_local_proxy_config(LocalProxyConfig {
                enabled: false,
                port: 18181,
                allow_lan: false,
            })
            .is_err()
    );

    // The mode survives a restart of the app.
    drop(facade);
    let again = ControlPlaneFacade::init(
        shared_str(&data),
        shared_str(&shared),
        shared
            .parent()
            .unwrap()
            .join("ipc.sock")
            .to_string_lossy()
            .to_string(),
    )
    .unwrap();
    assert_eq!(
        again.get_takeover_mode().unwrap(),
        TakeoverMode::SystemProxy
    );

    again.set_takeover_mode(TakeoverMode::Tun).unwrap();
    assert_eq!(
        read_takeover_config(shared_str(&shared)).mode,
        TakeoverMode::Tun
    );
}

#[test]
fn malformed_file_falls_back_to_tun() {
    let (_facade, _, shared) = setup();
    let state = shared.join("state");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::write(state.join("takeover.conf"), "mode=banana\nproxy_port=80\n").unwrap();
    let cfg = read_takeover_config(shared_str(&shared));
    assert_eq!(cfg.mode, TakeoverMode::Tun);
    assert_eq!(cfg.proxy_port, 7890, "ports below 1024 are ignored");
}
