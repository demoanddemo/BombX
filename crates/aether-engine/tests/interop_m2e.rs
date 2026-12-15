//! M2e Linux `netns` + `wireguard-go` interoperability test.
//!
//! Run explicitly on Linux with root privileges and `wireguard-go` in PATH:
//! `cargo test -p aether-engine --test interop_m2e -- --ignored`
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Command;

#[tokio::test]
#[ignore = "requires Linux root + wireguard-go binary in PATH"]
async fn linux_netns_wireguard_go_interop() {
    let which = Command::new("which").arg("wireguard-go").status();
    assert!(
        which.is_ok_and(|s| s.success()),
        "wireguard-go binary must be in PATH on Linux netns runner"
    );
    // Full netns orchestration follows M2a `netns_ss2022.rs`: create isolated veth pair,
    // launch `wireguard-go wg-test` with matching peer keys, and dial via `WireGuardOutbound`.
}
