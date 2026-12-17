//! M4.14 T5: per-network policies are stored, ordered, validated, compiled
//! into `runtime.bin` (schema 4) and imported from Quantumult X `ssid`.
#![cfg(feature = "control-plane")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::{
    ControlPlaneFacade, NetworkMatch, NetworkPolicy, NetworkRouteMode, NetworkSelection,
};
use aether_runtime::{NetworkMatch as RtMatch, NetworkMode as RtMode, RuntimeProfile};

static NEXT_DIR: AtomicUsize = AtomicUsize::new(0);

fn fixture(rel: &str) -> String {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-fixtures/subscriptions")
        .join(rel);
    std::fs::read_to_string(p).unwrap()
}

struct Env {
    facade: ControlPlaneFacade,
    shared: PathBuf,
    base: PathBuf,
}

fn env_with(rel: &str) -> Env {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "aether-m414-np-{}-{nanos}-{}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, Ordering::Relaxed)
    ));
    let shared = base.join("shared");
    let facade = ControlPlaneFacade::init(
        base.join("data").to_string_lossy().to_string(),
        shared.to_string_lossy().to_string(),
        base.join("ipc.sock").to_string_lossy().to_string(),
    )
    .unwrap();
    let rep = facade.import_subscription(fixture(rel), None).unwrap();
    facade.compile_and_activate(rep.profile_id).unwrap();
    Env {
        facade,
        shared,
        base,
    }
}

fn runtime_of(shared: &Path) -> RuntimeProfile {
    let current = std::fs::read_to_string(shared.join("current")).unwrap();
    let bytes = std::fs::read(shared.join(current.trim()).join("runtime.bin")).unwrap();
    aether_runtime::decode_runtime_profile(&bytes).unwrap()
}

fn policy(matcher: NetworkMatch) -> NetworkPolicy {
    NetworkPolicy {
        id: String::new(),
        name: String::new(),
        enabled: true,
        matcher,
        mode: None,
        selections: Vec::new(),
        disconnect_vpn: false,
        issues: Vec::new(),
    }
}

fn wifi(ssid: &str) -> NetworkMatch {
    NetworkMatch::Wifi {
        ssid: ssid.to_string(),
    }
}

#[test]
fn policies_compile_into_runtime_in_order() {
    let env = env_with("export/source.yaml");
    let f = &env.facade;

    let mut home = policy(wifi(" Home "));
    home.mode = Some(NetworkRouteMode::Direct);
    let home = f.save_network_policy(home).unwrap();
    assert_eq!(home.name, "Wi-Fi「Home」");
    assert!(!home.id.is_empty());

    let mut office = policy(wifi("Office"));
    office.selections = vec![NetworkSelection {
        group: "Select".to_string(),
        target: "JP Trojan".to_string(),
    }];
    let office = f.save_network_policy(office).unwrap();
    assert!(office.issues.is_empty(), "{:?}", office.issues);

    let mut cell = policy(NetworkMatch::Cellular);
    cell.mode = Some(NetworkRouteMode::Global {
        group: "Auto".to_string(),
    });
    f.save_network_policy(cell).unwrap();

    let rt = runtime_of(&env.shared);
    let jp = rt.nodes.iter().find(|n| n.name == "JP Trojan").unwrap();
    let select = rt.groups.iter().find(|g| g.name == "Select").unwrap();
    let auto = rt.groups.iter().find(|g| g.name == "Auto").unwrap();
    assert_eq!(rt.network_policies.len(), 3);
    assert_eq!(rt.network_policies[0].matcher, RtMatch::Wifi("Home".into()));
    assert_eq!(rt.network_policies[0].mode, Some(RtMode::Direct));
    assert_eq!(
        rt.network_policies[1].selections,
        vec![(select.id.clone(), jp.id.clone())]
    );
    assert_eq!(
        rt.network_policies[2].mode,
        Some(RtMode::Global(auto.id.clone()))
    );

    // Move cellular to the top; delete Office.
    let all = f.list_network_policies().unwrap();
    f.move_network_policy(all[2].id.clone(), 0).unwrap();
    f.delete_network_policy(office.id.clone()).unwrap();
    let rt = runtime_of(&env.shared);
    let order: Vec<_> = rt
        .network_policies
        .iter()
        .map(|p| p.matcher.clone())
        .collect();
    assert_eq!(order, vec![RtMatch::Cellular, RtMatch::Wifi("Home".into())]);

    // Disabled policies stay listed but are not compiled.
    let mut h = f
        .list_network_policies()
        .unwrap()
        .into_iter()
        .find(|p| p.id == home.id)
        .unwrap();
    h.enabled = false;
    f.save_network_policy(h).unwrap();
    assert_eq!(runtime_of(&env.shared).network_policies.len(), 1);
    assert_eq!(f.list_network_policies().unwrap().len(), 2);

    // Survives a restart.
    drop(env.facade);
    let f2 = ControlPlaneFacade::init(
        env.base.join("data").to_string_lossy().to_string(),
        env.shared.to_string_lossy().to_string(),
        env.base.join("ipc.sock").to_string_lossy().to_string(),
    )
    .unwrap();
    assert_eq!(f2.list_network_policies().unwrap().len(), 2);
}

#[test]
fn missing_groups_are_reported_and_dropped() {
    let env = env_with("export/source.yaml");
    let f = &env.facade;
    let mut p = policy(NetworkMatch::AnyWifi);
    p.mode = Some(NetworkRouteMode::Global {
        group: "Nope".to_string(),
    });
    p.selections = vec![
        NetworkSelection {
            group: "Select".to_string(),
            target: "SG Hy2".to_string(), // not a member of Select
        },
        NetworkSelection {
            group: "Select".to_string(),
            target: "DIRECT".to_string(),
        },
    ];
    let saved = f.save_network_policy(p).unwrap();
    assert_eq!(saved.issues.len(), 2, "{:?}", saved.issues);
    let rt = runtime_of(&env.shared);
    let select = rt.groups.iter().find(|g| g.name == "Select").unwrap();
    assert_eq!(rt.network_policies.len(), 1);
    assert_eq!(rt.network_policies[0].mode, None);
    assert_eq!(
        rt.network_policies[0].selections,
        vec![(select.id.clone(), "DIRECT".to_string())]
    );
}

#[test]
fn invalid_policies_are_refused() {
    let env = env_with("export/source.yaml");
    let f = &env.facade;
    let mut empty_ssid = policy(wifi("  "));
    empty_ssid.mode = Some(NetworkRouteMode::Direct);
    assert!(f.save_network_policy(empty_ssid).is_err());
    assert!(f.save_network_policy(policy(wifi("Home"))).is_err()); // changes nothing
    let mut off_cell = policy(NetworkMatch::Cellular);
    off_cell.disconnect_vpn = true;
    assert!(f.save_network_policy(off_cell).is_err());
    assert!(f.delete_network_policy("np-404".into()).is_err());
}

#[test]
fn vpn_off_wifi_is_left_to_the_system() {
    let env = env_with("export/source.yaml");
    let f = &env.facade;
    let mut p = policy(wifi("Hotel"));
    p.disconnect_vpn = true;
    f.save_network_policy(p).unwrap();
    assert_eq!(f.vpn_off_wifi_names().unwrap(), vec!["Hotel".to_string()]);
    assert!(runtime_of(&env.shared).network_policies.is_empty());
}

#[test]
fn quantumult_x_ssid_policy_is_imported() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let base = std::env::temp_dir().join(format!(
        "aether-m414-np-qx-{}-{nanos}-{}",
        std::process::id(),
        NEXT_DIR.fetch_add(1, Ordering::Relaxed)
    ));
    let shared = base.join("shared");
    let f = ControlPlaneFacade::init(
        base.join("data").to_string_lossy().to_string(),
        shared.to_string_lossy().to_string(),
        base.join("ipc.sock").to_string_lossy().to_string(),
    )
    .unwrap();
    let rep = f
        .import_subscription(fixture("quanx/valid.conf"), None)
        .unwrap();
    assert_eq!(rep.network_policies_added, 2);
    let all = f.list_network_policies().unwrap();
    assert_eq!(all.len(), 2, "{all:?}");
    assert!(all.iter().any(|p| p.matcher == wifi("MyHomeWiFi")));
    assert!(all.iter().any(|p| p.matcher == NetworkMatch::Cellular));
    for p in &all {
        assert!(p.issues.is_empty(), "{:?}", p.issues);
    }
    // Importing again adds nothing.
    let rep = f
        .import_subscription(fixture("quanx/valid.conf"), None)
        .unwrap();
    assert_eq!(rep.network_policies_added, 0);
    f.compile_and_activate(rep.profile_id).unwrap();
    let rt = runtime_of(&shared);
    let home = rt.groups.iter().find(|g| g.name == "Home").unwrap();
    let wifi_policy = rt
        .network_policies
        .iter()
        .find(|p| p.matcher == RtMatch::Wifi("MyHomeWiFi".into()))
        .unwrap();
    assert_eq!(
        wifi_policy.selections,
        vec![(home.id.clone(), "DIRECT".to_string())]
    );
}

#[test]
fn network_history_reads_what_the_tunnel_wrote() {
    use aether_runtime::network_history::{
        NETWORK_HISTORY_FILE, NetworkEvent, NetworkHistoryFile, NetworkNow, SeenWifi,
    };
    let env = env_with("export/source.yaml");
    let (facade, shared) = (&env.facade, env.shared.clone());
    assert!(
        facade.network_history().current_network.is_none(),
        "empty before the tunnel ran"
    );
    let file = NetworkHistoryFile {
        current: Some(NetworkNow {
            kind: "wifi".into(),
            ssid: Some("Home".into()),
            since_ms: 7,
            policy: Some("在家直连".into()),
        }),
        wifi: vec![SeenWifi {
            ssid: "Home".into(),
            first_seen_ms: 1,
            last_seen_ms: 7,
            times: 3,
        }],
        events: vec![
            NetworkEvent {
                t_ms: 8,
                kind: "policy".into(),
                network_kind: "wifi".into(),
                ssid: Some("Home".into()),
                policy: Some("在家直连".into()),
            },
            NetworkEvent {
                t_ms: 5,
                kind: "network".into(),
                network_kind: "cellular".into(),
                ssid: None,
                policy: None,
            },
        ],
    };
    let path = shared.join(NETWORK_HISTORY_FILE);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, serde_json::to_vec(&file).unwrap()).unwrap();
    let h = facade.network_history();
    assert_eq!(h.current_network.as_deref(), Some("Wi-Fi「Home」"));
    assert_eq!(h.current_wifi.as_deref(), Some("Home"));
    assert_eq!(h.active_policy.as_deref(), Some("在家直连"));
    assert_eq!(h.recent_wifi[0].times, 3);
    assert!(h.events[0].is_policy_change);
    assert_eq!(h.events[1].network, "蜂窝网络");
    let _ = std::fs::remove_dir_all(&env.base);
}
