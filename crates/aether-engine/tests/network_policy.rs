//! M4.14 T6: per-network overrides (ADR-0019) — first match wins, the mode
//! override and the selection overlay follow the network and the generation,
//! and switches are reported once.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};

use aether_engine::netpolicy::{ModeOverride, NetworkPolicyState, PolicySwitch, set_switch_hook};
use aether_engine::{LoadedGeneration, SelectionStore};
use aether_rules::{CompileOptions, RuleMatcher, SourceRule, compile_rules};
use aether_runtime::{
    GroupMember, GroupStrategy, NetworkMatch, NetworkMode, RuntimeDnsConfig, RuntimeGroup,
    RuntimeNetworkPolicy, RuntimeProfile,
};

fn matcher(generation: u64) -> RuleMatcher {
    let compiled = compile_rules(
        &[SourceRule::Final {
            target: "Proxy".to_string(),
        }],
        &CompileOptions {
            generation,
            groups: vec!["Proxy".to_string(), "Media".to_string()],
            ..Default::default()
        },
    )
    .unwrap();
    RuleMatcher::from_bytes(compiled.bytes, Some(generation)).unwrap()
}

fn group(id: &str) -> RuntimeGroup {
    RuntimeGroup {
        id: id.to_string(),
        name: id.to_string(),
        strategy: GroupStrategy::Manual,
        members: vec![
            GroupMember::Node("n1".to_string()),
            GroupMember::Node("n2".to_string()),
        ],
        test_url: None,
        interval_secs: None,
        smart: None,
    }
}

fn policy(name: &str, matcher: NetworkMatch, mode: Option<NetworkMode>) -> RuntimeNetworkPolicy {
    RuntimeNetworkPolicy {
        name: name.to_string(),
        matcher,
        mode,
        selections: Vec::new(),
    }
}

fn loaded(generation: u64, policies: Vec<RuntimeNetworkPolicy>) -> Arc<LoadedGeneration> {
    Arc::new(LoadedGeneration {
        generation,
        profile: RuntimeProfile {
            generation,
            profile_id: "t".to_string(),
            nodes: Vec::new(),
            groups: vec![group("Proxy"), group("Media")],
            default_group_id: Some("Proxy".to_string()),
            dns: RuntimeDnsConfig::default(),
            network_policies: policies,
            http: None,
            fuse: None,
        },
        matcher: matcher(generation),
        dir: None,
    })
}

fn sample() -> Vec<RuntimeNetworkPolicy> {
    let mut office = policy("Office", NetworkMatch::Wifi("Office".into()), None);
    office.selections = vec![("Proxy".to_string(), "n2".to_string())];
    vec![
        policy(
            "Home",
            NetworkMatch::Wifi("Home".into()),
            Some(NetworkMode::Direct),
        ),
        office,
        policy("Any Wi-Fi", NetworkMatch::AnyWifi, Some(NetworkMode::Rule)),
        policy(
            "Cellular",
            NetworkMatch::Cellular,
            Some(NetworkMode::Global("Media".into())),
        ),
    ]
}

#[test]
fn nothing_applies_before_the_network_is_known() {
    let st = NetworkPolicyState::new();
    let sel = SelectionStore::new();
    assert_eq!(st.apply(&loaded(1, sample()), &sel), None);
}

#[test]
fn first_matching_policy_decides() {
    let st = NetworkPolicyState::new();
    let sel = SelectionStore::new();
    let gen1 = loaded(1, sample());

    st.set_wifi(Some("Home".into()));
    let a = st.apply(&gen1, &sel).unwrap();
    assert_eq!(a.name, "Home");
    assert_eq!(a.mode, Some(ModeOverride::Direct));
    assert!(a.label().contains("Home"));

    st.set_wifi(Some("Cafe".into()));
    let a = st.apply(&gen1, &sel).unwrap();
    assert_eq!(a.name, "Any Wi-Fi");
    assert_eq!(a.mode, None, "rule mode = no override");

    st.set_cellular(true);
    let a = st.apply(&gen1, &sel).unwrap();
    assert_eq!(a.name, "Cellular");
    assert_eq!(a.mode, Some(ModeOverride::Global(1)), "Media is group 1");

    // Wi-Fi without a known name (no entitlement): only "any Wi-Fi" matches.
    st.set_cellular(false);
    st.set_wifi(None);
    assert_eq!(st.apply(&gen1, &sel).unwrap().name, "Any Wi-Fi");
}

#[test]
fn selection_overlay_follows_the_network() {
    let st = NetworkPolicyState::new();
    let sel = SelectionStore::new();
    sel.select("Proxy".into(), "n1".into());
    let gen1 = loaded(1, sample());

    st.set_wifi(Some("Office".into()));
    st.apply(&gen1, &sel);
    assert_eq!(sel.selected("Proxy").as_deref(), Some("n2"), "overlay wins");

    st.set_wifi(Some("Home".into()));
    st.apply(&gen1, &sel);
    assert_eq!(
        sel.selected("Proxy").as_deref(),
        Some("n1"),
        "leaving the network restores the manual choice"
    );

    // A second store (e.g. another inbound) gets the same overlay.
    st.set_wifi(Some("Office".into()));
    st.apply(&gen1, &sel);
    let other = SelectionStore::new();
    st.apply(&gen1, &other);
    assert_eq!(other.selected("Proxy").as_deref(), Some("n2"));
}

#[test]
fn a_new_generation_is_re_evaluated() {
    let st = NetworkPolicyState::new();
    let sel = SelectionStore::new();
    st.set_wifi(Some("Home".into()));
    assert_eq!(st.apply(&loaded(1, sample()), &sel).unwrap().name, "Home");
    // Generation 2 dropped every policy.
    assert_eq!(st.apply(&loaded(2, Vec::new()), &sel), None);
    // A global group that no longer exists forces nothing.
    let gone = vec![policy(
        "Home",
        NetworkMatch::Wifi("Home".into()),
        Some(NetworkMode::Global("Gone".into())),
    )];
    assert_eq!(st.apply(&loaded(3, gone), &sel).unwrap().mode, None);
}

#[test]
fn switches_are_reported_once() {
    // The hook is process-wide and other tests run in parallel: this test
    // uses its own policy names and only looks at those.
    let seen: Arc<Mutex<Vec<PolicySwitch>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&seen);
    set_switch_hook(Box::new(move |s| {
        let ours = |n: &Option<String>| n.as_deref().is_some_and(|n| n.starts_with("hook-"));
        if ours(&s.from) || ours(&s.to) {
            sink.lock().unwrap().push(s.clone());
        }
    }));

    let st = NetworkPolicyState::new();
    let sel = SelectionStore::new();
    let gen1 = loaded(
        1,
        vec![
            policy(
                "hook-home",
                NetworkMatch::Wifi("HookHome".into()),
                Some(NetworkMode::Direct),
            ),
            policy("hook-cell", NetworkMatch::Cellular, None),
        ],
    );
    st.set_wifi(Some("HookHome".into()));
    for _ in 0..5 {
        st.apply(&gen1, &sel);
    }
    st.set_cellular(true);
    st.apply(&gen1, &sel);
    st.set_cellular(true); // no change
    st.apply(&gen1, &sel);

    let seen = seen.lock().unwrap();
    assert_eq!(
        *seen,
        vec![
            PolicySwitch {
                from: None,
                to: Some("hook-home".into())
            },
            PolicySwitch {
                from: Some("hook-home".into()),
                to: Some("hook-cell".into())
            },
        ]
    );
}
