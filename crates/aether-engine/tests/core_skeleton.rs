#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use aether_engine::{
    BoxedStream, ConnectionRing, EngineError, GenerationStore, Outbound, OutboundRegistry,
    SelectionStore, TargetAddr, UdpOutboundSocket, build_tokio_runtime, limits,
};
use aether_ipc::IpcConnectionSummary;
use aether_rules::{CompileOptions, SourceRule, compile_rules};
use aether_runtime::{
    GroupMember, GroupStrategy, ProtocolConfig, RuntimeDnsConfig, RuntimeGroup, RuntimeNode,
    RuntimeProfile, SelectionState, TransportConfig, encode_runtime_profile,
    encode_selection_state,
};
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn write_generation(shared_dir: &Path, generation: u64, corrupt_rules: bool) {
    let gen_name = format!("gen-{generation:06}");
    let gen_dir = shared_dir.join(&gen_name);
    std::fs::create_dir_all(&gen_dir).unwrap();

    let profile = RuntimeProfile {
        generation,
        profile_id: format!("p-{generation}"),
        nodes: vec![RuntimeNode {
            id: "node-1".to_string(),
            name: "Node 1".to_string(),
            server: "198.51.100.1".to_string(),
            port: 443,
            region_tag: Some("HK".to_string()),
            detour_node_id: None,
            protocol: ProtocolConfig::Trojan {
                password: "pw".to_string(),
            },
            transport: TransportConfig::Tcp,
            tls: None,
            udp_enabled: true,
        }],
        groups: vec![RuntimeGroup {
            id: "Proxy".to_string(),
            name: "Proxy".to_string(),
            strategy: GroupStrategy::Manual,
            members: vec![GroupMember::Node("node-1".to_string())],
            test_url: None,
            interval_secs: None,
            smart: None,
        }],
        default_group_id: Some("Proxy".to_string()),
        dns: RuntimeDnsConfig::default(),
        network_policies: Vec::new(),
        http: None,
        fuse: None,
    };
    let rt_bytes = encode_runtime_profile(&profile).unwrap();
    std::fs::write(gen_dir.join("runtime.bin"), &rt_bytes).unwrap();

    let compiled = compile_rules(
        &[SourceRule::Final {
            target: "Proxy".to_string(),
        }],
        &CompileOptions {
            generation,
            groups: vec!["Proxy".to_string()],
            ..Default::default()
        },
    )
    .unwrap();
    let mut rule_bytes = compiled.bytes;
    if corrupt_rules {
        let last = rule_bytes.len() - 1;
        rule_bytes[last] ^= 0xFF;
    }
    std::fs::write(gen_dir.join("rules.arule"), &rule_bytes).unwrap();
    std::fs::write(shared_dir.join("current"), format!("{gen_name}\n")).unwrap();
}

#[test]
fn constrained_runtime_builds_and_executes_tasks() {
    let rt = build_tokio_runtime(true).expect("build constrained runtime");
    let val = rt.block_on(async { 21 + 21 });
    assert_eq!(val, 42);
}

#[test]
fn generation_hot_reload_swaps_atomically_and_keeps_old_on_failure() {
    let tmp = std::env::temp_dir().join(format!("aether_engine_gen_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    let store = GenerationStore::new();
    assert!(store.current().is_none());

    // Load gen 1 (valid).
    write_generation(&tmp, 1, false);
    assert_eq!(store.reload(&tmp, Some(1)).expect("load gen 1"), 1);
    let g1 = store.current().expect("gen 1 active");
    assert_eq!(g1.generation, 1);

    // Attempt reload to gen 2 with corrupted rules.arule -> MUST fail and keep gen 1 active!
    write_generation(&tmp, 2, true);
    let err = store.reload(&tmp, Some(2)).unwrap_err();
    assert!(matches!(err, EngineError::RulesLoad(_)));
    assert_eq!(store.current().expect("gen 1 still active").generation, 1);

    // Load gen 3 (valid) -> swaps atomically; existing `g1` Arc remains valid.
    write_generation(&tmp, 3, false);
    assert_eq!(store.reload(&tmp, Some(3)).expect("load gen 3"), 3);
    assert_eq!(store.current().expect("gen 3 active").generation, 3);
    assert_eq!(g1.generation, 1);

    // Restore selection.bin, ignoring unknown node IDs (SPEC §5.8).
    let state_dir = tmp.join("state");
    std::fs::create_dir_all(&state_dir).unwrap();
    let sel = SelectionState {
        generation: 3,
        selections: vec![
            ("Proxy".to_string(), "node-1".to_string()),
            ("Proxy".to_string(), "ghost-node".to_string()),
        ],
    };
    std::fs::write(
        state_dir.join("selection.bin"),
        encode_selection_state(&sel).unwrap(),
    )
    .unwrap();
    let sel_store = SelectionStore::new();
    sel_store.restore_from_shared_dir(&tmp, &store.current().unwrap().profile);
    assert_eq!(sel_store.selected("Proxy").as_deref(), Some("node-1"));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn connection_ring_bounds_capacity_and_evicts_oldest() {
    let ring = ConnectionRing::new();
    let total = limits::CONNECTION_RING_CAPACITY + 50;
    for i in 0..total {
        ring.push(IpcConnectionSummary {
            conn_id: i as u64,
            started_at_ms: i as u64,
            host: "example.com".to_string(),
            dst_ip: None,
            dst_port: 443,
            is_udp: false,
            dns_ms: 1,
            handshake_ms: 2,
            rule_priority: Some(0),
            outbound_chain: vec!["DIRECT".to_string()],
            upload_bytes: 0,
            download_bytes: 0,
            is_active: false,
            error_reason: None,
        });
    }
    assert_eq!(ring.len(), limits::CONNECTION_RING_CAPACITY);
    let snap = ring.snapshot(10);
    assert_eq!(snap.len(), 10);
    assert_eq!(snap.first().unwrap().conn_id, (total - 10) as u64);
    assert_eq!(snap.last().unwrap().conn_id, (total - 1) as u64);
}

struct MockDetourOutbound {
    id: String,
    detour: Option<String>,
    server: TargetAddr,
}

#[async_trait]
impl Outbound for MockDetourOutbound {
    fn id(&self) -> &str {
        &self.id
    }

    fn detour_id(&self) -> Option<&str> {
        self.detour.as_deref()
    }

    fn server_addr(&self) -> Option<TargetAddr> {
        Some(self.server.clone())
    }

    async fn dial_tcp(
        &self,
        _target: &TargetAddr,
        via: Option<BoxedStream>,
    ) -> Result<BoxedStream, EngineError> {
        if let Some(s) = via {
            return Ok(s);
        }
        let (a, mut b) = tokio::io::duplex(256);
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            if let Ok(n) = b.read(&mut buf).await {
                let _ = b.write_all(&buf[..n]).await;
            }
        });
        Ok(Box::new(a))
    }

    async fn dial_udp(
        &self,
        _target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        Err(EngineError::OutboundFailed("mock no udp".to_string()))
    }
}

#[tokio::test]
async fn outbound_registry_resolves_recursive_detour_and_rejects_cycles() {
    let mut reg = OutboundRegistry::new();
    let addr: SocketAddr = "127.0.0.1:443".parse().unwrap();
    reg.register(Arc::new(MockDetourOutbound {
        id: "hop-b".to_string(),
        detour: None,
        server: TargetAddr::Ip(addr),
    }));
    reg.register(Arc::new(MockDetourOutbound {
        id: "hop-a".to_string(),
        detour: Some("hop-b".to_string()),
        server: TargetAddr::Ip(addr),
    }));

    let (mut stream, chain) = reg
        .dial_tcp_with_detour("hop-a", &TargetAddr::Domain("example.com".into(), 443))
        .await
        .expect("detour dial");
    assert_eq!(chain, vec!["hop-b", "hop-a"]);
    stream.write_all(b"ping").await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ping");

    // Cycle detection at runtime.
    reg.register(Arc::new(MockDetourOutbound {
        id: "cyc-1".to_string(),
        detour: Some("cyc-2".to_string()),
        server: TargetAddr::Ip(addr),
    }));
    reg.register(Arc::new(MockDetourOutbound {
        id: "cyc-2".to_string(),
        detour: Some("cyc-1".to_string()),
        server: TargetAddr::Ip(addr),
    }));
    let err = reg
        .dial_tcp_with_detour("cyc-1", &TargetAddr::Domain("example.com".into(), 443))
        .await
        .err()
        .expect("cycle must fail");
    assert!(matches!(err, EngineError::DetourCycle(_)));
}
