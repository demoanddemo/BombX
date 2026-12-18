//! F4 regression test: local mixed inbound (system-proxy mode) records decision
//! log entries and attaches the MITM verdict to the connection's trace.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use aether_engine::inbound::{LocalInboundConfig, start_mixed_inbound};
use aether_engine::outbound::{Outbound, TargetAddr};
use aether_engine::proxy_basic::{HttpProxyOutbound, Socks5Outbound};
use aether_engine::{DecisionLog, GenerationStore, SelectionStore};
use aether_ipc::{IpcHostSource, IpcMitmReason};
use aether_rules::{CompileOptions, SourceRule, compile_rules};
use aether_runtime::{
    HttpEngineConfig, HttpMitmConfig, RuntimeDnsConfig, RuntimeProfile, encode_runtime_profile,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn load_mitm_generation(store: &GenerationStore, port: u16) {
    let dir = std::env::temp_dir().join(format!("bombx-f4-test-{}-{}", std::process::id(), port));
    let _ = std::fs::remove_dir_all(&dir);
    let gen_dir = dir.join("gen-000001");
    std::fs::create_dir_all(&gen_dir).unwrap();

    let compiled = compile_rules(
        &[SourceRule::Final {
            target: "DIRECT".to_string(),
        }],
        &CompileOptions {
            generation: 1,
            ..CompileOptions::default()
        },
    )
    .unwrap();
    let profile = RuntimeProfile {
        generation: 1,
        profile_id: "f4-test".into(),
        default_group_id: None,
        groups: Vec::new(),
        nodes: Vec::new(),
        dns: RuntimeDnsConfig::default(),
        network_policies: Vec::new(),
        http: Some(HttpEngineConfig {
            mitm: HttpMitmConfig {
                enabled: true,
                hostnames: vec![format!("localhost:{port}")],
                skip_server_cert_verify: false,
            },
            rules: Vec::new(),
            scripts: Vec::new(),
        }),
        fuse: None,
    };
    let runtime_bytes = encode_runtime_profile(&profile).unwrap();
    std::fs::write(gen_dir.join("rules.arule"), &compiled.bytes).unwrap();
    std::fs::write(gen_dir.join("runtime.bin"), &runtime_bytes).unwrap();
    std::fs::write(dir.join("current"), "gen-000001\n").unwrap();
    store.reload(&dir, Some(1)).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn local_inbound_connect_and_socks5_record_decision_and_mitm_trace() {
    let echo = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_addr = echo.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = echo.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let _ = s.write_all(&buf[..n]).await;
                }
            });
        }
    });

    let generations = Arc::new(GenerationStore::new());
    load_mitm_generation(&generations, echo_addr.port());
    let selections = Arc::new(SelectionStore::new());

    let cfg = LocalInboundConfig {
        enabled: true,
        port: 0,
        allow_lan: false,
        rewrite_rules: Vec::new(),
    };
    let mut handle = start_mixed_inbound(cfg, generations, selections)
        .await
        .unwrap();
    let proxy_addr = handle.local_addr;

    // 1. HTTP CONNECT targeting "localhost:<port>" (matched by mitm_hostnames, no CA loaded -> NoCa).
    let hp = HttpProxyOutbound::new(
        "hp".into(),
        TargetAddr::Ip(proxy_addr),
        None,
        None,
        None,
        None,
    );
    let mut s1 = hp
        .dial_tcp(
            &TargetAddr::Domain("localhost".into(), echo_addr.port()),
            None,
        )
        .await
        .unwrap();
    s1.write_all(b"hello-f4").await.unwrap();
    let mut b1 = [0u8; 8];
    s1.read_exact(&mut b1).await.unwrap();
    assert_eq!(&b1, b"hello-f4");
    drop(s1);

    // 2. SOCKS5 targeting "localhost:<port>".
    let s5 = Socks5Outbound::new("s5".into(), TargetAddr::Ip(proxy_addr), None, None, None);
    let mut s2 = s5
        .dial_tcp(
            &TargetAddr::Domain("localhost".into(), echo_addr.port()),
            None,
        )
        .await
        .unwrap();
    s2.write_all(b"socks-f4").await.unwrap();
    let mut b2 = [0u8; 8];
    s2.read_exact(&mut b2).await.unwrap();
    assert_eq!(&b2, b"socks-f4");
    drop(s2);

    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    handle.stop();

    let recent = DecisionLog::global().recent(50);
    let matched: Vec<_> = recent
        .into_iter()
        .filter(|t| t.summary.host == "localhost" && t.summary.dst_port == echo_addr.port())
        .collect();
    assert!(
        matched.len() >= 2,
        "expected at least 2 decision-log entries for CONNECT and SOCKS5, got {}",
        matched.len()
    );
    for trace in &matched {
        assert_eq!(trace.host_source, IpcHostSource::ProxyRequest);
        let mitm = trace
            .mitm
            .as_ref()
            .expect("local inbound connection must carry a MITM trace step");
        assert_eq!(mitm.reason, IpcMitmReason::NoCa);
    }
}
