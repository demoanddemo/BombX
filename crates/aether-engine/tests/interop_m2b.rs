//! M2b reference server interoperability test against a real `sing-box`
//! Docker container running Trojan (TLS) and VLESS (TLS + WebSocket) inbounds.
//!
//! Run explicitly on hosts with Docker:
//! `cargo test -p aether-engine --test interop_m2b -- --ignored`
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::process::Command;
use std::time::Duration;

use aether_engine::outbound::{Outbound, TargetAddr};
use aether_engine::trojan::TrojanOutbound;
use aether_engine::vless::VlessOutbound;
use aether_runtime::{TlsConfig, TransportConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

struct DockerGuard {
    container_name: String,
}

impl Drop for DockerGuard {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["rm", "-f", &self.container_name])
            .output();
    }
}

#[tokio::test]
#[ignore = "requires Docker daemon and ghcr.io/sagernet/sing-box image"]
async fn trojan_and_vless_interop_against_sing_box() {
    // Spawn a local TCP echo server on the host for the container to dial back to.
    let echo_listener = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let echo_port = echo_listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = echo_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 || sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });

    // Generate self-signed cert/key for localhost.
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let dir = std::env::temp_dir().join(format!("aether-interop-m2b-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    let cfg_path = dir.join("config.json");
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();

    let trojan_port: u16 = 18443;
    let vless_port: u16 = 18444;
    let password = "aether-interop-trojan-pass";
    let uuid = "12345678-1234-5678-9abc-def012345678";

    let config_json = format!(
        r#"{{
  "log": {{ "level": "warn" }},
  "inbounds": [
    {{
      "type": "trojan",
      "tag": "trojan-in",
      "listen": "0.0.0.0",
      "listen_port": {trojan_port},
      "users": [{{ "password": "{password}" }}],
      "tls": {{
        "enabled": true,
        "certificate_path": "/etc/sing-box/cert.pem",
        "key_path": "/etc/sing-box/key.pem"
      }}
    }},
    {{
      "type": "vless",
      "tag": "vless-in",
      "listen": "0.0.0.0",
      "listen_port": {vless_port},
      "users": [{{ "uuid": "{uuid}" }}],
      "tls": {{
        "enabled": true,
        "certificate_path": "/etc/sing-box/cert.pem",
        "key_path": "/etc/sing-box/key.pem"
      }},
      "transport": {{
        "type": "ws",
        "path": "/vless-ws"
      }}
    }}
  ],
  "outbounds": [{{ "type": "direct", "tag": "direct" }}]
}}"#
    );
    std::fs::write(&cfg_path, config_json).unwrap();

    let container_name = format!("aether-m2b-singbox-{}", std::process::id());
    let _guard = DockerGuard {
        container_name: container_name.clone(),
    };

    let status = Command::new("docker")
        .args([
            "run",
            "-d",
            "--rm",
            "--name",
            &container_name,
            "--add-host=host.docker.internal:host-gateway",
            "-p",
            &format!("127.0.0.1:{trojan_port}:{trojan_port}"),
            "-p",
            &format!("127.0.0.1:{vless_port}:{vless_port}"),
            "-v",
            &format!("{}:/etc/sing-box:ro", dir.display()),
            "ghcr.io/sagernet/sing-box:latest",
            "run",
            "-c",
            "/etc/sing-box/config.json",
        ])
        .status()
        .expect("failed to launch docker");
    assert!(status.success(), "docker run sing-box failed");

    tokio::time::sleep(Duration::from_secs(2)).await;

    let target = TargetAddr::Domain("host.docker.internal".into(), echo_port);
    let tls = TlsConfig {
        server_name: Some("localhost".into()),
        alpn: vec![],
        insecure: true,
        fingerprint: None,
        reality: None,
    };

    // 1. Trojan over TLS
    let trojan = TrojanOutbound::new(
        "interop-trojan".into(),
        TargetAddr::Ip(SocketAddr::from(([127, 0, 0, 1], trojan_port))),
        password,
        TransportConfig::Tcp,
        tls.clone(),
        None,
    );
    let mut t_stream = trojan.dial_tcp(&target, None).await.unwrap();
    t_stream.write_all(b"ping-trojan-interop").await.unwrap();
    t_stream.flush().await.unwrap();
    let mut buf = [0u8; 64];
    let n = t_stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"ping-trojan-interop");

    // 2. VLESS over TLS + WebSocket
    let vless = VlessOutbound::new(
        "interop-vless".into(),
        TargetAddr::Ip(SocketAddr::from(([127, 0, 0, 1], vless_port))),
        uuid,
        TransportConfig::Ws {
            path: "/vless-ws".into(),
            host: Some("localhost".into()),
            headers: vec![],
            max_early_data: None,
            early_data_header_name: None,
        },
        Some(tls),
        None,
    )
    .unwrap();
    let mut v_stream = vless.dial_tcp(&target, None).await.unwrap();
    v_stream.write_all(b"ping-vless-interop").await.unwrap();
    v_stream.flush().await.unwrap();
    let n = v_stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"ping-vless-interop");

    let _ = std::fs::remove_dir_all(&dir);
}
