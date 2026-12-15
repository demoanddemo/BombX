//! M2c reference server interoperability test against an official `xray`
//! Docker container running VLESS + REALITY + XTLS-Vision + Chrome uTLS fingerprint.
//!
//! Run explicitly on hosts with Docker:
//! `cargo test -p aether-engine --test interop_m2c -- --ignored`
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::process::Command;
use std::time::Duration;

use aether_engine::outbound::{Outbound, TargetAddr};
use aether_engine::vless::VlessOutbound;
use aether_runtime::{RealityConfig, TlsConfig, TransportConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use x25519_dalek::{PublicKey, StaticSecret};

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

fn encode_b64url_nopad(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut i = 0;
    while i + 3 <= bytes.len() {
        let n =
            (u32::from(bytes[i]) << 16) | (u32::from(bytes[i + 1]) << 8) | u32::from(bytes[i + 2]);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
        out.push(TABLE[(n & 63) as usize] as char);
        i += 3;
    }
    let rem = bytes.len() - i;
    if rem == 1 {
        let n = u32::from(bytes[i]) << 16;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
    } else if rem == 2 {
        let n = (u32::from(bytes[i]) << 16) | (u32::from(bytes[i + 1]) << 8);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(TABLE[((n >> 6) & 63) as usize] as char);
    }
    out
}

#[tokio::test]
#[ignore = "requires Docker daemon and teddysun/xray image"]
async fn vless_reality_vision_interop_against_xray() {
    // Host TCP echo target for xray direct outbound.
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

    let mut priv_bytes = [0u8; 32];
    getrandom::getrandom(&mut priv_bytes).unwrap();
    let secret = StaticSecret::from(priv_bytes);
    let public = PublicKey::from(&secret);
    let priv_b64 = encode_b64url_nopad(&secret.to_bytes());
    let pub_b64 = encode_b64url_nopad(public.as_bytes());

    let xray_port: u16 = 19443;
    let uuid = "12345678-1234-5678-9abc-def012345678";
    let short_id = "abcdef01";

    let dir = std::env::temp_dir().join(format!("aether-interop-m2c-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let cfg_path = dir.join("config.json");
    let config_json = format!(
        r#"{{
  "log": {{ "loglevel": "warning" }},
  "inbounds": [
    {{
      "listen": "0.0.0.0",
      "port": {xray_port},
      "protocol": "vless",
      "settings": {{
        "clients": [
          {{
            "id": "{uuid}",
            "flow": "xtls-rprx-vision"
          }}
        ],
        "decryption": "none"
      }},
      "streamSettings": {{
        "network": "tcp",
        "security": "reality",
        "realitySettings": {{
          "dest": "www.apple.com:443",
          "serverNames": ["www.apple.com"],
          "privateKey": "{priv_b64}",
          "shortIds": ["{short_id}"]
        }}
      }}
    }}
  ],
  "outbounds": [{{ "protocol": "freedom" }}]
}}"#
    );
    std::fs::write(&cfg_path, config_json).unwrap();

    let container_name = format!("aether-m2c-xray-{}", std::process::id());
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
            &format!("127.0.0.1:{xray_port}:{xray_port}"),
            "-v",
            &format!("{}:/etc/xray:ro", dir.display()),
            "teddysun/xray:latest",
            "xray",
            "run",
            "-c",
            "/etc/xray/config.json",
        ])
        .status()
        .expect("failed to launch docker");
    assert!(status.success(), "docker run xray failed");

    tokio::time::sleep(Duration::from_secs(2)).await;

    let vless = VlessOutbound::new(
        "interop-vless-reality".into(),
        TargetAddr::Ip(SocketAddr::from(([127, 0, 0, 1], xray_port))),
        uuid,
        TransportConfig::Tcp,
        Some(TlsConfig {
            server_name: Some("www.apple.com".into()),
            alpn: vec!["h2".into(), "http/1.1".into()],
            insecure: false,
            fingerprint: Some("chrome".into()),
            reality: Some(RealityConfig {
                public_key: pub_b64,
                short_id: Some(short_id.into()),
                spider_x: Some("/".into()),
            }),
        }),
        None,
    )
    .unwrap()
    .with_flow(Some("xtls-rprx-vision".into()));

    let target = TargetAddr::Domain("host.docker.internal".into(), echo_port);
    let mut stream = vless.dial_tcp(&target, None).await.unwrap();
    stream
        .write_all(b"ping-vless-reality-vision")
        .await
        .unwrap();
    stream.flush().await.unwrap();
    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"ping-vless-reality-vision");

    let _ = std::fs::remove_dir_all(&dir);
}
