//! M2d reference server interoperability test against an official
//! `tobyxdd/hysteria` Docker container (QUIC + Salamander + TCP/UDP).
//!
//! Run explicitly on hosts with Docker:
//! `cargo test -p aether-engine --test interop_m2d -- --ignored`
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::process::Command;
use std::time::Duration;

use aether_engine::hysteria2::Hysteria2Outbound;
use aether_engine::outbound::{Outbound, TargetAddr};
use aether_runtime::TlsConfig;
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
#[ignore = "requires Docker daemon and tobyxdd/hysteria image"]
async fn hysteria2_interop_against_official_server() {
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

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let dir = std::env::temp_dir().join(format!("aether-interop-m2d-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("cert.pem"), cert.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), cert.signing_key.serialize_pem()).unwrap();

    let hy2_port: u16 = 20443;
    let password = "aether-hy2-interop-pass";
    let obfs_pass = "aether-salamander-pass";
    let cfg = format!(
        r#"listen: :{hy2_port}
tls:
  cert: /etc/hysteria/cert.pem
  key: /etc/hysteria/key.pem
auth:
  type: password
  password: {password}
obfs:
  type: salamander
  salamander:
    password: {obfs_pass}
"#
    );
    std::fs::write(dir.join("server.yaml"), cfg).unwrap();

    let container_name = format!("aether-m2d-hysteria-{}", std::process::id());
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
            &format!("127.0.0.1:{hy2_port}:{hy2_port}/udp"),
            "-v",
            &format!("{}:/etc/hysteria:ro", dir.display()),
            "tobyxdd/hysteria:latest",
            "server",
            "-c",
            "/etc/hysteria/server.yaml",
        ])
        .status()
        .expect("failed to launch docker");
    assert!(status.success(), "docker run hysteria failed");

    tokio::time::sleep(Duration::from_secs(2)).await;

    let hy2 = Hysteria2Outbound::new(
        "interop-hy2".into(),
        TargetAddr::Ip(SocketAddr::from(([127, 0, 0, 1], hy2_port))),
        password.into(),
        Some(obfs_pass.into()),
        Some(50),
        Some(100),
        None,
        TlsConfig {
            server_name: Some("localhost".into()),
            alpn: vec!["h3".into()],
            insecure: true,
            fingerprint: None,
            reality: None,
        },
        None,
    );

    let target = TargetAddr::Domain("host.docker.internal".into(), echo_port);
    let mut stream = hy2.dial_tcp(&target, None).await.unwrap();
    stream.write_all(b"ping-hysteria2-interop").await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = [0u8; 64];
    let n = stream.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"ping-hysteria2-interop");

    let _ = std::fs::remove_dir_all(&dir);
}
