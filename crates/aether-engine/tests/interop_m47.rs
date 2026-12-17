//! M4.7 T5: gRPC (gun) / H2 / HTTPUpgrade interoperability against the
//! official `sing-box` and `xray` servers.
//!
//! Matrix: VLESS / Trojan (TCP + UDP) and VMess (TCP) x gRPC / H2 /
//! HTTPUpgrade on sing-box, plus VLESS gRPC, VLESS REALITY + gRPC and
//! Trojan HTTPUpgrade on xray (xray no longer ships the H2 transport).
//!
//! Runs explicitly, on a host with Docker:
//! `cargo test -p aether-engine --test interop_m47 -- --ignored --test-threads=1`
//! Without Docker, point `AETHER_INTEROP_SINGBOX_BIN` / `AETHER_INTEROP_XRAY_BIN`
//! at local official binaries instead.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use aether_engine::outbound::{Outbound, TargetAddr};
use aether_engine::trojan::TrojanOutbound;
use aether_engine::vless::VlessOutbound;
use aether_engine::vmess::VmessOutbound;
use aether_runtime::{RealityConfig, TlsConfig, TransportConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use x25519_dalek::{PublicKey, StaticSecret};

const UUID: &str = "12345678-1234-5678-9abc-def012345678";
const PASSWORD: &str = "aether-interop-m47-pass";

/// A running reference server (Docker container or local process).
enum Server {
    Docker(String),
    Local(Child),
}

impl Drop for Server {
    fn drop(&mut self) {
        match self {
            Server::Docker(name) => {
                let _ = Command::new("docker").args(["rm", "-f", name]).output();
            }
            Server::Local(child) => {
                let _ = child.kill();
                let _ = child.wait();
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Kind {
    SingBox,
    Xray,
}

impl Kind {
    fn env(self) -> &'static str {
        match self {
            Kind::SingBox => "AETHER_INTEROP_SINGBOX_BIN",
            Kind::Xray => "AETHER_INTEROP_XRAY_BIN",
        }
    }
}

/// Where the server should dial back to reach the host's echo services.
fn echo_host(local: bool) -> String {
    if local {
        "127.0.0.1".to_string()
    } else {
        "host.docker.internal".to_string()
    }
}

fn is_local(kind: Kind) -> bool {
    std::env::var_os(kind.env()).is_some()
}

/// Starts the server with `config` (in `dir/config.json`), exposing `ports`.
fn start(kind: Kind, dir: &Path, config: &str, ports: &[u16]) -> Server {
    let cfg = dir.join("config.json");
    std::fs::write(&cfg, config).unwrap();
    let server = if let Some(bin) = std::env::var_os(kind.env()) {
        let mut cmd = Command::new(bin);
        match kind {
            Kind::SingBox => cmd.args(["run", "-c"]),
            Kind::Xray => cmd.args(["run", "-c"]),
        };
        cmd.arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null());
        Server::Local(cmd.spawn().expect("start local reference server"))
    } else {
        let name = format!(
            "aether-m47-{}-{}",
            match kind {
                Kind::SingBox => "singbox",
                Kind::Xray => "xray",
            },
            std::process::id()
        );
        let mount = match kind {
            Kind::SingBox => "/etc/sing-box",
            Kind::Xray => "/etc/xray",
        };
        let mut args: Vec<String> = vec![
            "run".into(),
            "-d".into(),
            "--rm".into(),
            "--name".into(),
            name.clone(),
            "--add-host=host.docker.internal:host-gateway".into(),
        ];
        for p in ports {
            args.push("-p".into());
            args.push(format!("127.0.0.1:{p}:{p}/tcp"));
        }
        args.push("-v".into());
        args.push(format!("{}:{mount}:ro", dir.display()));
        match kind {
            Kind::SingBox => args.extend(
                [
                    "ghcr.io/sagernet/sing-box:latest",
                    "run",
                    "-c",
                    "/etc/sing-box/config.json",
                ]
                .map(String::from),
            ),
            Kind::Xray => args.extend(
                [
                    "teddysun/xray:latest",
                    "xray",
                    "run",
                    "-c",
                    "/etc/xray/config.json",
                ]
                .map(String::from),
            ),
        }
        let status = Command::new("docker").args(&args).status().expect("docker");
        assert!(status.success(), "docker run failed");
        Server::Docker(name)
    };
    std::thread::sleep(Duration::from_secs(2));
    server
}

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("aether-interop-m47-{tag}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Self-signed `localhost` certificate as (cert path, key path) inside `dir`.
fn write_cert(dir: &Path) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    std::fs::write(dir.join("cert.pem"), cert.cert.pem()).unwrap();
    std::fs::write(dir.join("key.pem"), cert.signing_key.serialize_pem()).unwrap();
}

/// TCP + UDP echo on the host; returns their ports.
async fn echo_services() -> (u16, u16) {
    let tcp = TcpListener::bind("0.0.0.0:0").await.unwrap();
    let tcp_port = tcp.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 8192];
                while let Ok(n) = s.read(&mut buf).await {
                    if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    let udp = UdpSocket::bind("0.0.0.0:0").await.unwrap();
    let udp_port = udp.local_addr().unwrap().port();
    tokio::spawn(async move {
        let mut buf = [0u8; 2048];
        while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
            let _ = udp.send_to(&buf[..n], peer).await;
        }
    });
    (tcp_port, udp_port)
}

fn tls_localhost() -> TlsConfig {
    TlsConfig {
        server_name: Some("localhost".into()),
        alpn: vec![],
        insecure: true,
        fingerprint: None,
        reality: None,
    }
}

fn local(port: u16) -> TargetAddr {
    TargetAddr::Ip(SocketAddr::from(([127, 0, 0, 1], port)))
}

/// TCP echo (16 KiB, crosses several frames / messages) and optional UDP echo.
async fn check(ob: &dyn Outbound, host: &str, tcp_port: u16, udp_port: Option<u16>, label: &str) {
    let target = TargetAddr::Domain(host.to_string(), tcp_port);
    let mut s = tokio::time::timeout(Duration::from_secs(10), ob.dial_tcp(&target, None))
        .await
        .unwrap_or_else(|_| panic!("{label}: dial timed out"))
        .unwrap_or_else(|e| panic!("{label}: dial failed: {e}"));
    let payload: Vec<u8> = (0..16_384u32).map(|i| (i % 251) as u8).collect();
    s.write_all(&payload).await.unwrap();
    s.flush().await.unwrap();
    let mut back = vec![0u8; payload.len()];
    tokio::time::timeout(Duration::from_secs(10), s.read_exact(&mut back))
        .await
        .unwrap_or_else(|_| panic!("{label}: TCP echo timed out"))
        .unwrap();
    assert!(back == payload, "{label}: TCP echo mismatch");

    if let Some(up) = udp_port {
        let target = TargetAddr::Domain(host.to_string(), up);
        let sock = ob
            .dial_udp(&target)
            .await
            .unwrap_or_else(|e| panic!("{label}: UDP dial failed: {e}"));
        sock.send_to(b"udp-ping", &target).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = tokio::time::timeout(Duration::from_secs(10), sock.recv_from(&mut buf))
            .await
            .unwrap_or_else(|_| panic!("{label}: UDP echo timed out"))
            .unwrap();
        assert_eq!(&buf[..n], b"udp-ping", "{label}: UDP echo");
    }
}

/// (label, sing-box transport JSON, our transport)
fn transports() -> Vec<(&'static str, String, TransportConfig)> {
    vec![
        (
            "grpc",
            r#"{ "type": "grpc", "service_name": "svc" }"#.to_string(),
            TransportConfig::Grpc {
                service_name: "svc".into(),
                authority: None,
            },
        ),
        (
            "h2",
            r#"{ "type": "http", "path": "/h2path", "host": ["localhost"] }"#.to_string(),
            TransportConfig::H2 {
                path: "/h2path".into(),
                hosts: vec!["localhost".into()],
            },
        ),
        (
            "httpupgrade",
            r#"{ "type": "httpupgrade", "path": "/up", "host": "localhost" }"#.to_string(),
            TransportConfig::HttpUpgrade {
                path: "/up".into(),
                host: Some("localhost".into()),
                headers: vec![],
            },
        ),
    ]
}

#[tokio::test]
#[ignore = "requires Docker (ghcr.io/sagernet/sing-box) or AETHER_INTEROP_SINGBOX_BIN"]
async fn vless_vmess_trojan_over_grpc_h2_httpupgrade_against_sing_box() {
    let (tcp_port, udp_port) = echo_services().await;
    let dir = temp_dir("singbox");
    write_cert(&dir);
    let localrun = is_local(Kind::SingBox);
    let cert_dir = if localrun {
        dir.display().to_string()
    } else {
        "/etc/sing-box".to_string()
    };
    let tls = format!(
        r#"{{ "enabled": true, "certificate_path": "{cert_dir}/cert.pem", "key_path": "{cert_dir}/key.pem" }}"#
    );

    let mut inbounds = Vec::new();
    let mut ports = Vec::new();
    let base = 20_470u16;
    for (i, (_, tjson, _)) in transports().iter().enumerate() {
        let p = base + (i as u16) * 3;
        ports.extend([p, p + 1, p + 2]);
        inbounds.push(format!(
            r#"{{ "type": "vless", "listen": "0.0.0.0", "listen_port": {p}, "users": [{{ "uuid": "{UUID}" }}], "tls": {tls}, "transport": {tjson} }}"#
        ));
        inbounds.push(format!(
            r#"{{ "type": "vmess", "listen": "0.0.0.0", "listen_port": {}, "users": [{{ "uuid": "{UUID}", "alterId": 0 }}], "tls": {tls}, "transport": {tjson} }}"#,
            p + 1
        ));
        inbounds.push(format!(
            r#"{{ "type": "trojan", "listen": "0.0.0.0", "listen_port": {}, "users": [{{ "password": "{PASSWORD}" }}], "tls": {tls}, "transport": {tjson} }}"#,
            p + 2
        ));
    }
    let config = format!(
        r#"{{ "log": {{ "level": "warn" }}, "inbounds": [{}], "outbounds": [{{ "type": "direct" }}] }}"#,
        inbounds.join(",")
    );
    let _server = start(Kind::SingBox, &dir, &config, &ports);
    let host = echo_host(localrun);

    for (i, (label, _, transport)) in transports().into_iter().enumerate() {
        let p = base + (i as u16) * 3;
        let vless = VlessOutbound::new(
            format!("vless-{label}"),
            local(p),
            UUID,
            transport.clone(),
            Some(tls_localhost()),
            None,
        )
        .unwrap();
        check(
            &vless,
            &host,
            tcp_port,
            Some(udp_port),
            &format!("sing-box VLESS {label}"),
        )
        .await;

        let vmess = VmessOutbound::new(
            format!("vmess-{label}"),
            local(p + 1),
            UUID,
            "aes-128-gcm",
            transport.clone(),
            Some(tls_localhost()),
            None,
        )
        .unwrap();
        // VMess UDP is not implemented on our side yet (TCP only).
        check(
            &vmess,
            &host,
            tcp_port,
            None,
            &format!("sing-box VMess {label}"),
        )
        .await;

        let trojan = TrojanOutbound::new(
            format!("trojan-{label}"),
            local(p + 2),
            PASSWORD,
            transport,
            tls_localhost(),
            None,
        );
        check(
            &trojan,
            &host,
            tcp_port,
            Some(udp_port),
            &format!("sing-box Trojan {label}"),
        )
        .await;
    }
    let _ = std::fs::remove_dir_all(&dir);
}

fn b64url(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        let chars = chunk.len() + 1;
        for k in 0..chars {
            out.push(T[((n >> (18 - 6 * k)) & 63) as usize] as char);
        }
    }
    out
}

#[tokio::test]
#[ignore = "requires Docker (teddysun/xray) or AETHER_INTEROP_XRAY_BIN, and Internet for REALITY"]
async fn grpc_reality_and_httpupgrade_against_xray() {
    let (tcp_port, udp_port) = echo_services().await;
    let dir = temp_dir("xray");
    write_cert(&dir);
    let localrun = is_local(Kind::Xray);
    let cert_dir = if localrun {
        dir.display().to_string()
    } else {
        "/etc/xray".to_string()
    };
    let tls = format!(
        r#""security": "tls", "tlsSettings": {{ "certificates": [{{ "certificateFile": "{cert_dir}/cert.pem", "keyFile": "{cert_dir}/key.pem" }}] }}"#
    );
    let mut sk = [0u8; 32];
    getrandom::getrandom(&mut sk).unwrap();
    let secret = StaticSecret::from(sk);
    let public = PublicKey::from(&secret);
    let (priv_b64, pub_b64) = (b64url(&secret.to_bytes()), b64url(public.as_bytes()));
    let short_id = "abcdef01";
    let (p_grpc, p_reality, p_up) = (20_490u16, 20_491u16, 20_492u16);

    let config = format!(
        r#"{{
  "log": {{ "loglevel": "warning" }},
  "inbounds": [
    {{ "listen": "0.0.0.0", "port": {p_grpc}, "protocol": "vless",
       "settings": {{ "clients": [{{ "id": "{UUID}" }}], "decryption": "none" }},
       "streamSettings": {{ "network": "grpc", {tls}, "grpcSettings": {{ "serviceName": "svc" }} }} }},
    {{ "listen": "0.0.0.0", "port": {p_reality}, "protocol": "vless",
       "settings": {{ "clients": [{{ "id": "{UUID}" }}], "decryption": "none" }},
       "streamSettings": {{ "network": "grpc", "security": "reality",
         "realitySettings": {{ "dest": "www.apple.com:443", "serverNames": ["www.apple.com"],
           "privateKey": "{priv_b64}", "shortIds": ["{short_id}"] }},
         "grpcSettings": {{ "serviceName": "svc" }} }} }},
    {{ "listen": "0.0.0.0", "port": {p_up}, "protocol": "trojan",
       "settings": {{ "clients": [{{ "password": "{PASSWORD}" }}] }},
       "streamSettings": {{ "network": "httpupgrade", {tls},
         "httpupgradeSettings": {{ "path": "/up", "host": "localhost" }} }} }}
  ],
  "outbounds": [{{ "protocol": "freedom",
    "settings": {{ "finalRules": [{{ "action": "allow", "network": "tcp,udp", "port": "{tcp_port},{udp_port}" }}] }} }}]
}}"#
    );
    // Xray >= 26.5 blocks private destinations from proxy inbounds by default;
    // the echo services are on loopback / the Docker host, so allow just them.
    let _server = start(Kind::Xray, &dir, &config, &[p_grpc, p_reality, p_up]);
    let host = echo_host(localrun);
    let grpc = TransportConfig::Grpc {
        service_name: "svc".into(),
        authority: None,
    };

    let vless = VlessOutbound::new(
        "xray-vless-grpc".into(),
        local(p_grpc),
        UUID,
        grpc.clone(),
        Some(tls_localhost()),
        None,
    )
    .unwrap();
    check(&vless, &host, tcp_port, Some(udp_port), "xray VLESS gRPC").await;

    let reality = VlessOutbound::new(
        "xray-vless-reality-grpc".into(),
        local(p_reality),
        UUID,
        grpc,
        Some(TlsConfig {
            server_name: Some("www.apple.com".into()),
            alpn: vec![],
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
    .unwrap();
    check(
        &reality,
        &host,
        tcp_port,
        Some(udp_port),
        "xray VLESS REALITY gRPC",
    )
    .await;

    let trojan = TrojanOutbound::new(
        "xray-trojan-up".into(),
        local(p_up),
        PASSWORD,
        TransportConfig::HttpUpgrade {
            path: "/up".into(),
            host: Some("localhost".into()),
            headers: vec![],
        },
        tls_localhost(),
        None,
    );
    check(
        &trojan,
        &host,
        tcp_port,
        Some(udp_port),
        "xray Trojan HTTPUpgrade",
    )
    .await;
    let _ = std::fs::remove_dir_all(&dir);
}
