//! M4.16 T5: Fuse WireGuard (`boringtun`) + `smoltcp` Client <-> Host loopback
//! handshake, `<device>.fuse` DNS resolution, Host LAN / exit-node policy
//! gating, and X25519 key rotation.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use aether_engine::EngineError;
use aether_engine::fuse::{
    DefaultHostDialer, FuseAuthorizedPeer, FuseClientPeerConfig, FuseClientTunnel, FuseDnsTable,
    FuseForwardDecision, FuseHostConfig, FuseHostDialer, FuseHostPolicy, FuseHostServer,
    FusePathKind, parse_fuse_domain,
};
use aether_engine::outbound::{BoxedStream, Outbound, TargetAddr};
use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use x25519_dalek::{PublicKey, StaticSecret};

fn gen_keypair() -> ([u8; 32], [u8; 32]) {
    let mut priv_k = [0u8; 32];
    getrandom::getrandom(&mut priv_k).unwrap();
    let pub_k = *PublicKey::from(&StaticSecret::from(priv_k)).as_bytes();
    (priv_k, pub_k)
}

#[test]
fn fuse_dns_table_resolves_fuse_and_rejects_sgponte() {
    assert_eq!(parse_fuse_domain("Home-Mac.FUSE."), Some("home-mac".into()));
    assert_eq!(parse_fuse_domain("home-mac.sgponte"), None);
    assert_eq!(parse_fuse_domain("sub.home-mac.fuse"), None);

    let mut dns = FuseDnsTable::new();
    let mac_ip = Ipv4Addr::new(100, 127, 1, 10);
    dns.insert("home-mac", mac_ip);

    assert_eq!(dns.resolve_host("home-mac.fuse"), Some(mac_ip));
    assert_eq!(dns.resolve_host("HOME-MAC.FUSE."), Some(mac_ip));
    assert_eq!(dns.resolve_host("home-mac.sgponte"), None);
    assert_eq!(dns.lookup_ip(mac_ip), Some("home-mac"));
}

#[test]
fn host_policy_enforces_lan_and_exit_permissions() {
    let host_vip = Ipv4Addr::new(100, 127, 1, 10);
    let lan_nas: SocketAddr = "192.168.1.50:5000".parse().unwrap();
    let other_lan: SocketAddr = "10.0.0.5:80".parse().unwrap();
    let public_web: SocketAddr = "93.184.216.34:443".parse().unwrap();
    let host_service: SocketAddr = SocketAddr::new(IpAddr::V4(host_vip), 8080);

    // 1. Default restrictive policy (LAN off, Exit off): only `<host>.fuse` allowed.
    let restrictive = FuseHostPolicy::new(host_vip, false, false, &["192.168.1.0/24".into()]);
    assert_eq!(
        restrictive.check(host_service),
        FuseForwardDecision::HostLocal(8080)
    );
    assert!(matches!(
        restrictive.check(lan_nas),
        FuseForwardDecision::Denied(_)
    ));
    assert!(matches!(
        restrictive.check(public_web),
        FuseForwardDecision::Denied(_)
    ));

    // 2. LAN on (restricted to 192.168.1.0/24), Exit off.
    let lan_only = FuseHostPolicy::new(host_vip, true, false, &["192.168.1.0/24".into()]);
    assert_eq!(
        lan_only.check(lan_nas),
        FuseForwardDecision::Forward(lan_nas)
    );
    assert!(matches!(
        lan_only.check(other_lan),
        FuseForwardDecision::Denied(_)
    ));
    assert!(matches!(
        lan_only.check(public_web),
        FuseForwardDecision::Denied(_)
    ));

    // 3. Exit on allows public internet.
    let exit_enabled = FuseHostPolicy::new(host_vip, false, true, &[]);
    assert_eq!(
        exit_enabled.check(public_web),
        FuseForwardDecision::Forward(public_web)
    );
}

/// Redirects an authorized simulated LAN IP (`192.168.1.50:5000`) to a local
/// loopback TCP echo server so we can verify real end-to-end LAN forwarding
/// through WireGuard + `smoltcp` without requiring an actual LAN host.
struct RedirectLanDialer {
    expected_lan: SocketAddr,
    local_backend: SocketAddr,
}

#[async_trait]
impl FuseHostDialer for RedirectLanDialer {
    async fn dial_tcp(&self, dst: SocketAddr) -> Result<BoxedStream, EngineError> {
        let actual = if dst == self.expected_lan {
            self.local_backend
        } else {
            dst
        };
        let s = TcpStream::connect(actual).await?;
        Ok(Box::new(s))
    }
}

async fn spawn_tcp_echo_server(prefix: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                if let Ok(n) = sock.read(&mut buf).await
                    && n > 0
                {
                    let mut reply = prefix.to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    let _ = sock.write_all(&reply).await;
                    let _ = sock.shutdown().await;
                }
            });
        }
    });
    addr
}

#[tokio::test]
async fn wireguard_client_host_loopback_fuse_domain_lan_forwarding_and_key_rotation() {
    let host_http = spawn_tcp_echo_server(b"HOST:").await;
    let nas_http = spawn_tcp_echo_server(b"NAS:").await;
    let simulated_nas: SocketAddr = "192.168.1.50:5000".parse().unwrap();

    let (c_priv, c_pub) = gen_keypair();
    let (h_priv, h_pub) = gen_keypair();
    let client_vip = Ipv4Addr::new(100, 127, 2, 1);
    let host_vip = Ipv4Addr::new(100, 127, 1, 1);

    let host = FuseHostServer::start(
        FuseHostConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            local_priv_key: h_priv,
            local_pub_key: h_pub,
            policy: FuseHostPolicy::new(host_vip, true, false, &["192.168.1.0/24".into()]),
            peers: vec![FuseAuthorizedPeer {
                device_id: "my-iphone".into(),
                display_name: "My iPhone".into(),
                public_key: c_pub,
                virtual_ip: client_vip,
            }],
            stun_servers: vec![],
        },
        Arc::new(RedirectLanDialer {
            expected_lan: simulated_nas,
            local_backend: nas_http,
        }),
    )
    .await
    .unwrap();

    let client = FuseClientTunnel::start(
        FuseClientPeerConfig {
            device_id: "home-mac".into(),
            display_name: "Home Mac mini".into(),
            local_priv_key: c_priv,
            local_pub_key: c_pub,
            local_virtual_ip: client_vip,
            peer_pub_key: h_pub,
            peer_virtual_ip: host_vip,
            initial_endpoints: vec![host.local_udp_addr()],
            relay_group: None,
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            stun_servers: vec![],
        },
        None,
    )
    .await
    .unwrap();

    assert_eq!(client.id(), "FUSE:home-mac");

    // 1. Dial `<host>.fuse:<port>` -> WireGuard handshake + HostLocal forwarding to 127.0.0.1:<port>.
    let mut stream1 = client
        .dial_tcp(
            &TargetAddr::Domain("home-mac.fuse".into(), host_http.port()),
            None,
        )
        .await
        .unwrap();
    stream1.write_all(b"ping-fuse").await.unwrap();
    let mut resp1 = Vec::new();
    stream1.read_to_end(&mut resp1).await.unwrap();
    assert_eq!(resp1, b"HOST:ping-fuse");

    // 2. Dial authorized home LAN NAS (`192.168.1.50:5000`) through `FUSE:home-mac`.
    let mut stream2 = client
        .dial_tcp(&TargetAddr::Ip(simulated_nas), None)
        .await
        .unwrap();
    stream2.write_all(b"hello-nas").await.unwrap();
    let mut resp2 = Vec::new();
    stream2.read_to_end(&mut resp2).await.unwrap();
    assert_eq!(resp2, b"NAS:hello-nas");

    // 3. Disco ping_now reports LAN direct path with valid RTT.
    let (kind, _rtt) = tokio::time::timeout(Duration::from_secs(2), client.ping_now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kind, FusePathKind::LanDirect);

    let snap = client.status().await.unwrap();
    assert!(snap.tx_bytes > 0 && snap.rx_bytes > 0);
    assert!(snap.last_handshake_ms.is_some());

    // 4. Key rotation on both Client and Host -> new WireGuard session transfers cleanly.
    let (c_priv2, c_pub2) = gen_keypair();
    let (h_priv2, h_pub2) = gen_keypair();
    host.rotate_keys(h_priv2, "my-iphone", c_pub2).await;
    client.rotate_keys(c_priv2, h_pub2).await;

    let mut stream3 = client
        .dial_tcp(
            &TargetAddr::Domain("home-mac.fuse".into(), host_http.port()),
            None,
        )
        .await
        .unwrap();
    stream3.write_all(b"after-rotate").await.unwrap();
    let mut resp3 = Vec::new();
    stream3.read_to_end(&mut resp3).await.unwrap();
    assert_eq!(resp3, b"HOST:after-rotate");

    // 5. Verify DefaultHostDialer compiles and Host shuts down cleanly.
    let _default_dialer: Arc<dyn FuseHostDialer> = Arc::new(DefaultHostDialer);
    host.shutdown().await;
}

#[tokio::test]
async fn fuse_runtime_ipc_endpoints_hot_reload_and_pressure_degradation() {
    use aether_engine::fuse::FuseRuntime;
    use aether_ipc::{IpcRequest, IpcResponse, PressureLevel};
    use aether_runtime::{
        FuseEndpointsState, FusePeerEndpoints, FusePeerRuntime, FuseRole, FuseRuntimeConfig,
        encode_fuse_endpoints,
    };

    let (c_priv, c_pub) = gen_keypair();
    let (h_priv, h_pub) = gen_keypair();
    let client_vip = [100, 127, 3, 1];
    let host_vip = [100, 127, 3, 2];

    let host = FuseHostServer::start(
        FuseHostConfig {
            bind_addr: "127.0.0.1:0".parse().unwrap(),
            local_priv_key: h_priv,
            local_pub_key: h_pub,
            policy: FuseHostPolicy::new(Ipv4Addr::from(host_vip), false, false, &[]),
            peers: vec![FuseAuthorizedPeer {
                device_id: "iphone-t6".into(),
                display_name: "iPhone T6".into(),
                public_key: c_pub,
                virtual_ip: Ipv4Addr::from(client_vip),
            }],
            stun_servers: vec![],
        },
        Arc::new(DefaultHostDialer),
    )
    .await
    .unwrap();

    let rt = FuseRuntime::new();
    rt.set_stun_servers(vec![]);
    assert!(!rt.is_enabled());

    // Start with NO static endpoints -> hot-reload via `fuse_endpoints.bin`.
    let cfg = FuseRuntimeConfig {
        enabled: true,
        device_id: "iphone-t6".into(),
        display_name: "iPhone T6".into(),
        role: FuseRole::Client,
        listen_port: 0,
        virtual_ip: client_vip,
        allow_lan_access: false,
        allow_exit_node: false,
        default_relay_group: None,
        peers: vec![FusePeerRuntime {
            device_id: "mac-t6".into(),
            display_name: "Mac T6".into(),
            public_key: h_pub,
            virtual_ip: host_vip,
            allow_lan_access: false,
            allow_exit_node: false,
            lan_cidrs: Vec::new(),
            relay_group: None,
            static_endpoints: Vec::new(),
        }],
    };
    rt.sync_config(Some(&cfg), Some(c_priv), None, None)
        .await
        .unwrap();
    assert!(rt.is_enabled());
    assert_eq!(
        rt.resolve_fuse_domain("mac-t6.fuse"),
        Some(Ipv4Addr::from(host_vip))
    );
    assert!(rt.outbound_for_target("FUSE:mac-t6").is_some());
    assert!(rt.outbound_for_target("🚀 节点选择").is_none());
    assert!(rt.outbound_for_target("节点选择").is_none());

    // Publish live endpoint via `fuse_endpoints.bin` and hot-reload.
    let ep_file = std::env::temp_dir().join(format!("aether-fuse-ep-{}.bin", std::process::id()));
    let state = FuseEndpointsState {
        generation: 1,
        updated_at_ms: 1_700_000_000_000,
        peers: vec![FusePeerEndpoints {
            device_id: "mac-t6".into(),
            lan_endpoints: vec![host.local_udp_addr().to_string()],
            wan_endpoints: Vec::new(),
            updated_at_ms: 1_700_000_000_000,
        }],
    };
    std::fs::write(&ep_file, encode_fuse_endpoints(&state).unwrap()).unwrap();
    assert!(rt.reload_endpoints_from_file(&ep_file).await.unwrap());
    // Same generation is a no-op.
    assert!(!rt.reload_endpoints_from_file(&ep_file).await.unwrap());
    let _ = std::fs::remove_file(&ep_file);

    // IPC v1.6 FusePing succeeds over the hot-reloaded endpoint!
    let pong = rt
        .handle_ipc(&IpcRequest::FusePing {
            device_id: "mac-t6".into(),
        })
        .await
        .unwrap();
    match pong {
        IpcResponse::FusePong {
            device_id,
            path_kind,
            rtt_ms,
        } => {
            assert_eq!(device_id, "mac-t6");
            assert_eq!(path_kind, "lan");
            assert!(rtt_ms.is_some());
        }
        other => panic!("expected FusePong, got {other:?}"),
    }

    // IPC v1.6 GetFuseStatus reports the peer.
    let status = rt.handle_ipc(&IpcRequest::GetFuseStatus).await.unwrap();
    match status {
        IpcResponse::FuseStatus { peers } => {
            assert_eq!(peers.len(), 1);
            assert_eq!(peers[0].device_id, "mac-t6");
            assert_eq!(peers[0].path_kind, "lan");
        }
        other => panic!("expected FuseStatus, got {other:?}"),
    }

    // Low-power and memory pressure hooks run cleanly without panic.
    let handle = tokio::runtime::Handle::current();
    rt.set_low_power(true, &handle);
    rt.set_pressure(PressureLevel::Warning, &handle);
    rt.sleep(&handle);
    rt.wake(&handle);
    rt.set_pressure(PressureLevel::Normal, &handle);
    rt.set_low_power(false, &handle);

    rt.shutdown().await;
    assert!(!rt.is_enabled());
    host.shutdown().await;
}
