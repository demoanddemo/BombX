//! End-to-end Hysteria2 QUIC + Salamander loopback test (M2d T2):
//! HTTP/3 `/auth` 233 authentication, QUIC TCP proxy stream (`0x401`),
//! and QUIC UDP datagram roundtrip over a real `quinn` server + Salamander socket.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use aether_engine::hysteria2::{
    HY2_AUTH_SUCCESS_STATUS, HY2_TCP_REQUEST_TYPE, Hysteria2Outbound, SalamanderUdpSocket,
    build_h3_auth_response_frame, decode_hy2_udp_datagram, encode_hy2_udp_datagram,
    parse_hop_ports, read_varint_async,
};
use aether_engine::outbound::{Outbound, TargetAddr};
use aether_runtime::TlsConfig;
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, ServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UdpSocket;

#[tokio::test]
async fn hysteria2_quic_tcp_and_udp_loopback_with_salamander() {
    assert_eq!(
        parse_hop_ports("20000-20002,30000"),
        vec![20000, 20001, 20002, 30000]
    );

    // Self-signed cert for localhost QUIC server.
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .unwrap();
    server_tls.alpn_protocols = vec![b"h3".to_vec()];

    let quic_server_crypto = QuicServerConfig::try_from(server_tls).unwrap();
    let server_cfg = ServerConfig::with_crypto(Arc::new(quic_server_crypto));

    let obfs_pass = "salamander-loopback-secret".to_string();
    let server_udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_udp.local_addr().unwrap();
    let wrapped_server_udp = SalamanderUdpSocket::new(server_udp, obfs_pass.clone());

    let server_endpoint = Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(server_cfg),
        Arc::new(wrapped_server_udp),
        Arc::new(quinn::TokioRuntime),
    )
    .unwrap();

    let server_task = tokio::spawn(async move {
        let incoming = server_endpoint.accept().await.unwrap();
        let conn = incoming.await.unwrap();

        // 1. Accept HTTP/3 `/auth` stream and reply with status 233.
        let (mut auth_send, mut auth_recv) = conn.accept_bi().await.unwrap();
        let frame_type = read_varint_async(&mut auth_recv).await.unwrap();
        assert_eq!(frame_type, 0x01);
        let frame_len = read_varint_async(&mut auth_recv).await.unwrap() as usize;
        let mut req_payload = vec![0u8; frame_len];
        auth_recv.read_exact(&mut req_payload).await.unwrap();
        assert!(
            req_payload
                .windows(b"hy2-secret-pass".len())
                .any(|w| w == b"hy2-secret-pass"),
            "auth request must carry hysteria-auth password"
        );
        let resp = build_h3_auth_response_frame(HY2_AUTH_SUCCESS_STATUS, true).unwrap();
        auth_send.write_all(&resp).await.unwrap();
        auth_send.finish().unwrap();

        // 2. Spawn UDP datagram echo task.
        let udp_conn = conn.clone();
        let udp_task = tokio::spawn(async move {
            let raw = udp_conn.read_datagram().await.unwrap();
            let pkt = decode_hy2_udp_datagram(&raw).unwrap();
            assert_eq!(pkt.addr, TargetAddr::Domain("dns.example.com".into(), 53));
            let echo =
                encode_hy2_udp_datagram(pkt.session_id, pkt.packet_id, &pkt.addr, &pkt.payload)
                    .unwrap();
            udp_conn.send_datagram(echo.into()).unwrap();
        });

        // 3. Accept TCP proxy stream (0x401), reply status 0x00, echo payload.
        let (mut tcp_send, mut tcp_recv) = conn.accept_bi().await.unwrap();
        let req_type = read_varint_async(&mut tcp_recv).await.unwrap();
        assert_eq!(req_type, HY2_TCP_REQUEST_TYPE);
        let addr_len = read_varint_async(&mut tcp_recv).await.unwrap() as usize;
        let mut addr_buf = vec![0u8; addr_len];
        tcp_recv.read_exact(&mut addr_buf).await.unwrap();
        assert_eq!(&addr_buf, b"example.com:443");
        let pad_len = read_varint_async(&mut tcp_recv).await.unwrap() as usize;
        let mut pad = vec![0u8; pad_len];
        tcp_recv.read_exact(&mut pad).await.unwrap();

        // Reply OK: status=0x00, msg_len=0, pad_len=0
        tcp_send.write_all(&[0x00, 0x00, 0x00]).await.unwrap();

        let mut data = [0u8; 64];
        let n = tcp_recv.read(&mut data).await.unwrap().unwrap();
        tcp_send.write_all(&data[..n]).await.unwrap();
        tcp_send.finish().unwrap();

        udp_task.await.unwrap();
    });

    let hy2 = Hysteria2Outbound::new(
        "hy2-test".into(),
        TargetAddr::Ip(server_addr),
        "hy2-secret-pass".into(),
        Some(obfs_pass),
        Some(100),
        Some(200),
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

    // TCP roundtrip
    let mut tcp = hy2
        .dial_tcp(&TargetAddr::Domain("example.com".into(), 443), None)
        .await
        .unwrap();
    tcp.write_all(b"hello-hy2-quic-tcp").await.unwrap();
    tcp.flush().await.unwrap();
    let mut buf = [0u8; 64];
    let n = tcp.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"hello-hy2-quic-tcp");

    // UDP datagram roundtrip
    let udp_target = TargetAddr::Domain("dns.example.com".into(), 53);
    let udp = hy2.dial_udp(&udp_target).await.unwrap();
    udp.send_to(b"hello-hy2-quic-udp", &udp_target)
        .await
        .unwrap();
    let mut ubuf = [0u8; 64];
    let (un, from) = udp.recv_from(&mut ubuf).await.unwrap();
    assert_eq!(&ubuf[..un], b"hello-hy2-quic-udp");
    assert_eq!(from, udp_target);

    server_task.await.unwrap();
}
