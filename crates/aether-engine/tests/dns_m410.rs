//! M4.10 DNS gaps (ADR-0016): hosts, fake-ip-filter, nameserver policy,
//! configurable Fake-IP range, DoQ (RFC 9250) over a loopback `quinn` server.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use aether_engine::dns::fake_ip::{fake_ip_range, parse_fake_ip_range, set_fake_ip_range};
use aether_engine::dns::policy::{domain_matches, fake_ip_filtered, lookup_hosts, policy_servers};
use aether_engine::dns::{
    DnsEngine, DnsHandleOutcome, DnsUpstream, FakeIpPool, QTYPE_A, QTYPE_AAAA, build_a_response,
    build_query, exchange_dns, extract_answer_ips, is_fake_ip, parse_question,
};
use aether_engine::outbound::{DirectOutbound, TargetAddr};
use aether_runtime::{RuntimeDnsConfig, RuntimeDnsPolicy, RuntimeHostEntry};
use quinn::crypto::rustls::QuicServerConfig;
use quinn::{Endpoint, ServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

fn cfg() -> RuntimeDnsConfig {
    RuntimeDnsConfig {
        direct_servers: vec!["223.5.5.5".into()],
        proxy_servers: vec!["1.1.1.1".into()],
        fake_ip_enabled: true,
        ipv6_enabled: false,
        hosts: vec![
            RuntimeHostEntry {
                pattern: "router.lan".into(),
                ip: "192.168.5.1".into(),
            },
            RuntimeHostEntry {
                pattern: "+.nas.lan".into(),
                ip: "192.168.5.20".into(),
            },
        ],
        nameserver_policy: vec![RuntimeDnsPolicy {
            pattern: "+.corp.example".into(),
            servers: vec!["10.0.0.53".into(), "quic://dns.corp.example".into()],
        }],
        fake_ip_range: None,
        fake_ip_filter: vec!["*.lan".into(), "time.apple.com".into()],
    }
}

#[test]
fn domain_patterns_follow_clash_syntax() {
    assert!(domain_matches("example.com", "Example.COM."));
    assert!(!domain_matches("example.com", "a.example.com"));
    assert!(domain_matches("+.example.com", "example.com"));
    assert!(domain_matches("+.example.com", "a.b.example.com"));
    assert!(!domain_matches("+.example.com", "badexample.com"));
    assert!(domain_matches("*.example.com", "a.example.com"));
    assert!(!domain_matches("*.example.com", "example.com"));
    assert!(!domain_matches("", "example.com"));

    let c = cfg();
    assert_eq!(
        lookup_hosts(&c.hosts, "x.nas.lan"),
        Some(IpAddr::V4(Ipv4Addr::new(192, 168, 5, 20)))
    );
    assert_eq!(
        lookup_hosts(&c.hosts, "nas.lan"),
        Some(IpAddr::V4(Ipv4Addr::new(192, 168, 5, 20)))
    );
    assert_eq!(lookup_hosts(&c.hosts, "other.lan"), None);
    assert_eq!(
        policy_servers(&c.nameserver_policy, "a.corp.example").map(<[String]>::len),
        Some(2)
    );
    assert!(policy_servers(&c.nameserver_policy, "example.com").is_none());
    assert!(fake_ip_filtered(&c.fake_ip_filter, "printer.lan"));
    assert!(!fake_ip_filtered(&c.fake_ip_filter, "lan"));
}

#[test]
fn classify_answers_hosts_skips_filtered_and_picks_policy_upstream() {
    let engine = DnsEngine::new();
    let c = cfg();

    // hosts: synthetic A with the static address.
    let q = build_query(7, "router.lan", QTYPE_A).unwrap();
    let Some(DnsHandleOutcome::Synthetic(resp)) = engine.classify_query(&q, None, &c) else {
        panic!("hosts entry must be answered locally");
    };
    assert_eq!(
        extract_answer_ips(&resp),
        vec![IpAddr::V4(Ipv4Addr::new(192, 168, 5, 1))]
    );
    assert_eq!(resp.get(..2), q.get(..2));

    // hosts with an IPv4 entry and an AAAA query (IPv6 on): empty NOERROR.
    let v6cfg = RuntimeDnsConfig {
        ipv6_enabled: true,
        ..cfg()
    };
    let q6 = build_query(8, "router.lan", QTYPE_AAAA).unwrap();
    let Some(DnsHandleOutcome::Synthetic(resp6)) = engine.classify_query(&q6, None, &v6cfg) else {
        panic!("hosts AAAA must be answered locally");
    };
    assert!(extract_answer_ips(&resp6).is_empty());

    // fake-ip-filter: real upstream answer instead of a Fake-IP.
    let qf = build_query(9, "printer.lan", QTYPE_A).unwrap();
    assert_eq!(
        engine.classify_query(&qf, None, &c),
        Some(DnsHandleOutcome::NeedsUpstream {
            use_proxy_dns: false,
            qname: "printer.lan".into()
        })
    );

    // Not filtered: Fake-IP as before.
    let qx = build_query(10, "www.example.com", QTYPE_A).unwrap();
    assert!(matches!(
        engine.classify_query(&qx, None, &c),
        Some(DnsHandleOutcome::Synthetic(_))
    ));

    // Upstream choice: policy beats the rule-chosen list.
    assert_eq!(
        DnsEngine::upstream_servers(&c, "git.corp.example", true),
        vec![
            "10.0.0.53".to_string(),
            "quic://dns.corp.example".to_string()
        ]
    );
    assert_eq!(
        DnsEngine::upstream_servers(&c, "example.com", true),
        vec!["1.1.1.1".to_string()]
    );
    assert_eq!(
        DnsEngine::upstream_servers(&c, "example.com", false),
        vec!["223.5.5.5".to_string()]
    );
}

#[test]
fn doq_upstream_urls_parse() {
    assert_eq!(
        DnsUpstream::parse("quic://dns.adguard-dns.com"),
        Some(DnsUpstream::DoQ {
            server: TargetAddr::Domain("dns.adguard-dns.com".into(), 853),
            server_name: "dns.adguard-dns.com".into(),
        })
    );
    assert_eq!(
        DnsUpstream::parse("quic://94.140.14.14:8853"),
        Some(DnsUpstream::DoQ {
            server: TargetAddr::Ip("94.140.14.14:8853".parse().unwrap()),
            server_name: "94.140.14.14".into(),
        })
    );
}

/// The only test touching the process-wide Fake-IP range (keep it single).
#[test]
fn fake_ip_range_is_configurable_and_pool_follows_it() {
    assert_eq!(fake_ip_range(), "198.18.0.0/15");
    assert!(is_fake_ip(IpAddr::V4(Ipv4Addr::new(198, 19, 1, 1))));
    assert_eq!(parse_fake_ip_range("28.0.0.0/7"), None);
    assert_eq!(
        parse_fake_ip_range("28.1.2.3/8"),
        Some((0x1C00_0000, 0xFF00_0000))
    );
    assert_eq!(parse_fake_ip_range("bad"), None);

    // A soft router already uses 198.18.0.0/15: move ours.
    assert!(set_fake_ip_range(Some("28.0.0.0/8")));
    assert!(!set_fake_ip_range(Some("28.0.0.0/8")));
    assert_eq!(fake_ip_range(), "28.0.0.0/8");
    assert!(!is_fake_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 5))));
    let pool = FakeIpPool::with_capacity(8);
    let ip = pool.allocate_v4("a.example.com");
    assert_eq!(ip.octets()[0], 28);
    assert_eq!(ip, Ipv4Addr::new(28, 0, 0, 1));
    assert!(is_fake_ip(IpAddr::V4(ip)));

    // Invalid or empty goes back to the default.
    assert!(set_fake_ip_range(Some("nonsense")));
    assert_eq!(fake_ip_range(), "198.18.0.0/15");
    assert!(!set_fake_ip_range(None));
}

#[tokio::test]
async fn doq_exchange_against_loopback_server() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der()));

    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut server_tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der.clone()], key_der)
        .unwrap();
    server_tls.alpn_protocols = vec![b"doq".to_vec()];
    let server_cfg =
        ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_tls).unwrap()));
    let server = Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addr: SocketAddr = server.local_addr().unwrap();

    // Server: answer two queries on one connection; check the RFC 9250 framing.
    let server_task = tokio::spawn(async move {
        let conn = server.accept().await.unwrap().await.unwrap();
        for _ in 0..2 {
            let (mut send, mut recv) = conn.accept_bi().await.unwrap();
            let mut len = [0u8; 2];
            recv.read_exact(&mut len).await.unwrap();
            let mut msg = vec![0u8; usize::from(u16::from_be_bytes(len))];
            recv.read_exact(&mut msg).await.unwrap();
            assert_eq!(&msg[..2], &[0, 0], "DoQ message ID must be 0");
            assert_eq!(parse_question(&msg).unwrap().qname, "doq.example");
            let resp = build_a_response(&msg, Ipv4Addr::new(203, 0, 113, 7), 60).unwrap();
            send.write_all(&u16::try_from(resp.len()).unwrap().to_be_bytes())
                .await
                .unwrap();
            send.write_all(&resp).await.unwrap();
            send.finish().unwrap();
        }
        // Keep the connection until the client is done.
        conn.closed().await;
    });

    let mut roots = rustls::RootCertStore::empty();
    roots.add(cert_der).unwrap();
    let client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let tls = Arc::new(client_tls);

    let upstream = DnsUpstream::DoQ {
        server: TargetAddr::Ip(addr),
        server_name: "localhost".into(),
    };
    for id in [0x1234_u16, 0xBEEF] {
        let q = build_query(id, "doq.example", QTYPE_A).unwrap();
        let resp = exchange_dns(&upstream, &q, &DirectOutbound, Arc::clone(&tls))
            .await
            .unwrap();
        assert_eq!(
            resp.get(..2),
            Some(&id.to_be_bytes()[..]),
            "caller's ID restored"
        );
        assert_eq!(
            extract_answer_ips(&resp),
            vec![IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7))]
        );
    }
    server_task.abort();
}
