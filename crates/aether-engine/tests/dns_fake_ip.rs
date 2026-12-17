#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{IpAddr, Ipv4Addr};

use aether_engine::dns::{
    DnsEngine, DnsHandleOutcome, DnsUpstream, FakeIpPool, QTYPE_A, QTYPE_AAAA, build_a_response,
    build_query, extract_answer_ips, is_bypass_ip, is_captive_portal_domain, is_fake_ip,
    parse_http_dns_body, parse_question, should_block_ipv6_packet,
};
use aether_rules::{CompileOptions, RuleMatcher, SourceRule, compile_rules};
use aether_runtime::RuntimeDnsConfig;
use tokio::net::UdpSocket;

#[test]
fn fake_ip_pool_allocates_in_range_reverse_maps_and_evicts_lru() {
    let pool = FakeIpPool::with_capacity(2);
    let ip1 = pool.allocate_v4("a.example.com");
    let ip2 = pool.allocate_v4("b.example.com");
    assert!(is_fake_ip(IpAddr::V4(ip1)));
    assert!(is_fake_ip(IpAddr::V4(ip2)));
    assert_ne!(ip1, ip2);

    // Touch ip1 via reverse lookup so ip2 becomes the LRU.
    assert_eq!(
        pool.lookup_host(IpAddr::V4(ip1)).as_deref(),
        Some("a.example.com")
    );

    // Allocating a 3rd domain evicts ip2 and reuses its IP.
    let ip3 = pool.allocate_v4("c.example.com");
    assert_eq!(ip3, ip2);
    assert_eq!(
        pool.lookup_host(IpAddr::V4(ip3)).as_deref(),
        Some("c.example.com")
    );
    assert_eq!(
        pool.lookup_host(IpAddr::V4(ip1)).as_deref(),
        Some("a.example.com")
    );

    // IPv6 Fake-IP pool in fc00::/18.
    let v6 = pool.allocate_v6("v6.example.com");
    assert!(is_fake_ip(IpAddr::V6(v6)));
    assert_eq!(
        pool.lookup_host(IpAddr::V6(v6)).as_deref(),
        Some("v6.example.com")
    );
}

#[test]
fn bypass_and_ipv6_leak_policies_match_spec() {
    assert!(is_captive_portal_domain("captive.apple.com"));
    assert!(is_captive_portal_domain("CONNECTIVITYCHECK.GSTATIC.COM."));
    assert!(!is_captive_portal_domain("example.com"));

    assert!(is_bypass_ip(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))));
    assert!(is_bypass_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
    assert!(is_bypass_ip(IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1))));
    assert!(!is_bypass_ip(IpAddr::V4(Ipv4Addr::new(198, 18, 0, 1)))); // Fake-IP is NOT bypassed!
    assert!(!is_bypass_ip(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))));

    assert!(should_block_ipv6_packet(
        false,
        IpAddr::V6("2001:db8::1".parse().unwrap())
    ));
    assert!(!should_block_ipv6_packet(
        true,
        IpAddr::V6("2001:db8::1".parse().unwrap())
    ));
    assert!(!should_block_ipv6_packet(
        false,
        IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1))
    ));
}

#[test]
fn dns_engine_blocks_aaaa_bypasses_captive_portal_and_synthesizes_fake_ip() {
    let engine = DnsEngine::new();
    let cfg = RuntimeDnsConfig {
        direct_servers: vec!["223.5.5.5".to_string()],
        proxy_servers: vec!["https://1.1.1.1/dns-query".to_string()],
        fake_ip_enabled: true,
        ipv6_enabled: false,
        ..Default::default()
    };

    // 1. AAAA blocked when ipv6_enabled == false (returns empty NOERROR).
    let aaaa_q = build_query(0x1234, "example.com", QTYPE_AAAA).unwrap();
    let DnsHandleOutcome::Synthetic(aaaa_resp) = engine
        .classify_query(&aaaa_q, None, &cfg)
        .expect("classified")
    else {
        panic!("expected synthetic empty response for AAAA");
    };
    assert!(extract_answer_ips(&aaaa_resp).is_empty());

    // 2. Captive portal domain bypasses Fake-IP and routes to direct DNS.
    let cp_q = build_query(0x2222, "captive.apple.com", QTYPE_A).unwrap();
    assert_eq!(
        engine.classify_query(&cp_q, None, &cfg),
        Some(DnsHandleOutcome::NeedsUpstream {
            use_proxy_dns: false,
            qname: "captive.apple.com".to_string()
        })
    );

    // 3. Regular A query synthesizes Fake-IPv4 and registers reverse mapping.
    let a_q = build_query(0x3333, "openai.com", QTYPE_A).unwrap();
    let DnsHandleOutcome::Synthetic(a_resp) =
        engine.classify_query(&a_q, None, &cfg).expect("fake-ip")
    else {
        panic!("expected synthetic Fake-IP response");
    };
    let ips = extract_answer_ips(&a_resp);
    assert_eq!(ips.len(), 1);
    assert!(is_fake_ip(ips[0]));
    assert_eq!(
        engine.fake_ip.lookup_host(ips[0]).as_deref(),
        Some("openai.com")
    );

    // 4. Split-DNS routing when Fake-IP is disabled.
    let compiled = compile_rules(
        &[
            SourceRule::DomainSuffix {
                suffix: "cn.example".to_string(),
                target: "DIRECT".to_string(),
            },
            SourceRule::Final {
                target: "Proxy".to_string(),
            },
        ],
        &CompileOptions {
            generation: 1,
            groups: vec!["Proxy".to_string()],
            ..Default::default()
        },
    )
    .unwrap();
    let matcher = RuleMatcher::from_bytes(compiled.bytes, Some(1)).unwrap();
    let no_fake_cfg = RuntimeDnsConfig {
        fake_ip_enabled: false,
        ..cfg
    };

    let cn_q = build_query(1, "www.cn.example", QTYPE_A).unwrap();
    assert_eq!(
        engine.classify_query(&cn_q, Some(&matcher), &no_fake_cfg),
        Some(DnsHandleOutcome::NeedsUpstream {
            use_proxy_dns: false,
            qname: "www.cn.example".to_string()
        })
    );
    let global_q = build_query(2, "global.example", QTYPE_A).unwrap();
    assert_eq!(
        engine.classify_query(&global_q, Some(&matcher), &no_fake_cfg),
        Some(DnsHandleOutcome::NeedsUpstream {
            use_proxy_dns: true,
            qname: "global.example".to_string()
        })
    );
}

#[test]
fn dns_upstream_parsing_and_doh_http_body_parsing() {
    assert!(matches!(
        DnsUpstream::parse("https://1.1.1.1/dns-query"),
        Some(DnsUpstream::DoH { .. })
    ));
    assert!(matches!(
        DnsUpstream::parse("tls://1.1.1.1:853"),
        Some(DnsUpstream::DoT { .. })
    ));
    assert!(matches!(
        DnsUpstream::parse("223.5.5.5"),
        Some(DnsUpstream::Udp(_))
    ));

    let body = parse_http_dns_body(
        b"HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\n\r\nWIRE",
    )
    .expect("200 OK");
    assert_eq!(body, b"WIRE");
    assert!(parse_http_dns_body(b"HTTP/1.1 500 Internal Server Error\r\n\r\n").is_err());

    // Compression pointer self-loop MUST return None without hanging.
    let mut loop_pkt = vec![0u8; 16];
    loop_pkt[5] = 1; // QDCOUNT = 1
    loop_pkt[12] = 0xC0;
    loop_pkt[13] = 0x0C; // points to offset 12 (itself!)
    assert!(parse_question(&loop_pkt).is_none());
}

#[tokio::test]
async fn resolve_upstream_over_local_udp_dns_server() {
    let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let server_addr = server_sock.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        let (n, peer) = server_sock.recv_from(&mut buf).await.unwrap();
        let resp = build_a_response(&buf[..n], Ipv4Addr::new(93, 184, 216, 34), 60).unwrap();
        server_sock.send_to(&resp, peer).await.unwrap();
    });

    let engine = DnsEngine::new();
    let q = build_query(0x4242, "example.com", QTYPE_A).unwrap();
    let resp = engine
        .resolve_upstream(&q, &[server_addr.to_string()], None)
        .await
        .expect("udp resolve");
    assert_eq!(
        extract_answer_ips(&resp),
        vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]
    );
    server_task.await.unwrap();
}
