#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Comprehensive unit tests covering all protocols, transports, options, and
//! error branches across URI, SIP008, Clash YAML, sing-box JSON, and Shadowrocket `.conf`.

use aether_ir::{DetectedFormat, IrError, ParseWarningCode, WarningScope, parse_subscription};
use aether_runtime::{GroupStrategy, ProtocolConfig, ProtocolKind, TransportConfig};

#[test]
fn parse_subscription_rejects_empty_and_unrecognized() {
    assert!(matches!(
        parse_subscription(""),
        Err(IrError::ParseFailed(_))
    ));
    assert!(matches!(
        parse_subscription("   \n\t  "),
        Err(IrError::ParseFailed(_))
    ));
    assert!(matches!(
        parse_subscription("not a subscription at all"),
        Err(IrError::ParseFailed(_))
    ));
    assert!(matches!(
        parse_subscription("{invalid json"),
        Err(IrError::ParseFailed(_))
    ));
    assert!(matches!(
        parse_subscription(r#"{"unknown": []}"#),
        Err(IrError::ParseFailed(_))
    ));
}

#[test]
fn uri_all_transports_legacy_ss_and_error_branches() {
    let input = "\
# transports & edge options
vless://u1@a.example.com:443?type=ws&path=/ws&host=ws.example.com&security=tls&alpn=h2,http/1.1&allowInsecure=1#vless-ws
vless://u2@a.example.com:443?type=grpc&serviceName=svc&authority=auth&security=none#vless-grpc
vless://u3@a.example.com:443?type=httpupgrade&path=/up&host=up.example.com#vless-up
vless://u4@a.example.com:443?type=h2&path=/h2&host=h2a.example.com,h2b.example.com#vless-h2
vless://u5@a.example.com:443?type=quic#vless-quic
ss://YWVzLTI1Ni1nY206cGFzc0AxOTguNTEuMTAwLjE6ODM4OA#legacy-ss
ss://aes-256-gcm:pass@198.51.100.2:8388?plugin=obfs-local;obfs=tls#ss-plugin
ss://rc4-md5:pass@198.51.100.3:8388#ss-weak
ss://!!!badb64!!!@198.51.100.4:8388#ss-bad-b64
ss://YWVzLTI1Ni1nY20@198.51.100.5:8388#ss-no-colon
ss://!!!badlegacy!!!#ss-bad-legacy
ss://bm9hdHNpZ24=#ss-legacy-no-at
ss://bm9jb2xvbkAxOTguNTEuMTAwLjE6ODM4OA#ss-legacy-no-colon
hysteria2://pw@hy.example.com:443?obfs=none&upmbps=50&downmbps=100&mport=20000-30000#hy2-opts
hysteria2://@hy.example.com:443#hy2-no-pw
trojan://@tr.example.com:443#tr-no-pw
tuic://u1:p1@tu.example.com:443?udp_relay_mode=native&reduce_rtt=true#tuic-ok
tuic://onlyuuid@tu.example.com:443#tuic-no-pw
tuic://tu.example.com:443#tuic-no-ui
tuic://:@tu.example.com:443#tuic-empty
wireguard://priv@wg.example.com:51820?publickey=pub&psk=mypsk&address=10.0.0.2/32,fd00::2/128&mtu=1280&reserved=1,2,3#wg-full
wireguard://@wg.example.com:51820?publickey=pub#wg-no-priv
wireguard://priv@wg.example.com:51820#wg-no-pub
socks5://192.0.2.1:1080#socks-no-auth
socks5://useronly@192.0.2.2:1080#socks-user-only
https://u:p@192.0.2.3:8443#https-proxy
anytls://@192.0.2.4:443#anytls-no-pw
not-a-uri-line
";
    let out = parse_subscription(input).expect("parse uri mix");
    assert_eq!(out.detected_format, DetectedFormat::UriList);
    assert!(out.profile.nodes.len() >= 12);
    assert!(
        out.warnings
            .iter()
            .any(|w| w.code == ParseWarningCode::UnsupportedOption)
    );
    assert!(
        out.warnings
            .iter()
            .any(|w| w.code == ParseWarningCode::InvalidBase64)
    );
    assert!(
        out.warnings
            .iter()
            .any(|w| w.code == ParseWarningCode::MissingField)
    );
    assert!(
        out.warnings
            .iter()
            .any(|w| w.code == ParseWarningCode::UnknownScheme)
    );

    // Check VMess variants (grpc, h2, quic, non-tls, missing fields, invalid address, bad port, non-object JSON).
    let vmess_cases = [
        r#"{"v":"2","ps":"vm-grpc","add":"v.example.com","port":443,"id":"u1","aid":0,"net":"grpc","path":"svc","host":"h","tls":"tls","alpn":"h2","fp":"chrome"}"#,
        r#"{"v":"2","ps":"vm-h2","add":"v.example.com","port":"444","id":"u2","aid":"1","net":"h2","path":"/h2","host":"h2.example.com"}"#,
        r#"{"v":"2","ps":"vm-quic","add":"v.example.com","port":445,"id":"u3","net":"quic"}"#,
        r#"{"v":"2","ps":"vm-tcp","add":"v.example.com","port":446,"id":"u4","net":"tcp"}"#,
        r#"{"v":"2","ps":"vm-noadd","port":443,"id":"u5"}"#,
        r#"{"v":"2","ps":"vm-badadd","add":"bad host","port":443,"id":"u6"}"#,
        r#"{"v":"2","ps":"vm-badport","add":"v.example.com","port":0,"id":"u7"}"#,
        r#"{"v":"2","ps":"vm-noid","add":"v.example.com","port":443}"#,
        r#"[1,2,3]"#,
    ];
    let mut vmess_lines = String::new();
    for raw in vmess_cases {
        vmess_lines.push_str("vmess://");
        vmess_lines.push_str(&encode_b64(raw.as_bytes()));
        vmess_lines.push('\n');
    }
    let vm_out = parse_subscription(&vmess_lines).expect("vmess variants");
    assert_eq!(vm_out.profile.nodes.len(), 4);
    assert_eq!(vm_out.warnings.len(), 5);
}

#[test]
fn sip008_error_and_duplicate_branches() {
    let json = r#"{
        "version": 1,
        "servers": [
            "not-an-object",
            {"remarks": "No Server", "server_port": 8388, "password": "p", "method": "aes-256-gcm"},
            {"remarks": "Int Server", "server": 123, "server_port": 8388, "password": "p", "method": "aes-256-gcm"},
            {"remarks": "No Port", "server": "198.51.100.1", "password": "p", "method": "aes-256-gcm"},
            {"remarks": "No Method", "server": "198.51.100.1", "server_port": 8388, "password": "p"},
            {"id": "s1", "remarks": "OK1", "server": "198.51.100.1", "server_port": 8388, "password": "p", "method": "aes-256-gcm", "plugin": "v2ray-plugin", "plugin_opts": "tls"},
            {"id": "s2", "remarks": "Dup", "server": "198.51.100.1", "server_port": 8388, "password": "p", "method": "aes-256-gcm"}
        ]
    }"#;
    let out = parse_subscription(json).expect("sip008");
    assert_eq!(out.detected_format, DetectedFormat::Sip008);
    assert_eq!(out.profile.nodes.len(), 1);
    assert_eq!(out.warnings.len(), 6);
    assert!(
        out.warnings
            .iter()
            .any(|w| w.code == ParseWarningCode::InvalidJson)
    );
    assert!(
        out.warnings
            .iter()
            .any(|w| w.code == ParseWarningCode::DuplicateNode)
    );
}

#[test]
fn clash_all_protocols_transports_groups_and_errors() {
    let yaml = r#"
proxies:
  - "not-a-map"
  - {name: "NoType", server: a.example.com, port: 443}
  - {name: "NoServer", type: trojan, port: 443, password: p}
  - {name: "IntServer", type: trojan, server: 123, port: 443, password: p}
  - {name: "NoPort", type: trojan, server: a.example.com, password: p}
  - {name: "WeakSS", type: ss, server: a.example.com, port: 8388, cipher: rc4-md5, password: p}
  - {name: "BadHy2Obfs", type: hysteria2, server: a.example.com, port: 443, password: p, obfs: bad}
  - name: "VMess WS"
    type: vmess
    server: vm.example.com
    port: "443"
    uuid: u-vmess
    alterId: 0
    cipher: auto
    network: ws
    tls: true
    skip-cert-verify: true
    alpn: [h2]
    ws-opts:
      path: /ws
      max-early-data: 2048
      early-data-header-name: Sec-WebSocket-Protocol
      headers:
        Host: vm.example.com
  - name: "TUIC"
    type: tuic
    server: tuic.example.com
    port: 443
    uuid: u-tuic
    password: pw
    congestion-controller: bbr
    udp-relay-mode: native
    reduce-rtt: true
  - name: "WG Full"
    type: wireguard
    server: wg.example.com
    port: 51820
    private-key: priv
    public-key: pub
    pre-shared-key: psk
    ip: 10.0.0.2
    ipv6: fd00::2
    reserved: [1, 2, 3]
    mtu: 1280
  - name: "Socks5 GRPC"
    type: socks5
    server: s5.example.com
    port: 1080
    username: u
    password: p
    network: grpc
    grpc-opts:
      grpc-service-name: svc
  - name: "HTTP H2"
    type: http
    server: h2.example.com
    port: 8080
    network: h2
    h2-opts:
      path: /h2
      host: [h2.example.com]
  - name: "AnyTLS"
    type: anytls
    server: any.example.com
    port: 443
    password: pw
    idle-session-check-interval: 30
    idle-session-timeout: 60
    min-idle-session: 2
  - name: "Hy2 None Obfs"
    type: hy2
    server: hy2.example.com
    port: 443
    password: pw
    obfs: none
    up: 50
    down: 100
    ports: 20000-30000
    hop-interval: 30
proxy-groups:
  - "not-a-map"
  - {type: select, proxies: [DIRECT]}
  - {name: "NoTypeGroup", proxies: [DIRECT]}
  - {name: "LB", type: load-balance, proxies: ["VMess WS", "TUIC", DIRECT, REJECT, REJECT-DROP]}
rules:
  - 12345
  - PROCESS-NAME,curl,DIRECT
  - MATCH
"#;
    let out = parse_subscription(yaml).expect("clash full");
    assert_eq!(out.detected_format, DetectedFormat::Clash);
    assert_eq!(out.profile.nodes.len(), 7);
    assert_eq!(out.profile.groups.len(), 1);
    assert_eq!(out.profile.groups[0].strategy, GroupStrategy::LoadBalance);
    assert_eq!(out.profile.rules.len(), 1);
    assert!(out.warnings.iter().any(|w| w.scope == WarningScope::Group));
    assert!(out.warnings.iter().any(|w| w.scope == WarningScope::Rule));
}

#[test]
fn singbox_all_protocols_transports_and_errors() {
    let json = r#"{
        "outbounds": [
            "not-an-object",
            {"tag": "NoType"},
            {"type": "selector"},
            {"type": "trojan", "tag": "NoServer", "server_port": 443, "password": "p"},
            {"type": "trojan", "tag": "IntServer", "server": 123, "server_port": 443, "password": "p"},
            {"type": "trojan", "tag": "BadServer", "server": "bad host", "server_port": 443, "password": "p"},
            {"type": "trojan", "tag": "NoPort", "server": "a.example.com", "password": "p"},
            {"type": "shadowsocks", "tag": "WeakSS", "server": "a.example.com", "server_port": 8388, "method": "rc4-md5", "password": "p"},
            {"type": "hysteria2", "tag": "BadObfs", "server": "a.example.com", "server_port": 443, "password": "p", "obfs": {"type": "unknown"}},
            {"type": "vmess", "tag": "VM", "server": "vm.example.com", "server_port": 443, "uuid": "u1", "alter_id": 0, "security": "auto", "transport": {"type": "ws", "path": "/ws", "headers": {"Host": "vm.example.com"}, "max_early_data": 2048, "early_data_header_name": "ED"}, "tls": {"enabled": true, "server_name": "vm.example.com", "alpn": ["h2"], "insecure": true}},
            {"type": "tuic", "tag": "TU", "server": "tu.example.com", "server_port": 443, "uuid": "u2", "password": "p", "congestion_control": "bbr", "udp_relay_mode": "native", "zero_rtt_handshake": true},
            {"type": "wireguard", "tag": "WG", "server": "wg.example.com", "server_port": 51820, "private_key": "priv", "peer_public_key": "pub", "pre_shared_key": "psk", "local_address": ["10.0.0.2/32"], "mtu": 1280},
            {"type": "socks", "tag": "S5", "server": "s5.example.com", "server_port": 1080, "username": "u", "password": "p", "transport": {"type": "grpc", "service_name": "svc"}},
            {"type": "http", "tag": "HT", "server": "ht.example.com", "server_port": 8080, "transport": {"type": "httpupgrade", "path": "/up", "host": "ht.example.com"}},
            {"type": "anytls", "tag": "AT", "server": "at.example.com", "server_port": 443, "password": "p", "transport": {"type": "http", "path": "/h2", "host": ["at.example.com"]}},
            {"type": "trojan", "tag": "TQ", "server": "tq.example.com", "server_port": 443, "password": "p", "transport": {"type": "quic"}},
            {"type": "urltest", "tag": "UT1", "outbounds": ["VM", "direct", "block", "dns-out"], "url": "https://example.com", "interval": "1h"},
            {"type": "urltest", "tag": "UT2", "outbounds": ["UT1", "DIRECT"], "interval": "300s"},
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"},
            {"type": "dns", "tag": "dns-out"}
        ]
    }"#;
    let out = parse_subscription(json).expect("singbox full");
    assert_eq!(out.detected_format, DetectedFormat::SingBox);
    assert_eq!(out.profile.nodes.len(), 7);
    assert_eq!(out.profile.groups.len(), 2);
    assert_eq!(out.profile.groups[0].interval_secs, Some(3600));
    assert_eq!(out.profile.groups[1].interval_secs, Some(300));
    assert!(matches!(
        out.profile.nodes[0].transport,
        TransportConfig::Ws { .. }
    ));
}

#[test]
fn shadowrocket_all_protocols_general_and_errors() {
    let conf = r#"
[General]
dns-server = system, 223.5.5.5, 1.1.1.1
skip-proxy = 192.168.0.0/16, *.local

[MITM]
enable = true

[Proxy]
MissingEquals
NoType =
BadHost = trojan, bad host, 443, password=p
NoPort = trojan, 198.51.100.1
WeakSS = ss, 198.51.100.2, 8388, encrypt-method=rc4-md5, password=p
VL = vless, 198.51.100.3, 443, uuid=u1, flow=xtls-rprx-vision, tls=true, skip-cert-verify=true
VM = vmess, 198.51.100.4, 443, uuid=u2, alterid=0, encrypt-method=auto
HY = hysteria2, 198.51.100.5, 443, password=p, obfs=salamander, obfs-password=op
TU = tuic, 198.51.100.6, 443, uuid=u3, password=p, congestion-control=bbr, udp-relay-mode=native
WG = wireguard, 198.51.100.7, 51820, private-key=priv, public-key=pub, pre-shared-key=psk, mtu=1280
HT = https, 198.51.100.8, 443, user1, pass1
AT = anytls, 198.51.100.9, 443, password=p
DupVL = vless, 198.51.100.3, 443, uuid=u1

[Proxy Group]
BadGroupLine
NoTypeGroup =
UnsupportedGroup = relay, VL
FB = fallback, VL, VM, DIRECT, MissingMember
LB = load-balance, FB, HY, interval=120

[Rule]
DOMAIN,a.example.com,FB
AND,((DOMAIN,a.example.com),(NETWORK,UDP)),REJECT
AND,
DST-PORT,443,DIRECT
DST-PORT,443
FINAL,DIRECT
"#;
    let out = parse_subscription(conf).expect("shadowrocket full");
    assert_eq!(out.detected_format, DetectedFormat::ShadowrocketConf);
    assert_eq!(out.profile.nodes.len(), 7);
    assert_eq!(out.profile.groups.len(), 2);
    assert_eq!(out.profile.dns.direct_servers, vec!["223.5.5.5", "1.1.1.1"]);
    // 2 skip-proxy rules + 4 valid [Rule] entries
    assert_eq!(out.profile.rules.len(), 6);
    assert_eq!(out.profile.nodes[0].protocol_kind(), ProtocolKind::Vless);
    assert!(matches!(
        out.profile.nodes[5].protocol,
        ProtocolConfig::Http { .. }
    ));
}

fn encode_b64(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = chunk.get(1).copied().unwrap_or(0) as u32;
        let b2 = chunk.get(2).copied().unwrap_or(0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
