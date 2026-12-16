//! M3.6 Phase B integration tests:
//! - Rule manager (`list_rules`, `add_user_rule`, `delete_user_rule`)
//! - Live domain rule-match tester (`test_domain_rule`)
//! - Remote `RULE-SET` HTTP fetch + parse + domain match
//! - Custom `[Host]` CRUD (`set_host_mapping`, `list_host_mappings`, `delete_host_mapping`)
//! - Daily traffic history (`get_daily_traffic`)
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "control-plane")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::{ControlPlaneFacade, RoutingMode, RuleAction, RuleMatchKind};

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("aether-m36-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn m36_rules_tester_remote_ruleset_hosts_and_traffic() {
    let base = unique_temp_dir("full");
    let data_dir = base.join("data");
    let shared_dir = base.join("shared");
    let ipc_ep = base.join("ipc.sock");

    // Local HTTP server serving a remote RULE-SET payload.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let _srv = std::thread::spawn(move || {
        if let Ok((mut sock, _)) = listener.accept() {
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf);
            let body = "payload:\n  - '+.twitter.com'\n  - 'DOMAIN-SUFFIX,x.com'\n  - 'DOMAIN,api.github.com'\n";
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes());
            let _ = sock.flush();
        }
    });

    let facade = ControlPlaneFacade::init(
        data_dir.to_string_lossy().to_string(),
        shared_dir.to_string_lossy().to_string(),
        ipc_ep.to_string_lossy().to_string(),
    )
    .unwrap();

    // Import a minimal Clash profile referencing RULE-SET,Social,Proxy.
    let clash_yaml = r#"
proxies:
  - name: JP-1
    type: trojan
    server: 127.0.0.1
    port: 443
    password: secret
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - JP-1
rules:
  - RULE-SET,Social,Proxy
  - DOMAIN-SUFFIX,cn,DIRECT
  - MATCH,Proxy
"#;
    let rep = facade
        .import_subscription(clash_yaml.to_string(), None)
        .unwrap();
    facade.compile_and_activate(rep.profile_id).unwrap();

    // 1. Fetch remote RULE-SET and verify domain tester matches it.
    let count = facade
        .fetch_remote_ruleset(
            format!("http://127.0.0.1:{port}/social.yaml"),
            "Social".into(),
        )
        .unwrap();
    assert_eq!(count, 3);

    let res_x = facade.test_domain_rule("api.x.com".into()).unwrap();
    assert_eq!(res_x.matched_rule, "RULE-SET,Social");
    assert_eq!(res_x.action, "Proxy");

    let res_cn = facade.test_domain_rule("www.baidu.cn".into()).unwrap();
    assert_eq!(res_cn.action, "DIRECT");

    // 2. Add user override rule (takes priority over subscription rules) and verify.
    let rule_id = facade
        .add_user_rule(
            RuleMatchKind::DomainSuffix,
            "ads.example.com".into(),
            RuleAction::Reject,
        )
        .unwrap();
    let res_ads = facade
        .test_domain_rule("track.ads.example.com".into())
        .unwrap();
    assert_eq!(res_ads.action, "REJECT");

    let rules = facade.list_rules().unwrap();
    assert!(rules.iter().any(|r| r.id == rule_id && r.is_user_override));

    // Delete user rule and verify it's gone.
    facade.delete_user_rule(rule_id).unwrap();
    let res_ads_after = facade
        .test_domain_rule("track.ads.example.com".into())
        .unwrap();
    assert_eq!(res_ads_after.action, "Proxy");

    // 3. RoutingMode::Direct overrides rule tester output.
    facade.set_routing_mode(RoutingMode::Direct).unwrap();
    let res_direct = facade.test_domain_rule("api.x.com".into()).unwrap();
    assert_eq!(res_direct.action, "DIRECT");

    // 4. Custom [Host] mappings CRUD.
    facade
        .set_host_mapping("nas.local".into(), "192.168.1.10".into())
        .unwrap();
    let hosts = facade.list_host_mappings().unwrap();
    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0].domain, "nas.local");
    assert_eq!(hosts[0].ip, "192.168.1.10");
    facade.delete_host_mapping("nas.local".into()).unwrap();
    assert!(facade.list_host_mappings().unwrap().is_empty());

    // 5. Daily traffic API works cleanly.
    let traffic = facade.get_daily_traffic(7).unwrap();
    assert!(traffic.is_empty());

    let _ = std::fs::remove_dir_all(&base);
}
