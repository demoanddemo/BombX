//! Phase S1 integration tests: local config files, Shadowrocket modules (`#!name=`/`#!desc=`),
//! and LAN Wi-Fi Upload HTTP server (`GET /` + `POST /upload`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "control-plane")]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::ControlPlaneFacade;

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("aether-s1-{tag}-{}-{nanos}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn s1_config_files_modules_and_wifi_upload_e2e() {
    let base = unique_temp_dir("all");
    let facade = ControlPlaneFacade::init(
        base.join("data").to_string_lossy().to_string(),
        base.join("shared").to_string_lossy().to_string(),
        base.join("ipc.sock").to_string_lossy().to_string(),
    )
    .unwrap();

    // 1. Reset default config & verify list_config_files + raw content.
    let def = facade.reset_default_config().unwrap();
    assert_eq!(def.name, "default.conf");
    assert!(def.is_default);
    assert!(def.is_active);
    let raw = facade
        .get_config_raw_content(def.profile_id.clone())
        .unwrap();
    assert!(raw.contains("[Rule]"));
    assert_eq!(facade.list_config_files().unwrap().len(), 1);

    // 2. Save a Shadowrocket-style module and verify its [Rule] affects test_domain_rule.
    let mod_text = "#!name=AdBlock\n#!desc=Block sample ad domain\n\n[Rule]\nDOMAIN-SUFFIX,adblock.test,REJECT\n";
    let m = facade.save_module(None, mod_text.into(), None).unwrap();
    assert_eq!(m.name, "AdBlock");
    assert_eq!(m.description, "Block sample ad domain");
    assert!(m.enabled);

    let hit = facade
        .test_domain_rule("banner.adblock.test".into())
        .unwrap();
    assert_eq!(hit.action, "REJECT");

    // Disable module -> rule no longer rejects.
    facade.set_module_enabled(m.id.clone(), false).unwrap();
    let miss = facade
        .test_domain_rule("banner.adblock.test".into())
        .unwrap();
    assert_eq!(miss.action, "DIRECT");

    facade.delete_module(m.id).unwrap();
    assert!(facade.list_modules().unwrap().is_empty());

    // 3. Start Wi-Fi Upload server on ephemeral port (0), test GET / and POST /upload.
    let url = facade.start_wifi_upload(0).unwrap();
    assert!(url.starts_with("http://") && url.ends_with('/'));
    let port_str = url.trim_end_matches('/').rsplit(':').next().unwrap();
    let port: u16 = port_str.parse().unwrap();

    // GET /
    {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("200 OK") && resp.contains("BombX Wi-Fi"));
    }

    // POST /upload with a valid proxy URI config
    {
        let body = "trojan://pass@127.0.0.1:443?sni=example.com#WifiNode\n";
        let req = format!(
            "POST /upload HTTP/1.1\r\nHost: localhost\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.write_all(req.as_bytes()).unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(resp.contains("200 OK") && resp.contains("Uploaded & imported"));
    }

    assert!(facade.list_config_files().unwrap().len() >= 2);
    assert_eq!(facade.list_nodes(None).unwrap().len(), 1);

    // 4. Shadowrocket Config vs Nodes separation regression test:
    // Activating default.conf or a rules-only Shadowrocket `.conf` (no [Proxy] section)
    // MUST preserve the user's proxy nodes and compile `FINAL,PROXY` to ProxyGroup(0).
    let def2 = facade.reset_default_config().unwrap();
    assert!(def2.is_active);
    assert_eq!(
        facade.list_nodes(None).unwrap().len(),
        1,
        "reset_default_config must NOT wipe out user's proxy nodes"
    );
    let tw = facade.test_domain_rule("twitter.com".into()).unwrap();
    assert_eq!(tw.action.to_ascii_uppercase(), "PROXY");
    let cn = facade.test_domain_rule("baidu.com".into()).unwrap();
    assert_eq!(cn.action, "DIRECT");

    // Import a rules-only Shadowrocket `.conf` without [Proxy] section
    let sr_rules_only = "[General]\nbypass-system = true\n\n[Rule]\nDOMAIN-SUFFIX,openai.com,PROXY\nDOMAIN-SUFFIX,cn,DIRECT\nFINAL,PROXY\n";
    let rep = facade
        .import_subscription(sr_rules_only.to_string(), Some("custom.conf".into()))
        .unwrap();
    let summary = facade.activate_config_file(rep.profile_id).unwrap();
    assert!(summary.runtime_bytes > 0);
    assert_eq!(
        facade.list_nodes(None).unwrap().len(),
        1,
        "activating rules-only .conf must keep active proxy nodes"
    );

    // Verify compiled rules.arule actually maps twitter.com & openai.com to ProxyGroup(0)
    let current = std::fs::read_to_string(base.join("shared/current")).unwrap();
    let gen_dir = base.join("shared").join(current.trim());
    let arule_bytes = std::fs::read(gen_dir.join("rules.arule")).unwrap();
    let matcher = aether_rules::RuleMatcher::from_bytes(arule_bytes, None).unwrap();
    match matcher.decide(Some("api.openai.com"), None) {
        aether_rules::MatchDecision::Decided(hit) => {
            assert_eq!(hit.action, aether_rules::Action::ProxyGroup(0));
        }
        other => panic!("expected ProxyGroup(0) for api.openai.com, got {other:?}"),
    }
    match matcher.decide(Some("example.cn"), None) {
        aether_rules::MatchDecision::Decided(hit) => {
            assert_eq!(hit.action, aether_rules::Action::Direct);
        }
        other => panic!("expected Direct for example.cn, got {other:?}"),
    }

    facade.stop_wifi_upload().unwrap();
    let _ = std::fs::remove_dir_all(&base);
}
