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

    facade.stop_wifi_upload().unwrap();
    let _ = std::fs::remove_dir_all(&base);
}
