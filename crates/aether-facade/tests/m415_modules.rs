#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "control-plane")]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::{ControlPlaneFacade, ModuleArgumentValue, RuleAction, RuleMatchKind};

fn unique_temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aether-m415-mod-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn make_facade(tag: &str) -> (PathBuf, ControlPlaneFacade) {
    let dir = unique_temp_dir(tag);
    let data = dir.join("data");
    let shared = dir.join("shared");
    let ipc = dir.join("ipc.sock");
    let facade = ControlPlaneFacade::init(
        data.to_string_lossy().into_owned(),
        shared.to_string_lossy().into_owned(),
        ipc.to_string_lossy().into_owned(),
    )
    .expect("init facade");

    // Seed a minimal subscription so compile_and_activate publishes runtime.bin + rules.arule.
    let sub = r#"[General]
dns-server = 1.1.1.1

[Proxy]
Demo = ss, 192.0.2.1, 8388, encrypt-method=aes-256-gcm, password=secret

[Proxy Group]
Proxy = select, Demo, DIRECT

[Rule]
DOMAIN-SUFFIX,sub-rule.example,Proxy
FINAL,DIRECT
"#;
    let imported = facade
        .import_subscription(sub.to_string(), Some("Base".to_string()))
        .expect("import sub");
    facade
        .compile_and_activate(imported.profile_id)
        .expect("compile base");
    (dir, facade)
}

/// Minimal HTTP/1.1 server serving mutable path -> body responses for remote module update tests.
struct MockServer {
    base_url: String,
    routes: Arc<Mutex<std::collections::HashMap<String, String>>>,
}

impl MockServer {
    fn start(initial: Vec<(&str, &str)>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let routes = Arc::new(Mutex::new(
            initial
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<std::collections::HashMap<_, _>>(),
        ));
        let routes_bg = Arc::clone(&routes);
        thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut stream = stream;
                let mut buf = [0u8; 4096];
                let Ok(n) = stream.read(&mut buf) else {
                    continue;
                };
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let body_opt = routes_bg.lock().unwrap().get(path).cloned();
                let resp = match body_opt {
                    Some(body) => format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    ),
                    None => {
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            .to_string()
                    }
                };
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        Self {
            base_url: format!("http://{addr}"),
            routes,
        }
    }

    fn set(&self, path: &str, body: &str) {
        self.routes
            .lock()
            .unwrap()
            .insert(path.to_string(), body.to_string());
    }
}

#[test]
fn install_detail_argument_override_and_rule_priority() {
    let (_dir, facade) = make_facade("install");

    let sgmodule = r#"#!name=Privacy Guard
#!desc=Blocks telemetry
#!category=Privacy
#!arguments=blockedHost:ads.example.com
[Rule]
DOMAIN-SUFFIX,{{{blockedHost}}},REJECT
DOMAIN-SUFFIX,sub-rule.example,REJECT
[URL Rewrite]
^https://{{{blockedHost}}}/pixel - reject-200
[MITM]
hostname = %APPEND% {{{blockedHost}}}
"#;

    let mv = facade
        .install_module_text(String::new(), sgmodule.to_string(), None)
        .expect("install module");
    assert_eq!(mv.name, "Privacy Guard");

    let detail = facade.module_detail(mv.id.clone()).expect("detail");
    assert_eq!(detail.format, "surge");
    assert_eq!(detail.summary.rule_count, 2);
    assert_eq!(detail.summary.http_rule_count, 1);
    assert_eq!(detail.summary.mitm_host_count, 1);
    assert_eq!(detail.mitm_hostnames, vec!["ads.example.com"]);
    assert_eq!(detail.arguments.len(), 1);
    assert_eq!(detail.arguments[0].current_value, "ads.example.com");

    // Rule priority check: module overrides subscription (`sub-rule.example` -> REJECT),
    // while user override beats module!
    let r1 = facade
        .test_domain_rule("sub-rule.example".to_string())
        .expect("match");
    assert_eq!(r1.action, "REJECT");

    facade
        .add_user_rule(
            RuleMatchKind::DomainSuffix,
            "sub-rule.example".to_string(),
            RuleAction::Direct,
        )
        .expect("user rule");
    let r2 = facade
        .test_domain_rule("sub-rule.example".to_string())
        .expect("match");
    assert_eq!(r2.action, "DIRECT");

    // Override module argument `blockedHost` and verify both detail & compiled rule update.
    let updated_detail = facade
        .set_module_arguments(
            mv.id.clone(),
            vec![ModuleArgumentValue {
                name: "blockedHost".to_string(),
                value: "custom-ads.example.com".to_string(),
            }],
        )
        .expect("set args");
    assert_eq!(
        updated_detail.mitm_hostnames,
        vec!["custom-ads.example.com"]
    );
    let r3 = facade
        .test_domain_rule("custom-ads.example.com".to_string())
        .expect("match");
    assert_eq!(r3.action, "REJECT");
}

#[test]
fn move_module_changes_merge_order() {
    let (_dir, facade) = make_facade("move");

    let m1 = facade
        .install_module_text(
            "First".to_string(),
            "#!name=First\n[Rule]\nDOMAIN,order.example,REJECT\n".to_string(),
            None,
        )
        .expect("m1");
    let m2 = facade
        .install_module_text(
            "Second".to_string(),
            "#!name=Second\n[Rule]\nDOMAIN,order.example,DIRECT\n".to_string(),
            None,
        )
        .expect("m2");

    // Initially First is at index 0 -> REJECT wins.
    let before = facade
        .test_domain_rule("order.example".to_string())
        .expect("before");
    assert_eq!(before.action, "REJECT");

    // Move Second to index 0 -> DIRECT wins.
    let reordered = facade.move_module(m2.id.clone(), 0).expect("move");
    assert_eq!(reordered[0].id, m2.id);
    assert_eq!(reordered[1].id, m1.id);

    let after = facade
        .test_domain_rule("order.example".to_string())
        .expect("after");
    assert_eq!(after.action, "DIRECT");
}

#[test]
fn remote_module_update_guard_three_cases() {
    let (_dir, facade) = make_facade("guard");
    let srv = MockServer::start(vec![("/s1.js", "$done({});")]);
    let script_url = format!("{}/s1.js", srv.base_url);
    let mod_url = format!("{}/mod.sgmodule", srv.base_url);
    srv.set(
        "/mod.sgmodule",
        &format!(
            "#!name=RemoteMod\n[Rule]\nDOMAIN,v1.example,REJECT\n[Script]\ns1 = type=http-response,pattern=^https://api\\.example\\.com/,script-path={script_url}\n[MITM]\nhostname = %APPEND% api.example.com\n"
        ),
    );

    let mv = facade
        .install_module_from_url(mod_url, None)
        .expect("install from url");
    assert_eq!(mv.name, "RemoteMod");

    // Case 1: Rules-only update applies directly without entering PendingUpdate.
    srv.set(
        "/mod.sgmodule",
        &format!(
            "#!name=RemoteMod\n[Rule]\nDOMAIN,v1.example,REJECT\nDOMAIN,v2.example,REJECT\n[Script]\ns1 = type=http-response,pattern=^https://api\\.example\\.com/,script-path={script_url}\n[MITM]\nhostname = %APPEND% api.example.com\n"
        ),
    );
    let out1 = facade.update_module(mv.id.clone()).expect("update 1");
    assert_eq!(out1.status, "updated");
    assert!(out1.pending_update_id.is_none());
    assert_eq!(
        facade
            .test_domain_rule("v2.example".to_string())
            .unwrap()
            .action,
        "REJECT"
    );

    // Case 2: Adding a new MITM hostname holds the update in PendingUpdate.
    srv.set(
        "/mod.sgmodule",
        &format!(
            "#!name=RemoteMod\n[Rule]\nDOMAIN,v1.example,REJECT\nDOMAIN,v2.example,REJECT\n[Script]\ns1 = type=http-response,pattern=^https://api\\.example\\.com/,script-path={script_url}\n[MITM]\nhostname = %APPEND% api.example.com, bank.example.com\n"
        ),
    );
    let out2 = facade.update_module(mv.id.clone()).expect("update 2");
    assert_eq!(out2.status, "pending");
    let pid2 = out2.pending_update_id.expect("pending id");
    assert!(out2.detail.contains("bank.example.com"));
    assert!(
        facade
            .list_pending_updates()
            .unwrap()
            .iter()
            .any(|p| p.id == pid2)
    );

    // Applying the held update with override_block = true activates bank.example.com.
    facade
        .apply_pending_update(pid2, true)
        .expect("apply pending");
    let detail_after = facade.module_detail(mv.id.clone()).expect("detail");
    assert!(
        detail_after
            .mitm_hostnames
            .contains(&"bank.example.com".to_string())
    );

    // Case 3: Changing script body holds the update in PendingUpdate.
    srv.set("/s1.js", "$done({ status: 200 });");
    let out3 = facade.update_module(mv.id.clone()).expect("update 3");
    assert_eq!(out3.status, "pending");
    assert!(out3.detail.contains("s1"));
}
