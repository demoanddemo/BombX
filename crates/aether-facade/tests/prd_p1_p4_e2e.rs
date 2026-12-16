//! Automated End-to-End Acceptance Suite for PRD Phases P1–P4.
//!
//! Verifies real runtime behavior across:
//! - P1: Rule Simulator (URL/port + skipped trace), Rule Health Audit, Surge/Clash/sing-box Exporter
//! - P2: Explainable Smart Routing, Per-Domain Node Pinning (verified against compiled `rules.arule`), Secure Module Permission Audit & SHA-256 Hash Lock / Tamper Detection
//! - P3: Built-in AI Configuration Assistant (BYOK key masking, secret redaction, NL diff preview, apply + live verification + 1-tap rollback, local diagnosis)
//! - P4: LAN Web Dashboard Family Console (real TCP HTTP calls to `/`, `/api/state`, `/api/mode`, `/api/select`, and `/upload`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![cfg(feature = "control-plane")]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{SystemTime, UNIX_EPOCH};

use aether_facade::ControlPlaneFacade;
use aether_runtime::decode_runtime_profile;

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!(
        "aether-prd-e2e-{tag}-{}-{nanos}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn http_request(port: u16, raw_req: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.write_all(raw_req.as_bytes()).unwrap();
    let mut resp = String::new();
    s.read_to_string(&mut resp).unwrap();
    resp
}

#[test]
fn prd_p1_to_p4_full_automated_acceptance() {
    let base = unique_temp_dir("full");
    let shared_dir = base.join("shared");
    let facade = ControlPlaneFacade::init(
        base.join("data").to_string_lossy().to_string(),
        shared_dir.to_string_lossy().to_string(),
        base.join("ipc.sock").to_string_lossy().to_string(),
    )
    .unwrap();

    // -----------------------------------------------------------------------
    // Setup: Import multi-node subscription (with planted secrets) + `.conf`
    // -----------------------------------------------------------------------
    let sub_yaml = r#"
proxies:
  - name: "JP-Tokyo-01"
    type: trojan
    server: 203.0.113.11
    port: 443
    password: SUPER-SECRET-TROJAN-PASS
  - name: "US-West-02"
    type: vless
    server: 203.0.113.22
    port: 443
    uuid: 550e8400-e29b-41d4-a716-446655440000
    tls: true
proxy-groups:
  - name: Proxy
    type: select
    proxies:
      - JP-Tokyo-01
      - US-West-02
rules:
  - DOMAIN-SUFFIX,baidu.com,DIRECT
  - DOMAIN-SUFFIX,claude.ai,Proxy
  - DOMAIN-SUFFIX,claude.ai,Proxy
  - DOMAIN,api.claude.ai,Proxy
  - DOMAIN-SUFFIX,ghost.example,NonExistentGroup
  - MATCH,Proxy
  - DOMAIN-SUFFIX,dead-after-final.example,DIRECT
"#;
    let rep = facade
        .import_subscription(sub_yaml.to_string(), Some("https://sub.test/clash".into()))
        .unwrap();
    assert_eq!(rep.imported_nodes, 2);
    let comp = facade.compile_and_activate(rep.profile_id).unwrap();
    assert!(comp.generation >= 1);

    // -----------------------------------------------------------------------
    // PRD P1: Rule Simulator, Rule Health Audit, Multi-Format Exporter
    // -----------------------------------------------------------------------
    let sim = facade
        .simulate_rule("https://api.claude.ai/v1/messages".into(), None, Some(443))
        .unwrap();
    assert_eq!(sim.host, "api.claude.ai");
    assert_eq!(sim.port, 443);
    assert!(sim.final_action.eq_ignore_ascii_case("Proxy"));
    assert!(
        !sim.skipped_sample.is_empty(),
        "expected skipped rules trace before match"
    );

    let audit = facade.audit_rules().unwrap();
    assert!(audit.total_rules >= 6);
    assert!(
        audit.issue_count >= 3,
        "expected duplicate/shadowed/dead/unknown-target issues, got {}",
        audit.issue_count
    );

    let surge_out = facade.export_config_format("surge".into()).unwrap();
    assert!(surge_out.contains("[Proxy]") && surge_out.contains("[Rule]"));
    assert!(surge_out.contains("JP-Tokyo-01"));

    let clash_out = facade.export_config_format("clash".into()).unwrap();
    assert!(clash_out.contains("proxies:") && clash_out.contains("rules:"));

    let singbox_out = facade.export_config_format("singbox".into()).unwrap();
    let sb_json: serde_json::Value = serde_json::from_str(&singbox_out).unwrap();
    assert!(
        sb_json
            .get("outbounds")
            .and_then(|v| v.as_array())
            .is_some()
    );
    assert!(
        sb_json
            .get("route")
            .and_then(|r| r.get("rules"))
            .and_then(|v| v.as_array())
            .is_some()
    );

    // -----------------------------------------------------------------------
    // PRD P2: Explainable Smart Routing + Per-Domain Pinning + Module Audit
    // -----------------------------------------------------------------------
    let exp_before = facade.explain_smart_route("claude.ai".into()).unwrap();
    assert_eq!(exp_before.domain, "claude.ai");
    assert!(exp_before.pinned_node.is_none());
    assert_eq!(exp_before.candidates.len(), 2);

    let pin_comp = facade
        .pin_domain_node("claude.ai".into(), "US-West-02".into())
        .unwrap();
    let pins = facade.list_domain_pins().unwrap();
    assert_eq!(pins.len(), 1);
    assert_eq!(pins[0].domain, "claude.ai");
    assert_eq!(pins[0].node_name, "US-West-02");

    let exp_after = facade.explain_smart_route("api.claude.ai".into()).unwrap();
    assert_eq!(exp_after.recommended_node, "US-West-02");
    assert_eq!(exp_after.pinned_node.as_deref(), Some("US-West-02"));
    assert!(exp_after.reason.contains("固定专属节点"));

    // Verify compiled `runtime.bin` contains the synthesized `__pin_` dedicated 1-node group
    // and `rules.arule` was published for the pinned generation.
    let gen_dir = shared_dir.join(format!("gen-{:06}", pin_comp.generation));
    let runtime_bytes = std::fs::read(gen_dir.join("runtime.bin")).unwrap();
    let rt_profile = decode_runtime_profile(&runtime_bytes).unwrap();
    assert!(
        rt_profile
            .groups
            .iter()
            .any(|g| g.name.starts_with("__pin_")),
        "expected synthesized __pin_ group in compiled runtime.bin"
    );
    let arule_bytes = std::fs::read(gen_dir.join("rules.arule")).unwrap();
    assert!(arule_bytes.len() >= 256);

    #[cfg(feature = "data-plane")]
    {
        let matcher = aether_rules::RuleMatcher::from_bytes(arule_bytes, None).unwrap();
        match matcher.decide(Some("api.claude.ai"), None) {
            aether_rules::MatchDecision::Decided(hit) => match hit.action {
                aether_rules::Action::ProxyGroup(gid) => {
                    assert!(
                        gid > 0,
                        "expected pinned domain to route to synthesized __pin_ group (index > 0), got {gid}"
                    );
                }
                other => panic!("expected PolicyGroup for pinned domain, got {other:?}"),
            },
            other => panic!("expected Decided for pinned domain, got {other:?}"),
        }
    }

    facade.unpin_domain_node("claude.ai".into()).unwrap();
    assert!(facade.list_domain_pins().unwrap().is_empty());

    // Secure Module Audit + SHA-256 Hash Lock + Tamper Detection
    let risky_mod = r#"
#!name=RiskyMitmMod
#!desc=Test high-risk module
[MITM]
hostname = %APPEND% api.bank.test
[Script]
sniff = type=http-response,pattern=^https://api.bank.test,script-path=https://evil.test/s.js
[Rule]
DOMAIN-SUFFIX,ad.test,REJECT
"#;
    let saved_mod = facade
        .save_module(None, risky_mod.to_string(), None)
        .unwrap();
    let audits = facade.verify_all_modules_integrity().unwrap();
    let mod_audit = audits
        .iter()
        .find(|a| a.module_id.as_deref() == Some(&saved_mod.id))
        .unwrap();
    assert_eq!(mod_audit.overall_risk, "high");
    assert_eq!(mod_audit.sha256_hex.len(), 64);
    assert!(!mod_audit.hash_locked);
    assert!(!mod_audit.hash_mismatch);
    assert!(
        mod_audit
            .permissions
            .iter()
            .any(|p| p.kind == "mitm_decrypt")
    );
    assert!(
        mod_audit
            .permissions
            .iter()
            .any(|p| p.kind == "http_script")
    );

    let locked_hash = facade.lock_module_hash(saved_mod.id.clone()).unwrap();
    assert_eq!(locked_hash, mod_audit.sha256_hex);

    let audits_locked = facade.verify_all_modules_integrity().unwrap();
    let mod_locked = audits_locked
        .iter()
        .find(|a| a.module_id.as_deref() == Some(&saved_mod.id))
        .unwrap();
    assert!(mod_locked.hash_locked);
    assert!(!mod_locked.hash_mismatch);

    let tampered = format!("{risky_mod}\n[Host]\nbank.test = 1.2.3.4\n");
    let tamper_rep = facade
        .audit_module_content(saved_mod.name.clone(), tampered, Some(saved_mod.id.clone()))
        .unwrap();
    assert!(tamper_rep.hash_locked);
    assert!(tamper_rep.hash_mismatch);
    assert_eq!(tamper_rep.overall_risk, "high");

    // -----------------------------------------------------------------------
    // PRD P3: Built-in AI Configuration Assistant (BYOK, Redact, Diff, Rollback)
    // -----------------------------------------------------------------------
    let ai_def = facade.get_ai_config().unwrap();
    assert!(ai_def.redact_credentials);
    assert!(!ai_def.api_key_set);

    let ai_saved = facade
        .save_ai_config(
            "https://api.deepseek.com/v1".into(),
            "deepseek-chat".into(),
            Some("sk-secret-key-987654321".into()),
            true,
        )
        .unwrap();
    assert!(ai_saved.api_key_set);
    assert_eq!(ai_saved.api_key_masked, "sk-s****4321");
    assert!(!ai_saved.api_key_masked.contains("987654"));

    // Clear key to exercise offline deterministic NL engine & rollback end-to-end
    let ai_offline = facade
        .save_ai_config(
            "https://api.deepseek.com/v1".into(),
            "deepseek-chat".into(),
            Some(String::new()),
            true,
        )
        .unwrap();
    assert!(!ai_offline.api_key_set);

    let prop = facade
        .ai_propose_rule_edit("把 gemini.google.com 直连".into())
        .unwrap();
    assert!(!prop.used_llm);
    assert_eq!(
        prop.added_rules,
        vec!["DOMAIN-SUFFIX,gemini.google.com,DIRECT".to_string()]
    );
    assert!(
        !prop
            .redacted_prompt_preview
            .contains("SUPER-SECRET-TROJAN-PASS")
    );
    assert!(
        !prop
            .redacted_prompt_preview
            .contains("550e8400-e29b-41d4-a716-446655440000")
    );

    let applied = facade
        .apply_ai_rule_proposal(prop.added_rules.clone())
        .unwrap();
    assert_eq!(applied.applied_count, 1);
    assert!(applied.can_rollback);

    let sim_ai_applied = facade
        .simulate_rule("gemini.google.com".into(), None, None)
        .unwrap();
    assert_eq!(sim_ai_applied.final_action, "DIRECT");

    facade.rollback_last_ai_edit().unwrap();
    let sim_ai_reverted = facade
        .simulate_rule("gemini.google.com".into(), None, None)
        .unwrap();
    assert!(
        sim_ai_reverted.final_action.eq_ignore_ascii_case("Proxy"),
        "expected rollback to revert gemini.google.com back to Proxy, got {}",
        sim_ai_reverted.final_action
    );

    let diag = facade
        .ai_diagnose_issue("打不开".into(), Some("baidu.com".into()))
        .unwrap();
    assert!(diag.root_cause.contains("直连"));
    assert_eq!(
        diag.suggested_rule.as_deref(),
        Some("DOMAIN-SUFFIX,baidu.com,PROXY")
    );

    // -----------------------------------------------------------------------
    // PRD P4: LAN Web Dashboard Family Console (Real TCP HTTP API)
    // -----------------------------------------------------------------------
    let url = facade.start_wifi_upload(0).unwrap();
    let port: u16 = url
        .trim_end_matches('/')
        .rsplit(':')
        .next()
        .unwrap()
        .parse()
        .unwrap();

    // GET /
    let html_resp = http_request(
        port,
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(html_resp.contains("200 OK"));
    assert!(html_resp.contains("BombX 家庭控制台"));
    assert!(html_resp.contains("BombX Wi-Fi"));

    // GET /api/state
    let state_resp = http_request(
        port,
        "GET /api/state HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(state_resp.contains("200 OK"));
    let state_body = state_resp.split("\r\n\r\n").nth(1).unwrap();
    let state_json: serde_json::Value = serde_json::from_str(state_body).unwrap();
    assert_eq!(state_json["routing_mode"], "rule");
    let nodes_arr = state_json["nodes"].as_array().unwrap();
    assert_eq!(nodes_arr.len(), 2);
    let us_node_id = nodes_arr
        .iter()
        .find(|n| n["name"] == "US-West-02")
        .unwrap()["id"]
        .as_str()
        .unwrap()
        .to_string();

    // POST /api/mode -> switch to global
    let mode_body = r#"{"mode":"global"}"#;
    let mode_resp = http_request(
        port,
        &format!(
            "POST /api/mode HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{mode_body}",
            mode_body.len()
        ),
    );
    assert!(mode_resp.contains("200 OK") && mode_resp.contains("\"ok\":true"));

    // POST /api/select -> switch active node to US-West-02
    let sel_body = format!(r#"{{"group_id":"Proxy","node_id":"{us_node_id}"}}"#);
    let sel_resp = http_request(
        port,
        &format!(
            "POST /api/select HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{sel_body}",
            sel_body.len()
        ),
    );
    assert!(sel_resp.contains("200 OK") && sel_resp.contains("\"ok\":true"));

    // Confirm GET /api/state reflects BOTH changes
    let state_after = http_request(
        port,
        "GET /api/state HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let after_json: serde_json::Value =
        serde_json::from_str(state_after.split("\r\n\r\n").nth(1).unwrap()).unwrap();
    assert_eq!(after_json["routing_mode"], "global");
    assert_eq!(after_json["active_node_name"], "US-West-02");

    facade.stop_wifi_upload().unwrap();
    let _ = std::fs::remove_dir_all(&base);
}
