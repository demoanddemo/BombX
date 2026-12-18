//! M4.15 T10: script entries — Surge / Shadowrocket `[Script]`, Quantumult X
//! `script-*` rewrite lines and `[task_local]`, Loon `[Script]` — and their
//! conversion into `runtime.bin` script entries.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use aether_ir::http::{HttpFlavor, HttpWarningCode, parse_http_sections, to_http_engine_config};
use aether_ir::script::{IrScriptKind, limits};
use aether_runtime::{HttpScriptKind, HttpScriptOrigin};

const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn codes(cfg: &aether_ir::http::IrHttpConfig) -> Vec<(String, u32, HttpWarningCode)> {
    cfg.warnings
        .iter()
        .map(|w| (w.section.clone(), w.index, w.code))
        .collect()
}

#[test]
fn surge_script_section() {
    let conf = r#"
[Script]
Coupon = type=http-response,pattern=^https?://api\.example\.com/v1/coupon,requires-body=1,max-size=524288,script-path=https://s.example.com/coupon.js,timeout=5,argument="a=1&b=2"
"Check In" = type=cron,cronexp="0 8 * * *",script-path=https://s.example.com/checkin.js,script-update-interval=3600
Header = type=http-request,pattern=^https://h\.example\.com/,script-path=https://s.example.com/h.js,binary-body-mode=true
Tool = type=generic,script-path=https://s.example.com/tool.js
http-response ^https://old\.example\.com/x?a=b script-path=https://s.example.com/old.js,requires-body=true
DnsOne = type=dns,script-path=https://s.example.com/dns.js
RuleOne = type=rule,script-path=https://s.example.com/rule.js
Local = type=http-request,pattern=^https://l\.example\.com/,script-path=local.js
BadRe = type=http-request,pattern=(a)\1,script-path=https://s.example.com/bad.js
BadCron = type=cron,cronexp="0 8 * *",script-path=https://s.example.com/c.js
NoPattern = type=http-request,script-path=https://s.example.com/np.js
"#;
    let cfg = parse_http_sections(conf, HttpFlavor::Surge);
    let s = &cfg.scripts;
    assert_eq!(s.len(), 5, "{s:#?}");

    assert_eq!(s[0].name, "Coupon");
    assert_eq!(s[0].kind, IrScriptKind::HttpResponse);
    assert_eq!(
        s[0].pattern.as_deref(),
        Some(r"^https?://api\.example\.com/v1/coupon")
    );
    assert!(s[0].requires_body);
    assert_eq!(s[0].max_size, Some(524_288));
    assert_eq!(s[0].timeout_s, Some(5));
    assert_eq!(s[0].argument.as_deref(), Some("a=1&b=2"));
    assert_eq!(s[0].script_path, "https://s.example.com/coupon.js");
    assert_eq!(s[0].origin, HttpFlavor::Surge);
    assert_eq!((s[0].section.as_str(), s[0].index), ("script", 0));

    assert_eq!(s[1].name, "Check In");
    assert_eq!(s[1].kind, IrScriptKind::Cron);
    assert_eq!(s[1].cron.as_deref(), Some("0 8 * * *"));
    assert_eq!(s[1].pattern, None);
    assert_eq!(s[1].update_interval_s, Some(3600));

    assert_eq!(s[2].kind, IrScriptKind::HttpRequest);
    assert!(s[2].binary_body_mode && !s[2].requires_body);

    assert_eq!(s[3].kind, IrScriptKind::Generic);

    // Older form; the pattern itself holds `=` and the name is the file stem.
    assert_eq!(s[4].name, "old");
    assert_eq!(s[4].kind, IrScriptKind::HttpResponse);
    assert_eq!(
        s[4].pattern.as_deref(),
        Some(r"^https://old\.example\.com/x?a=b")
    );
    assert!(s[4].requires_body);

    let got = codes(&cfg);
    let want = vec![
        ("script".to_string(), 5, HttpWarningCode::UnsupportedAction),
        ("script".to_string(), 6, HttpWarningCode::UnsupportedAction),
        ("script".to_string(), 7, HttpWarningCode::UnsupportedOption),
        ("script".to_string(), 8, HttpWarningCode::UnsupportedRegex),
        ("script".to_string(), 9, HttpWarningCode::MalformedLine),
        ("script".to_string(), 10, HttpWarningCode::MalformedLine),
    ];
    assert_eq!(got, want);
}

#[test]
fn quanx_rewrite_scripts_and_tasks() {
    let conf = r"
[rewrite_local]
^https?://api\.example\.com/a url script-response-body https://s.example.com/a.js
^https?://api\.example\.com/b url script-request-header https://s.example.com/b.js
^https?://api\.example\.com/c url script-request-body https://s.example.com/c.js
^https?://api\.example\.com/d url script-response-header https://s.example.com/d.js
^https?://api\.example\.com/e url script-echo-response https://s.example.com/e.js
^https?://api\.example\.com/f url script-analyze-echo-response https://s.example.com/f.js
^https?://api\.example\.com/g url reject

[task_local]
0 8,20 * * * https://s.example.com/sign.js, tag=签到, img-url=https://x/y.png, enabled=true
*/30 * * * * https://s.example.com/off.js, tag=Off, enabled=false
event-network https://s.example.com/net.js, tag=Net
";
    let cfg = parse_http_sections(conf, HttpFlavor::QuantumultX);
    let s = &cfg.scripts;
    assert_eq!(s.len(), 8, "{s:#?}");
    let kinds: Vec<(IrScriptKind, bool)> = s.iter().map(|x| (x.kind, x.requires_body)).collect();
    assert_eq!(
        kinds,
        vec![
            (IrScriptKind::HttpResponse, true),
            (IrScriptKind::HttpRequest, false),
            (IrScriptKind::HttpRequest, true),
            (IrScriptKind::HttpResponse, false),
            (IrScriptKind::HttpRequest, false),
            (IrScriptKind::HttpRequest, true),
            (IrScriptKind::Cron, false),
            (IrScriptKind::Cron, false),
        ]
    );
    assert_eq!(s[0].name, "a");
    assert_eq!(s[0].origin, HttpFlavor::QuantumultX);
    assert_eq!(s[6].name, "签到");
    assert_eq!(s[6].cron.as_deref(), Some("0 8,20 * * *"));
    assert_eq!(s[6].script_path, "https://s.example.com/sign.js");
    assert_eq!((s[6].section.as_str(), s[6].index), ("task_local", 0));
    assert!(s[6].enabled);
    assert!(!s[7].enabled);
    assert_eq!(cfg.rules.len(), 1);
    assert_eq!(
        codes(&cfg),
        vec![(
            "task_local".to_string(),
            2,
            HttpWarningCode::UnsupportedAction
        )]
    );
}

#[test]
fn loon_script_section() {
    let conf = r#"
[Script]
http-response ^https?://api\.example\.com/v1 script-path=https://s.example.com/l.js, requires-body=true, timeout=30, tag=Loon One, argument=[{a}]
http-request ^https?://api\.example\.com/v2 script-path=https://s.example.com/l2.js, tag=Two, enable=false
cron "0 9 * * *" script-path=https://s.example.com/daily.js, tag=Daily
generic script-path=https://s.example.com/g.js, tag=Gen, timeout=10
cron 0 9 * * * script-path=https://s.example.com/bad.js
network-changed script-path=https://s.example.com/n.js, tag=Net
"#;
    let cfg = parse_http_sections(conf, HttpFlavor::Loon);
    let s = &cfg.scripts;
    assert_eq!(s.len(), 4, "{s:#?}");
    assert_eq!(s[0].name, "Loon One");
    assert_eq!(s[0].kind, IrScriptKind::HttpResponse);
    assert!(s[0].requires_body);
    assert_eq!(s[0].timeout_s, Some(30));
    assert_eq!(s[0].argument.as_deref(), Some("[{a}]"));
    assert_eq!(s[0].origin, HttpFlavor::Loon);
    assert!(!s[1].enabled);
    assert_eq!(s[2].kind, IrScriptKind::Cron);
    assert_eq!(s[2].cron.as_deref(), Some("0 9 * * *"));
    assert_eq!(s[3].kind, IrScriptKind::Generic);
    let got = codes(&cfg);
    assert_eq!(
        got,
        vec![
            ("script".to_string(), 4, HttpWarningCode::MalformedLine),
            ("script".to_string(), 5, HttpWarningCode::UnsupportedAction),
        ]
    );
}

#[test]
fn repeated_names_get_a_suffix_and_the_count_is_capped() {
    let mut conf = String::from("[Script]\n");
    for i in 0..(limits::MAX_SCRIPTS + 3) {
        conf.push_str(&format!(
            "Same = type=generic,script-path=https://s.example.com/{i}.js\n"
        ));
    }
    let cfg = parse_http_sections(&conf, HttpFlavor::Surge);
    assert_eq!(cfg.scripts.len(), limits::MAX_SCRIPTS);
    assert_eq!(cfg.scripts[0].name, "Same");
    assert_eq!(cfg.scripts[1].name, "Same 2");
    assert_eq!(cfg.scripts[2].name, "Same 3");
    let too_many: Vec<_> = cfg
        .warnings
        .iter()
        .filter(|w| w.code == HttpWarningCode::TooMany)
        .collect();
    assert_eq!(too_many.len(), 1);
}

#[test]
fn scripts_convert_to_engine_entries() {
    let conf = r"
[Script]
A = type=http-response,pattern=^https://a\.example\.com/,requires-body=1,script-path=https://s.example.com/a.js,timeout=60,max-size=0
B = type=cron,cronexp=0 8 * * *,script-path=https://s.example.com/b.js
C = type=generic,script-path=https://s.example.com/missing.js
D = type=http-request,pattern=^https://d\.example\.com/,script-path=https://s.example.com/a.js,max-size=99999999
";
    let cfg = parse_http_sections(conf, HttpFlavor::Surge);
    assert_eq!(cfg.scripts.len(), 4);
    let resolve = |u: &str| (!u.ends_with("missing.js")).then(|| SHA_A.to_string());
    let (engine, warnings) = to_http_engine_config(&cfg, "profile", &resolve);
    let engine = engine.expect("scripts alone make an engine config");
    assert!(engine.rules.is_empty());
    assert!(!engine.mitm.enabled);
    assert_eq!(engine.scripts.len(), 3);

    let a = &engine.scripts[0];
    assert_eq!(a.name, "A");
    assert_eq!(a.kind, HttpScriptKind::HttpResponse);
    assert_eq!(a.sha256, SHA_A);
    assert_eq!(a.timeout_ms, limits::ENGINE_TIMEOUT_MS_MAX);
    assert_eq!(a.max_size, limits::ENGINE_BODY_MAX_BYTES);
    assert_eq!(a.origin, HttpScriptOrigin::Surge);

    let b = &engine.scripts[1];
    assert_eq!(b.kind, HttpScriptKind::Cron);
    assert_eq!(b.cron.as_deref(), Some("0 8 * * *"));
    assert_eq!(b.max_size, limits::DEFAULT_MAX_SIZE);
    assert_eq!(
        b.timeout_ms,
        (limits::DEFAULT_TIMEOUT_S * 1000).min(limits::ENGINE_TIMEOUT_MS_MAX)
    );

    assert_eq!(engine.scripts[2].max_size, limits::ENGINE_BODY_MAX_BYTES);

    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].code, HttpWarningCode::UnsupportedOption);
    assert_eq!(warnings[0].index, 2);

    // Both entries share one body.
    assert_eq!(engine.referenced_files().len(), 1);
}

#[test]
fn disabled_scripts_are_left_out_quietly() {
    let conf = r"
[task_local]
0 8 * * * https://s.example.com/off.js, tag=Off, enabled=false
";
    let cfg = parse_http_sections(conf, HttpFlavor::QuantumultX);
    assert_eq!(cfg.scripts.len(), 1);
    assert!(!cfg.is_empty());
    let (engine, warnings) = to_http_engine_config(&cfg, "p", &|_: &str| Some(SHA_A.into()));
    assert!(engine.is_none());
    assert!(warnings.is_empty());
}

#[test]
fn http_config_without_scripts_still_decodes() {
    // IR serialized before T10 has no `scripts` field.
    let cfg = parse_http_sections("[MITM]\nhostname = a.example.com\n", HttpFlavor::Surge);
    let mut v = serde_json::to_value(&cfg).unwrap();
    v.as_object_mut()
        .unwrap()
        .remove("scripts")
        .expect("field present");
    let back: aether_ir::http::IrHttpConfig = serde_json::from_value(v).unwrap();
    assert_eq!(back, cfg);
}
