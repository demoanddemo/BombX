//! M4.15 T1: HTTP rewrite / MITM parsing (ADR-0022). Count-level checks of
//! the shared fixtures live in `tests/fixtures.rs`; these check values.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use aether_ir::http::{
    HostnameMerge, HttpFlavor, HttpWarningCode, IrHeaderOp, IrHttpAction, IrHttpPhase, IrMapData,
    IrRejectKind, check_regex, limits, parse_http_sections,
};

fn fixture(name: &str) -> String {
    let p = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-fixtures/http")
        .join(name);
    std::fs::read_to_string(p).expect("read fixture")
}

#[test]
fn surge_url_rewrite_values() {
    let cfg = parse_http_sections(&fixture("surge_basic.conf"), HttpFlavor::Surge);
    let r = &cfg.rules;
    assert_eq!(r[0].pattern, r"^https?://ads\.example\.com/");
    assert_eq!(r[0].action, IrHttpAction::Reject(IrRejectKind::Reject));
    assert_eq!(r[0].section, "url rewrite");
    assert_eq!(
        r[1].action,
        IrHttpAction::Redirect {
            status: 302,
            location: "https://new.example.com/$1".into()
        }
    );
    assert!(matches!(
        r[2].action,
        IrHttpAction::Redirect { status: 307, .. }
    ));
    assert_eq!(
        r[3].action,
        IrHttpAction::UrlRewrite {
            url: "https://api.example.com/v2/$1".into()
        }
    );
    assert_eq!(r[4].action, IrHttpAction::Reject(IrRejectKind::RejectImg));
    assert_eq!(r[5].action, IrHttpAction::Reject(IrRejectKind::RejectDict));
}

#[test]
fn surge_header_and_body_values() {
    let cfg = parse_http_sections(&fixture("surge_basic.conf"), HttpFlavor::Surge);
    let headers: Vec<_> = cfg
        .rules
        .iter()
        .filter(|r| r.section == "header rewrite")
        .map(|r| r.action.clone())
        .collect();
    assert_eq!(
        headers[0],
        IrHttpAction::Header {
            phase: IrHttpPhase::Request,
            op: IrHeaderOp::Add {
                name: "X-Fixture".into(),
                value: "fixture-value".into()
            }
        }
    );
    assert!(matches!(
        &headers[2],
        IrHttpAction::Header { phase: IrHttpPhase::Response, op: IrHeaderOp::Replace { name, .. } }
            if name == "Cache-Control"
    ));
    assert_eq!(
        headers[3],
        IrHttpAction::Header {
            phase: IrHttpPhase::Request,
            op: IrHeaderOp::ReplaceRegex {
                name: "User-Agent".into(),
                regex: r"Fixture/\d+".into(),
                replacement: "Fixture/2".into()
            }
        }
    );
    // Old syntax without a type applies to requests.
    assert!(matches!(
        &headers[4],
        IrHttpAction::Header { phase: IrHttpPhase::Request, op: IrHeaderOp::Del { name } }
            if name == "X-Old"
    ));

    let body = cfg
        .rules
        .iter()
        .find(|r| r.section == "body rewrite")
        .expect("body rule");
    let IrHttpAction::Body {
        phase,
        replacements,
    } = &body.action
    else {
        panic!("expected body action");
    };
    assert_eq!(*phase, IrHttpPhase::Response);
    assert_eq!(replacements.len(), 2);
    assert_eq!(replacements[0].regex, r#""ad":true"#);
    assert_eq!(replacements[0].replacement, r#""ad":false"#);
}

#[test]
fn surge_map_local_values() {
    let cfg = parse_http_sections(&fixture("surge_basic.conf"), HttpFlavor::Surge);
    let maps: Vec<_> = cfg
        .rules
        .iter()
        .filter_map(|r| match &r.action {
            IrHttpAction::MapLocal(m) => Some(m.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(maps[0].data, IrMapData::Text("{}".into()));
    assert_eq!(maps[0].status, 200);
    assert_eq!(maps[0].headers[0].name, "Content-Type");
    assert_eq!(maps[0].headers[0].value, "application/json");
    assert_eq!(maps[1].data, IrMapData::TinyGif);
    assert_eq!(
        maps[2].data,
        IrMapData::Url("https://static.example.com/fixture.json".into())
    );
    assert_eq!(maps[3].data, IrMapData::Base64("e30=".into()));
}

#[test]
fn surge_mitm_and_ca_redaction() {
    let cfg = parse_http_sections(&fixture("surge_basic.conf"), HttpFlavor::Surge);
    let ca = cfg.mitm.ca.as_ref().expect("ca");
    assert_eq!(ca.passphrase, "fixture-pass");
    assert_eq!(ca.p12_base64, "MIIfixtureonlynotarealp12");
    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("fixture-pass"), "passphrase leaked: {dbg}");
    assert!(!dbg.contains("MIIfixture"), "p12 leaked: {dbg}");
    assert!(!cfg.mitm.h2);
}

#[test]
fn h2_and_insert_merge() {
    let cfg = parse_http_sections(
        "[MITM]\nh2 = true\nhostname = %INSERT% A.Example.com\n",
        HttpFlavor::Surge,
    );
    assert!(cfg.mitm.h2);
    assert_eq!(cfg.mitm.hostname_merge, HostnameMerge::Insert);
    assert_eq!(cfg.mitm.hostnames, vec!["a.example.com"]);
    assert_eq!(cfg.warnings.len(), 1);
    assert_eq!(cfg.warnings[0].code, HttpWarningCode::UnsupportedOption);
}

#[test]
fn quanx_values_and_script_lines_skipped() {
    let cfg = parse_http_sections(&fixture("quanx_rewrite.conf"), HttpFlavor::QuantumultX);
    assert!(cfg.rules.iter().all(|r| !r.pattern.contains("/s")));
    assert!(
        cfg.warnings.iter().all(|w| w.index != 6),
        "script line must not warn"
    );
    let header = cfg
        .rules
        .iter()
        .find(|r| matches!(r.action, IrHttpAction::Header { .. }))
        .expect("header rule");
    assert_eq!(
        header.action,
        IrHttpAction::Header {
            phase: IrHttpPhase::Request,
            op: IrHeaderOp::BlockRegex {
                regex: r"(\r\n)User-Agent:.+(\r\n)".into(),
                replacement: "$1User-Agent: Fixture$2".into()
            }
        }
    );
    let echo = cfg
        .rules
        .iter()
        .find_map(|r| match &r.action {
            IrHttpAction::MapLocal(m) => Some(m),
            _ => None,
        })
        .expect("echo-response");
    assert_eq!(
        echo.data,
        IrMapData::Url("https://static.example.com/fixture.json".into())
    );
    assert_eq!(echo.headers[0].value, "text/json");
}

#[test]
fn loon_values() {
    let cfg = parse_http_sections(&fixture("loon_rewrite.conf"), HttpFlavor::Loon);
    let r = &cfg.rules;
    assert_eq!(r[1].action, IrHttpAction::Reject(IrRejectKind::RejectVideo));
    assert!(matches!(
        &r[5].action,
        IrHttpAction::Header { phase: IrHttpPhase::Response, op: IrHeaderOp::Del { name } }
            if name == "Set-Cookie"
    ));
    let IrHttpAction::MapLocal(m) = &r[8].action else {
        panic!("expected mock-response-body");
    };
    assert_eq!(m.data, IrMapData::Text("{}".into()));
    assert!(
        m.headers
            .iter()
            .any(|h| h.name == "Content-Type" && h.value == "application/json")
    );
}

#[test]
fn other_flavor_sections_are_ignored() {
    // A QX section in a Loon document, and a Surge-only section in QX.
    let cfg = parse_http_sections(
        "[rewrite_local]\n^a url reject\n[Rule]\nDOMAIN,example.com,DIRECT\n",
        HttpFlavor::Loon,
    );
    assert!(cfg.is_empty() && cfg.warnings.is_empty());
    let cfg = parse_http_sections("[URL Rewrite]\n^a - reject\n", HttpFlavor::QuantumultX);
    assert!(cfg.is_empty() && cfg.warnings.is_empty());
}

#[test]
fn unbalanced_quote_warns() {
    let cfg = parse_http_sections(
        "[Header Rewrite]\nhttp-request ^a header-add X \"open\n",
        HttpFlavor::Surge,
    );
    assert!(cfg.rules.is_empty());
    assert_eq!(cfg.warnings[0].code, HttpWarningCode::MalformedLine);
}

#[test]
fn regex_check() {
    assert!(check_regex(r"^https?://(www\.)?example\.com/(\w+)$").is_ok());
    for bad in [
        r"(?=a)", r"(?!a)", r"(?<=a)b", r"(?<!a)b", r"(a)\1", "(", "",
    ] {
        assert!(check_regex(bad).is_err(), "{bad} should be rejected");
    }
    let long = "a".repeat(limits::MAX_PATTERN_LEN + 1);
    assert!(check_regex(&long).is_err());
}

#[test]
fn rule_limit_warns_once() {
    let mut doc = String::from("[URL Rewrite]\n");
    for i in 0..limits::MAX_HTTP_RULES + 5 {
        doc.push_str(&format!("^https://r{i}\\.example\\.com/ - reject\n"));
    }
    let cfg = parse_http_sections(&doc, HttpFlavor::Surge);
    assert_eq!(cfg.rules.len(), limits::MAX_HTTP_RULES);
    let too_many: Vec<_> = cfg
        .warnings
        .iter()
        .filter(|w| w.code == HttpWarningCode::TooMany)
        .collect();
    assert_eq!(too_many.len(), 1);
    assert_eq!(too_many[0].index as usize, limits::MAX_HTTP_RULES);
}

#[test]
fn hostname_limit_and_bad_hostname() {
    let hosts: Vec<String> = (0..limits::MAX_MITM_HOSTNAMES + 3)
        .map(|i| format!("h{i}.example.com"))
        .collect();
    let doc = format!("[MITM]\nhostname = bad/host, {}\n", hosts.join(","));
    let cfg = parse_http_sections(&doc, HttpFlavor::Surge);
    assert_eq!(cfg.mitm.hostnames.len(), limits::MAX_MITM_HOSTNAMES);
    let codes: Vec<_> = cfg.warnings.iter().map(|w| w.code).collect();
    assert_eq!(
        codes,
        vec![HttpWarningCode::MalformedLine, HttpWarningCode::TooMany]
    );
}

#[test]
fn oversized_inline_map_local_warns() {
    let big = "x".repeat(limits::MAX_INLINE_MAP_LOCAL + 1);
    let doc = format!("[Map Local]\n^a data-type=text data=\"{big}\"\n");
    let cfg = parse_http_sections(&doc, HttpFlavor::Surge);
    assert!(cfg.rules.is_empty());
    assert_eq!(cfg.warnings[0].code, HttpWarningCode::TooMany);
}

#[test]
fn converts_to_runtime_section() {
    use aether_runtime::{HttpAction, HttpMapBody, HttpRejectKind};
    let cfg = parse_http_sections(&fixture("surge_basic.conf"), HttpFlavor::Surge);
    let sha = "0".repeat(64);
    let resolve = |u: &str| (u == "https://static.example.com/fixture.json").then(|| sha.clone());
    let (rt, warnings) = aether_ir::http::to_http_engine_config(&cfg, "fixture", &resolve);
    let rt = rt.expect("config");
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(rt.rules.len(), cfg.rules.len());
    assert!(rt.rules.iter().all(|r| r.source == "fixture"));
    assert_eq!(
        rt.rules[0].action,
        HttpAction::Reject(HttpRejectKind::Reject)
    );
    // hostname-disabled removes cdn.example.com (not in the list here) and
    // exclusions are kept.
    assert!(rt.mitm.enabled);
    assert_eq!(
        rt.mitm.hostnames,
        vec!["api.example.com", "*.example.net", "-pinned.example.net"]
    );
    let bodies: Vec<_> = rt
        .rules
        .iter()
        .filter_map(|r| match &r.action {
            HttpAction::MapLocal(m) => Some(m.body.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        bodies,
        vec![
            HttpMapBody::Inline(b"{}".to_vec()),
            HttpMapBody::TinyGif,
            HttpMapBody::File { sha256: sha },
            HttpMapBody::Inline(b"{}".to_vec()),
        ]
    );
    assert_eq!(
        rt.referenced_files().len(),
        1,
        "one downloaded Map Local file"
    );
}

#[test]
fn unresolved_map_local_url_and_empty_config() {
    let cfg = parse_http_sections(
        "[Map Local]\n^a data=\"https://static.example.com/x\"\n[MITM]\nhostname = -only.example.com\n",
        HttpFlavor::Surge,
    );
    let (rt, warnings) = aether_ir::http::to_http_engine_config(&cfg, "s", &|_| None);
    assert!(
        rt.is_none(),
        "exclusions alone and no rules → no HTTP engine"
    );
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].code, HttpWarningCode::UnsupportedOption);

    let cfg = parse_http_sections(
        "[MITM]\nhostname = a.example.com, b.example.com\nhostname-disabled = a.example.com\n",
        HttpFlavor::Surge,
    );
    let (rt, _) = aether_ir::http::to_http_engine_config(&cfg, "s", &|_| None);
    assert_eq!(rt.expect("config").mitm.hostnames, vec!["b.example.com"]);
}
