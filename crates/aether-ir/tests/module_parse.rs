#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;

use aether_ir::http::HostnameMerge;
use aether_ir::model::{IrError, IrRule};
use aether_ir::module::{
    ModuleArgKind, ModuleFormat, ModuleWarningCode, detect_module_format, parse_module,
    parse_module_with_args,
};

#[test]
fn detects_all_four_formats_without_extension_hint() {
    let surge = "#!name=S\n[URL Rewrite]\n^https://a\\.example/ - reject\n";
    assert_eq!(detect_module_format(surge, None), Some(ModuleFormat::Surge));

    let sr = "#!name=SR\n#!system=shadowrocket\n[Rule]\nDOMAIN,a.example,REJECT\n";
    assert_eq!(
        detect_module_format(sr, None),
        Some(ModuleFormat::Shadowrocket)
    );

    let qx = "hostname = api.example.com\n^https://api\\.example\\.com/ad url reject-img\n";
    assert_eq!(
        detect_module_format(qx, None),
        Some(ModuleFormat::QuantumultX)
    );

    let loon =
        "#!name=L\n[Argument]\na = select, \"1\", \"2\"\n[Rewrite]\n^https://a\\.example/ reject\n";
    assert_eq!(detect_module_format(loon, None), Some(ModuleFormat::Loon));
}

#[test]
fn rejects_non_module_documents() {
    for bad in [
        "",
        "   \n  ",
        "<!DOCTYPE html><html><body>404 Not Found</body></html>",
        "{\"servers\": []}",
        "proxies:\n  - name: demo\n",
        "just some random text with no sections",
    ] {
        let err = parse_module(bad, None).expect_err("should fail");
        assert!(matches!(err, IrError::ParseFailed(_)), "got {err:?}");
    }
}

#[test]
fn surge_argument_substitution_overrides_defaults_and_warns_unknown() {
    let raw = r#"#!name=Arg Demo
#!arguments=host:default.example.com,tag:v1
[Rule]
DOMAIN-SUFFIX,{{{host}}},REJECT
[Header Rewrite]
^https://api\.example\.com/ header-add X-Tag {{{tag}}}
[MITM]
hostname = %APPEND% {{{host}}}, {{{missing}}}
"#;

    let mut overrides = HashMap::new();
    overrides.insert("host".to_string(), "override.example.com".to_string());
    overrides.insert("tag".to_string(), "custom".to_string());

    let m = parse_module_with_args(raw, Some("demo.sgmodule"), &overrides).expect("parse");
    assert_eq!(m.format, ModuleFormat::Surge);
    assert_eq!(m.arguments.len(), 2);
    assert!(matches!(
        m.rules.first(),
        Some(IrRule::DomainSuffix { suffix, .. }) if suffix == "override.example.com"
    ));
    assert!(
        m.http
            .mitm
            .hostnames
            .iter()
            .any(|h| h == "override.example.com")
    );
    assert_eq!(m.http.mitm.hostname_merge, HostnameMerge::Append);
    assert!(
        m.warnings
            .iter()
            .any(|w| w.code == ModuleWarningCode::UnknownArgument && w.detail.contains("missing"))
    );
}

#[test]
fn loon_argument_section_and_single_brace_substitution() {
    let raw = r#"#!name=Loon Plugin
[Argument]
level = select, "high", "low", tag = Level, desc = Filter strength
enableAd = switch, true, desc = Block ads

[Script]
http-response ^https://api\.example\.org/ script-path=https://scripts.example.org/a.js, requires-body=true, tag=S1, argument={level}

[MITM]
hostname = api.example.org
"#;
    let mut overrides = HashMap::new();
    overrides.insert("level".to_string(), "low".to_string());

    let m = parse_module_with_args(raw, Some("test.plugin"), &overrides).expect("parse");
    assert_eq!(m.format, ModuleFormat::Loon);
    assert_eq!(m.arguments.len(), 2);
    assert_eq!(
        m.arguments.first().map(|a| &a.kind),
        Some(&ModuleArgKind::Select(vec![
            "high".to_string(),
            "low".to_string()
        ]))
    );
    assert_eq!(
        m.arguments.get(1).map(|a| &a.kind),
        Some(&ModuleArgKind::Switch)
    );
    assert_eq!(
        m.http.scripts.first().and_then(|s| s.argument.as_deref()),
        Some("low")
    );
}

#[test]
fn general_merge_modes_and_unsupported_sections_and_include() {
    let raw = r#"#!name=Unsupported Test
#!include=other.sgmodule

[General]
skip-proxy = %APPEND% a.local, b.local
bypass-tun = %INSERT% 10.0.0.0/8
dns-server = 9.9.9.9
ipv6 = true

[Proxy]
BadProxy = ss, 1.2.3.4, 8388

[Proxy Group]
BadGroup = select, DIRECT

[Panel]
p = title=Test
"#;
    let m = parse_module(raw, Some("u.sgmodule")).expect("parse");
    let skip = m.general.skip_proxy.as_ref().expect("skip-proxy");
    assert_eq!(skip.merge, HostnameMerge::Append);
    assert_eq!(skip.values, vec!["a.local", "b.local"]);

    let bypass = m.general.bypass_tun.as_ref().expect("bypass-tun");
    assert_eq!(bypass.merge, HostnameMerge::Insert);
    assert_eq!(bypass.values, vec!["10.0.0.0/8"]);

    let dns = m.general.dns_server.as_ref().expect("dns-server");
    assert_eq!(dns.merge, HostnameMerge::Replace);
    assert_eq!(dns.values, vec!["9.9.9.9"]);

    assert!(
        m.warnings
            .iter()
            .any(|w| w.code == ModuleWarningCode::UnsupportedDirective)
    );
    assert!(
        m.warnings
            .iter()
            .any(|w| w.code == ModuleWarningCode::UnsupportedGeneralKey)
    );
    let skipped_names: Vec<&str> = m.skipped_sections.iter().map(|s| s.name.as_str()).collect();
    assert!(skipped_names.contains(&"#!include"));
    assert!(skipped_names.contains(&"[proxy]"));
    assert!(skipped_names.contains(&"[proxy group]"));
    assert!(skipped_names.contains(&"[panel]"));
}

#[test]
fn dependency_urls_collects_scripts_and_map_local_deduped() {
    let raw = r#"#!name=Deps
[Map Local]
^https://api\.example\.com/a data="https://cdn.example.com/a.json"
^https://api\.example\.com/b data="https://cdn.example.com/a.json"
[Script]
s1 = type=http-request,pattern=^https://api\.example\.com/,script-path=https://cdn.example.com/s1.js
"#;
    let m = parse_module(raw, Some("deps.sgmodule")).expect("parse");
    assert_eq!(
        m.dependency_urls(),
        vec![
            "https://cdn.example.com/s1.js".to_string(),
            "https://cdn.example.com/a.json".to_string(),
        ]
    );
}
