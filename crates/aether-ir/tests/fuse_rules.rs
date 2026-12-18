#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aether_ir::export::{ExportFormat, export_profile};
use aether_ir::fuse::{
    format_fuse_target, fuse_device_of_target, normalize_fuse_target, parse_fuse_domain,
};
use aether_ir::model::{IrRule, RuleTarget};
use aether_ir::parse_subscription;
use aether_ir::rule_parse::parse_rule_line;

#[test]
fn fuse_and_surge_device_targets_normalize_to_fuse_prefix() {
    assert_eq!(
        normalize_fuse_target("FUSE:MyMacMini"),
        Some("FUSE:MyMacMini".to_string())
    );
    assert_eq!(
        normalize_fuse_target("fuse:HomeMac"),
        Some("FUSE:HomeMac".to_string())
    );
    assert_eq!(
        normalize_fuse_target("DEVICE:MacStudio"),
        Some("FUSE:MacStudio".to_string())
    );
    assert_eq!(
        normalize_fuse_target("device: office-mac "),
        Some("FUSE:office-mac".to_string())
    );
    assert_eq!(normalize_fuse_target("FUSE:"), None);
    assert_eq!(normalize_fuse_target("DEVICE:   "), None);
    assert_eq!(normalize_fuse_target("Proxy"), None);

    assert_eq!(fuse_device_of_target("FUSE:MyMacMini"), Some("MyMacMini"));
    assert_eq!(fuse_device_of_target("Proxy"), None);
    assert_eq!(format_fuse_target("MyMacMini"), "FUSE:MyMacMini");
}

#[test]
fn fuse_domain_parser_accepts_dot_fuse_and_rejects_sgponte() {
    assert_eq!(
        parse_fuse_domain("MyMacMini.fuse"),
        Some("mymacmini".to_string())
    );
    assert_eq!(
        parse_fuse_domain("home-nas_01.FUSE."),
        Some("home-nas_01".to_string())
    );
    // Surge `.sgponte` is intentionally not recognized (Q47).
    assert_eq!(parse_fuse_domain("mymac.sgponte"), None);
    assert_eq!(parse_fuse_domain("a.b.fuse"), None);
    assert_eq!(parse_fuse_domain(".fuse"), None);
    assert_eq!(parse_fuse_domain("example.com"), None);
}

#[test]
fn surge_conf_device_and_fuse_rules_parse_and_roundtrip_export() {
    let conf = r#"[Proxy]
Demo = ss, 192.0.2.1, 8388, encrypt-method=aes-256-gcm, password=secret

[Proxy Group]
Proxy = select, Demo, DIRECT

[Rule]
IP-CIDR,192.168.30.0/24,DEVICE:MyMacMini,no-resolve
DOMAIN-SUFFIX,nas.home,FUSE:MyMacMini
FINAL,Proxy
"#;

    let outcome = parse_subscription(conf).expect("parse surge conf");
    assert_eq!(outcome.profile.rules.len(), 3);
    assert!(matches!(
        &outcome.profile.rules[0],
        IrRule::IpCidr { cidr, target: RuleTarget::GroupOrNode(t), no_resolve: true }
            if cidr == "192.168.30.0/24" && t == "FUSE:MyMacMini"
    ));
    assert!(matches!(
        &outcome.profile.rules[1],
        IrRule::DomainSuffix { suffix, target: RuleTarget::GroupOrNode(t) }
            if suffix == "nas.home" && t == "FUSE:MyMacMini"
    ));

    // Export to Shadowrocket/Surge .conf and re-parse -> FUSE:MyMacMini preserved.
    let exported = export_profile(&outcome.profile, ExportFormat::Shadowrocket, true);
    assert!(exported.text.contains("FUSE:MyMacMini"));
    let reparsed = parse_subscription(&exported.text).expect("reparse exported conf");
    assert!(reparsed.profile.rules.iter().any(|r| matches!(
        r,
        IrRule::DomainSuffix { suffix, target: RuleTarget::GroupOrNode(t) }
            if suffix == "nas.home" && t == "FUSE:MyMacMini"
    )));
}

#[test]
fn logical_rule_with_device_alias_normalizes_to_fuse() {
    let r = parse_rule_line("AND,((DOMAIN-SUFFIX,home.arpa),(DST-PORT,443)),DEVICE:MacMini")
        .expect("parse logical rule");
    assert!(matches!(
        r,
        IrRule::Complex { target: RuleTarget::GroupOrNode(t), .. } if t == "FUSE:MacMini"
    ));
}
