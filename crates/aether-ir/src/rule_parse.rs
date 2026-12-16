//! Shared rule-line parser for Clash YAML `rules:` and Shadowrocket `[Rule]`.
//!
//! Preserves unsupported rule types as `IrRule::Unsupported { raw, target }`
//! (SPEC §5.1); returns `Err(detail)` for structurally malformed rules so the
//! caller can emit `ParseWarningCode::MalformedRule`.

use std::net::IpAddr;

use crate::model::{IrRule, RuleTarget, parse_builtin_target};

/// Parses a single Clash / Shadowrocket rule line (e.g. `DOMAIN-SUFFIX,example.com,Proxy`).
pub fn parse_rule_line(raw_line: &str) -> Result<IrRule, String> {
    let trimmed = raw_line.trim();
    if trimmed.is_empty() {
        return Err("empty rule".to_string());
    }

    let Some((kind_raw, rest)) = trimmed.split_once(',') else {
        return Err("rule missing comma-separated fields".to_string());
    };
    let kind = kind_raw.trim().to_ascii_uppercase();

    // Compound rules like `AND,((DOMAIN,a.example.org),(NETWORK,UDP)),REJECT`
    // contain nested commas inside parentheses, so preserve verbatim as Unsupported.
    if matches!(kind.as_str(), "AND" | "OR" | "NOT") {
        let target = rest
            .rsplit_once(',')
            .map(|(_, t)| parse_target(t))
            .filter(|_| !rest.trim().is_empty());
        if target.is_none() {
            return Err(format!("compound rule '{kind}' missing target"));
        }
        return Ok(IrRule::Unsupported {
            raw: trimmed.to_string(),
            target,
        });
    }

    let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
    match kind.as_str() {
        "MATCH" | "FINAL" => {
            let Some(&target_str) = parts.get(1).filter(|s| !s.is_empty()) else {
                return Err(format!("{kind} rule missing target"));
            };
            Ok(IrRule::Final {
                target: parse_target(target_str),
            })
        }
        "DOMAIN" => {
            let (val, target) = require_val_and_target(&parts, &kind)?;
            Ok(IrRule::DomainExact {
                domain: val.to_ascii_lowercase(),
                target,
            })
        }
        "DOMAIN-SUFFIX" => {
            let (val, target) = require_val_and_target(&parts, &kind)?;
            Ok(IrRule::DomainSuffix {
                suffix: val.to_ascii_lowercase(),
                target,
            })
        }
        "DOMAIN-KEYWORD" => {
            let (val, target) = require_val_and_target(&parts, &kind)?;
            Ok(IrRule::DomainKeyword {
                keyword: val.to_ascii_lowercase(),
                target,
            })
        }
        "IP-CIDR" | "IP-CIDR6" => {
            let (val, target) = require_val_and_target(&parts, &kind)?;
            if !is_valid_cidr(val, kind == "IP-CIDR6") {
                return Err(format!("invalid CIDR '{val}'"));
            }
            let no_resolve = has_no_resolve(&parts);
            Ok(IrRule::IpCidr {
                cidr: val.to_string(),
                target,
                no_resolve,
            })
        }
        "GEOIP" => {
            let (val, target) = require_val_and_target(&parts, &kind)?;
            let no_resolve = has_no_resolve(&parts);
            Ok(IrRule::GeoIp {
                code: val.to_ascii_uppercase(),
                target,
                no_resolve,
            })
        }
        "GEOSITE" => {
            let (val, target) = require_val_and_target(&parts, &kind)?;
            Ok(IrRule::GeoSite {
                code: val.to_ascii_lowercase(),
                target,
            })
        }
        "IP-ASN" => {
            let (val, target) = require_val_and_target(&parts, &kind)?;
            let digits = val.trim().trim_start_matches(['A', 'S', 'a', 's']);
            let asn = digits
                .parse::<u32>()
                .map_err(|_| format!("invalid ASN '{val}' in IP-ASN rule"))?;
            Ok(IrRule::IpAsn {
                asn,
                target,
                no_resolve: has_no_resolve(&parts),
            })
        }
        "RULE-SET" => {
            let (val, target) = require_val_and_target(&parts, &kind)?;
            Ok(IrRule::RuleSet {
                name: val.to_string(),
                target,
            })
        }
        "PROCESS-NAME" => {
            let (val, target) = require_val_and_target(&parts, &kind)?;
            Ok(IrRule::ProcessName {
                name: val.to_string(),
                target,
            })
        }
        _ => {
            // Other rule types (e.g. DST-PORT, SRC-IP-CIDR, USER-AGENT):
            // keep as Unsupported in IR if structurally well-formed (>= 3 non-empty fields).
            if parts.len() < 3
                || parts.get(1).is_none_or(|s| s.is_empty())
                || parts.get(2).is_none_or(|s| s.is_empty())
            {
                return Err(format!("malformed rule of type '{kind}'"));
            }
            let target = parts.get(2).map(|t| parse_target(t));
            Ok(IrRule::Unsupported {
                raw: trimmed.to_string(),
                target,
            })
        }
    }
}

fn require_val_and_target<'a>(
    parts: &[&'a str],
    kind: &str,
) -> Result<(&'a str, RuleTarget), String> {
    let Some(&val) = parts.get(1).filter(|s| !s.is_empty()) else {
        return Err(format!("{kind} rule missing match value"));
    };
    let Some(&target_str) = parts.get(2).filter(|s| !s.is_empty()) else {
        return Err(format!("{kind} rule missing target"));
    };
    Ok((val, parse_target(target_str)))
}

fn has_no_resolve(parts: &[&str]) -> bool {
    parts
        .get(3..)
        .is_some_and(|opts| opts.iter().any(|o| o.eq_ignore_ascii_case("no-resolve")))
}

fn parse_target(s: &str) -> RuleTarget {
    if let Some(builtin) = parse_builtin_target(s) {
        RuleTarget::BuiltIn(builtin)
    } else {
        RuleTarget::GroupOrNode(s.trim().to_string())
    }
}

fn is_valid_cidr(cidr: &str, force_v6: bool) -> bool {
    let Some((ip_str, prefix_str)) = cidr.split_once('/') else {
        return false;
    };
    let Ok(ip) = ip_str.trim().parse::<IpAddr>() else {
        return false;
    };
    let Ok(prefix) = prefix_str.trim().parse::<u8>() else {
        return false;
    };
    match ip {
        IpAddr::V4(_) => !force_v6 && prefix <= 32,
        IpAddr::V6(_) => prefix <= 128,
    }
}
