//! Shared rule-line parser for Clash YAML `rules:` and Shadowrocket `[Rule]`.
//!
//! Preserves unsupported rule types as `IrRule::Unsupported { raw, target }`
//! (SPEC §5.1); returns `Err(detail)` for structurally malformed rules so the
//! caller can emit `ParseWarningCode::MalformedRule`.
//!
//! Logical rules (`AND` / `OR` / `NOT`, nested with parentheses) and the
//! condition types `DST-PORT` (`DEST-PORT`), `NETWORK`, `DOMAIN-REGEX`,
//! `USER-AGENT` become [`IrRule::Complex`] (M4.6, ADR-0012). A logical rule
//! that contains a condition the compiler cannot express (e.g. `GEOIP`,
//! `SRC-IP-CIDR`) stays `Unsupported` as a whole.

use std::net::IpAddr;

use crate::model::{IrNetwork, IrRule, IrRuleExpr, RuleTarget, parse_builtin_target};

/// Deepest logical nesting accepted; deeper rules are malformed.
const MAX_LOGICAL_DEPTH: usize = 8;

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

    // Logical rules: `AND,((DOMAIN,a.example.org),(NETWORK,UDP)),REJECT`.
    if matches!(kind.as_str(), "AND" | "OR" | "NOT") {
        let rest = rest.trim_start();
        let close = matching_paren(rest)
            .ok_or_else(|| format!("logical rule '{kind}' has unbalanced parentheses"))?;
        let (group, after) = rest.split_at(close + 1);
        let target_str = after
            .trim_start()
            .strip_prefix(',')
            .and_then(|t| t.split(',').next())
            .map(str::trim)
            .filter(|t| !t.is_empty())
            .ok_or_else(|| format!("logical rule '{kind}' missing target"))?;
        let target = parse_target(target_str);
        return Ok(match parse_logical_body(&kind, group, 1)? {
            Some(expr) => IrRule::Complex { expr, target },
            None => IrRule::Unsupported {
                raw: trimmed.to_string(),
                target: Some(target),
            },
        });
    }

    // Single-condition rules whose value may itself contain commas (regex,
    // User-Agent): the value is everything between the type and the target.
    if matches!(kind.as_str(), "DOMAIN-REGEX" | "USER-AGENT") {
        let Some((value, target_str)) = rest.rsplit_once(',') else {
            return Err(format!("{kind} rule missing target"));
        };
        let (value, target_str) = (value.trim(), target_str.trim());
        if value.is_empty() || target_str.is_empty() {
            return Err(format!("malformed rule of type '{kind}'"));
        }
        let expr = if kind == "DOMAIN-REGEX" {
            IrRuleExpr::DomainRegex(value.to_string())
        } else {
            IrRuleExpr::UserAgent(value.to_string())
        };
        return Ok(IrRule::Complex {
            expr,
            target: parse_target(target_str),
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
        "DST-PORT" | "DEST-PORT" => {
            let (val, target) = require_val_and_target(&parts, &kind)?;
            Ok(IrRule::Complex {
                expr: IrRuleExpr::DstPort(parse_ports(val)?),
                target,
            })
        }
        "NETWORK" => {
            let (val, target) = require_val_and_target(&parts, &kind)?;
            Ok(IrRule::Complex {
                expr: IrRuleExpr::Network(parse_network(val)?),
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

/// Byte index of the `)` closing the `(` at the start of `s`.
fn matching_paren(s: &str) -> Option<usize> {
    if !s.starts_with('(') {
        return None;
    }
    let mut depth = 0usize;
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(i);
                }
            }
            _ => {}
        }
    }
    None
}

/// Splits on commas outside parentheses.
fn split_top_level(s: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut start = 0usize;
    for (i, c) in s.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                out.push(s.get(start..i).unwrap_or(""));
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(s.get(start..).unwrap_or(""));
    out
}

/// Parses `((A),(B),...)` for `kind` (AND / OR / NOT). `Ok(None)` means a
/// well-formed rule with a condition the compiler cannot express.
fn parse_logical_body(kind: &str, group: &str, depth: usize) -> Result<Option<IrRuleExpr>, String> {
    if depth > MAX_LOGICAL_DEPTH {
        return Err("logical rule nested too deeply".to_string());
    }
    let group = group.trim();
    if matching_paren(group) != Some(group.len().saturating_sub(1)) {
        return Err(format!("logical rule '{kind}' has unbalanced parentheses"));
    }
    let inner = group.get(1..group.len() - 1).unwrap_or("");
    let mut children = Vec::new();
    let mut unsupported = false;
    for item in split_top_level(inner) {
        let item = item.trim();
        if matching_paren(item) != Some(item.len().saturating_sub(1)) {
            return Err(format!("logical rule '{kind}' has a malformed condition"));
        }
        let sub = item.get(1..item.len() - 1).unwrap_or("").trim();
        match parse_condition(sub, depth + 1)? {
            Some(e) => children.push(e),
            None => unsupported = true,
        }
    }
    if kind == "NOT" && children.len() + usize::from(unsupported) != 1 {
        return Err("NOT takes exactly one condition".to_string());
    }
    if children.is_empty() && !unsupported {
        return Err(format!("logical rule '{kind}' has no conditions"));
    }
    if unsupported {
        return Ok(None);
    }
    Ok(Some(match kind {
        "AND" => IrRuleExpr::And(children),
        "OR" => IrRuleExpr::Or(children),
        _ => IrRuleExpr::Not(Box::new(children.remove(0))),
    }))
}

/// One condition inside a logical rule (no target).
fn parse_condition(text: &str, depth: usize) -> Result<Option<IrRuleExpr>, String> {
    let Some((kind_raw, rest)) = text.split_once(',') else {
        return Err(format!("malformed condition '{text}'"));
    };
    let kind = kind_raw.trim().to_ascii_uppercase();
    let rest = rest.trim();
    if matches!(kind.as_str(), "AND" | "OR" | "NOT") {
        return parse_logical_body(&kind, rest, depth);
    }
    if rest.is_empty() {
        return Err(format!("condition '{kind}' missing value"));
    }
    let parts: Vec<&str> = rest.split(',').map(str::trim).collect();
    let first = parts.first().copied().unwrap_or("");
    let expr = match kind.as_str() {
        "DOMAIN" => IrRuleExpr::Domain(first.to_ascii_lowercase()),
        "DOMAIN-SUFFIX" => IrRuleExpr::DomainSuffix(first.to_ascii_lowercase()),
        "DOMAIN-KEYWORD" => IrRuleExpr::DomainKeyword(first.to_ascii_lowercase()),
        "DOMAIN-REGEX" => IrRuleExpr::DomainRegex(rest.to_string()),
        "USER-AGENT" => IrRuleExpr::UserAgent(rest.to_string()),
        "PROCESS-NAME" => IrRuleExpr::ProcessName(first.to_string()),
        "IP-CIDR" | "IP-CIDR6" => {
            if !is_valid_cidr(first, kind == "IP-CIDR6") {
                return Err(format!("invalid CIDR '{first}'"));
            }
            IrRuleExpr::IpCidr {
                cidr: first.to_string(),
                no_resolve: parts
                    .get(1..)
                    .is_some_and(|o| o.iter().any(|x| x.eq_ignore_ascii_case("no-resolve"))),
            }
        }
        "DST-PORT" | "DEST-PORT" => IrRuleExpr::DstPort(parse_ports(first)?),
        "NETWORK" => IrRuleExpr::Network(parse_network(first)?),
        _ => return Ok(None),
    };
    Ok(Some(expr))
}

/// `443`, `8000-9000`, `80/443/1000-2000` (mihomo); `:` also accepted as a
/// range separator.
pub(crate) fn parse_ports(val: &str) -> Result<Vec<(u16, u16)>, String> {
    let mut out = Vec::new();
    for part in val.split('/').map(str::trim).filter(|p| !p.is_empty()) {
        let range = match part.split_once(['-', ':']) {
            Some((lo, hi)) => (lo.trim().parse::<u16>(), hi.trim().parse::<u16>()),
            None => (part.parse::<u16>(), part.parse::<u16>()),
        };
        match range {
            (Ok(lo), Ok(hi)) if lo <= hi => out.push((lo, hi)),
            _ => return Err(format!("invalid port '{part}'")),
        }
    }
    if out.is_empty() {
        return Err("empty port list".to_string());
    }
    Ok(out)
}

pub(crate) fn parse_network(val: &str) -> Result<IrNetwork, String> {
    match val.trim().to_ascii_lowercase().as_str() {
        "tcp" => Ok(IrNetwork::Tcp),
        "udp" => Ok(IrNetwork::Udp),
        other => Err(format!("invalid network '{other}'")),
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

pub(crate) fn parse_target(s: &str) -> RuleTarget {
    if let Some(builtin) = parse_builtin_target(s) {
        RuleTarget::BuiltIn(builtin)
    } else if let Some(fuse) = crate::fuse::normalize_fuse_target(s) {
        RuleTarget::GroupOrNode(fuse)
    } else {
        RuleTarget::GroupOrNode(s.trim().to_string())
    }
}

pub(crate) fn is_valid_cidr(cidr: &str, force_v6: bool) -> bool {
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
