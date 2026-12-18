//! Canonical IR and subscription parsers (control-plane only).
//!
//! Scope (Milestone 1): five input formats -> `ProfileIR`, per-node fault
//! tolerance (`ParseWarning`), dedup, detour cycle detection, and the
//! `runtime.bin` writer (schema lives in `aether-runtime`).
//!
//! Crate rules: `crates/aether-ir/AGENTS.md`.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]

pub mod clash;
mod conf_common;
pub mod dns_parse;
pub mod export;
pub mod fuse;
pub mod geo;
pub mod group_graph;
pub mod http;
pub mod loon;
pub mod model;
pub mod module;
pub mod quanx;
pub mod region;
pub mod rule_parse;
pub mod script;
pub mod shadowrocket;
pub mod singbox;
pub mod sip008;
pub mod uri;
pub mod util;

pub use group_graph::{GroupGraphReport, analyze_groups};
pub use model::{
    DetectedFormat, ImportExtras, IrError, IrGroup, IrNetwork, IrNetworkMatch, IrNetworkPolicy,
    IrNode, IrRule, IrRuleExpr, IrSmartConfig, IrWeightRule, ParseOutcome, ParseWarning,
    ParseWarningCode, ProfileIR, RemoteResource, RuleTarget, SkippedSection, WarningScope,
    check_detour_cycles, parse_builtin_target, parse_policy_priority, resolve_detours,
    to_runtime_profile,
};
pub use region::extract_region_tag;

/// Auto-detects the subscription format (SPEC §5.1) and parses it into [`ParseOutcome`].
///
/// Detection order:
/// 1. JSON (SIP008 vs sing-box)
/// 2. Clash YAML (contains `proxies:`)
/// 3. Quantumult X `.conf`, then Loon `.conf`, then Shadowrocket / Surge `.conf` (contains `[Proxy]`)
/// 4. Whole-document Base64 (standard or URL-safe, padded or unpadded) -> recursive
/// 5. Plain-text URI list
pub fn parse_subscription(raw: &str) -> Result<ParseOutcome, IrError> {
    parse_subscription_inner(raw, 0, &std::collections::HashMap::new())
}

/// Like [`parse_subscription`], with the bodies of the document's remote
/// node lists (URL → body, from [`remote_proxy_urls`]) already fetched by
/// the caller. Only Quantumult X and Loon documents use them (M4.14).
pub fn parse_subscription_with_remote(
    raw: &str,
    remote: &std::collections::HashMap<String, String>,
) -> Result<ParseOutcome, IrError> {
    parse_subscription_inner(raw, 0, remote)
}

/// Remote node lists a Quantumult X (`[server_remote]`) or Loon
/// (`[Remote Proxy]`) document refers to; empty for other formats.
#[must_use]
pub fn remote_proxy_urls(raw: &str) -> Vec<RemoteResource> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if quanx::looks_like_quanx(trimmed) {
        return quanx::remote_urls(trimmed);
    }
    if loon::looks_like_loon(trimmed) {
        return loon::remote_urls(trimmed);
    }
    Vec::new()
}

/// Which syntax a `.conf` document's HTTP sections (`[URL Rewrite]`,
/// `[rewrite_local]`, `[Script]`, `[MITM]`…) use, or `None` for formats that
/// have none (JSON, YAML, URI lists). Shadowrocket shares the Surge syntax.
#[must_use]
pub fn http_flavor_of(raw: &str) -> Option<http::HttpFlavor> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.starts_with('{') || looks_like_clash_yaml(trimmed) {
        return None;
    }
    if quanx::looks_like_quanx(trimmed) {
        return Some(http::HttpFlavor::QuantumultX);
    }
    if loon::looks_like_loon(trimmed) {
        return Some(http::HttpFlavor::Loon);
    }
    let surge_section = |t: &str| {
        [
            "[Proxy]",
            "[Rule]",
            "[General]",
            "[Script]",
            "[URL Rewrite]",
            "[Header Rewrite]",
            "[Body Rewrite]",
            "[Map Local]",
            "[MITM]",
        ]
        .iter()
        .any(|s| t.eq_ignore_ascii_case(s))
    };
    trimmed
        .lines()
        .any(|l| surge_section(l.trim()))
        .then_some(http::HttpFlavor::Surge)
}

fn parse_subscription_inner(
    raw: &str,
    depth: u8,
    remote: &std::collections::HashMap<String, String>,
) -> Result<ParseOutcome, IrError> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return Err(IrError::ParseFailed("empty subscription input".to_string()));
    }

    // 1. JSON (SIP008 vs sing-box)
    if trimmed.starts_with('{') {
        let value: serde_json::Value = serde_json::from_str(trimmed)
            .map_err(|err| IrError::ParseFailed(format!("invalid JSON document: {err}")))?;
        if value
            .get("servers")
            .and_then(serde_json::Value::as_array)
            .is_some()
        {
            return sip008::parse_sip008(&value);
        }
        if value
            .get("outbounds")
            .and_then(serde_json::Value::as_array)
            .is_some()
        {
            return singbox::parse_singbox(&value);
        }
        return Err(IrError::ParseFailed(
            "unrecognized JSON subscription format".to_string(),
        ));
    }

    // 2. Clash YAML (line starting with `proxies:`)
    if looks_like_clash_yaml(trimmed) {
        return clash::parse_clash_yaml(trimmed);
    }

    // 3a. Quantumult X `.conf` (`[server_local]`, `[policy]`, ...)
    if quanx::looks_like_quanx(trimmed) {
        return quanx::parse_quanx_conf(trimmed, remote);
    }

    // 3b. Loon `.conf` (Loon-only sections or quoted positional credentials)
    if loon::looks_like_loon(trimmed) {
        return loon::parse_loon_conf(trimmed, remote);
    }

    // 3. Shadowrocket `.conf` (line equal to `[Proxy]`)
    if looks_like_shadowrocket_conf(trimmed) {
        return shadowrocket::parse_shadowrocket_conf(trimmed);
    }

    // 4. Whole-document Base64 -> recursive decode (at most 2 levels)
    if depth < 2
        && !trimmed.contains("://")
        && let Some(decoded_bytes) = util::decode_base64_flexible(trimmed)
        && let Ok(decoded_str) = String::from_utf8(decoded_bytes)
        && let Ok(outcome) = parse_subscription_inner(&decoded_str, depth + 1, remote)
    {
        return Ok(outcome);
    }

    // 5. Plain-text URI list
    if trimmed.contains("://") {
        return uri::parse_uri_list(trimmed);
    }

    Err(IrError::ParseFailed(
        "unrecognized subscription format".to_string(),
    ))
}

fn looks_like_clash_yaml(input: &str) -> bool {
    input.lines().any(|line| {
        let t = line.trim();
        t == "proxies:" || t.starts_with("proxies: ")
    })
}

fn looks_like_shadowrocket_conf(input: &str) -> bool {
    input.lines().any(|line| {
        let t = line.trim();
        t.eq_ignore_ascii_case("[Proxy]")
            || t.eq_ignore_ascii_case("[Rule]")
            || t.eq_ignore_ascii_case("[General]")
    })
}

/// Validates detour graph and encodes `runtime.bin` via `aether-runtime`.
pub fn compile_runtime_bin(ir: &ProfileIR, generation: u64) -> Result<Vec<u8>, IrError> {
    let runtime_profile = to_runtime_profile(ir, generation)?;
    aether_runtime::encode_runtime_profile(&runtime_profile)
        .map_err(|err| IrError::RuntimeEncode(err.to_string()))
}
