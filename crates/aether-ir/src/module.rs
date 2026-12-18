//! Module parser (M4.15 T14, ADR-0025): Surge `.sgmodule`, Shadowrocket
//! modules, Quantumult X rewrite references (`.snippet` / bare `hostname =`),
//! and Loon `.plugin` files parsed into one canonical [`IrModule`].
//!
//! Supported sections:
//! - `[Rule]` (all rule types via [`crate::rule_parse::parse_rule_line`])
//! - HTTP rewrite / script / MITM sections (via [`crate::http::parse_http_sections`])
//! - `[Host]` (`host = value`)
//! - `[General]` (`skip-proxy`, `bypass-tun`, `dns-server` with `%APPEND%` / `%INSERT%`)
//!
//! Unsupported sections (`[Proxy]`, `[Proxy Group]`, `[Panel]`, etc.) and
//! `#!include` directives are skipped with a warning so the UI can list them
//! in module details (ADR-0025 §3).

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::conf_common::{note_skipped, split_quoted, split_sections, unquote};
use crate::http::{HostnameMerge, HttpFlavor, IrHttpConfig, parse_http_sections};
use crate::model::{IrError, IrRule, SkippedSection};
use crate::rule_parse::parse_rule_line;

/// Limits applied while parsing a single module.
pub mod limits {
    /// Maximum module input size in bytes (4 MiB).
    pub const MAX_MODULE_BYTES: usize = 4 * 1024 * 1024;
    /// Maximum declared arguments per module.
    pub const MAX_ARGUMENTS: usize = 128;
    /// Maximum `[Rule]` entries per module.
    pub const MAX_MODULE_RULES: usize = 8192;
    /// Maximum `[Host]` entries per module.
    pub const MAX_MODULE_HOSTS: usize = 1024;
}

/// Which app's module format a document uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ModuleFormat {
    Surge,
    Shadowrocket,
    QuantumultX,
    Loon,
}

impl ModuleFormat {
    /// Corresponding [`HttpFlavor`] for HTTP / script / MITM sections.
    #[must_use]
    pub fn http_flavor(self) -> HttpFlavor {
        match self {
            Self::Surge | Self::Shadowrocket => HttpFlavor::Surge,
            Self::QuantumultX => HttpFlavor::QuantumultX,
            Self::Loon => HttpFlavor::Loon,
        }
    }

    /// Short machine-readable tag stored in SQLite / shown in API views.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Surge => "surge",
            Self::Shadowrocket => "shadowrocket",
            Self::QuantumultX => "quanx",
            Self::Loon => "loon",
        }
    }
}

/// Metadata parsed from `#!key=value` header lines.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ModuleMetadata {
    pub name: Option<String>,
    pub description: Option<String>,
    pub category: Option<String>,
    pub system: Vec<String>,
    pub author: Option<String>,
    pub homepage: Option<String>,
    pub icon: Option<String>,
    pub arguments_desc: Option<String>,
}

/// Input kind of a declared module argument.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModuleArgKind {
    Input,
    Select(Vec<String>),
    Switch,
}

/// One configurable parameter declared by `#!arguments`, `#!select`, or Loon `[Argument]`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleArgumentDef {
    pub name: String,
    pub default_value: String,
    pub kind: ModuleArgKind,
    pub description: Option<String>,
}

/// One `[Host]` entry contributed by a module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleHostEntry {
    pub host: String,
    pub value: String,
}

/// One list-valued `[General]` key with `%APPEND%` / `%INSERT%` merge semantics.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleGeneralList {
    pub merge: HostnameMerge,
    pub values: Vec<String>,
}

/// Supported `[General]` patches from a module (ADR-0025 §3).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ModuleGeneralPatch {
    pub skip_proxy: Option<ModuleGeneralList>,
    pub bypass_tun: Option<ModuleGeneralList>,
    pub dns_server: Option<ModuleGeneralList>,
}

impl ModuleGeneralPatch {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.skip_proxy.is_none() && self.bypass_tun.is_none() && self.dns_server.is_none()
    }
}

/// Machine-readable warning codes produced during module parsing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ModuleWarningCode {
    UnsupportedSection,
    UnsupportedDirective,
    UnsupportedGeneralKey,
    MalformedRule,
    MalformedHost,
    UnknownArgument,
    TooMany,
}

/// Non-fatal parse warning for a module.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModuleWarning {
    pub section: String,
    pub index: u32,
    pub code: ModuleWarningCode,
    pub detail: String,
}

/// Canonical IR for a parsed module (Surge / Shadowrocket / QX / Loon).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrModule {
    pub format: ModuleFormat,
    pub metadata: ModuleMetadata,
    pub arguments: Vec<ModuleArgumentDef>,
    pub rules: Vec<IrRule>,
    pub http: IrHttpConfig,
    pub hosts: Vec<ModuleHostEntry>,
    pub general: ModuleGeneralPatch,
    pub skipped_sections: Vec<SkippedSection>,
    pub warnings: Vec<ModuleWarning>,
}

impl IrModule {
    /// Returns all remote dependency URLs referenced by this module
    /// (script `script-path` URLs and Map Local `data=` URLs), deduplicated in
    /// encounter order.
    #[must_use]
    pub fn dependency_urls(&self) -> Vec<String> {
        let mut out = Vec::new();
        for s in &self.http.scripts {
            if !s.script_path.is_empty() && !out.contains(&s.script_path) {
                out.push(s.script_path.clone());
            }
        }
        for r in &self.http.rules {
            if let crate::http::IrHttpAction::MapLocal(ml) = &r.action
                && let crate::http::IrMapData::Url(u) = &ml.data
                && !out.contains(u)
            {
                out.push(u.clone());
            }
        }
        out
    }
}

/// Detects the module format from an optional filename / URL hint and content.
/// Returns `None` if the input does not look like any supported module format.
#[must_use]
pub fn detect_module_format(raw: &str, source_hint: Option<&str>) -> Option<ModuleFormat> {
    let trimmed = raw.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() || trimmed.len() > limits::MAX_MODULE_BYTES {
        return None;
    }

    // Reject obvious non-module documents (HTML error pages, JSON, Clash YAML).
    let lower_head: String = trimmed
        .chars()
        .take(64)
        .collect::<String>()
        .to_ascii_lowercase();
    if lower_head.starts_with("<!doctype")
        || lower_head.starts_with("<html")
        || trimmed.starts_with('{')
        || trimmed
            .lines()
            .any(|l| l.trim() == "proxies:" || l.trim().starts_with("proxies: "))
    {
        return None;
    }

    // 1. Extension hint from filename or URL path (strip query / fragment).
    if let Some(hint) = source_hint {
        let path_part = hint
            .split('?')
            .next()
            .unwrap_or(hint)
            .split('#')
            .next()
            .unwrap_or(hint)
            .to_ascii_lowercase();
        if path_part.ends_with(".sgmodule") {
            return Some(ModuleFormat::Surge);
        }
        if path_part.ends_with(".srmodule") || path_part.ends_with(".module") {
            return Some(ModuleFormat::Shadowrocket);
        }
        if path_part.ends_with(".plugin") || path_part.ends_with(".lpx") {
            return Some(ModuleFormat::Loon);
        }
        if path_part.ends_with(".snippet") || path_part.ends_with(".qxrewrite") {
            return Some(ModuleFormat::QuantumultX);
        }
    }

    // 2. Content characteristics.
    let mut has_loon_markers = false;
    let mut has_qx_markers = false;
    let mut has_surge_markers = false;
    let mut has_shadowrocket_marker = false;
    let mut has_meta_header = false;
    let mut in_section = false;

    for raw_line in trimmed.lines() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        if let Some(meta) = line.strip_prefix("#!") {
            has_meta_header = true;
            let lower = meta.trim().to_ascii_lowercase();
            if lower.starts_with("select")
                || lower.starts_with("input")
                || lower.starts_with("switch")
                || lower.starts_with("openurl")
            {
                has_loon_markers = true;
            }
            if lower.starts_with("system") && lower.contains("shadowrocket") {
                has_shadowrocket_marker = true;
            }
            continue;
        }
        if line.starts_with('#') || line.starts_with(';') || line.starts_with("//") {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && !line.contains('=') {
            in_section = true;
            let sec = line
                .get(1..line.len().saturating_sub(1))
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            match sec.as_str() {
                "argument" | "rewrite" => has_loon_markers = true,
                "rewrite_local" | "task_local" | "filter_local" => has_qx_markers = true,
                "url rewrite" | "header rewrite" | "body rewrite" | "map local" | "rule"
                | "script" | "mitm" | "host" | "general" => has_surge_markers = true,
                _ => {}
            }
            continue;
        }
        // Outside any `[section]`: bare `hostname = ...` or QX rewrite lines.
        if !in_section {
            let lower = line.to_ascii_lowercase();
            let is_bare_hostname = lower.starts_with("hostname")
                && lower
                    .get("hostname".len()..)
                    .is_some_and(|r| r.trim_start().starts_with('='));
            if is_bare_hostname || looks_like_qx_rewrite_line(line) {
                has_qx_markers = true;
            }
        }
    }

    if has_loon_markers {
        return Some(ModuleFormat::Loon);
    }
    if has_qx_markers && !has_surge_markers {
        return Some(ModuleFormat::QuantumultX);
    }
    if has_shadowrocket_marker {
        return Some(ModuleFormat::Shadowrocket);
    }
    if has_surge_markers || has_meta_header {
        return Some(ModuleFormat::Surge);
    }
    None
}

/// Parses a module using its declared default argument values.
pub fn parse_module(raw: &str, source_hint: Option<&str>) -> Result<IrModule, IrError> {
    parse_module_with_args(raw, source_hint, &HashMap::new())
}

/// Parses a module, overriding declared argument defaults with `user_args`
/// before substituting placeholders (`{{{name}}}` and Loon `{name}`).
pub fn parse_module_with_args(
    raw: &str,
    source_hint: Option<&str>,
    user_args: &HashMap<String, String>,
) -> Result<IrModule, IrError> {
    let trimmed = raw.trim_start_matches('\u{feff}');
    if trimmed.trim().is_empty() {
        return Err(IrError::ParseFailed("empty module input".to_string()));
    }
    if trimmed.len() > limits::MAX_MODULE_BYTES {
        return Err(IrError::ParseFailed(format!(
            "module exceeds {} byte limit",
            limits::MAX_MODULE_BYTES
        )));
    }

    let format = detect_module_format(trimmed, source_hint).ok_or_else(|| {
        IrError::ParseFailed(
            "unrecognized module format (expected Surge/Shadowrocket/QX/Loon)".to_string(),
        )
    })?;

    let mut metadata = ModuleMetadata::default();
    let mut arguments: Vec<ModuleArgumentDef> = Vec::new();
    let mut warnings: Vec<ModuleWarning> = Vec::new();
    let mut skipped_sections: Vec<SkippedSection> = Vec::new();

    // 1. Extract `#!` header metadata, Surge `#!arguments`, Loon `#!select` / `#!input`,
    //    and flag unsupported `#!include`.
    parse_header_directives(
        trimmed,
        &mut metadata,
        &mut arguments,
        &mut skipped_sections,
        &mut warnings,
    );

    // 2. For Loon modules, also extract `[Argument]` definitions before substitution.
    if format == ModuleFormat::Loon {
        parse_loon_argument_section(trimmed, &mut arguments, &mut warnings);
    }

    // 3. Build effective argument map (defaults overridden by user_args).
    let mut effective_args: HashMap<String, String> = HashMap::new();
    for def in &arguments {
        let val = user_args
            .get(&def.name)
            .cloned()
            .unwrap_or_else(|| def.default_value.clone());
        effective_args.insert(def.name.clone(), val);
    }
    for (k, v) in user_args {
        effective_args.entry(k.clone()).or_insert_with(|| v.clone());
    }

    // 4. Substitute `{{{name}}}` (all formats) and `{name}` for declared Loon args.
    let substituted = substitute_arguments(trimmed, format, &effective_args, &mut warnings);

    // 5. Normalize bare QX rewrite snippets (lines outside `[section]`) so
    //    `parse_http_sections` handles them with the exact QX parser.
    let http_input = if format == ModuleFormat::QuantumultX {
        normalize_qx_snippet(&substituted)
    } else {
        substituted.clone()
    };

    // 6. Parse HTTP rules, scripts, and MITM via the shared HTTP IR parser.
    let http = parse_http_sections(&http_input, format.http_flavor());

    // 7. Parse `[Rule]`, `[Host]`, `[General]`, and record any unsupported sections.
    let mut rules: Vec<IrRule> = Vec::new();
    let mut hosts: Vec<ModuleHostEntry> = Vec::new();
    let mut general = ModuleGeneralPatch::default();

    let sections = split_sections(&substituted);
    for sec in &sections {
        match sec.name.as_str() {
            "rule" => parse_rule_section(&sec.lines, &mut rules, &mut warnings),
            "host" => parse_host_section(&sec.lines, &mut hosts, &mut warnings),
            "general" => parse_general_section(&sec.lines, &mut general, &mut warnings),
            // Handled by `parse_http_sections` or `parse_loon_argument_section`:
            "url rewrite" | "header rewrite" | "body rewrite" | "map local" | "rewrite"
            | "rewrite_local" | "task_local" | "script" | "mitm" | "argument" => {}
            other => {
                let display = format!("[{other}]");
                note_skipped(&mut skipped_sections, &display, sec.lines.len());
                warnings.push(ModuleWarning {
                    section: other.to_string(),
                    index: 0,
                    code: ModuleWarningCode::UnsupportedSection,
                    detail: format!("unsupported module section {display} skipped"),
                });
            }
        }
    }

    Ok(IrModule {
        format,
        metadata,
        arguments,
        rules,
        http,
        hosts,
        general,
        skipped_sections,
        warnings,
    })
}

fn looks_like_qx_rewrite_line(line: &str) -> bool {
    let tokens: Vec<&str> = line.split_whitespace().collect();
    if tokens.len() < 3 {
        return false;
    }
    let Some(second) = tokens.get(1) else {
        return false;
    };
    second.eq_ignore_ascii_case("url")
}

fn parse_header_directives(
    input: &str,
    meta: &mut ModuleMetadata,
    args: &mut Vec<ModuleArgumentDef>,
    skipped: &mut Vec<SkippedSection>,
    warnings: &mut Vec<ModuleWarning>,
) {
    for (idx, raw_line) in input.lines().enumerate() {
        let line = raw_line.trim();
        let Some(rest) = line.strip_prefix("#!") else {
            continue;
        };
        let rest = rest.trim();
        let Some((key_raw, val_raw)) = rest.split_once('=') else {
            continue;
        };
        let key = key_raw.trim().to_ascii_lowercase();
        let val = val_raw.trim();
        if val.is_empty() {
            continue;
        }
        match key.as_str() {
            "name" => meta.name = Some(val.to_string()),
            "desc" | "description" => meta.description = Some(val.to_string()),
            "category" => meta.category = Some(val.to_string()),
            "system" => {
                meta.system = val
                    .split(',')
                    .map(|s| s.trim().to_ascii_lowercase())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            "author" => meta.author = Some(val.to_string()),
            "homepage" => meta.homepage = Some(val.to_string()),
            "icon" => meta.icon = Some(val.to_string()),
            "arguments-desc" => meta.arguments_desc = Some(val.to_string()),
            "arguments" => {
                // Surge: `#!arguments=key1:default1,key2:default2`
                for item in split_quoted(val) {
                    if args.len() >= limits::MAX_ARGUMENTS {
                        warnings.push(ModuleWarning {
                            section: "header".to_string(),
                            index: u32::try_from(idx).unwrap_or(u32::MAX),
                            code: ModuleWarningCode::TooMany,
                            detail: format!("argument limit ({}) reached", limits::MAX_ARGUMENTS),
                        });
                        break;
                    }
                    let (name, default_val) = match item.split_once(':') {
                        Some((k, v)) => (k.trim().to_string(), unquote(v)),
                        None => (item.trim().to_string(), String::new()),
                    };
                    if name.is_empty() {
                        continue;
                    }
                    push_or_update_arg(
                        args,
                        ModuleArgumentDef {
                            name,
                            default_value: default_val,
                            kind: ModuleArgKind::Input,
                            description: None,
                        },
                    );
                }
            }
            "select" | "input" | "switch" => {
                // Loon header shorthand: `#!select = name, opt1, opt2`
                let items = split_quoted(val);
                let Some(name) = items.first().filter(|s| !s.is_empty()) else {
                    continue;
                };
                if args.len() >= limits::MAX_ARGUMENTS {
                    continue;
                }
                let (kind, default_val) = if key == "select" {
                    let opts: Vec<String> = items.iter().skip(1).cloned().collect();
                    let def = opts.first().cloned().unwrap_or_default();
                    (ModuleArgKind::Select(opts), def)
                } else if key == "switch" {
                    let def = items.get(1).cloned().unwrap_or_else(|| "true".to_string());
                    (ModuleArgKind::Switch, def)
                } else {
                    let def = items.get(1).cloned().unwrap_or_default();
                    (ModuleArgKind::Input, def)
                };
                push_or_update_arg(
                    args,
                    ModuleArgumentDef {
                        name: name.clone(),
                        default_value: default_val,
                        kind,
                        description: None,
                    },
                );
            }
            "include" => {
                note_skipped(skipped, "#!include", 1);
                warnings.push(ModuleWarning {
                    section: "header".to_string(),
                    index: u32::try_from(idx).unwrap_or(u32::MAX),
                    code: ModuleWarningCode::UnsupportedDirective,
                    detail: "#!include is not supported and was skipped".to_string(),
                });
            }
            _ => {}
        }
    }
}

fn parse_loon_argument_section(
    input: &str,
    args: &mut Vec<ModuleArgumentDef>,
    warnings: &mut Vec<ModuleWarning>,
) {
    for sec in split_sections(input) {
        if sec.name != "argument" {
            continue;
        }
        for (idx, line) in sec.lines.iter().enumerate() {
            let Some((name_raw, rhs)) = line.split_once('=') else {
                continue;
            };
            let name = name_raw.trim().to_string();
            if name.is_empty() {
                continue;
            }
            if args.len() >= limits::MAX_ARGUMENTS {
                warnings.push(ModuleWarning {
                    section: "argument".to_string(),
                    index: u32::try_from(idx).unwrap_or(u32::MAX),
                    code: ModuleWarningCode::TooMany,
                    detail: format!("argument limit ({}) reached", limits::MAX_ARGUMENTS),
                });
                break;
            }
            let items = split_quoted(rhs);
            let kind_str = items
                .first()
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            let mut positional: Vec<String> = Vec::new();
            let mut desc: Option<String> = None;
            for item in items.iter().skip(1) {
                if let Some((k, v)) = item.split_once('=') {
                    let k_low = k.trim().to_ascii_lowercase();
                    if k_low == "desc" || k_low == "tag" {
                        if desc.is_none() || k_low == "desc" {
                            desc = Some(unquote(v));
                        }
                        continue;
                    }
                }
                positional.push(item.clone());
            }
            let (kind, default_value) = match kind_str.as_str() {
                "select" => {
                    let def = positional.first().cloned().unwrap_or_default();
                    (ModuleArgKind::Select(positional), def)
                }
                "switch" => {
                    let def = positional
                        .first()
                        .cloned()
                        .unwrap_or_else(|| "true".to_string());
                    (ModuleArgKind::Switch, def)
                }
                _ => {
                    let def = positional.first().cloned().unwrap_or_default();
                    (ModuleArgKind::Input, def)
                }
            };
            push_or_update_arg(
                args,
                ModuleArgumentDef {
                    name,
                    default_value,
                    kind,
                    description: desc,
                },
            );
        }
    }
}

fn push_or_update_arg(args: &mut Vec<ModuleArgumentDef>, def: ModuleArgumentDef) {
    if let Some(existing) = args.iter_mut().find(|a| a.name == def.name) {
        *existing = def;
    } else {
        args.push(def);
    }
}

fn substitute_arguments(
    input: &str,
    format: ModuleFormat,
    effective: &HashMap<String, String>,
    warnings: &mut Vec<ModuleWarning>,
) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;

    // 1. Replace `{{{name}}}` everywhere (Surge / Shadowrocket / Loon / QX).
    while let Some(open) = rest.find("{{{") {
        let (before, after_open) = rest.split_at(open);
        out.push_str(before);
        let inside_start = after_open.get(3..).unwrap_or("");
        if let Some(close) = inside_start.find("}}}") {
            let key = inside_start.get(..close).unwrap_or("").trim();
            if let Some(val) = effective.get(key) {
                out.push_str(val);
            } else {
                // Keep literal placeholder and warn once per unknown key.
                out.push_str("{{{");
                out.push_str(key);
                out.push_str("}}}");
                let already = warnings.iter().any(|w| {
                    w.code == ModuleWarningCode::UnknownArgument && w.detail.contains(key)
                });
                if !already {
                    warnings.push(ModuleWarning {
                        section: "arguments".to_string(),
                        index: 0,
                        code: ModuleWarningCode::UnknownArgument,
                        detail: format!("argument '{{{{{key}}}}}' has no default or user value"),
                    });
                }
            }
            rest = inside_start.get(close + 3..).unwrap_or("");
        } else {
            out.push_str("{{{");
            rest = inside_start;
        }
    }
    out.push_str(rest);

    // 2. For Loon modules, also replace single-brace `{name}` for declared
    //    arguments (Loon's `[Argument]` syntax uses `{argName}` in `[Script]` / `[Rewrite]`).
    if format == ModuleFormat::Loon && !effective.is_empty() {
        for (k, v) in effective {
            if !k.is_empty() {
                let needle = format!("{{{k}}}");
                if out.contains(&needle) {
                    out = out.replace(&needle, v);
                }
            }
        }
    }

    out
}

/// Wraps bare Quantumult X rewrite / `hostname =` lines (outside any `[section]`)
/// into `[mitm]` and `[rewrite_local]` so [`parse_http_sections`] parses them
/// uniformly alongside any explicit sections.
fn normalize_qx_snippet(input: &str) -> String {
    let mut bare_mitm: Vec<&str> = Vec::new();
    let mut bare_rewrites: Vec<&str> = Vec::new();
    let mut explicit_lines: Vec<&str> = Vec::new();
    let mut in_section = false;

    for raw in input.lines() {
        let line = raw.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with(';')
            || line.starts_with("//")
        {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') && !line.contains('=') {
            in_section = true;
            explicit_lines.push(line);
            continue;
        }
        if in_section {
            explicit_lines.push(line);
        } else {
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("hostname")
                && lower
                    .get("hostname".len()..)
                    .is_some_and(|r| r.trim_start().starts_with('='))
            {
                bare_mitm.push(line);
            } else {
                bare_rewrites.push(line);
            }
        }
    }

    let mut out = String::new();
    if !bare_mitm.is_empty() {
        out.push_str("[mitm]\n");
        for l in bare_mitm {
            out.push_str(l);
            out.push('\n');
        }
    }
    if !bare_rewrites.is_empty() {
        out.push_str("[rewrite_local]\n");
        for l in bare_rewrites {
            out.push_str(l);
            out.push('\n');
        }
    }
    for l in explicit_lines {
        out.push_str(l);
        out.push('\n');
    }
    out
}

fn parse_rule_section(lines: &[&str], rules: &mut Vec<IrRule>, warnings: &mut Vec<ModuleWarning>) {
    for (idx, line) in lines.iter().enumerate() {
        if rules.len() >= limits::MAX_MODULE_RULES {
            warnings.push(ModuleWarning {
                section: "rule".to_string(),
                index: u32::try_from(idx).unwrap_or(u32::MAX),
                code: ModuleWarningCode::TooMany,
                detail: format!("rule limit ({}) reached", limits::MAX_MODULE_RULES),
            });
            break;
        }
        match parse_rule_line(line) {
            Ok(rule) => rules.push(rule),
            Err(detail) => warnings.push(ModuleWarning {
                section: "rule".to_string(),
                index: u32::try_from(idx).unwrap_or(u32::MAX),
                code: ModuleWarningCode::MalformedRule,
                detail,
            }),
        }
    }
}

fn parse_host_section(
    lines: &[&str],
    hosts: &mut Vec<ModuleHostEntry>,
    warnings: &mut Vec<ModuleWarning>,
) {
    for (idx, line) in lines.iter().enumerate() {
        if hosts.len() >= limits::MAX_MODULE_HOSTS {
            warnings.push(ModuleWarning {
                section: "host".to_string(),
                index: u32::try_from(idx).unwrap_or(u32::MAX),
                code: ModuleWarningCode::TooMany,
                detail: format!("host limit ({}) reached", limits::MAX_MODULE_HOSTS),
            });
            break;
        }
        let Some((k, v)) = line.split_once('=') else {
            warnings.push(ModuleWarning {
                section: "host".to_string(),
                index: u32::try_from(idx).unwrap_or(u32::MAX),
                code: ModuleWarningCode::MalformedHost,
                detail: "host line missing '='".to_string(),
            });
            continue;
        };
        let host = k.trim().to_ascii_lowercase();
        let value = v.trim().to_string();
        if host.is_empty() || value.is_empty() {
            warnings.push(ModuleWarning {
                section: "host".to_string(),
                index: u32::try_from(idx).unwrap_or(u32::MAX),
                code: ModuleWarningCode::MalformedHost,
                detail: "empty host or value".to_string(),
            });
            continue;
        }
        hosts.push(ModuleHostEntry { host, value });
    }
}

fn parse_general_section(
    lines: &[&str],
    general: &mut ModuleGeneralPatch,
    warnings: &mut Vec<ModuleWarning>,
) {
    for (idx, line) in lines.iter().enumerate() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val = v.trim();
        match key.as_str() {
            "skip-proxy" => general.skip_proxy = Some(parse_merge_list(val)),
            "bypass-tun" => general.bypass_tun = Some(parse_merge_list(val)),
            "dns-server" => general.dns_server = Some(parse_merge_list(val)),
            other => {
                warnings.push(ModuleWarning {
                    section: "general".to_string(),
                    index: u32::try_from(idx).unwrap_or(u32::MAX),
                    code: ModuleWarningCode::UnsupportedGeneralKey,
                    detail: format!("unsupported [General] key '{other}' in module skipped"),
                });
            }
        }
    }
}

/// Parses a comma-separated list with optional leading `%APPEND%` or `%INSERT%`.
fn parse_merge_list(raw: &str) -> ModuleGeneralList {
    let trimmed = raw.trim();
    let (merge, rest) = if let Some(after) = trimmed.strip_prefix("%APPEND%") {
        (HostnameMerge::Append, after)
    } else if let Some(after) = trimmed.strip_prefix("%INSERT%") {
        (HostnameMerge::Insert, after)
    } else {
        (HostnameMerge::Replace, trimmed)
    };
    let values = rest
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    ModuleGeneralList { merge, values }
}
