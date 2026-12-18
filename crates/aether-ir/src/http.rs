//! HTTP engine IR (M4.15 T1, ADR-0022): URL / header / body rewrite,
//! Map Local and MITM settings parsed from Surge / Shadowrocket,
//! Quantumult X and Loon sections into one representation.
//!
//! Script entries (`script-*` lines in QX `[rewrite_local]`, QX
//! `[task_local]`, Surge / Loon `[Script]`) are parsed by
//! [`crate::script`] into [`IrHttpConfig::scripts`] (M4.15 T10).
//!
//! Every rule pattern and every regex inside an action is checked with
//! `regex-lite` (Q12). Syntax `regex-lite` cannot run (look-around,
//! back-references) is reported as [`HttpWarningCode::UnsupportedRegex`]
//! and the rule is dropped, never silently rewritten (ADR-0022 §8).
//!
//! This module only parses. Wiring the result into imported profiles and
//! modules happens in M4.15 T16 / T14.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::conf_common::{split_sections, truthy, unquote};
use crate::script::{IrScript, IrScriptKind, ScriptCx, Where};

/// Limits applied while parsing (provisional; the data plane keeps its own
/// copies in `aether_engine::limits`).
pub mod limits {
    /// Rules kept per document; the rest produce one `TooMany` warning.
    pub const MAX_HTTP_RULES: usize = 4096;
    /// Longest accepted regex (rule pattern or action regex), in bytes.
    pub const MAX_PATTERN_LEN: usize = 2048;
    /// MITM hostname entries kept per document.
    pub const MAX_MITM_HOSTNAMES: usize = 1024;
    /// Largest inline Map Local body, in bytes (bigger data must be a URL).
    pub const MAX_INLINE_MAP_LOCAL: usize = 64 * 1024;
}

/// Which app's syntax a document or module uses. Shadowrocket shares the
/// Surge syntax.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HttpFlavor {
    Surge,
    QuantumultX,
    Loon,
}

/// Everything the HTTP engine needs from one document, in source order.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct IrHttpConfig {
    pub mitm: IrMitm,
    pub rules: Vec<IrHttpRule>,
    /// Script entries in source order (M4.15 T10).
    #[serde(default)]
    pub scripts: Vec<IrScript>,
    pub warnings: Vec<HttpWarning>,
}

impl IrHttpConfig {
    /// True when the document had no MITM settings, no rules and no
    /// scripts.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.scripts.is_empty() && self.mitm == IrMitm::default()
    }
}

/// How a `hostname` list combines with lists from other sources
/// (`%APPEND%` / `%INSERT%`, used when modules are merged).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum HostnameMerge {
    #[default]
    Replace,
    Append,
    Insert,
}

/// MITM settings. Host patterns are lower-cased; exclusions keep their
/// leading `-` (exclusions win, ADR-0022 §1).
#[derive(Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct IrMitm {
    pub hostnames: Vec<String>,
    pub hostname_merge: HostnameMerge,
    /// Surge `hostname-disabled`: patterns removed after merging.
    pub hostnames_disabled: Vec<String>,
    pub skip_server_cert_verify: bool,
    /// Surge `h2 = true`; parsed but HTTP/2 MITM is not done (Q40).
    pub h2: bool,
    /// A CA private key in the document (`ca-p12` / QX `p12`). Importing it
    /// needs a separate confirmation (plan §2.2); never logged.
    pub ca: Option<IrCaP12>,
}

impl fmt::Debug for IrMitm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IrMitm")
            .field("hostnames", &self.hostnames)
            .field("hostname_merge", &self.hostname_merge)
            .field("hostnames_disabled", &self.hostnames_disabled)
            .field("skip_server_cert_verify", &self.skip_server_cert_verify)
            .field("h2", &self.h2)
            .field("ca", &self.ca)
            .finish()
    }
}

/// A PKCS#12 bundle and its passphrase as written in a document.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrCaP12 {
    pub p12_base64: String,
    pub passphrase: String,
}

impl fmt::Debug for IrCaP12 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("IrCaP12 { <redacted> }")
    }
}

/// One rule: a URL regex and what to do when it matches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrHttpRule {
    pub pattern: String,
    pub action: IrHttpAction,
    /// Lower-cased section name and 0-based index of the line in it.
    pub section: String,
    pub index: u32,
}

/// Request or response side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IrHttpPhase {
    Request,
    Response,
}

/// The reject family shared by the three apps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IrRejectKind {
    /// Close with an error (HTTP 404 in Surge's URL rewrite).
    Reject,
    /// `200` with an empty body.
    Reject200,
    /// `200` with a 1×1 GIF (`reject-img`, `reject-tinygif`).
    RejectImg,
    /// `200` with `{}`.
    RejectDict,
    /// `200` with `[]`.
    RejectArray,
    /// `200` with an empty video body.
    RejectVideo,
    /// Drop the connection without a response.
    RejectDrop,
}

/// What a matching rule does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IrHttpAction {
    Reject(IrRejectKind),
    /// `302` / `307` to `location` (`$1`… refer to pattern groups).
    Redirect {
        status: u16,
        location: String,
    },
    /// Rewrite the request URL without a redirect (Surge `header` type).
    UrlRewrite {
        url: String,
    },
    Header {
        phase: IrHttpPhase,
        op: IrHeaderOp,
    },
    /// Regex replacements applied in order to the body.
    Body {
        phase: IrHttpPhase,
        replacements: Vec<IrRegexReplace>,
    },
    /// Answer locally without contacting the server.
    MapLocal(IrMapLocal),
}

/// A header edit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IrHeaderOp {
    Add {
        name: String,
        value: String,
    },
    Del {
        name: String,
    },
    Replace {
        name: String,
        value: String,
    },
    /// Regex replace inside one header's value.
    ReplaceRegex {
        name: String,
        regex: String,
        replacement: String,
    },
    /// Regex replace over the whole header block as text, one header per
    /// line joined with `\r\n` (Quantumult X `request-header` /
    /// `response-header`).
    BlockRegex {
        regex: String,
        replacement: String,
    },
}

/// `regex` → `replacement` (`$1` refers to groups).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrRegexReplace {
    pub regex: String,
    pub replacement: String,
}

/// A response header written as `name: value`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrHeaderPair {
    pub name: String,
    pub value: String,
}

/// A locally served response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrMapLocal {
    pub data: IrMapData,
    pub status: u16,
    pub headers: Vec<IrHeaderPair>,
}

/// Where a Map Local body comes from. URLs are downloaded by the control
/// plane (SPEC §1.2), never by the data plane.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum IrMapData {
    Text(String),
    Base64(String),
    Url(String),
    TinyGif,
    Empty,
}

/// A non-fatal problem with one line; the line is skipped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpWarning {
    /// Lower-cased section name.
    pub section: String,
    /// 0-based index among the section's non-comment lines.
    pub index: u32,
    pub code: HttpWarningCode,
    /// Human-readable detail (never includes a CA passphrase).
    pub detail: String,
}

/// Why a line was skipped.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HttpWarningCode {
    /// Too few fields, unbalanced quotes, odd regex / replacement pairs.
    MalformedLine,
    /// Valid syntax for an action this project does not run (e.g. jq).
    UnsupportedAction,
    /// A regex `regex-lite` cannot compile (look-around, back-references…).
    UnsupportedRegex,
    /// An option or key this project ignores, or a local file reference.
    UnsupportedOption,
    /// Over a limit in [`limits`]; this and later entries are dropped.
    TooMany,
}

/// Parses the HTTP sections of a document written in `flavor` syntax.
///
/// Surge / Shadowrocket: `[URL Rewrite]`, `[Header Rewrite]`,
/// `[Body Rewrite]`, `[Map Local]`, `[MITM]`. Quantumult X:
/// `[rewrite_local]`, `[task_local]`, `[mitm]`. Loon: `[Rewrite]`,
/// `[Script]`, `[MITM]`. Surge / Shadowrocket also `[Script]`. Script
/// entries go to [`IrHttpConfig::scripts`]. Other sections are ignored.
/// Never fails: bad lines become warnings.
#[must_use]
pub fn parse_http_sections(input: &str, flavor: HttpFlavor) -> IrHttpConfig {
    let mut cx = Cx::default();
    for sec in split_sections(input) {
        let name = sec.name.as_str();
        for (i, line) in sec.lines.iter().enumerate() {
            let index = u32::try_from(i).unwrap_or(u32::MAX);
            let at = At {
                section: name,
                index,
            };
            match (flavor, name) {
                (_, "mitm") => cx.mitm_line(at, line, flavor),
                (HttpFlavor::Surge, "url rewrite") => cx.surge_url(at, line),
                (HttpFlavor::Surge, "header rewrite") => cx.surge_header(at, line),
                (HttpFlavor::Surge, "body rewrite") => cx.surge_body(at, line),
                (HttpFlavor::Surge, "map local") => cx.surge_map_local(at, line),
                (HttpFlavor::QuantumultX, "rewrite_local") => cx.quanx_rewrite(at, line),
                (HttpFlavor::Loon, "rewrite") => cx.loon_rewrite(at, line),
                (HttpFlavor::Surge, "script") => cx.scripts.surge_line(at.into(), line),
                (HttpFlavor::Loon, "script") => cx.scripts.loon_line(at.into(), line),
                (HttpFlavor::QuantumultX, "task_local") => cx.scripts.quanx_task(at.into(), line),
                _ => break,
            }
            // Keep warnings in source order.
            cx.out.warnings.append(&mut cx.scripts.warnings);
        }
    }
    let Cx {
        mut out, scripts, ..
    } = cx;
    out.scripts = scripts.scripts;
    out
}

/// Checks that `pattern` is a regex the engine can run.
///
/// # Errors
/// A short reason when the pattern is too long, uses look-around or
/// back-references, or does not compile with `regex-lite`.
pub fn check_regex(pattern: &str) -> Result<(), String> {
    if pattern.is_empty() {
        return Err("empty regex".to_string());
    }
    if pattern.len() > limits::MAX_PATTERN_LEN {
        return Err(format!(
            "regex longer than {} bytes",
            limits::MAX_PATTERN_LEN
        ));
    }
    for la in ["(?=", "(?!", "(?<=", "(?<!"] {
        if pattern.contains(la) {
            return Err(format!("look-around {la}…) is not supported"));
        }
    }
    if has_backreference(pattern) {
        return Err("back-references are not supported".to_string());
    }
    regex_lite::Regex::new(pattern)
        .map(|_| ())
        .map_err(|e| first_line(&e.to_string()))
}

fn has_backreference(p: &str) -> bool {
    let b = p.as_bytes();
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c == b'\\' {
            if let Some(n) = b.get(i + 1)
                && (b'1'..=b'9').contains(n)
            {
                return true;
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    false
}

fn first_line(s: &str) -> String {
    s.lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("invalid regex")
        .chars()
        .take(160)
        .collect()
}

#[derive(Clone, Copy)]
struct At<'a> {
    section: &'a str,
    index: u32,
}

#[derive(Default)]
struct Cx {
    out: IrHttpConfig,
    scripts: ScriptCx,
    too_many_rules: bool,
    too_many_hosts: bool,
}

impl<'a> From<At<'a>> for Where<'a> {
    fn from(at: At<'a>) -> Self {
        Where {
            section: at.section,
            index: at.index,
        }
    }
}

impl Cx {
    fn warn(&mut self, at: At<'_>, code: HttpWarningCode, detail: impl Into<String>) {
        self.out.warnings.push(HttpWarning {
            section: at.section.to_string(),
            index: at.index,
            code,
            detail: detail.into(),
        });
    }

    /// Validates every regex in the rule and appends it.
    fn push(&mut self, at: At<'_>, pattern: &str, action: IrHttpAction) {
        let mut regexes: Vec<&str> = vec![pattern];
        match &action {
            IrHttpAction::Header {
                op: IrHeaderOp::ReplaceRegex { regex, .. } | IrHeaderOp::BlockRegex { regex, .. },
                ..
            } => regexes.push(regex),
            IrHttpAction::Body { replacements, .. } => {
                regexes.extend(replacements.iter().map(|r| r.regex.as_str()));
            }
            _ => {}
        }
        for re in regexes {
            if let Err(why) = check_regex(re) {
                self.warn(
                    at,
                    HttpWarningCode::UnsupportedRegex,
                    format!("{why}: {}", clip(re)),
                );
                return;
            }
        }
        if self.out.rules.len() >= limits::MAX_HTTP_RULES {
            if !self.too_many_rules {
                self.too_many_rules = true;
                self.warn(
                    at,
                    HttpWarningCode::TooMany,
                    format!("more than {} HTTP rules", limits::MAX_HTTP_RULES),
                );
            }
            return;
        }
        self.out.rules.push(IrHttpRule {
            pattern: pattern.to_string(),
            action,
            section: at.section.to_string(),
            index: at.index,
        });
    }

    // ---- [MITM] / [mitm] ---------------------------------------------------

    fn mitm_line(&mut self, at: At<'_>, line: &str, flavor: HttpFlavor) {
        let Some((key, value)) = line.split_once('=') else {
            self.warn(at, HttpWarningCode::MalformedLine, "expected key = value");
            return;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        match (flavor, key.as_str()) {
            (_, "hostname") => {
                let (merge, list) = strip_merge(value);
                self.out.mitm.hostname_merge = merge;
                let hosts = self.host_list(at, list);
                self.out.mitm.hostnames.extend(hosts);
            }
            (HttpFlavor::Surge, "hostname-disabled") => {
                let (_, list) = strip_merge(value);
                let hosts = self.host_list(at, list);
                self.out.mitm.hostnames_disabled.extend(hosts);
            }
            (HttpFlavor::Surge | HttpFlavor::Loon, "skip-server-cert-verify")
            | (HttpFlavor::QuantumultX, "skip_validating_cert") => {
                self.out.mitm.skip_server_cert_verify = truthy(value);
            }
            (HttpFlavor::Surge, "h2") => {
                self.out.mitm.h2 = truthy(value);
                if self.out.mitm.h2 {
                    self.warn(
                        at,
                        HttpWarningCode::UnsupportedOption,
                        "HTTP/2 MITM is not done; h2 clients pass through (Q40)",
                    );
                }
            }
            (HttpFlavor::Surge | HttpFlavor::Loon, "ca-p12") | (HttpFlavor::QuantumultX, "p12") => {
                let ca = self.out.mitm.ca.get_or_insert_with(empty_ca);
                ca.p12_base64 = unquote(value);
            }
            (HttpFlavor::Surge | HttpFlavor::Loon, "ca-passphrase")
            | (HttpFlavor::QuantumultX, "passphrase") => {
                let ca = self.out.mitm.ca.get_or_insert_with(empty_ca);
                ca.passphrase = unquote(value);
            }
            // Options with no effect here.
            (_, "enable" | "tcp-connection" | "auto-quic-block" | "client-source-address") => {}
            _ => self.warn(
                at,
                HttpWarningCode::UnsupportedOption,
                format!("MITM option {key} ignored"),
            ),
        }
    }

    fn host_list(&mut self, at: At<'_>, list: &str) -> Vec<String> {
        let mut out = Vec::new();
        for raw in list.split(',') {
            let h = unquote(raw).to_ascii_lowercase();
            if h.is_empty() {
                continue;
            }
            let body = h.strip_prefix('-').unwrap_or(&h);
            let valid = !body.is_empty()
                && body.chars().all(|c| {
                    c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '*' | ':' | '_' | '?')
                });
            if !valid {
                self.warn(
                    at,
                    HttpWarningCode::MalformedLine,
                    format!("bad MITM hostname {}", clip(&h)),
                );
                continue;
            }
            let total =
                self.out.mitm.hostnames.len() + self.out.mitm.hostnames_disabled.len() + out.len();
            if total >= limits::MAX_MITM_HOSTNAMES {
                if !self.too_many_hosts {
                    self.too_many_hosts = true;
                    self.warn(
                        at,
                        HttpWarningCode::TooMany,
                        format!("more than {} MITM hostnames", limits::MAX_MITM_HOSTNAMES),
                    );
                }
                break;
            }
            out.push(h);
        }
        out
    }

    // ---- Surge / Shadowrocket ----------------------------------------------

    fn surge_url(&mut self, at: At<'_>, line: &str) {
        let Some(t) = self.tokens(at, line) else {
            return;
        };
        let (pattern, replacement, kind) = match t.as_slice() {
            [p, r, k, ..] => (p.as_str(), r.as_str(), k.to_ascii_lowercase()),
            // `pattern reject` (Shadowrocket shorthand).
            [p, k] if reject_kind(k).is_some() => (p.as_str(), "-", k.to_ascii_lowercase()),
            _ => {
                self.warn(
                    at,
                    HttpWarningCode::MalformedLine,
                    "expected: regex replacement type",
                );
                return;
            }
        };
        let action = match kind.as_str() {
            "302" | "307" => IrHttpAction::Redirect {
                status: if kind == "302" { 302 } else { 307 },
                location: replacement.to_string(),
            },
            "header" => IrHttpAction::UrlRewrite {
                url: replacement.to_string(),
            },
            k => match reject_kind(k) {
                Some(r) => IrHttpAction::Reject(r),
                None => {
                    self.warn(
                        at,
                        HttpWarningCode::UnsupportedAction,
                        format!("URL rewrite type {k}"),
                    );
                    return;
                }
            },
        };
        self.push(at, pattern, action);
    }

    fn surge_header(&mut self, at: At<'_>, line: &str) {
        let Some(t) = self.tokens(at, line) else {
            return;
        };
        let (phase, rest) = match t.first().map(|s| s.to_ascii_lowercase()).as_deref() {
            Some("http-request") => (IrHttpPhase::Request, t.get(1..).unwrap_or(&[])),
            Some("http-response") => (IrHttpPhase::Response, t.get(1..).unwrap_or(&[])),
            // Older syntax without a type applies to requests.
            _ => (IrHttpPhase::Request, t.as_slice()),
        };
        let [pattern, op, args @ ..] = rest else {
            self.warn(
                at,
                HttpWarningCode::MalformedLine,
                "expected: [type] regex op name …",
            );
            return;
        };
        let Some(op) = self.header_op(at, op, args) else {
            return;
        };
        self.push(at, pattern, IrHttpAction::Header { phase, op });
    }

    fn header_op(&mut self, at: At<'_>, op: &str, args: &[String]) -> Option<IrHeaderOp> {
        let op = op.to_ascii_lowercase();
        let name = args.first().cloned().unwrap_or_default();
        let value = args.get(1..).map(|v| v.join(" ")).unwrap_or_default();
        let missing = |cx: &mut Self| {
            cx.warn(
                at,
                HttpWarningCode::MalformedLine,
                format!("{op}: missing arguments"),
            );
            None
        };
        match op.as_str() {
            "header-add" if args.len() >= 2 => Some(IrHeaderOp::Add { name, value }),
            "header-del" if !args.is_empty() => Some(IrHeaderOp::Del { name }),
            "header-replace" if args.len() >= 2 => Some(IrHeaderOp::Replace { name, value }),
            "header-replace-regex" => match args {
                [n, re, rep, ..] => Some(IrHeaderOp::ReplaceRegex {
                    name: n.clone(),
                    regex: re.clone(),
                    replacement: rep.clone(),
                }),
                // An empty replacement may be written as nothing at all.
                [n, re] => Some(IrHeaderOp::ReplaceRegex {
                    name: n.clone(),
                    regex: re.clone(),
                    replacement: String::new(),
                }),
                _ => missing(self),
            },
            "header-add" | "header-del" | "header-replace" => missing(self),
            other => {
                self.warn(
                    at,
                    HttpWarningCode::UnsupportedAction,
                    format!("header operation {other}"),
                );
                None
            }
        }
    }

    fn surge_body(&mut self, at: At<'_>, line: &str) {
        let Some(t) = self.tokens(at, line) else {
            return;
        };
        let [kind, pattern, pairs @ ..] = t.as_slice() else {
            self.warn(at, HttpWarningCode::MalformedLine, "expected: type regex …");
            return;
        };
        let phase = match kind.to_ascii_lowercase().as_str() {
            "http-request" => IrHttpPhase::Request,
            "http-response" => IrHttpPhase::Response,
            k @ ("http-request-jq" | "http-response-jq") => {
                self.warn(
                    at,
                    HttpWarningCode::UnsupportedAction,
                    format!("{k} needs a jq engine (not done)"),
                );
                return;
            }
            k => {
                self.warn(
                    at,
                    HttpWarningCode::MalformedLine,
                    format!("unknown body rewrite type {}", clip(k)),
                );
                return;
            }
        };
        let Some(replacements) = self.pairs(at, pairs) else {
            return;
        };
        self.push(
            at,
            pattern,
            IrHttpAction::Body {
                phase,
                replacements,
            },
        );
    }

    fn surge_map_local(&mut self, at: At<'_>, line: &str) {
        let Some(t) = self.tokens(at, line) else {
            return;
        };
        let Some((pattern, kv)) = t.split_first() else {
            self.warn(
                at,
                HttpWarningCode::MalformedLine,
                "expected: regex key=value …",
            );
            return;
        };
        let mut data: Option<String> = None;
        let mut data_type = String::new();
        let mut status: u16 = 200;
        let mut headers = Vec::new();
        for item in kv {
            let Some((k, v)) = item.split_once('=') else {
                self.warn(
                    at,
                    HttpWarningCode::MalformedLine,
                    format!("expected key=value: {}", clip(item)),
                );
                return;
            };
            let v = unquote(v);
            match k.trim().to_ascii_lowercase().as_str() {
                "data" => data = Some(v),
                "data-type" => data_type = v.to_ascii_lowercase(),
                "status-code" => match v.parse::<u16>() {
                    Ok(s) if (100..=599).contains(&s) => status = s,
                    _ => {
                        self.warn(
                            at,
                            HttpWarningCode::MalformedLine,
                            format!("bad status-code {}", clip(&v)),
                        );
                        return;
                    }
                },
                "header" => headers.extend(header_pairs(&v, '|')),
                other => self.warn(
                    at,
                    HttpWarningCode::UnsupportedOption,
                    format!("Map Local option {other} ignored"),
                ),
            }
        }
        let map_data = match (data_type.as_str(), data) {
            ("tiny-gif", _) => IrMapData::TinyGif,
            (_, None) => IrMapData::Empty,
            ("text", Some(d)) => IrMapData::Text(d),
            ("base64", Some(d)) => IrMapData::Base64(d),
            ("" | "file", Some(d)) if is_http_url(&d) => IrMapData::Url(d),
            ("" | "file", Some(d)) => {
                self.warn(
                    at,
                    HttpWarningCode::UnsupportedOption,
                    format!("local file {} cannot be read; use a URL", clip(&d)),
                );
                return;
            }
            (other, Some(_)) => {
                self.warn(
                    at,
                    HttpWarningCode::UnsupportedOption,
                    format!("Map Local data-type {other}"),
                );
                return;
            }
        };
        self.push_map_local(at, pattern, map_data, status, headers);
    }

    fn push_map_local(
        &mut self,
        at: At<'_>,
        pattern: &str,
        data: IrMapData,
        status: u16,
        headers: Vec<IrHeaderPair>,
    ) {
        let size = match &data {
            IrMapData::Text(s) | IrMapData::Base64(s) => s.len(),
            _ => 0,
        };
        if size > limits::MAX_INLINE_MAP_LOCAL {
            self.warn(
                at,
                HttpWarningCode::TooMany,
                format!(
                    "inline Map Local data over {} bytes; use a URL",
                    limits::MAX_INLINE_MAP_LOCAL
                ),
            );
            return;
        }
        self.push(
            at,
            pattern,
            IrHttpAction::MapLocal(IrMapLocal {
                data,
                status,
                headers,
            }),
        );
    }

    // ---- Quantumult X --------------------------------------------------------

    fn quanx_rewrite(&mut self, at: At<'_>, line: &str) {
        // `pattern url action …`
        let mut parts = line.splitn(3, char::is_whitespace);
        let pattern = parts.next().unwrap_or("").trim();
        let url_kw = parts.next().unwrap_or("").trim();
        let rest = parts.next().unwrap_or("").trim();
        if pattern.is_empty() || !url_kw.eq_ignore_ascii_case("url") || rest.is_empty() {
            self.warn(
                at,
                HttpWarningCode::MalformedLine,
                "expected: regex url action …",
            );
            return;
        }
        let (action, args) = match rest.split_once(char::is_whitespace) {
            Some((a, b)) => (a.to_ascii_lowercase(), b.trim()),
            None => (rest.to_ascii_lowercase(), ""),
        };
        if action.starts_with("script-") {
            self.scripts
                .quanx_rewrite(at.into(), pattern, &action, args);
            return;
        }
        let built = match action.as_str() {
            "302" | "307" if !args.is_empty() => IrHttpAction::Redirect {
                status: if action == "302" { 302 } else { 307 },
                location: args.to_string(),
            },
            kw @ ("request-header" | "response-header" | "request-body" | "response-body") => {
                // `kw regex kw replacement`; the replacement may contain spaces.
                let sep = format!(" {kw} ");
                let Some((re, rep)) = args.split_once(sep.as_str()) else {
                    self.warn(
                        at,
                        HttpWarningCode::MalformedLine,
                        format!("{kw}: expected regex {kw} replacement"),
                    );
                    return;
                };
                let phase = if kw.starts_with("request") {
                    IrHttpPhase::Request
                } else {
                    IrHttpPhase::Response
                };
                let (regex, replacement) = (unquote(re), unquote(rep));
                if kw.ends_with("header") {
                    IrHttpAction::Header {
                        phase,
                        op: IrHeaderOp::BlockRegex { regex, replacement },
                    }
                } else {
                    IrHttpAction::Body {
                        phase,
                        replacements: vec![IrRegexReplace { regex, replacement }],
                    }
                }
            }
            "echo-response" => {
                // `echo-response content-type echo-response data-url`
                let Some((ctype, url)) = args.split_once(" echo-response ") else {
                    self.warn(
                        at,
                        HttpWarningCode::MalformedLine,
                        "echo-response: expected type echo-response url",
                    );
                    return;
                };
                let url = url.trim().to_string();
                if !is_http_url(&url) {
                    self.warn(
                        at,
                        HttpWarningCode::UnsupportedOption,
                        format!("echo-response data {} is not a URL", clip(&url)),
                    );
                    return;
                }
                self.push_map_local(
                    at,
                    pattern,
                    IrMapData::Url(url),
                    200,
                    vec![IrHeaderPair {
                        name: "Content-Type".to_string(),
                        value: ctype.trim().to_string(),
                    }],
                );
                return;
            }
            k => match reject_kind(k) {
                Some(r) if args.is_empty() => IrHttpAction::Reject(r),
                _ => {
                    self.warn(
                        at,
                        HttpWarningCode::UnsupportedAction,
                        format!("rewrite action {}", clip(k)),
                    );
                    return;
                }
            },
        };
        self.push(at, pattern, built);
    }

    // ---- Loon -----------------------------------------------------------------

    fn loon_rewrite(&mut self, at: At<'_>, line: &str) {
        let Some(t) = self.tokens(at, line) else {
            return;
        };
        let [pattern, action, args @ ..] = t.as_slice() else {
            self.warn(
                at,
                HttpWarningCode::MalformedLine,
                "expected: regex action …",
            );
            return;
        };
        let action = action.to_ascii_lowercase();
        let built = match action.as_str() {
            "302" | "307" | "header" => {
                let Some(target) = args.first() else {
                    self.warn(
                        at,
                        HttpWarningCode::MalformedLine,
                        format!("{action}: missing target"),
                    );
                    return;
                };
                if action == "header" {
                    IrHttpAction::UrlRewrite {
                        url: target.clone(),
                    }
                } else {
                    IrHttpAction::Redirect {
                        status: if action == "302" { 302 } else { 307 },
                        location: target.clone(),
                    }
                }
            }
            a if a.starts_with("response-header-") || a.starts_with("header-") => {
                let (phase, op) = match a.strip_prefix("response-") {
                    Some(op) => (IrHttpPhase::Response, op),
                    None => (IrHttpPhase::Request, a),
                };
                let Some(op) = self.header_op(at, op, args) else {
                    return;
                };
                IrHttpAction::Header { phase, op }
            }
            "request-body-replace-regex" | "response-body-replace-regex" => {
                let Some(replacements) = self.pairs(at, args) else {
                    return;
                };
                IrHttpAction::Body {
                    phase: if action.starts_with("request") {
                        IrHttpPhase::Request
                    } else {
                        IrHttpPhase::Response
                    },
                    replacements,
                }
            }
            "mock-response-body" => {
                self.loon_mock(at, pattern, args);
                return;
            }
            a if a.contains("-json-") => {
                self.warn(
                    at,
                    HttpWarningCode::UnsupportedAction,
                    format!("{a} needs a JSON path engine (not done)"),
                );
                return;
            }
            k => match reject_kind(k) {
                Some(r) => IrHttpAction::Reject(r),
                None => {
                    self.warn(
                        at,
                        HttpWarningCode::UnsupportedAction,
                        format!("rewrite action {}", clip(k)),
                    );
                    return;
                }
            },
        };
        self.push(at, pattern, built);
    }

    fn loon_mock(&mut self, at: At<'_>, pattern: &str, args: &[String]) {
        let mut data_type = "text".to_string();
        let mut data: Option<String> = None;
        let mut data_path: Option<String> = None;
        let mut status: u16 = 200;
        let mut headers = Vec::new();
        for item in args {
            let Some((k, v)) = item.split_once('=') else {
                self.warn(
                    at,
                    HttpWarningCode::MalformedLine,
                    format!("expected key=value: {}", clip(item)),
                );
                return;
            };
            let v = unquote(v);
            match k.trim().to_ascii_lowercase().as_str() {
                "data-type" => data_type = v.to_ascii_lowercase(),
                "data" => data = Some(v),
                "data-path" => data_path = Some(v),
                "status-code" => match v.parse::<u16>() {
                    Ok(s) if (100..=599).contains(&s) => status = s,
                    _ => {
                        self.warn(
                            at,
                            HttpWarningCode::MalformedLine,
                            format!("bad status-code {}", clip(&v)),
                        );
                        return;
                    }
                },
                "header" => headers.extend(header_pairs(&v, '|')),
                "mock-data-is-base64" => {
                    if truthy(&v) {
                        data_type = "base64".to_string();
                    }
                }
                other => self.warn(
                    at,
                    HttpWarningCode::UnsupportedOption,
                    format!("mock-response-body option {other} ignored"),
                ),
            }
        }
        let content_type = match data_type.as_str() {
            "json" => Some("application/json"),
            "html" => Some("text/html"),
            "png" => Some("image/png"),
            "gif" | "tiny-gif" => Some("image/gif"),
            "css" => Some("text/css"),
            "javascript" | "js" => Some("application/javascript"),
            "text" => Some("text/plain"),
            _ => None,
        };
        if let Some(ct) = content_type
            && !headers
                .iter()
                .any(|h| h.name.eq_ignore_ascii_case("content-type"))
        {
            headers.push(IrHeaderPair {
                name: "Content-Type".to_string(),
                value: ct.to_string(),
            });
        }
        let map = match (data_type.as_str(), data, data_path) {
            ("tiny-gif", _, _) => IrMapData::TinyGif,
            (_, _, Some(p)) if is_http_url(&p) => IrMapData::Url(p),
            (_, _, Some(p)) => {
                self.warn(
                    at,
                    HttpWarningCode::UnsupportedOption,
                    format!("local file {} cannot be read; use a URL", clip(&p)),
                );
                return;
            }
            ("base64" | "png" | "gif", Some(d), None) => IrMapData::Base64(d),
            (_, Some(d), None) => IrMapData::Text(d),
            (_, None, None) => IrMapData::Empty,
        };
        self.push_map_local(at, pattern, map, status, headers);
    }

    // ---- shared helpers -----------------------------------------------------

    fn tokens(&mut self, at: At<'_>, line: &str) -> Option<Vec<String>> {
        if let Some(t) = split_ws_quoted(line) {
            Some(t)
        } else {
            self.warn(
                at,
                HttpWarningCode::MalformedLine,
                "unbalanced double quote",
            );
            None
        }
    }

    fn pairs(&mut self, at: At<'_>, items: &[String]) -> Option<Vec<IrRegexReplace>> {
        if items.is_empty() || items.len() % 2 != 0 {
            self.warn(
                at,
                HttpWarningCode::MalformedLine,
                "expected regex / replacement pairs",
            );
            return None;
        }
        Some(
            items
                .chunks(2)
                .filter_map(|c| match c {
                    [re, rep] => Some(IrRegexReplace {
                        regex: re.clone(),
                        replacement: rep.clone(),
                    }),
                    _ => None,
                })
                .collect(),
        )
    }
}

fn empty_ca() -> IrCaP12 {
    IrCaP12 {
        p12_base64: String::new(),
        passphrase: String::new(),
    }
}

fn strip_merge(value: &str) -> (HostnameMerge, &str) {
    let v = value.trim();
    if let Some(rest) = v.strip_prefix("%APPEND%") {
        (HostnameMerge::Append, rest)
    } else if let Some(rest) = v.strip_prefix("%INSERT%") {
        (HostnameMerge::Insert, rest)
    } else {
        (HostnameMerge::Replace, v)
    }
}

fn reject_kind(s: &str) -> Option<IrRejectKind> {
    Some(match s.to_ascii_lowercase().as_str() {
        "reject" | "reject-no-drop" => IrRejectKind::Reject,
        "reject-200" => IrRejectKind::Reject200,
        "reject-img" | "reject-tinygif" => IrRejectKind::RejectImg,
        "reject-dict" => IrRejectKind::RejectDict,
        "reject-array" => IrRejectKind::RejectArray,
        "reject-video" => IrRejectKind::RejectVideo,
        "reject-drop" => IrRejectKind::RejectDrop,
        _ => return None,
    })
}

fn is_http_url(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    l.starts_with("http://") || l.starts_with("https://")
}

/// `"Name:Value|Name2:Value2"` → pairs; items without a colon are dropped.
fn header_pairs(s: &str, sep: char) -> Vec<IrHeaderPair> {
    s.split(sep)
        .filter_map(|item| {
            let (n, v) = item.split_once(':')?;
            let n = n.trim();
            (!n.is_empty()).then(|| IrHeaderPair {
                name: n.to_string(),
                value: v.trim().to_string(),
            })
        })
        .collect()
}

/// Splits on whitespace outside double quotes and removes the quotes;
/// `\"` inside quotes is a literal quote. `None` on an unbalanced quote.
fn split_ws_quoted(line: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quote = false;
    let mut had_token = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' if in_quote && chars.peek() == Some(&'"') => {
                cur.push('"');
                chars.next();
            }
            '"' => {
                in_quote = !in_quote;
                had_token = true;
            }
            c if c.is_whitespace() && !in_quote => {
                if had_token {
                    out.push(std::mem::take(&mut cur));
                    had_token = false;
                }
            }
            c => {
                cur.push(c);
                had_token = true;
            }
        }
    }
    if in_quote {
        return None;
    }
    if had_token {
        out.push(cur);
    }
    Some(out)
}

fn clip(s: &str) -> String {
    const MAX: usize = 120;
    if s.chars().count() <= MAX {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(MAX).collect();
        t.push('…');
        t
    }
}

/// Converts parsed HTTP sections into the `runtime.bin` schema 5 section
/// (ADR-0024). `source` labels every rule (shown in HTTP records).
///
/// `resolve_url` maps a Map Local URL to the SHA-256 (lower-case hex) of the
/// body the control plane downloaded for it; such rules then reference
/// `http/<sha256>` in the generation. A URL it cannot resolve, and base64
/// data that does not decode, drop the rule with a warning.
///
/// Returns `None` for the config when there is nothing for the HTTP engine.
#[must_use]
pub fn to_http_engine_config(
    cfg: &IrHttpConfig,
    source: &str,
    resolve_url: &dyn Fn(&str) -> Option<String>,
) -> (Option<aether_runtime::HttpEngineConfig>, Vec<HttpWarning>) {
    use aether_runtime as rt;

    let mut warnings = Vec::new();
    let warn = |warnings: &mut Vec<HttpWarning>, r: &IrHttpRule, code, detail: String| {
        warnings.push(HttpWarning {
            section: r.section.clone(),
            index: r.index,
            code,
            detail,
        });
    };
    let phase = |p: IrHttpPhase| match p {
        IrHttpPhase::Request => rt::HttpPhase::Request,
        IrHttpPhase::Response => rt::HttpPhase::Response,
    };

    let mut rules = Vec::with_capacity(cfg.rules.len());
    for r in &cfg.rules {
        let action = match &r.action {
            IrHttpAction::Reject(k) => rt::HttpAction::Reject(match k {
                IrRejectKind::Reject => rt::HttpRejectKind::Reject,
                IrRejectKind::Reject200 => rt::HttpRejectKind::Reject200,
                IrRejectKind::RejectImg => rt::HttpRejectKind::RejectImg,
                IrRejectKind::RejectDict => rt::HttpRejectKind::RejectDict,
                IrRejectKind::RejectArray => rt::HttpRejectKind::RejectArray,
                IrRejectKind::RejectVideo => rt::HttpRejectKind::RejectVideo,
                IrRejectKind::RejectDrop => rt::HttpRejectKind::RejectDrop,
            }),
            IrHttpAction::Redirect { status, location } => rt::HttpAction::Redirect {
                status: *status,
                location: location.clone(),
            },
            IrHttpAction::UrlRewrite { url } => rt::HttpAction::UrlRewrite { url: url.clone() },
            IrHttpAction::Header { phase: p, op } => rt::HttpAction::Header {
                phase: phase(*p),
                op: match op.clone() {
                    IrHeaderOp::Add { name, value } => rt::HttpHeaderOp::Add { name, value },
                    IrHeaderOp::Del { name } => rt::HttpHeaderOp::Del { name },
                    IrHeaderOp::Replace { name, value } => {
                        rt::HttpHeaderOp::Replace { name, value }
                    }
                    IrHeaderOp::ReplaceRegex {
                        name,
                        regex,
                        replacement,
                    } => rt::HttpHeaderOp::ReplaceRegex {
                        name,
                        regex,
                        replacement,
                    },
                    IrHeaderOp::BlockRegex { regex, replacement } => {
                        rt::HttpHeaderOp::BlockRegex { regex, replacement }
                    }
                },
            },
            IrHttpAction::Body {
                phase: p,
                replacements,
            } => rt::HttpAction::Body {
                phase: phase(*p),
                replacements: replacements
                    .iter()
                    .map(|x| rt::HttpRegexReplace {
                        regex: x.regex.clone(),
                        replacement: x.replacement.clone(),
                    })
                    .collect(),
            },
            IrHttpAction::MapLocal(m) => {
                let body = match &m.data {
                    IrMapData::Empty => rt::HttpMapBody::Empty,
                    IrMapData::TinyGif => rt::HttpMapBody::TinyGif,
                    IrMapData::Text(t) => rt::HttpMapBody::Inline(t.as_bytes().to_vec()),
                    IrMapData::Base64(b) => match crate::util::decode_base64_flexible(b) {
                        Some(bytes) => rt::HttpMapBody::Inline(bytes),
                        None => {
                            warn(
                                &mut warnings,
                                r,
                                HttpWarningCode::MalformedLine,
                                "Map Local base64 data does not decode".to_string(),
                            );
                            continue;
                        }
                    },
                    IrMapData::Url(u) => match resolve_url(u) {
                        Some(sha) if aether_runtime::is_sha256_hex(&sha) => {
                            rt::HttpMapBody::File { sha256: sha }
                        }
                        _ => {
                            warn(
                                &mut warnings,
                                r,
                                HttpWarningCode::UnsupportedOption,
                                format!("Map Local data {} was not downloaded", clip(u)),
                            );
                            continue;
                        }
                    },
                };
                rt::HttpAction::MapLocal(rt::HttpMapLocal {
                    body,
                    status: m.status,
                    headers: m
                        .headers
                        .iter()
                        .map(|h| (h.name.clone(), h.value.clone()))
                        .collect(),
                })
            }
        };
        rules.push(rt::HttpRule {
            pattern: r.pattern.clone(),
            action,
            source: source.to_string(),
        });
    }

    let hostnames: Vec<String> = cfg
        .mitm
        .hostnames
        .iter()
        .filter(|h| !cfg.mitm.hostnames_disabled.contains(h))
        .cloned()
        .collect();
    let any_included = hostnames.iter().any(|h| !h.starts_with('-'));
    let scripts = scripts_to_engine(&cfg.scripts, resolve_url, &mut warnings);
    if rules.is_empty() && scripts.is_empty() && !any_included {
        return (None, warnings);
    }
    let config = rt::HttpEngineConfig {
        mitm: rt::HttpMitmConfig {
            enabled: any_included,
            hostnames,
            skip_server_cert_verify: cfg.mitm.skip_server_cert_verify,
        },
        rules,
        scripts,
    };
    (Some(config), warnings)
}

/// Converts script entries; entries that are off, or whose body was not
/// downloaded (`resolve_url` gives no SHA-256), are left out — the latter
/// with a warning.
fn scripts_to_engine(
    entries: &[IrScript],
    resolve_url: &dyn Fn(&str) -> Option<String>,
    warnings: &mut Vec<HttpWarning>,
) -> Vec<aether_runtime::HttpScript> {
    use crate::script::limits;
    use aether_runtime as rt;

    let mut out = Vec::with_capacity(entries.len());
    for e in entries.iter().filter(|e| e.enabled) {
        let Some(sha256) = resolve_url(&e.script_path).filter(|s| rt::is_sha256_hex(s)) else {
            warnings.push(HttpWarning {
                section: e.section.clone(),
                index: e.index,
                code: HttpWarningCode::UnsupportedOption,
                detail: format!("script {} was not downloaded", clip(&e.script_path)),
            });
            continue;
        };
        let max_size = match e.max_size.unwrap_or(limits::DEFAULT_MAX_SIZE) {
            0 => limits::ENGINE_BODY_MAX_BYTES,
            n => n.min(limits::ENGINE_BODY_MAX_BYTES),
        };
        let timeout_ms = e
            .timeout_s
            .unwrap_or(limits::DEFAULT_TIMEOUT_S)
            .saturating_mul(1000)
            .clamp(1, limits::ENGINE_TIMEOUT_MS_MAX);
        out.push(rt::HttpScript {
            name: e.name.clone(),
            kind: match e.kind {
                IrScriptKind::HttpRequest => rt::HttpScriptKind::HttpRequest,
                IrScriptKind::HttpResponse => rt::HttpScriptKind::HttpResponse,
                IrScriptKind::Cron => rt::HttpScriptKind::Cron,
                IrScriptKind::Generic => rt::HttpScriptKind::Generic,
            },
            pattern: e.pattern.clone(),
            sha256,
            requires_body: e.requires_body,
            binary_body_mode: e.binary_body_mode,
            max_size,
            timeout_ms,
            argument: e.argument.clone(),
            origin: match e.origin {
                HttpFlavor::Surge => rt::HttpScriptOrigin::Surge,
                HttpFlavor::QuantumultX => rt::HttpScriptOrigin::QuantumultX,
                HttpFlavor::Loon => rt::HttpScriptOrigin::Loon,
            },
            cron: e.cron.clone(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn quoted_split() {
        assert_eq!(
            split_ws_quoted(r#"a "b c" "" "x\"y""#).unwrap(),
            vec!["a", "b c", "", "x\"y"]
        );
        assert!(split_ws_quoted(r#"a "b"#).is_none());
    }

    #[test]
    fn backreference_and_lookaround_rejected() {
        assert!(check_regex(r"^https?://a\.com/(\d+)").is_ok());
        assert!(check_regex(r"(a)\1").is_err());
        assert!(check_regex(r"^(?!x)").is_err());
        assert!(check_regex(r"\\1").is_ok()); // escaped backslash, then 1
    }

    #[test]
    fn ca_debug_is_redacted() {
        let ca = IrCaP12 {
            p12_base64: "MIIfixture".into(),
            passphrase: "fixture-pass".into(),
        };
        let s = format!(
            "{:?}",
            IrMitm {
                ca: Some(ca),
                ..IrMitm::default()
            }
        );
        assert!(!s.contains("fixture-pass") && !s.contains("MIIfixture"));
    }
}
