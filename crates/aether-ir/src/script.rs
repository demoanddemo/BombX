//! Script entries (M4.15 T10, ADR-0023 / ADR-0024): Surge / Shadowrocket
//! `[Script]`, Quantumult X `script-*` lines in `[rewrite_local]` and
//! `[task_local]`, Loon `[Script]`.
//!
//! Only the entry is parsed here: when the script runs, its URL pattern,
//! options and where its body comes from. The body is downloaded by the
//! control plane (SPEC §1.2) and referenced by SHA-256 in `runtime.bin`
//! ([`crate::http::to_http_engine_config`]).
//!
//! Entries this project cannot run are skipped with a warning: `rule` /
//! `dns` scripts (SPEC §1.2), event scripts, local script files.

use serde::{Deserialize, Serialize};

use crate::conf_common::{split_quoted, truthy, unquote};
use crate::http::{HttpFlavor, HttpWarning, HttpWarningCode, check_regex};

/// Limits applied while parsing script entries.
pub mod limits {
    /// Script entries kept per document; the rest produce one `TooMany`
    /// warning.
    pub const MAX_SCRIPTS: usize = 256;
    /// Longest script name kept, in characters.
    pub const MAX_NAME_CHARS: usize = 64;
    /// Longest `argument` kept, in bytes.
    pub const MAX_ARGUMENT_BYTES: usize = 4096;
    /// Default `script-update-interval` (seconds) when an entry has none.
    pub const DEFAULT_UPDATE_INTERVAL_S: u32 = 86_400;
    /// Default `timeout` (seconds) when an entry has none.
    pub const DEFAULT_TIMEOUT_S: u32 = 10;
    /// Default `max-size` (bytes) for scripts that read the body.
    pub const DEFAULT_MAX_SIZE: u32 = 131_072;
    /// Largest body the engine hands a script; mirrors `budgets.toml`
    /// `http_body_buffer_kib_max` (as `aether-script` does).
    pub const ENGINE_BODY_MAX_BYTES: u32 = 2048 * 1024;
    /// Longest a script may run; mirrors `script_timeout_ms_max`.
    pub const ENGINE_TIMEOUT_MS_MAX: u32 = 2000;
}

/// When a script runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IrScriptKind {
    /// Before the request goes upstream; may change it or answer locally
    /// (QX `script-request-*`, `script-echo-response`).
    HttpRequest,
    /// After the response arrives; may change it.
    HttpResponse,
    /// On a schedule (`cronexp`, QX `[task_local]`).
    Cron,
    /// Only by hand (Surge / Loon `generic`).
    Generic,
}

/// One script entry, as written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IrScript {
    /// Unique within the document (a suffix is added to repeats).
    pub name: String,
    pub kind: IrScriptKind,
    /// URL regex for HTTP scripts; `None` for cron and generic.
    pub pattern: Option<String>,
    /// Where the body comes from: an `http(s)` URL.
    pub script_path: String,
    pub requires_body: bool,
    pub binary_body_mode: bool,
    /// `max-size` in bytes as written; `None` → [`limits::DEFAULT_MAX_SIZE`];
    /// `0` means no limit of its own (the engine's body cap still applies).
    pub max_size: Option<u32>,
    /// `timeout` in seconds as written; `None` → [`limits::DEFAULT_TIMEOUT_S`].
    pub timeout_s: Option<u32>,
    pub argument: Option<String>,
    /// `script-update-interval` in seconds; `None` →
    /// [`limits::DEFAULT_UPDATE_INTERVAL_S`].
    pub update_interval_s: Option<u32>,
    /// Cron expression for [`IrScriptKind::Cron`].
    pub cron: Option<String>,
    /// `enable=false` (Loon) / `enabled=false` (QX) turns the entry off.
    pub enabled: bool,
    /// Which app's globals the script sees (Q39).
    pub origin: HttpFlavor,
    /// Lower-cased section name and 0-based index of the line in it.
    pub section: String,
    pub index: u32,
}

/// Collects entries and warnings for one document.
#[derive(Default)]
pub(crate) struct ScriptCx {
    pub scripts: Vec<IrScript>,
    pub warnings: Vec<HttpWarning>,
    too_many: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct Where<'a> {
    pub section: &'a str,
    pub index: u32,
}

/// Options shared by the `key=value` forms (Surge and Loon).
#[derive(Default)]
struct Opts {
    kind: Option<String>,
    pattern: Option<String>,
    script_path: Option<String>,
    requires_body: bool,
    binary_body_mode: bool,
    max_size: Option<u32>,
    timeout_s: Option<u32>,
    argument: Option<String>,
    update_interval_s: Option<u32>,
    cron: Option<String>,
    tag: Option<String>,
    enabled: bool,
}

impl ScriptCx {
    fn warn(&mut self, at: Where<'_>, code: HttpWarningCode, detail: impl Into<String>) {
        self.warnings.push(HttpWarning {
            section: at.section.to_string(),
            index: at.index,
            code,
            detail: detail.into(),
        });
    }

    /// Surge / Shadowrocket `[Script]`:
    /// `name = type=http-response,pattern=…,script-path=…,requires-body=1`,
    /// or the older `http-response ^pattern script-path=…,requires-body=1`.
    pub(crate) fn surge_line(&mut self, at: Where<'_>, line: &str) {
        let new_form = line.split_once('=').filter(|(_, rest)| {
            rest.trim_start()
                .get(..4)
                .is_some_and(|w| w.eq_ignore_ascii_case("type"))
        });
        let (name, opts) = match new_form {
            Some((n, rest)) => (Some(unquote(n)), self.key_values(at, rest.trim_start())),
            None => self.old_form(at, line),
        };
        let Some(mut opts) = opts else { return };
        if opts.tag.is_none() {
            opts.tag = name;
        }
        self.finish(at, opts, HttpFlavor::Surge);
    }

    /// Loon `[Script]`:
    /// `http-response ^pattern script-path=…, requires-body=true, tag=…`,
    /// `cron "0 8 * * *" script-path=…, tag=…`, `generic script-path=…`.
    pub(crate) fn loon_line(&mut self, at: Where<'_>, line: &str) {
        let Some(opts) = self.old_form(at, line).1 else {
            return;
        };
        self.finish(at, opts, HttpFlavor::Loon);
    }

    /// `type pattern-or-cron key=value, …` (old Surge form and Loon).
    fn old_form(&mut self, at: Where<'_>, line: &str) -> (Option<String>, Option<Opts>) {
        let line = line.trim();
        let (kind, rest) = match line.split_once(char::is_whitespace) {
            Some((k, r)) => (k.to_ascii_lowercase(), r.trim_start()),
            None => (line.to_ascii_lowercase(), ""),
        };
        let (target, rest) = if kind == "cron" {
            match take_quoted(rest) {
                Some(pair) => pair,
                None => {
                    self.warn(
                        at,
                        HttpWarningCode::MalformedLine,
                        "cron: expected a quoted expression",
                    );
                    return (None, None);
                }
            }
        } else if matches!(kind.as_str(), "http-request" | "http-response") {
            // The pattern comes first and may itself contain `=`.
            match rest.split_once(char::is_whitespace) {
                Some((p, r)) if !p.to_ascii_lowercase().starts_with("script-path=") => {
                    (Some(p.to_string()), r.trim_start())
                }
                _ => (None, rest),
            }
        } else {
            (None, rest)
        };
        let Some(mut opts) = self.key_values(at, rest) else {
            return (None, None);
        };
        opts.kind = Some(kind.clone());
        match kind.as_str() {
            "cron" => opts.cron = target,
            _ => {
                if opts.pattern.is_none() {
                    opts.pattern = target;
                }
            }
        }
        (None, Some(opts))
    }

    /// Parses `key=value` pairs separated by commas (quotes and brackets
    /// respected).
    fn key_values(&mut self, at: Where<'_>, s: &str) -> Option<Opts> {
        let mut o = Opts {
            enabled: true,
            ..Opts::default()
        };
        for part in split_quoted(s) {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let Some((k, v)) = part.split_once('=') else {
                self.warn(
                    at,
                    HttpWarningCode::MalformedLine,
                    format!("expected key=value, got {}", clip(part)),
                );
                return None;
            };
            let key = k.trim().to_ascii_lowercase();
            let value = unquote(v);
            match key.as_str() {
                "type" => o.kind = Some(value.to_ascii_lowercase()),
                "pattern" => o.pattern = Some(value),
                "script-path" => o.script_path = Some(value),
                "requires-body" => o.requires_body = truthy(&value),
                "binary-body-mode" => o.binary_body_mode = truthy(&value),
                "max-size" => o.max_size = self.number(at, &key, &value),
                "timeout" => o.timeout_s = self.number(at, &key, &value),
                "argument" => o.argument = Some(value),
                "script-update-interval" => o.update_interval_s = self.number(at, &key, &value),
                "cronexp" | "cron" => o.cron = Some(value),
                "tag" => o.tag = Some(value),
                "enable" | "enabled" => o.enabled = truthy(&value),
                // Accepted and without effect here.
                "debug" | "engine" | "img-url" | "wake-system" | "ability" | "event-name"
                | "script-update" => {}
                _ => self.warn(
                    at,
                    HttpWarningCode::UnsupportedOption,
                    format!("script option {key} ignored"),
                ),
            }
        }
        Some(o)
    }

    fn number(&mut self, at: Where<'_>, key: &str, value: &str) -> Option<u32> {
        if let Ok(n) = value.trim().parse::<u32>() {
            Some(n)
        } else {
            self.warn(
                at,
                HttpWarningCode::MalformedLine,
                format!("{key}: not a number: {}", clip(value)),
            );
            None
        }
    }

    /// Quantumult X `[rewrite_local]` script line: `pattern url kind path`.
    pub(crate) fn quanx_rewrite(&mut self, at: Where<'_>, pattern: &str, action: &str, args: &str) {
        let (kind, requires_body) = match action {
            "script-request-header" | "script-echo-response" => (IrScriptKind::HttpRequest, false),
            "script-request-body" | "script-analyze-echo-response" => {
                (IrScriptKind::HttpRequest, true)
            }
            "script-response-header" => (IrScriptKind::HttpResponse, false),
            "script-response-body" => (IrScriptKind::HttpResponse, true),
            other => {
                self.warn(
                    at,
                    HttpWarningCode::UnsupportedAction,
                    format!("script type {other}"),
                );
                return;
            }
        };
        let path = args.split_whitespace().next().unwrap_or("");
        let opts = Opts {
            kind: None,
            pattern: Some(pattern.to_string()),
            script_path: Some(path.to_string()),
            requires_body,
            enabled: true,
            ..Opts::default()
        };
        self.push(at, opts, kind, HttpFlavor::QuantumultX);
    }

    /// Quantumult X `[task_local]`:
    /// `0 8 * * * https://…/a.js, tag=…, img-url=…, enabled=true`.
    pub(crate) fn quanx_task(&mut self, at: Where<'_>, line: &str) {
        let line = line.trim();
        if line.to_ascii_lowercase().starts_with("event-") {
            let kind = line.split([' ', ',']).next().unwrap_or("");
            self.warn(
                at,
                HttpWarningCode::UnsupportedAction,
                format!("task type {}", clip(kind)),
            );
            return;
        }
        // Up to six cron fields (they may hold commas), then the path, then
        // `, key=value` options.
        let mut rest = line;
        let mut fields = Vec::new();
        while fields.len() < 6 {
            let (tok, after) = match rest.split_once(char::is_whitespace) {
                Some((t, a)) => (t, a.trim_start()),
                None => (rest, ""),
            };
            if tok.is_empty() || !is_cron_field(tok) || after.is_empty() {
                break;
            }
            fields.push(tok);
            rest = after;
        }
        let (path_tok, opts) = match rest.find([',', ' ', '\t']) {
            Some(i) => (rest.get(..i).unwrap_or(""), rest.get(i..).unwrap_or("")),
            None => (rest, ""),
        };
        let opts = opts.trim_start().trim_start_matches(',');
        if fields.is_empty() || path_tok.is_empty() {
            self.warn(
                at,
                HttpWarningCode::MalformedLine,
                "expected: cron path, options",
            );
            return;
        }
        let Some(mut o) = self.key_values(at, opts) else {
            return;
        };
        o.script_path = Some(path_tok.to_string());
        o.cron = Some(fields.join(" "));
        self.push(at, o, IrScriptKind::Cron, HttpFlavor::QuantumultX);
    }

    /// Turns parsed `key=value` options into an entry.
    fn finish(&mut self, at: Where<'_>, opts: Opts, origin: HttpFlavor) {
        let kind = match opts.kind.as_deref() {
            Some("http-request") => IrScriptKind::HttpRequest,
            Some("http-response") => IrScriptKind::HttpResponse,
            Some("cron") => IrScriptKind::Cron,
            Some("generic") => IrScriptKind::Generic,
            Some(k @ ("rule" | "dns")) => {
                self.warn(
                    at,
                    HttpWarningCode::UnsupportedAction,
                    format!("{k} scripts change matching and are not run (SPEC §1.2)"),
                );
                return;
            }
            Some(k) => {
                self.warn(
                    at,
                    HttpWarningCode::UnsupportedAction,
                    format!("script type {}", clip(k)),
                );
                return;
            }
            None => {
                self.warn(
                    at,
                    HttpWarningCode::MalformedLine,
                    "script entry without a type",
                );
                return;
            }
        };
        self.push(at, opts, kind, origin);
    }

    /// Validates and appends one entry.
    fn push(&mut self, at: Where<'_>, opts: Opts, kind: IrScriptKind, origin: HttpFlavor) {
        let Some(path) = opts.script_path.filter(|p| !p.is_empty()) else {
            self.warn(at, HttpWarningCode::MalformedLine, "script-path is missing");
            return;
        };
        if !is_http_url(&path) {
            self.warn(
                at,
                HttpWarningCode::UnsupportedOption,
                format!("local script files are not supported: {}", clip(&path)),
            );
            return;
        }
        let pattern = match kind {
            IrScriptKind::HttpRequest | IrScriptKind::HttpResponse => {
                let Some(p) = opts.pattern.filter(|p| !p.is_empty()) else {
                    self.warn(
                        at,
                        HttpWarningCode::MalformedLine,
                        "HTTP script without a pattern",
                    );
                    return;
                };
                if let Err(why) = check_regex(&p) {
                    self.warn(
                        at,
                        HttpWarningCode::UnsupportedRegex,
                        format!("{why}: {}", clip(&p)),
                    );
                    return;
                }
                Some(p)
            }
            IrScriptKind::Cron | IrScriptKind::Generic => None,
        };
        let cron = if kind == IrScriptKind::Cron {
            let Some(c) = opts.cron.map(|c| c.trim().to_string()) else {
                self.warn(
                    at,
                    HttpWarningCode::MalformedLine,
                    "cron script without an expression",
                );
                return;
            };
            if !valid_cron(&c) {
                self.warn(
                    at,
                    HttpWarningCode::MalformedLine,
                    format!("bad cron expression {}", clip(&c)),
                );
                return;
            }
            Some(c)
        } else {
            None
        };
        if let Some(a) = &opts.argument
            && a.len() > limits::MAX_ARGUMENT_BYTES
        {
            self.warn(
                at,
                HttpWarningCode::MalformedLine,
                format!("argument longer than {} bytes", limits::MAX_ARGUMENT_BYTES),
            );
            return;
        }
        if self.scripts.len() >= limits::MAX_SCRIPTS {
            if !self.too_many {
                self.too_many = true;
                self.warn(
                    at,
                    HttpWarningCode::TooMany,
                    format!("more than {} scripts", limits::MAX_SCRIPTS),
                );
            }
            return;
        }
        let base = opts
            .tag
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty())
            .unwrap_or_else(|| file_stem(&path));
        let name = self.unique_name(&base);
        self.scripts.push(IrScript {
            name,
            kind,
            pattern,
            script_path: path,
            requires_body: opts.requires_body,
            binary_body_mode: opts.binary_body_mode,
            max_size: opts.max_size,
            timeout_s: opts.timeout_s,
            argument: opts.argument,
            update_interval_s: opts.update_interval_s,
            cron,
            enabled: opts.enabled,
            origin,
            section: at.section.to_string(),
            index: at.index,
        });
    }

    fn unique_name(&self, base: &str) -> String {
        let base: String = base.chars().take(limits::MAX_NAME_CHARS).collect();
        let taken = |n: &str| self.scripts.iter().any(|s| s.name == n);
        if !taken(&base) {
            return base;
        }
        let mut i = 2u32;
        loop {
            let candidate = format!("{base} {i}");
            if !taken(&candidate) {
                return candidate;
            }
            i = i.saturating_add(1);
        }
    }
}

/// `"…" rest` → (contents, rest).
fn take_quoted(s: &str) -> Option<(Option<String>, &str)> {
    let s = s.trim_start();
    let body = s.strip_prefix('"')?;
    let end = body.find('"')?;
    let inner = body.get(..end)?;
    let rest = body.get(end + 1..)?;
    Some((Some(inner.to_string()), rest.trim_start()))
}

fn is_http_url(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    (lower.starts_with("https://") || lower.starts_with("http://"))
        && s.len() > "http://".len() + 1
        && !s.chars().any(char::is_whitespace)
}

/// Five or six fields of digits, `*`, `/`, `,`, `-`, `?` or names
/// (`MON`, `JAN`…). The scheduler (M4.15 T11) does the real check.
fn valid_cron(c: &str) -> bool {
    let fields: Vec<&str> = c.split_whitespace().collect();
    (5..=6).contains(&fields.len()) && fields.iter().all(|f| is_cron_field(f))
}

fn is_cron_field(f: &str) -> bool {
    !f.is_empty()
        && f.chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '*' | '/' | ',' | '-' | '?'))
}

/// Last path segment without the query and the `.js` extension.
fn file_stem(url: &str) -> String {
    let no_query = url.split(['?', '#']).next().unwrap_or(url);
    let last = no_query.rsplit('/').next().unwrap_or(no_query);
    let stem = last
        .strip_suffix(".js")
        .or_else(|| last.strip_suffix(".JS"))
        .unwrap_or(last);
    if stem.is_empty() {
        "script".to_string()
    } else {
        stem.to_string()
    }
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

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;

    #[test]
    fn stems_and_cron() {
        assert_eq!(file_stem("https://a.com/x/y/coupon.js?t=1"), "coupon");
        assert_eq!(file_stem("https://a.com/"), "script");
        assert!(valid_cron("0 8 * * *"));
        assert!(valid_cron("*/30 * * * * MON-FRI"));
        assert!(!valid_cron("0 8 * *"));
        assert!(!valid_cron("0 8 * * * ;rm"));
    }
}
