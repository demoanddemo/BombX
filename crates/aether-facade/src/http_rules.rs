//! User HTTP rules, MITM settings, the rule tester and the M4.5 rewrite
//! rule migration (M4.15 T7, plan §2.3 / §2.7, ADR-0022).
//!
//! The rules live in the `http_rules` table as JSON ([`HttpRuleView`]
//! without its id / enabled / origin). [`build_config`] turns them into the
//! `runtime.bin` HTTP section; [`test`] runs the same rules on a sample the
//! way the tunnel would (first URL-class rule only; header and body rules
//! all, in order, on the URL after a rewrite).

use aether_runtime::{
    HttpAction, HttpEngineConfig, HttpHeaderOp, HttpMapBody, HttpMapLocal, HttpMitmConfig,
    HttpPhase, HttpRegexReplace, HttpRejectKind, HttpRule,
};
use aether_storage::{Storage, StoredHttpRule, StoredRewriteRule};
use regex_lite::Regex;
use serde::{Deserialize, Serialize};

use crate::{
    AetherError, ErrorCode, HttpHeaderField, HttpHeaderOpKind, HttpRejectVariant, HttpRuleKind,
    HttpRulePhase, HttpRuleView, HttpTestInput, HttpTestLocalResponse, HttpTestResult,
    HttpTestStep, MitmSettings,
};

/// Origin of a rule written in the app.
pub const ORIGIN_USER: &str = "用户规则";
/// Origin of a rule migrated from the M4.5 `rewrite_rules` table.
pub const ORIGIN_LEGACY: &str = "旧改写规则";

/// Settings keys (listed in `guard::is_config_setting`).
pub const KEY_MITM_ENABLED: &str = "mitm_enabled";
pub const KEY_MITM_HOSTNAMES: &str = "mitm_hostnames";
pub const KEY_MITM_SKIP_VERIFY: &str = "mitm_skip_verify";

const MAX_RULES: usize = aether_ir::http::limits::MAX_HTTP_RULES;
const MAX_HOSTNAMES: usize = aether_ir::http::limits::MAX_MITM_HOSTNAMES;
const MAX_MAP_LOCAL: usize = aether_ir::http::limits::MAX_INLINE_MAP_LOCAL;
/// Longest header value, redirect target or replacement text.
const MAX_VALUE_LEN: usize = 8 * 1024;
const MAX_NOTE_CHARS: usize = 200;
/// Largest sample body the tester takes.
const MAX_TEST_BODY: usize = 1024 * 1024;

const TINY_GIF_LEN: usize = 43;

fn invalid(msg: impl Into<String>) -> AetherError {
    AetherError::new(ErrorCode::InvalidArgument, msg.into(), false)
}

fn storage_err(e: aether_storage::StorageError) -> AetherError {
    crate::control_plane_impl::map_storage_err(e)
}

// ---------------------------------------------------------------------------
// MITM settings
// ---------------------------------------------------------------------------

/// Reads the MITM settings (all off / empty when never saved).
pub fn load_mitm_settings(store: &Storage) -> Result<MitmSettings, AetherError> {
    let flag = |key: &str| -> Result<bool, AetherError> {
        Ok(store
            .get_setting(key)
            .map_err(storage_err)?
            .is_some_and(|v| v == "true"))
    };
    let hostnames = store
        .get_setting(KEY_MITM_HOSTNAMES)
        .map_err(storage_err)?
        .and_then(|raw| serde_json::from_str::<Vec<String>>(&raw).ok())
        .unwrap_or_default();
    Ok(MitmSettings {
        enabled: flag(KEY_MITM_ENABLED)?,
        hostnames,
        skip_server_cert_verify: flag(KEY_MITM_SKIP_VERIFY)?,
    })
}

/// Saves settings already passed through [`normalize_mitm`].
pub fn store_mitm_settings(store: &Storage, s: &MitmSettings) -> Result<(), AetherError> {
    let hosts = serde_json::to_string(&s.hostnames)
        .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), false))?;
    store
        .set_setting(KEY_MITM_ENABLED, if s.enabled { "true" } else { "false" })
        .map_err(storage_err)?;
    store
        .set_setting(KEY_MITM_HOSTNAMES, &hosts)
        .map_err(storage_err)?;
    store
        .set_setting(
            KEY_MITM_SKIP_VERIFY,
            if s.skip_server_cert_verify {
                "true"
            } else {
                "false"
            },
        )
        .map_err(storage_err)
}

/// Cleans the host list: splits entries on commas and spaces, lowercases,
/// drops a trailing dot and duplicates, and refuses anything that is not a
/// host pattern (letters, digits, `.-_*?`, optional `:port`, optional
/// leading `-`).
pub fn normalize_mitm(s: MitmSettings) -> Result<MitmSettings, AetherError> {
    let mut hostnames: Vec<String> = Vec::new();
    for raw in &s.hostnames {
        for part in raw.split(|c: char| c == ',' || c.is_whitespace()) {
            if part.is_empty() {
                continue;
            }
            let host = normalize_host(part)
                .ok_or_else(|| invalid(format!("MITM 主机名格式不对：{part}")))?;
            if !hostnames.contains(&host) {
                hostnames.push(host);
            }
        }
    }
    if hostnames.len() > MAX_HOSTNAMES {
        return Err(invalid(format!("MITM 主机名最多 {MAX_HOSTNAMES} 个")));
    }
    Ok(MitmSettings {
        enabled: s.enabled,
        hostnames,
        skip_server_cert_verify: s.skip_server_cert_verify,
    })
}

fn normalize_host(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    let (exclude, rest) = match lower.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, lower.as_str()),
    };
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => {
            let n: u16 = p.parse().ok()?;
            if n == 0 {
                return None;
            }
            (h, Some(n))
        }
        None => (rest, None),
    };
    let host = host.trim_end_matches('.');
    if host.is_empty()
        || host.len() > 253
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._*?".contains(&b))
    {
        return None;
    }
    let mut out = String::new();
    if exclude {
        out.push('-');
    }
    out.push_str(host);
    if let Some(p) = port {
        out.push(':');
        out.push_str(&p.to_string());
    }
    Some(out)
}

// ---------------------------------------------------------------------------
// Rules: storage and validation
// ---------------------------------------------------------------------------

/// The original M4.5 rule, kept beside a migrated rule so the old
/// `*_rewrite_rule` interfaces still show it as it was written.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyRule {
    pub pattern: String,
    pub action: String,
    #[serde(default)]
    pub replacement: Option<String>,
}

/// JSON kept in `spec_json`: the view without the columns stored apart.
pub fn spec_json(view: &HttpRuleView) -> Result<String, AetherError> {
    let mut spec = view.clone();
    spec.id.clear();
    spec.origin.clear();
    spec.enabled = true;
    serde_json::to_string(&spec)
        .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), false))
}

/// Turns a stored row into the view the UI edits.
pub fn view_from_stored(row: &StoredHttpRule) -> Result<HttpRuleView, AetherError> {
    let mut view: HttpRuleView = serde_json::from_str(&row.spec_json).map_err(|e| {
        AetherError::new(
            ErrorCode::StorageError,
            format!("HTTP rule {} is damaged: {e}", row.id),
            false,
        )
    })?;
    view.id.clone_from(&row.id);
    view.enabled = row.enabled;
    view.origin = if row.legacy_json.is_some() {
        ORIGIN_LEGACY
    } else {
        ORIGIN_USER
    }
    .to_string();
    Ok(view)
}

/// All rules, in list order.
pub fn load_rules(store: &Storage) -> Result<Vec<HttpRuleView>, AetherError> {
    store
        .list_http_rules()
        .map_err(storage_err)?
        .iter()
        .map(view_from_stored)
        .collect()
}

/// Rules migrated from M4.5, with the rule as originally written.
pub fn legacy_rows(store: &Storage) -> Result<Vec<(StoredHttpRule, LegacyRule)>, AetherError> {
    Ok(store
        .list_http_rules()
        .map_err(storage_err)?
        .into_iter()
        .filter_map(|row| {
            let legacy: LegacyRule = serde_json::from_str(row.legacy_json.as_deref()?).ok()?;
            Some((row, legacy))
        })
        .collect())
}

/// Next free list position.
pub fn next_position(store: &Storage) -> Result<i64, AetherError> {
    Ok(store
        .list_http_rules()
        .map_err(storage_err)?
        .iter()
        .map(|r| r.position.saturating_add(1))
        .max()
        .unwrap_or(0))
}

/// How many rules there are, to enforce [`MAX_RULES`].
pub fn ensure_room(store: &Storage) -> Result<(), AetherError> {
    let n = store.list_http_rules().map_err(storage_err)?.len();
    if n >= MAX_RULES {
        return Err(invalid(format!("HTTP 规则最多 {MAX_RULES} 条")));
    }
    Ok(())
}

fn check_regex(what: &str, re: &str) -> Result<(), AetherError> {
    aether_ir::http::check_regex(re).map_err(|e| invalid(format!("{what}不是可用的正则：{e}")))
}

fn no_newline(what: &str, s: &str) -> Result<(), AetherError> {
    if s.contains(['\r', '\n']) {
        return Err(invalid(format!("{what}不能换行")));
    }
    if s.len() > MAX_VALUE_LEN {
        return Err(invalid(format!("{what}太长（最多 {MAX_VALUE_LEN} 字节）")));
    }
    Ok(())
}

fn is_header_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// Checks and tidies a rule before it is saved. Fields the kind does not
/// use are reset, so the stored JSON stays small and unambiguous.
pub fn validate(view: HttpRuleView) -> Result<HttpRuleView, AetherError> {
    let pattern = view.pattern.trim().to_string();
    if pattern.is_empty() {
        return Err(invalid("URL 匹配正则不能为空"));
    }
    check_regex("URL 匹配", &pattern)?;
    let note: String = view.note.trim().chars().take(MAX_NOTE_CHARS).collect();
    let mut out = HttpRuleView {
        id: view.id.trim().to_string(),
        kind: view.kind,
        pattern,
        enabled: view.enabled,
        note,
        ..HttpRuleView::default()
    };
    match view.kind {
        HttpRuleKind::Reject => out.reject = view.reject,
        HttpRuleKind::Redirect => {
            out.status = match view.status {
                0 | 302 => 302,
                307 => 307,
                other => return Err(invalid(format!("重定向只支持 302 或 307，不支持 {other}"))),
            };
            let target = view.value.trim();
            if target.is_empty() {
                return Err(invalid("重定向目标不能为空"));
            }
            no_newline("重定向目标", target)?;
            out.value = target.to_string();
        }
        HttpRuleKind::UrlRewrite => {
            let target = view.value.trim();
            if target.is_empty() {
                return Err(invalid("新 URL 不能为空"));
            }
            no_newline("新 URL", target)?;
            out.value = target.to_string();
        }
        HttpRuleKind::Header => {
            let name = view.header_name.trim();
            if !is_header_token(name) {
                return Err(invalid(format!("Header 名称不对：{name}")));
            }
            out.phase = view.phase;
            out.header_op = view.header_op;
            out.header_name = name.to_string();
            match view.header_op {
                HttpHeaderOpKind::Delete => {}
                HttpHeaderOpKind::Add | HttpHeaderOpKind::Replace | HttpHeaderOpKind::Set => {
                    no_newline("Header 值", &view.value)?;
                    out.value = view.value.trim().to_string();
                }
                HttpHeaderOpKind::ReplaceRegex => {
                    check_regex("Header 替换", &view.regex)?;
                    no_newline("替换内容", &view.value)?;
                    out.regex.clone_from(&view.regex);
                    out.value.clone_from(&view.value);
                }
            }
        }
        HttpRuleKind::Body => {
            check_regex("Body 替换", &view.regex)?;
            if view.value.len() > MAX_VALUE_LEN {
                return Err(invalid(format!(
                    "替换内容太长（最多 {MAX_VALUE_LEN} 字节）"
                )));
            }
            out.phase = view.phase;
            out.regex = view.regex;
            out.value = view.value;
        }
        HttpRuleKind::MapLocal => {
            out.status = match view.status {
                0 => 200,
                s @ 100..=599 => s,
                other => return Err(invalid(format!("状态码不对：{other}"))),
            };
            if view.value.len() > MAX_MAP_LOCAL {
                return Err(invalid(format!(
                    "Map Local 内容太大（最多 {} KiB）",
                    MAX_MAP_LOCAL / 1024
                )));
            }
            let ct = view.content_type.trim();
            no_newline("Content-Type", ct)?;
            out.content_type = ct.to_string();
            out.value = view.value;
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Compile into runtime.bin
// ---------------------------------------------------------------------------

fn phase(p: HttpRulePhase) -> HttpPhase {
    match p {
        HttpRulePhase::Request => HttpPhase::Request,
        HttpRulePhase::Response => HttpPhase::Response,
    }
}

fn reject_kind(v: HttpRejectVariant) -> HttpRejectKind {
    match v {
        HttpRejectVariant::Reject => HttpRejectKind::Reject,
        HttpRejectVariant::Reject200 => HttpRejectKind::Reject200,
        HttpRejectVariant::RejectImg => HttpRejectKind::RejectImg,
        HttpRejectVariant::RejectDict => HttpRejectKind::RejectDict,
        HttpRejectVariant::RejectArray => HttpRejectKind::RejectArray,
        HttpRejectVariant::RejectVideo => HttpRejectKind::RejectVideo,
        HttpRejectVariant::RejectDrop => HttpRejectKind::RejectDrop,
    }
}

/// Label the tunnel shows for rule number `index` (0-based).
pub fn source_label(view: &HttpRuleView, index: usize) -> String {
    let origin = if view.origin.is_empty() {
        ORIGIN_USER
    } else {
        view.origin.as_str()
    };
    format!("{origin} #{}", index.saturating_add(1))
}

/// Runtime actions of one rule. `Set` becomes delete + add; a header rule
/// without a name (a malformed migrated rule) compiles to nothing, as the
/// M4.5 engine ignored it.
pub fn runtime_actions(view: &HttpRuleView) -> Vec<HttpAction> {
    match view.kind {
        HttpRuleKind::Reject => vec![HttpAction::Reject(reject_kind(view.reject))],
        HttpRuleKind::Redirect => vec![HttpAction::Redirect {
            status: if view.status == 307 { 307 } else { 302 },
            location: view.value.clone(),
        }],
        HttpRuleKind::UrlRewrite => vec![HttpAction::UrlRewrite {
            url: view.value.clone(),
        }],
        HttpRuleKind::Header => {
            if view.header_name.is_empty() {
                return Vec::new();
            }
            let name = view.header_name.clone();
            let ph = phase(view.phase);
            let op = |op| HttpAction::Header { phase: ph, op };
            match view.header_op {
                HttpHeaderOpKind::Add => vec![op(HttpHeaderOp::Add {
                    name,
                    value: view.value.clone(),
                })],
                HttpHeaderOpKind::Delete => vec![op(HttpHeaderOp::Del { name })],
                HttpHeaderOpKind::Replace => vec![op(HttpHeaderOp::Replace {
                    name,
                    value: view.value.clone(),
                })],
                HttpHeaderOpKind::ReplaceRegex => vec![op(HttpHeaderOp::ReplaceRegex {
                    name,
                    regex: view.regex.clone(),
                    replacement: view.value.clone(),
                })],
                HttpHeaderOpKind::Set => vec![
                    op(HttpHeaderOp::Del { name: name.clone() }),
                    op(HttpHeaderOp::Add {
                        name,
                        value: view.value.clone(),
                    }),
                ],
            }
        }
        HttpRuleKind::Body => vec![HttpAction::Body {
            phase: phase(view.phase),
            replacements: vec![HttpRegexReplace {
                regex: view.regex.clone(),
                replacement: view.value.clone(),
            }],
        }],
        HttpRuleKind::MapLocal => {
            let headers = if view.content_type.is_empty() {
                Vec::new()
            } else {
                vec![("Content-Type".to_string(), view.content_type.clone())]
            };
            let body = if view.value.is_empty() {
                HttpMapBody::Empty
            } else {
                HttpMapBody::Inline(view.value.as_bytes().to_vec())
            };
            vec![HttpAction::MapLocal(HttpMapLocal {
                body,
                status: if view.status == 0 { 200 } else { view.status },
                headers,
            })]
        }
    }
}

/// The HTTP section for `runtime.bin` from the user's rules and MITM
/// settings; `None` when there is nothing to do. Rules from modules and the
/// configuration file come after these (batch C).
pub fn build_config(store: &Storage) -> Result<Option<HttpEngineConfig>, AetherError> {
    let views = load_rules(store)?;
    let mitm = load_mitm_settings(store)?;
    let mut rules = Vec::new();
    for (i, view) in views.iter().enumerate().filter(|(_, v)| v.enabled) {
        let source = source_label(view, i);
        for action in runtime_actions(view) {
            rules.push(HttpRule {
                pattern: view.pattern.clone(),
                action,
                source: source.clone(),
            });
        }
    }
    let has_hosts = mitm.hostnames.iter().any(|h| !h.starts_with('-'));
    let mitm_on = mitm.enabled && has_hosts;
    if rules.is_empty() && !mitm_on {
        return Ok(None);
    }
    Ok(Some(HttpEngineConfig {
        mitm: HttpMitmConfig {
            enabled: mitm_on,
            hostnames: if mitm.enabled {
                mitm.hostnames
            } else {
                Vec::new()
            },
            skip_server_cert_verify: mitm.skip_server_cert_verify,
        },
        rules,
        scripts: Vec::new(),
    }))
}

/// Puts `user` in front of an HTTP section the profile already has.
pub fn merge_config(
    user: Option<HttpEngineConfig>,
    profile: Option<HttpEngineConfig>,
) -> Option<HttpEngineConfig> {
    match (user, profile) {
        (None, p) => p,
        (u, None) => u,
        (Some(mut u), Some(p)) => {
            u.rules.extend(p.rules);
            u.scripts.extend(p.scripts);
            for h in p.mitm.hostnames {
                if !u.mitm.hostnames.contains(&h) {
                    u.mitm.hostnames.push(h);
                }
            }
            u.mitm.enabled |= p.mitm.enabled;
            u.mitm.skip_server_cert_verify |= p.mitm.skip_server_cert_verify;
            Some(u)
        }
    }
}

// ---------------------------------------------------------------------------
// M4.5 migration
// ---------------------------------------------------------------------------

/// `(?i)^…$` regex for an M4.5 wildcard (same as the engine's
/// `http::wildcard_regex`).
pub fn wildcard_regex(pattern: &str) -> String {
    let mut out = String::from("(?i)^");
    for c in pattern.trim().chars() {
        match c {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            c if "\\.+()[]{}|^$#&-~".contains(c) => {
                out.push('\\');
                out.push(c);
            }
            c => out.push(c),
        }
    }
    out.push('$');
    out
}

/// The new rule for an M4.5 rewrite rule (`None` for an unknown action).
pub fn legacy_to_view(r: &StoredRewriteRule) -> Option<HttpRuleView> {
    let repl = r.replacement.as_deref().unwrap_or("").trim();
    let mut view = HttpRuleView {
        pattern: wildcard_regex(&r.pattern),
        enabled: r.enabled,
        ..HttpRuleView::default()
    };
    let reject = |v| HttpRuleView {
        kind: HttpRuleKind::Reject,
        reject: v,
        ..view.clone()
    };
    match r.action.trim().to_ascii_lowercase().as_str() {
        a @ ("302" | "307") => {
            view.kind = HttpRuleKind::Redirect;
            view.status = if a == "307" { 307 } else { 302 };
            // M4.5 targets are literal; `$` is special in a template.
            view.value = repl.replace('$', "$$");
        }
        "reject-200" => view = reject(HttpRejectVariant::Reject200),
        "reject-img" => view = reject(HttpRejectVariant::RejectImg),
        "reject-dict" => view = reject(HttpRejectVariant::RejectDict),
        "reject-array" => view = reject(HttpRejectVariant::RejectArray),
        "header-replace" => {
            view.kind = HttpRuleKind::Header;
            view.header_op = HttpHeaderOpKind::Set;
            if let Some((name, value)) = repl.split_once(':') {
                view.header_name = name.trim().to_string();
                view.value = value.trim().to_string();
            }
        }
        "header-delete" => {
            view.kind = HttpRuleKind::Header;
            view.header_op = HttpHeaderOpKind::Delete;
            view.header_name = repl.to_string();
        }
        _ => return None,
    }
    Some(view)
}

/// `(spec_json, legacy_json)` for [`Storage::migrate_rewrite_rules`].
pub fn legacy_convert(r: &StoredRewriteRule) -> Option<(String, String)> {
    let view = legacy_to_view(r)?;
    let spec = spec_json(&view).ok()?;
    let legacy = serde_json::to_string(&LegacyRule {
        pattern: r.pattern.clone(),
        action: r.action.clone(),
        replacement: r.replacement.clone(),
    })
    .ok()?;
    Some((spec, legacy))
}

/// Moves any rows left in `rewrite_rules` into `http_rules`.
pub fn migrate_legacy(store: &mut Storage, now_ms: i64) -> Result<usize, AetherError> {
    store
        .migrate_rewrite_rules(&legacy_convert, now_ms)
        .map_err(storage_err)
}

// ---------------------------------------------------------------------------
// Tester
// ---------------------------------------------------------------------------

struct Compiled<'a> {
    view: &'a HttpRuleView,
    re: Regex,
    /// Header ReplaceRegex / Body regex.
    inner: Option<Regex>,
}

fn compile_for_test<'a>(
    views: &'a [HttpRuleView],
    skipped: &mut Vec<String>,
) -> Vec<(usize, Compiled<'a>)> {
    let mut out = Vec::new();
    for (i, view) in views.iter().enumerate().filter(|(_, v)| v.enabled) {
        let label = source_label(view, i);
        let re = match aether_ir::http::check_regex(&view.pattern)
            .and_then(|()| Regex::new(&view.pattern).map_err(|e| e.to_string()))
        {
            Ok(re) => re,
            Err(e) => {
                skipped.push(format!("{label}：URL 正则不可用（{e}）"));
                continue;
            }
        };
        let needs_inner = matches!(view.kind, HttpRuleKind::Body)
            || (view.kind == HttpRuleKind::Header
                && view.header_op == HttpHeaderOpKind::ReplaceRegex);
        let inner = if needs_inner {
            match aether_ir::http::check_regex(&view.regex)
                .and_then(|()| Regex::new(&view.regex).map_err(|e| e.to_string()))
            {
                Ok(r) => Some(r),
                Err(e) => {
                    skipped.push(format!("{label}：替换正则不可用（{e}）"));
                    continue;
                }
            }
        } else {
            None
        };
        if view.kind == HttpRuleKind::Header && view.header_name.is_empty() {
            skipped.push(format!("{label}：没有 Header 名称"));
            continue;
        }
        out.push((i, Compiled { view, re, inner }));
    }
    out
}

fn is_url_class(kind: HttpRuleKind) -> bool {
    matches!(
        kind,
        HttpRuleKind::Reject
            | HttpRuleKind::Redirect
            | HttpRuleKind::UrlRewrite
            | HttpRuleKind::MapLocal
    )
}

fn has_http_scheme(url: &str) -> bool {
    let lower = url.get(..8).unwrap_or(url).to_ascii_lowercase();
    lower.starts_with("http://") || lower.starts_with("https://")
}

fn fields(headers: &[(String, String)]) -> Vec<HttpHeaderField> {
    headers
        .iter()
        .map(|(n, v)| HttpHeaderField {
            name: n.clone(),
            value: v.clone(),
        })
        .collect()
}

fn pairs(fields: &[HttpHeaderField]) -> Vec<(String, String)> {
    fields
        .iter()
        .filter(|f| !f.name.trim().is_empty())
        .map(|f| (f.name.trim().to_string(), f.value.trim().to_string()))
        .collect()
}

fn step(c: &Compiled<'_>, effect: String) -> HttpTestStep {
    HttpTestStep {
        rule_id: c.view.id.clone(),
        origin: if c.view.origin.is_empty() {
            ORIGIN_USER.to_string()
        } else {
            c.view.origin.clone()
        },
        kind: c.view.kind,
        phase: c.view.phase,
        effect,
    }
}

fn local(status: u16, headers: Vec<(String, String)>, body: String) -> HttpTestLocalResponse {
    HttpTestLocalResponse {
        status,
        headers: fields(&headers),
        body,
        closed: false,
    }
}

fn reject_local(v: HttpRejectVariant) -> (HttpTestLocalResponse, &'static str) {
    let ct = |c: &str| vec![("Content-Type".to_string(), c.to_string())];
    match v {
        HttpRejectVariant::Reject => (local(404, Vec::new(), String::new()), "reject：404 空响应"),
        HttpRejectVariant::RejectDrop => (
            HttpTestLocalResponse {
                status: 0,
                headers: Vec::new(),
                body: String::new(),
                closed: true,
            },
            "reject-drop：直接断开，不回应",
        ),
        HttpRejectVariant::Reject200 => (
            local(200, Vec::new(), String::new()),
            "reject-200：200 空响应",
        ),
        HttpRejectVariant::RejectImg => (
            local(
                200,
                ct("image/gif"),
                format!("(1×1 透明 GIF，{TINY_GIF_LEN} 字节)"),
            ),
            "reject-img：200 透明图片",
        ),
        HttpRejectVariant::RejectDict => (
            local(200, ct("application/json"), "{}".to_string()),
            "reject-dict：200 {}",
        ),
        HttpRejectVariant::RejectArray => (
            local(200, ct("application/json"), "[]".to_string()),
            "reject-array：200 []",
        ),
        HttpRejectVariant::RejectVideo => (
            local(200, ct("video/mp4"), String::new()),
            "reject-video：200 空视频",
        ),
    }
}

fn header_get<'h>(headers: &'h [(String, String)], name: &str) -> Option<&'h str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Same as the engine's `Headers::set`: first one changed, later
/// duplicates dropped; appended when absent.
fn header_set(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    if let Some(pos) = headers
        .iter()
        .position(|(k, _)| k.eq_ignore_ascii_case(name))
    {
        if let Some(slot) = headers.get_mut(pos) {
            slot.1 = value.to_string();
        }
        let mut i = 0usize;
        headers.retain(|(k, _)| {
            let keep = i <= pos || !k.eq_ignore_ascii_case(name);
            i += 1;
            keep
        });
    } else {
        headers.push((name.to_string(), value.to_string()));
    }
}

fn apply_header(c: &Compiled<'_>, headers: &mut Vec<(String, String)>) -> String {
    let v = c.view;
    let name = v.header_name.as_str();
    match v.header_op {
        HttpHeaderOpKind::Add => {
            headers.push((name.to_string(), v.value.clone()));
            format!("添加 {name}: {}", v.value)
        }
        HttpHeaderOpKind::Delete => {
            let before = headers.len();
            headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
            if headers.len() == before {
                format!("删除 {name}（原本就没有）")
            } else {
                format!("删除 {name}")
            }
        }
        HttpHeaderOpKind::Replace => {
            if header_get(headers, name).is_some() {
                header_set(headers, name, &v.value);
                format!("把 {name} 改成 {}", v.value)
            } else {
                format!("没有 {name}，不改")
            }
        }
        HttpHeaderOpKind::ReplaceRegex => {
            let Some(re) = &c.inner else {
                return String::new();
            };
            let mut hits = 0usize;
            for (k, val) in headers.iter_mut() {
                if k.eq_ignore_ascii_case(name) {
                    hits = hits.saturating_add(re.find_iter(val).count());
                    *val = re.replace_all(val, v.value.as_str()).into_owned();
                }
            }
            format!("{name} 里替换了 {hits} 处")
        }
        HttpHeaderOpKind::Set => {
            // Compiled as delete + add, so the header moves to the end.
            headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
            headers.push((name.to_string(), v.value.clone()));
            format!("把 {name} 设为 {}", v.value)
        }
    }
}

fn apply_body(c: &Compiled<'_>, body: &mut String) -> String {
    let Some(re) = &c.inner else {
        return String::new();
    };
    let hits = re.find_iter(body).count();
    if hits > 0 {
        *body = re.replace_all(body, c.view.value.as_str()).into_owned();
        format!("Body 替换了 {hits} 处")
    } else {
        "Body 里没有可替换的内容".to_string()
    }
}

fn check_body(what: &str, b: Option<&String>) -> Result<(), AetherError> {
    if b.is_some_and(|b| b.len() > MAX_TEST_BODY) {
        return Err(invalid(format!("{what}太大（最多 1 MiB）")));
    }
    Ok(())
}

/// Runs `rules` on a sample. Rules are taken as stored, in order.
pub fn test(rules: &[HttpRuleView], input: &HttpTestInput) -> Result<HttpTestResult, AetherError> {
    let url = input.url.trim().to_string();
    if url.is_empty() {
        return Err(invalid("URL 不能为空"));
    }
    if !has_http_scheme(&url) {
        return Err(invalid("URL 要以 http:// 或 https:// 开头"));
    }
    check_body("请求体", input.body.as_ref())?;
    check_body("响应体", input.response_body.as_ref())?;

    let mut skipped = Vec::new();
    let compiled = compile_for_test(rules, &mut skipped);
    let mut steps = Vec::new();
    let mut req_headers = pairs(&input.headers);
    let mut final_url = url.clone();
    let mut result = HttpTestResult {
        steps: Vec::new(),
        local_response: None,
        final_url: url.clone(),
        request_headers: Vec::new(),
        request_body: input.body.clone(),
        response_headers: fields(&pairs(&input.response_headers)),
        response_body: input.response_body.clone(),
        skipped: Vec::new(),
    };

    // URL-class: the first match only.
    if let Some((_, c)) = compiled
        .iter()
        .find(|(_, c)| is_url_class(c.view.kind) && c.re.is_match(&url))
    {
        let v = c.view;
        let answered = match v.kind {
            HttpRuleKind::Reject => {
                let (resp, effect) = reject_local(v.reject);
                steps.push(step(c, effect.to_string()));
                Some(resp)
            }
            HttpRuleKind::Redirect => {
                let loc = c.re.replace(&url, v.value.as_str()).into_owned();
                steps.push(step(c, format!("{} 重定向到 {loc}", v.status)));
                Some(local(
                    v.status,
                    vec![("Location".to_string(), loc)],
                    String::new(),
                ))
            }
            HttpRuleKind::MapLocal => {
                steps.push(step(c, format!("本地返回 {}", v.status)));
                let headers = if v.content_type.is_empty() {
                    Vec::new()
                } else {
                    vec![("Content-Type".to_string(), v.content_type.clone())]
                };
                Some(local(v.status, headers, v.value.clone()))
            }
            HttpRuleKind::UrlRewrite => {
                let new_url = c.re.replace(&url, v.value.as_str()).into_owned();
                if has_http_scheme(&new_url) {
                    steps.push(step(c, format!("改为请求 {new_url}")));
                    final_url = new_url;
                    None
                } else {
                    steps.push(step(c, format!("改写后的 URL 无效：{new_url}，回应 400")));
                    Some(local(400, Vec::new(), String::new()))
                }
            }
            HttpRuleKind::Header | HttpRuleKind::Body => None,
        };
        if let Some(resp) = answered {
            result.steps = steps;
            result.local_response = Some(resp);
            result.request_headers = fields(&req_headers);
            result.response_headers = Vec::new();
            result.response_body = None;
            result.skipped = skipped;
            return Ok(result);
        }
    }

    let matches = |c: &Compiled<'_>, kind: HttpRuleKind, ph: HttpRulePhase| {
        c.view.kind == kind && c.view.phase == ph && c.re.is_match(&final_url)
    };

    for (_, c) in compiled
        .iter()
        .filter(|(_, c)| matches(c, HttpRuleKind::Header, HttpRulePhase::Request))
    {
        let effect = apply_header(c, &mut req_headers);
        steps.push(step(c, effect));
    }
    let mut req_body = input.body.clone();
    for (_, c) in compiled
        .iter()
        .filter(|(_, c)| matches(c, HttpRuleKind::Body, HttpRulePhase::Request))
    {
        let effect = match req_body.as_mut() {
            Some(b) => apply_body(c, b),
            None => "命中，但没有填请求体".to_string(),
        };
        steps.push(step(c, effect));
    }

    let has_response = !input.response_headers.is_empty() || input.response_body.is_some();
    let mut resp_headers = pairs(&input.response_headers);
    let mut resp_body = input.response_body.clone();
    for (_, c) in compiled
        .iter()
        .filter(|(_, c)| matches(c, HttpRuleKind::Header, HttpRulePhase::Response))
    {
        let effect = if has_response {
            apply_header(c, &mut resp_headers)
        } else {
            "命中，但没有填样例响应".to_string()
        };
        steps.push(step(c, effect));
    }
    for (_, c) in compiled
        .iter()
        .filter(|(_, c)| matches(c, HttpRuleKind::Body, HttpRulePhase::Response))
    {
        let effect = match resp_body.as_mut() {
            Some(b) => apply_body(c, b),
            None => "命中，但没有填响应体".to_string(),
        };
        steps.push(step(c, effect));
    }

    result.steps = steps;
    result.final_url = final_url;
    result.request_headers = fields(&req_headers);
    result.request_body = req_body;
    result.response_headers = fields(&resp_headers);
    result.response_body = resp_body;
    result.skipped = skipped;
    Ok(result)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn wildcard_matches_engine_conversion() {
        assert_eq!(
            wildcard_regex("http://ads.example.com/*"),
            "(?i)^http://ads\\.example\\.com/.*$"
        );
        let re = Regex::new(&wildcard_regex("http://a?.com/*")).unwrap();
        assert!(re.is_match("HTTP://AB.COM/x"));
        assert!(!re.is_match("http://abc.com/x"));
    }

    #[test]
    fn hosts_are_normalized() {
        let s = normalize_mitm(MitmSettings {
            enabled: true,
            hostnames: vec![
                " *.Example.com., -no.example.com".into(),
                "api.example.com:8443".into(),
                "*.example.com".into(),
            ],
            skip_server_cert_verify: false,
        })
        .unwrap();
        assert_eq!(
            s.hostnames,
            vec!["*.example.com", "-no.example.com", "api.example.com:8443"]
        );
        for bad in ["a/b.com", "a.com:0", "a.com:99999", "-", "http://a.com"] {
            assert!(
                normalize_mitm(MitmSettings {
                    hostnames: vec![bad.into()],
                    ..MitmSettings::default()
                })
                .is_err(),
                "{bad}"
            );
        }
    }
}
