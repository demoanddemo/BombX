//! HTTP/1.1 rewriting engine (M4.15 T5, ADR-0022).
//!
//! One engine serves three entry points: connections decrypted by
//! [`crate::mitm`], plaintext HTTP on TUN port 80 when the generation has
//! HTTP rules ([`plain`]), and plain-HTTP requests to the local proxy
//! ([`crate::inbound`]). The rules come from schema-5 `runtime.bin`
//! (`HttpEngineConfig::rules`); the M4.5 local-inbound `rewrite=` rules are
//! converted by [`HttpRules::from_legacy`].
//!
//! URL-class rules (reject, redirect, URL rewrite, Map Local): the first one
//! whose regex matches the URL wins. Header and body rules: every match is
//! applied, in order (ADR-0022 §9).
//!
//! Request / response scripts (`HttpEngineConfig::scripts`, M4.15 T11) run
//! after the rules of their phase, every matching script in order; see
//! [`crate::scripting`].

pub mod engine;
pub mod message;
pub mod plain;
pub mod records;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock, Weak};

use aether_runtime::{
    GenFileDir, HttpAction, HttpEngineConfig, HttpHeaderOp, HttpMapBody, HttpPhase, HttpRejectKind,
    HttpRule, HttpScript, HttpScriptKind, gen_file_rel_path,
};
use regex_lite::{Regex, RegexBuilder};

pub use engine::{EngineConfig, HttpDialer, Mode, SessionStats, serve};
pub use records::{HttpRecordLog, handle_ipc, redact_url};

use crate::generation::LoadedGeneration;
use crate::limits;
use crate::rewrite::{RewriteAction, RewriteRule};

/// 1×1 transparent GIF (`reject-img`, Map Local `tiny-gif`).
pub const TRANSPARENT_GIF_1X1: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
];

/// A header edit with its regexes compiled.
#[derive(Debug, Clone)]
pub enum HeaderEdit {
    Add {
        name: String,
        value: String,
    },
    Del {
        name: String,
    },
    /// Only when the header is present.
    Replace {
        name: String,
        value: String,
    },
    /// Replace or add (M4.5 `header-replace`).
    Set {
        name: String,
        value: String,
    },
    ReplaceRegex {
        name: String,
        re: Regex,
        rep: String,
    },
    BlockRegex {
        re: Regex,
        rep: String,
    },
}

impl HeaderEdit {
    pub fn apply(&self, headers: &mut message::Headers) {
        match self {
            Self::Add { name, value } => headers.append(name, value),
            Self::Del { name } => headers.remove(name),
            Self::Replace { name, value } => {
                if headers.get(name).is_some() {
                    headers.set(name, value);
                }
            }
            Self::Set { name, value } => headers.set(name, value),
            Self::ReplaceRegex { name, re, rep } => {
                for (k, v) in &mut headers.0 {
                    if k.eq_ignore_ascii_case(name) {
                        *v = re.replace_all(v, rep.as_str()).into_owned();
                    }
                }
            }
            Self::BlockRegex { re, rep } => {
                let block = headers.to_block();
                let edited = re.replace_all(&block, rep.as_str());
                if edited != block {
                    *headers = message::Headers::from_block(&edited);
                }
            }
        }
    }
}

/// Body of a locally served response.
#[derive(Debug, Clone)]
pub enum MapBody {
    Bytes(Arc<[u8]>),
    File(PathBuf),
}

/// What a compiled rule does.
#[derive(Debug, Clone)]
pub enum RuleAction {
    Reject(HttpRejectKind),
    Redirect {
        status: u16,
        location: String,
    },
    UrlRewrite {
        url: String,
    },
    MapLocal {
        status: u16,
        headers: Vec<(String, String)>,
        body: MapBody,
    },
    Header {
        phase: HttpPhase,
        edit: HeaderEdit,
    },
    Body {
        phase: HttpPhase,
        replacements: Vec<(Regex, String)>,
    },
}

impl RuleAction {
    /// Reject, redirect, URL rewrite and Map Local: only the first match counts.
    #[must_use]
    pub fn is_url_class(&self) -> bool {
        matches!(
            self,
            Self::Reject(_)
                | Self::Redirect { .. }
                | Self::UrlRewrite { .. }
                | Self::MapLocal { .. }
        )
    }
}

/// One compiled rule.
#[derive(Debug, Clone)]
pub struct CompiledRule {
    pub re: Regex,
    pub action: RuleAction,
    pub source: String,
}

/// A request or response script with its URL regex compiled.
#[derive(Debug, Clone)]
pub struct CompiledScript {
    pub re: Regex,
    pub phase: HttpPhase,
    pub requires_body: bool,
    /// Largest body handed to the script (`max-size`, capped by
    /// [`limits::HTTP_BODY_BUFFER_MAX`]).
    pub max_size: usize,
    pub source: crate::scripting::ScriptSource,
}

/// An ordered, compiled rule list.
#[derive(Debug, Clone, Default)]
pub struct HttpRules {
    pub rules: Vec<CompiledRule>,
    /// Rules dropped while compiling (bad regex, missing file, over the limit).
    pub skipped: usize,
    /// Request / response scripts, in configuration order.
    pub scripts: Vec<CompiledScript>,
    /// Script entries dropped while compiling (bad regex, no generation
    /// directory, over the limit).
    pub scripts_skipped: usize,
}

fn compile_script(script: &HttpScript, gen_dir: Option<&Path>) -> Option<CompiledScript> {
    let phase = match script.kind {
        HttpScriptKind::HttpRequest => HttpPhase::Request,
        HttpScriptKind::HttpResponse => HttpPhase::Response,
        HttpScriptKind::Cron | HttpScriptKind::Generic => return None,
    };
    let re = compile_regex(script.pattern.as_deref()?)?;
    let path = gen_dir?.join(gen_file_rel_path(GenFileDir::Scripts, &script.sha256)?);
    let max_size = usize::try_from(script.max_size)
        .unwrap_or(usize::MAX)
        .min(limits::HTTP_BODY_BUFFER_MAX);
    Some(CompiledScript {
        re,
        phase,
        requires_body: script.requires_body,
        max_size,
        source: crate::scripting::ScriptSource {
            name: script.name.clone(),
            path,
            flavor: crate::scripting::flavor_of(script.origin),
            argument: script.argument.clone(),
            timeout_ms: script.timeout_ms,
            binary_body: script.binary_body_mode,
        },
    })
}

fn compile_regex(pattern: &str) -> Option<Regex> {
    if pattern.is_empty() || pattern.len() > limits::HTTP_REGEX_MAX_LEN {
        return None;
    }
    RegexBuilder::new(pattern)
        .size_limit(limits::HTTP_REGEX_SIZE_MAX)
        .build()
        .ok()
}

fn compile_edit(op: &HttpHeaderOp) -> Option<HeaderEdit> {
    Some(match op {
        HttpHeaderOp::Add { name, value } => HeaderEdit::Add {
            name: name.clone(),
            value: value.clone(),
        },
        HttpHeaderOp::Del { name } => HeaderEdit::Del { name: name.clone() },
        HttpHeaderOp::Replace { name, value } => HeaderEdit::Replace {
            name: name.clone(),
            value: value.clone(),
        },
        HttpHeaderOp::ReplaceRegex {
            name,
            regex,
            replacement,
        } => HeaderEdit::ReplaceRegex {
            name: name.clone(),
            re: compile_regex(regex)?,
            rep: replacement.clone(),
        },
        HttpHeaderOp::BlockRegex { regex, replacement } => HeaderEdit::BlockRegex {
            re: compile_regex(regex)?,
            rep: replacement.clone(),
        },
    })
}

fn compile_action(action: &HttpAction, gen_dir: Option<&Path>) -> Option<RuleAction> {
    Some(match action {
        HttpAction::Reject(kind) => RuleAction::Reject(*kind),
        HttpAction::Redirect { status, location } => RuleAction::Redirect {
            status: *status,
            location: location.clone(),
        },
        HttpAction::UrlRewrite { url } => RuleAction::UrlRewrite { url: url.clone() },
        HttpAction::Header { phase, op } => RuleAction::Header {
            phase: *phase,
            edit: compile_edit(op)?,
        },
        HttpAction::Body {
            phase,
            replacements,
        } => RuleAction::Body {
            phase: *phase,
            replacements: replacements
                .iter()
                .map(|r| compile_regex(&r.regex).map(|re| (re, r.replacement.clone())))
                .collect::<Option<Vec<_>>>()?,
        },
        HttpAction::MapLocal(m) => {
            let body = match &m.body {
                HttpMapBody::Empty => MapBody::Bytes(Arc::from(&[][..])),
                HttpMapBody::TinyGif => MapBody::Bytes(Arc::from(TRANSPARENT_GIF_1X1)),
                HttpMapBody::Inline(bytes) => MapBody::Bytes(Arc::from(bytes.as_slice())),
                HttpMapBody::File { sha256 } => {
                    let rel = gen_file_rel_path(GenFileDir::Http, sha256)?;
                    MapBody::File(gen_dir?.join(rel))
                }
            };
            let mut headers = m.headers.clone();
            if matches!(m.body, HttpMapBody::TinyGif)
                && !headers
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            {
                headers.push(("Content-Type".to_string(), "image/gif".to_string()));
            }
            RuleAction::MapLocal {
                status: m.status,
                headers,
                body,
            }
        }
    })
}

impl HttpRules {
    /// Compiles `runtime.bin` rules. Rules whose regex `regex-lite` refuses,
    /// whose Map Local file has no generation directory, or past
    /// [`limits::HTTP_MAX_RULES`] are skipped and counted.
    #[must_use]
    pub fn compile(rules: &[HttpRule], gen_dir: Option<&Path>) -> Self {
        let mut out = Self::default();
        for rule in rules {
            if out.rules.len() >= limits::HTTP_MAX_RULES {
                out.skipped += 1;
                continue;
            }
            let compiled = compile_regex(&rule.pattern).and_then(|re| {
                compile_action(&rule.action, gen_dir).map(|action| CompiledRule {
                    re,
                    action,
                    source: rule.source.clone(),
                })
            });
            match compiled {
                Some(r) => out.rules.push(r),
                None => out.skipped += 1,
            }
        }
        if out.skipped > 0 {
            crate::logfile::event(
                crate::logfile::Level::Warn,
                &format!("HTTP 规则：{} 条无法使用，已跳过", out.skipped),
            );
        }
        out
    }

    /// Converts the M4.5 local-inbound rules: a case-insensitive `*` / `?`
    /// wildcard over the whole URL, one fixed redirect target, and request
    /// header set / delete.
    #[must_use]
    pub fn from_legacy(rules: &[RewriteRule]) -> Self {
        let mut out = Self::default();
        for rule in rules.iter().filter(|r| r.enabled) {
            let Some(re) = compile_regex(&wildcard_regex(&rule.pattern)) else {
                out.skipped += 1;
                continue;
            };
            let literal = |s: &str| s.trim().replace('$', "$$");
            let action = match &rule.action {
                RewriteAction::Redirect302(loc) => RuleAction::Redirect {
                    status: 302,
                    location: literal(loc),
                },
                RewriteAction::Redirect307(loc) => RuleAction::Redirect {
                    status: 307,
                    location: literal(loc),
                },
                RewriteAction::Reject200 => RuleAction::Reject(HttpRejectKind::Reject200),
                RewriteAction::RejectImg => RuleAction::Reject(HttpRejectKind::RejectImg),
                RewriteAction::RejectDict => RuleAction::Reject(HttpRejectKind::RejectDict),
                RewriteAction::RejectArray => RuleAction::Reject(HttpRejectKind::RejectArray),
                RewriteAction::HeaderReplace { name, value } => RuleAction::Header {
                    phase: HttpPhase::Request,
                    edit: HeaderEdit::Set {
                        name: name.clone(),
                        value: value.clone(),
                    },
                },
                RewriteAction::HeaderDelete { name } => RuleAction::Header {
                    phase: HttpPhase::Request,
                    edit: HeaderEdit::Del { name: name.clone() },
                },
            };
            out.rules.push(CompiledRule {
                re,
                action,
                source: format!("本地代理改写 {}", rule.id),
            });
        }
        out
    }

    /// Rules and the request / response scripts of a schema-5 configuration.
    /// Cron and generic scripts are not part of the HTTP engine.
    #[must_use]
    pub fn compile_config(config: &HttpEngineConfig, gen_dir: Option<&Path>) -> Self {
        let mut out = if config.rules.is_empty() {
            Self::default()
        } else {
            Self::compile(&config.rules, gen_dir)
        };
        for script in config.scripts.iter().filter(|s| {
            matches!(
                s.kind,
                HttpScriptKind::HttpRequest | HttpScriptKind::HttpResponse
            )
        }) {
            if out.scripts.len() >= limits::SCRIPT_MAX_ENTRIES {
                out.scripts_skipped += 1;
                continue;
            }
            match compile_script(script, gen_dir) {
                Some(s) => out.scripts.push(s),
                None => out.scripts_skipped += 1,
            }
        }
        if out.scripts_skipped > 0 {
            crate::logfile::event(
                crate::logfile::Level::Warn,
                &format!("HTTP 脚本：{} 条无法使用，已跳过", out.scripts_skipped),
            );
        }
        out
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.scripts.is_empty()
    }
}

/// `(?i)^…$` regex equivalent to `rewrite::wildcard_matches`.
#[must_use]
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

/// Rule lists consulted in order (local-inbound rules, then the generation's).
#[derive(Debug, Clone, Default)]
pub struct RuleChain(pub Vec<Arc<HttpRules>>);

impl RuleChain {
    pub fn iter(&self) -> impl Iterator<Item = &CompiledRule> {
        self.0.iter().flat_map(|l| l.rules.iter())
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.iter().all(|l| l.is_empty())
    }

    /// The first URL-class rule matching `url`.
    #[must_use]
    pub fn url_rule(&self, url: &str) -> Option<&CompiledRule> {
        self.iter()
            .find(|r| r.action.is_url_class() && r.re.is_match(url))
    }

    /// Header edits for `phase` whose rule matches `url`, in order.
    pub fn header_edits<'a>(
        &'a self,
        url: &'a str,
        phase: HttpPhase,
    ) -> impl Iterator<Item = &'a HeaderEdit> + 'a {
        self.header_rules(url, phase).map(|(edit, _)| edit)
    }

    /// [`Self::header_edits`] with each rule's source label.
    pub fn header_rules<'a>(
        &'a self,
        url: &'a str,
        phase: HttpPhase,
    ) -> impl Iterator<Item = (&'a HeaderEdit, &'a str)> + 'a {
        self.iter().filter_map(move |r| match &r.action {
            RuleAction::Header { phase: p, edit } if *p == phase && r.re.is_match(url) => {
                Some((edit, r.source.as_str()))
            }
            _ => None,
        })
    }

    /// Source labels of the body rules for `phase` that match `url`.
    #[must_use]
    pub fn body_sources(&self, url: &str, phase: HttpPhase) -> Vec<&str> {
        self.iter()
            .filter(|r| {
                matches!(&r.action, RuleAction::Body { phase: p, .. } if *p == phase)
                    && r.re.is_match(url)
            })
            .map(|r| r.source.as_str())
            .collect()
    }

    /// Scripts of `phase` whose regex matches `url`, in order.
    #[must_use]
    pub fn scripts_for(&self, url: &str, phase: HttpPhase) -> Vec<CompiledScript> {
        self.0
            .iter()
            .flat_map(|l| l.scripts.iter())
            .filter(|s| s.phase == phase && s.re.is_match(url))
            .cloned()
            .collect()
    }

    /// Body replacements for `phase` whose rule matches `url`, in order.
    #[must_use]
    pub fn body_replacements(&self, url: &str, phase: HttpPhase) -> Vec<(Regex, String)> {
        self.iter()
            .filter_map(|r| match &r.action {
                RuleAction::Body {
                    phase: p,
                    replacements,
                } if *p == phase && r.re.is_match(url) => Some(replacements.iter().cloned()),
                _ => None,
            })
            .flatten()
            .collect()
    }
}

/// The compiled HTTP rules and request / response scripts of `loaded`,
/// cached for the generation in use. `None` when the generation has neither.
#[must_use]
pub fn rules_for(loaded: &Arc<LoadedGeneration>) -> Option<Arc<HttpRules>> {
    type Cache = Mutex<Option<(Weak<LoadedGeneration>, Option<Arc<HttpRules>>)>>;
    static CACHE: OnceLock<Cache> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(None));
    if let Ok(guard) = cache.lock()
        && let Some((weak, rules)) = guard.as_ref()
        && std::ptr::eq(weak.as_ptr(), Arc::as_ptr(loaded))
        && weak.strong_count() > 0
    {
        return rules.clone();
    }
    let rules = loaded
        .profile
        .http
        .as_ref()
        .filter(|h| !h.rules.is_empty() || !h.scripts.is_empty())
        .map(|h| Arc::new(HttpRules::compile_config(h, loaded.dir.as_deref())))
        .filter(|r| !r.is_empty());
    if let Ok(mut guard) = cache.lock() {
        *guard = Some((Arc::downgrade(loaded), rules.clone()));
    }
    rules
}

/// Upstream TLS settings: `webpki-roots`, or no verification when the
/// configuration says `skip-server-cert-verify`. HTTP/1.1 only.
pub(crate) fn upstream_tls_config(
    skip_verify: bool,
) -> Result<Arc<rustls::ClientConfig>, crate::EngineError> {
    static VERIFY: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    static SKIP: OnceLock<Arc<rustls::ClientConfig>> = OnceLock::new();
    let slot = if skip_verify { &SKIP } else { &VERIFY };
    if let Some(cfg) = slot.get() {
        return Ok(Arc::clone(cfg));
    }
    let cfg = crate::transport::tls::build_tls_client_config(&aether_runtime::TlsConfig {
        alpn: vec!["http/1.1".to_string()],
        insecure: skip_verify,
        ..aether_runtime::TlsConfig::default()
    })?;
    Ok(Arc::clone(slot.get_or_init(|| cfg)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::rewrite::wildcard_matches;

    #[test]
    fn wildcard_conversion_matches_the_legacy_matcher() {
        let cases = [
            ("http://ads.example.com/*", "http://ads.example.com/banner"),
            ("http://ads.example.com/*", "http://ADS.example.com/"),
            ("http://ads.example.com/*", "http://ads.example.com"),
            ("*://a?c.test/x+y(z)", "http://abc.test/x+y(z)"),
            ("*://a?c.test/x+y(z)", "http://abc.test/xxy(z)"),
            (
                "http://$weird^[a]{1}|#&-~.test/*",
                "http://$weird^[a]{1}|#&-~.test/q",
            ),
            ("  http://t.test/*  ", "http://t.test/a"),
            ("*", "anything"),
        ];
        for (p, t) in cases {
            let re = Regex::new(&wildcard_regex(p)).unwrap();
            assert_eq!(re.is_match(t), wildcard_matches(p, t), "{p} vs {t}");
        }
    }

    #[test]
    fn bad_rules_are_skipped_and_order_is_kept() {
        let rule = |pattern: &str, action: HttpAction| HttpRule {
            pattern: pattern.to_string(),
            action,
            source: "t".to_string(),
        };
        let rules = HttpRules::compile(
            &[
                rule("(?=look)", HttpAction::Reject(HttpRejectKind::Reject)),
                rule("^http://a", HttpAction::Reject(HttpRejectKind::Reject200)),
                rule(
                    "^http://a",
                    HttpAction::MapLocal(aether_runtime::HttpMapLocal {
                        body: HttpMapBody::File {
                            sha256: "0".repeat(64),
                        },
                        status: 200,
                        headers: Vec::new(),
                    }),
                ),
                rule(
                    "x",
                    HttpAction::Header {
                        phase: HttpPhase::Request,
                        op: HttpHeaderOp::ReplaceRegex {
                            name: "a".into(),
                            regex: "(".into(),
                            replacement: String::new(),
                        },
                    },
                ),
            ],
            None,
        );
        assert_eq!(rules.skipped, 3);
        assert_eq!(rules.rules.len(), 1);
        let chain = RuleChain(vec![Arc::new(rules)]);
        assert!(chain.url_rule("http://a/x").is_some());
        assert!(chain.url_rule("https://a/x").is_none());
    }

    #[test]
    fn header_edits() {
        let mut h = message::Headers::from_block("Cookie: a=1\r\nX-A: one\r\nx-a: two");
        HeaderEdit::Replace {
            name: "missing".into(),
            value: "v".into(),
        }
        .apply(&mut h);
        assert!(h.get("missing").is_none());
        HeaderEdit::ReplaceRegex {
            name: "x-a".into(),
            re: Regex::new("o").unwrap(),
            rep: "0".into(),
        }
        .apply(&mut h);
        assert_eq!(h.to_block(), "Cookie: a=1\r\nX-A: 0ne\r\nx-a: tw0");
        HeaderEdit::BlockRegex {
            re: Regex::new(r"Cookie: [^\r\n]*\r\n").unwrap(),
            rep: String::new(),
        }
        .apply(&mut h);
        assert_eq!(h.to_block(), "X-A: 0ne\r\nx-a: tw0");
        HeaderEdit::Set {
            name: "X-a".into(),
            value: "s".into(),
        }
        .apply(&mut h);
        assert_eq!(h.to_block(), "X-A: s");
    }
}
