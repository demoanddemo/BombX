//! Schema 5 (ADR-0024): the HTTP engine section of `runtime.bin`.
//!
//! Rules keep their source order (ADR-0022 §3). Script bodies and large
//! Map Local data are not stored here: they live next to `runtime.bin` in
//! the same generation directory as `scripts/<sha256>.js` and
//! `http/<sha256>`, and this section only names them by lower-case hex
//! SHA-256. The data plane checks every referenced file before it accepts
//! a generation (SPEC §5.7).

use serde::{Deserialize, Serialize};

/// Everything the MITM / HTTP / script engine needs from one generation.
/// `RuntimeProfile::http` is `None` when none of it is configured.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HttpEngineConfig {
    pub mitm: HttpMitmConfig,
    pub rules: Vec<HttpRule>,
    pub scripts: Vec<HttpScript>,
}

/// Which hosts are decrypted.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HttpMitmConfig {
    /// Master switch; when `false` no connection is decrypted.
    pub enabled: bool,
    /// Lower-case host patterns (`*` and `?` wildcards, optional `:port`);
    /// entries starting with `-` are exclusions and win over inclusions.
    pub hostnames: Vec<String>,
    /// Do not verify the upstream server certificate.
    pub skip_server_cert_verify: bool,
}

/// One rewrite rule: a URL regex (`regex-lite` syntax) and its action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRule {
    pub pattern: String,
    pub action: HttpAction,
    /// Where the rule came from, shown in HTTP records (e.g. a module name).
    pub source: String,
}

/// Request or response side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HttpPhase {
    Request,
    Response,
}

/// Locally generated reject responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HttpRejectKind {
    Reject,
    Reject200,
    RejectImg,
    RejectDict,
    RejectArray,
    RejectVideo,
    RejectDrop,
}

/// What a matching rule does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HttpAction {
    Reject(HttpRejectKind),
    Redirect {
        status: u16,
        location: String,
    },
    UrlRewrite {
        url: String,
    },
    Header {
        phase: HttpPhase,
        op: HttpHeaderOp,
    },
    Body {
        phase: HttpPhase,
        replacements: Vec<HttpRegexReplace>,
    },
    MapLocal(HttpMapLocal),
}

/// A header edit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HttpHeaderOp {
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
    ReplaceRegex {
        name: String,
        regex: String,
        replacement: String,
    },
    /// Regex over the whole header block (`Name: value` lines joined by
    /// `\r\n`), Quantumult X style.
    BlockRegex {
        regex: String,
        replacement: String,
    },
}

/// `regex` → `replacement`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRegexReplace {
    pub regex: String,
    pub replacement: String,
}

/// A locally served response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpMapLocal {
    pub body: HttpMapBody,
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

/// Body of a Map Local response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum HttpMapBody {
    Empty,
    TinyGif,
    Inline(Vec<u8>),
    /// `http/<sha256>` in the same generation directory.
    File {
        sha256: String,
    },
}

/// The app a script entry was written for; decides which globals the
/// script sees (ADR-0023).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HttpScriptOrigin {
    Surge,
    QuantumultX,
    Loon,
}

/// When a script runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HttpScriptKind {
    HttpRequest,
    HttpResponse,
    Cron,
    /// Run only by hand (`RunScriptNow`).
    Generic,
}

/// One script entry. The body is `scripts/<sha256>.js`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpScript {
    pub name: String,
    pub kind: HttpScriptKind,
    /// URL regex for HTTP scripts; `None` for cron / generic.
    pub pattern: Option<String>,
    pub sha256: String,
    pub requires_body: bool,
    pub binary_body_mode: bool,
    /// Largest body handed to the script, in bytes.
    pub max_size: u32,
    pub timeout_ms: u32,
    pub argument: Option<String>,
    pub origin: HttpScriptOrigin,
    /// Cron expression for [`HttpScriptKind::Cron`].
    pub cron: Option<String>,
}

/// Generation subdirectory of a referenced file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum GenFileDir {
    /// `scripts/<sha256>.js`
    Scripts,
    /// `http/<sha256>`
    Http,
}

/// True for exactly 64 lower-case hex digits.
#[must_use]
pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Path of a referenced file relative to the generation directory, or
/// `None` when `sha256` is not 64 lower-case hex digits (so the result never
/// contains a separator or `..`).
#[must_use]
pub fn gen_file_rel_path(dir: GenFileDir, sha256: &str) -> Option<String> {
    if !is_sha256_hex(sha256) {
        return None;
    }
    Some(match dir {
        GenFileDir::Scripts => format!("scripts/{sha256}.js"),
        GenFileDir::Http => format!("http/{sha256}"),
    })
}

impl HttpEngineConfig {
    /// Every file the generation must contain, without duplicates, in
    /// first-reference order (scripts first, then Map Local data).
    #[must_use]
    pub fn referenced_files(&self) -> Vec<(GenFileDir, &str)> {
        let scripts = self
            .scripts
            .iter()
            .map(|s| (GenFileDir::Scripts, s.sha256.as_str()));
        let data = self.rules.iter().filter_map(|r| match &r.action {
            HttpAction::MapLocal(HttpMapLocal {
                body: HttpMapBody::File { sha256 },
                ..
            }) => Some((GenFileDir::Http, sha256.as_str())),
            _ => None,
        });
        let mut out: Vec<(GenFileDir, &str)> = Vec::new();
        for f in scripts.chain(data) {
            if !out.contains(&f) {
                out.push(f);
            }
        }
        out
    }
}
