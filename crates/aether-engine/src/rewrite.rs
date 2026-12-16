//! Opt-in URL & Header Rewrite engine (ADR-0010, M4.5 T1).
//!
//! Uses linear-time `*` wildcard matching (zero regex backtracking / ReDoS risk,
//! zero external crate dependencies, zero memory overhead when unused).

/// Supported URL / Header rewrite actions (Shadowrocket / Surge / Stash subset).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RewriteAction {
    /// HTTP 302 redirect to target URL.
    Redirect302(String),
    /// HTTP 307 temporary redirect to target URL.
    Redirect307(String),
    /// Respond immediately with empty `200 OK`.
    Reject200,
    /// Respond immediately with `200 OK` and a 1×1 transparent GIF (`image/gif`).
    RejectImg,
    /// Respond immediately with `200 OK` and `{}` (`application/json`).
    RejectDict,
    /// Respond immediately with `200 OK` and `[]` (`application/json`).
    RejectArray,
    /// Set or replace an HTTP request header (`Name: Value`).
    HeaderReplace { name: String, value: String },
    /// Remove an HTTP request header by name.
    HeaderDelete { name: String },
}

/// Single persisted rewrite rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewriteRule {
    pub id: String,
    pub pattern: String,
    pub action: RewriteAction,
    pub enabled: bool,
}

/// 1×1 transparent GIF payload for `reject-img`.
pub const TRANSPARENT_GIF_1X1: &[u8] = &[
    0x47, 0x49, 0x46, 0x38, 0x39, 0x61, 0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0x21, 0xf9, 0x04, 0x01, 0x00, 0x00, 0x00, 0x00, 0x2c, 0x00, 0x00, 0x00, 0x00,
    0x01, 0x00, 0x01, 0x00, 0x00, 0x02, 0x02, 0x44, 0x01, 0x00, 0x3b,
];

/// Parses an action string + optional replacement into [`RewriteAction`].
pub fn parse_rewrite_action(action: &str, replacement: Option<&str>) -> Option<RewriteAction> {
    let act = action.trim().to_ascii_lowercase();
    match act.as_str() {
        "302" | "redirect-302" => Some(RewriteAction::Redirect302(
            replacement.unwrap_or("").trim().to_string(),
        )),
        "307" | "redirect-307" => Some(RewriteAction::Redirect307(
            replacement.unwrap_or("").trim().to_string(),
        )),
        "reject-200" => Some(RewriteAction::Reject200),
        "reject-img" => Some(RewriteAction::RejectImg),
        "reject-dict" => Some(RewriteAction::RejectDict),
        "reject-array" => Some(RewriteAction::RejectArray),
        "header-replace" => {
            let raw = replacement?.trim();
            let (name, val) = raw.split_once(':')?;
            Some(RewriteAction::HeaderReplace {
                name: name.trim().to_string(),
                value: val.trim().to_string(),
            })
        }
        "header-delete" => {
            let name = replacement?.trim();
            if name.is_empty() {
                None
            } else {
                Some(RewriteAction::HeaderDelete {
                    name: name.to_string(),
                })
            }
        }
        _ => None,
    }
}

/// Linear-time case-insensitive wildcard match (`*` matches 0 or more chars).
#[must_use]
pub fn wildcard_matches(pattern: &str, text: &str) -> bool {
    let p: Vec<u8> = pattern.trim().to_ascii_lowercase().into_bytes();
    let t: Vec<u8> = text.trim().to_ascii_lowercase().into_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti: usize = 0;

    while ti < t.len() {
        if pi < p.len() && (p[pi] == t[ti] || p[pi] == b'?') {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Finds the first enabled rewrite rule matching `url`.
#[must_use]
pub fn match_rewrite_rule<'a>(rules: &'a [RewriteRule], url: &str) -> Option<&'a RewriteRule> {
    rules
        .iter()
        .find(|r| r.enabled && wildcard_matches(&r.pattern, url))
}

/// Builds a synthetic HTTP/1.1 response for terminal rewrite actions (`302`, `307`, `reject-*`).
#[must_use]
pub fn build_synthetic_http_response(action: &RewriteAction) -> Option<Vec<u8>> {
    match action {
        RewriteAction::Redirect302(loc) => Some(
            format!(
                "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .into_bytes(),
        ),
        RewriteAction::Redirect307(loc) => Some(
            format!(
                "HTTP/1.1 307 Temporary Redirect\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            )
            .into_bytes(),
        ),
        RewriteAction::Reject200 => Some(
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec(),
        ),
        RewriteAction::RejectImg => {
            let mut resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: image/gif\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                TRANSPARENT_GIF_1X1.len()
            )
            .into_bytes();
            resp.extend_from_slice(TRANSPARENT_GIF_1X1);
            Some(resp)
        }
        RewriteAction::RejectDict => Some(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                .to_vec(),
        ),
        RewriteAction::RejectArray => Some(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n[]"
                .to_vec(),
        ),
        RewriteAction::HeaderReplace { .. } | RewriteAction::HeaderDelete { .. } => None,
    }
}
