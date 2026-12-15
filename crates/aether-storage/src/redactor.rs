//! Sensitive credential redactor for diagnostic logs (SPEC §5.4, M3 T2).
//!
//! Redacts:
//! - `password`, `uuid`, `private_key`, `public_key`, `pre_shared_key`,
//!   `token`, `auth`, `obfs-password` (and common camelCase/snake_case/short aliases)
//!   in JSON, YAML, key=value, and URL query strings.
//! - URL userinfo (`scheme://secret@host` -> `scheme://[REDACTED]@host`).

pub const REDACTED_PLACEHOLDER: &str = "[REDACTED]";

const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "uuid",
    "private_key",
    "privatekey",
    "private-key",
    "public_key",
    "publickey",
    "public-key",
    "pre_shared_key",
    "preshared_key",
    "presharedkey",
    "pre-shared-key",
    "token",
    "auth",
    "obfs-password",
    "obfs_password",
    "obfspassword",
    "pbk",
];

/// Stateless sensitive-data redactor for diagnostic exports and logs.
#[derive(Debug, Default, Clone, Copy)]
pub struct LogRedactor;

impl LogRedactor {
    /// Returns a copy of `input` with all known credential fields and URL
    /// userinfo replaced by `[REDACTED]`.
    #[must_use]
    pub fn redact(input: &str) -> String {
        let pass1 = redact_url_userinfo(input);
        redact_key_values(&pass1)
    }
}

fn is_sensitive_key(raw: &str) -> bool {
    let norm = raw
        .trim()
        .trim_matches('"')
        .trim_matches('\'')
        .to_ascii_lowercase();
    SENSITIVE_KEYS.iter().any(|&k| k == norm)
}

/// Replaces `scheme://userinfo@host` with `scheme://[REDACTED]@host`.
fn redact_url_userinfo(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_idx) = rest.find("://") {
        let after_scheme_idx = scheme_idx + 3;
        out.push_str(&rest[..after_scheme_idx]);
        rest = &rest[after_scheme_idx..];

        // Find the end of the authority component (first whitespace, quote, '/', '?', '#', or end).
        let auth_end = rest
            .find(|c: char| {
                c.is_ascii_whitespace()
                    || matches!(c, '/' | '?' | '#' | '"' | '\'' | ',' | ')' | '}')
            })
            .unwrap_or(rest.len());
        let authority = &rest[..auth_end];
        if let Some(at_idx) = authority.rfind('@') {
            out.push_str(REDACTED_PLACEHOLDER);
            out.push_str(&authority[at_idx..]);
        } else {
            out.push_str(authority);
        }
        rest = &rest[auth_end..];
    }
    out.push_str(rest);
    out
}

/// Scans `input` for sensitive key tokens followed by `:` or `=` and replaces their value.
fn redact_key_values(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;

    while i < bytes.len() {
        // Look for an identifier or quoted key token.
        let b = bytes[i];
        if b.is_ascii_alphabetic() || b == b'_' || b == b'"' || b == b'\'' {
            let token_start = i;
            let quote = if b == b'"' || b == b'\'' {
                i += 1;
                Some(b)
            } else {
                None
            };
            while i < bytes.len() {
                let c = bytes[i];
                if let Some(q) = quote {
                    if c == q {
                        i += 1;
                        break;
                    }
                    i += 1;
                } else if c.is_ascii_alphanumeric() || c == b'_' || c == b'-' {
                    i += 1;
                } else {
                    break;
                }
            }
            let token = &input[token_start..i];
            out.push_str(token);

            // Check if followed by optional spaces and `:` or `=`.
            let ws_start = i;
            while i < bytes.len() && bytes[i] == b' ' {
                i += 1;
            }
            if is_sensitive_key(token) && i < bytes.len() && (bytes[i] == b':' || bytes[i] == b'=')
            {
                let sep = bytes[i];
                out.push_str(&input[ws_start..=i]);
                i += 1;

                // Preserve spaces after separator.
                while i < bytes.len() && bytes[i] == b' ' {
                    out.push(' ');
                    i += 1;
                }

                // Consume and replace the secret value.
                if i < bytes.len() && (bytes[i] == b'"' || bytes[i] == b'\'') {
                    let vq = bytes[i];
                    out.push(vq as char);
                    i += 1;
                    while i < bytes.len() {
                        if bytes[i] == b'\\' && i + 1 < bytes.len() {
                            i += 2;
                            continue;
                        }
                        if bytes[i] == vq {
                            i += 1;
                            break;
                        }
                        i += 1;
                    }
                    out.push_str(REDACTED_PLACEHOLDER);
                    out.push(vq as char);
                } else {
                    let val_start = i;
                    while i < bytes.len() {
                        let c = bytes[i];
                        if c.is_ascii_whitespace()
                            || matches!(
                                c,
                                b'&' | b'#' | b',' | b'}' | b']' | b';' | b')' | b'"' | b'\''
                            )
                        {
                            break;
                        }
                        i += 1;
                    }
                    if i > val_start {
                        out.push_str(REDACTED_PLACEHOLDER);
                    } else if sep == b':' {
                        // Empty value after colon (e.g. YAML nested object), leave untouched.
                    }
                }
            } else {
                out.push_str(&input[ws_start..i]);
            }
        } else {
            // Advance by one UTF-8 char.
            let ch = input[i..].chars().next().unwrap_or('\0');
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}
