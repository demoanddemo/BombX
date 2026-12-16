//! Conservative literal hints for `DOMAIN-REGEX` leaves (ADR-0012).
//!
//! The matcher lowercases the host before running a regex, so any literal a
//! match requires can be checked first with a cheap substring / suffix test.
//! Every hint is a *necessary* condition: when in doubt, no hint is produced.

/// Hints derived from one pattern.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct RegexHints {
    /// The (lowercased) host must equal this or end with `.` + this.
    pub suffix_guard: Option<Vec<u8>>,
    /// The (lowercased) host must contain this.
    pub required_literal: Option<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tok {
    Lit(u8),
    Dollar,
    Quant,
    Other,
}

/// Tokens at nesting depth 0 only; `None` when the pattern is outside the
/// simple subset this analysis understands.
fn top_level_tokens(pat: &[u8]) -> Option<Vec<Tok>> {
    if pat.windows(2).any(|w| w == b"(?") {
        return None; // flags or special groups: give up
    }
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut i = 0usize;
    while let Some(&c) = pat.get(i) {
        i += 1;
        let tok = match c {
            b'\\' => {
                let n = *pat.get(i)?;
                i += 1;
                if n.is_ascii_punctuation() {
                    Tok::Lit(n)
                } else {
                    Tok::Other
                }
            }
            b'[' => {
                // Skip the class; a `]` right after `[` or `[^` is literal.
                if pat.get(i) == Some(&b'^') {
                    i += 1;
                }
                if pat.get(i) == Some(&b']') {
                    i += 1;
                }
                loop {
                    match *pat.get(i)? {
                        b'\\' => i += 2,
                        b']' => {
                            i += 1;
                            break;
                        }
                        _ => i += 1,
                    }
                }
                Tok::Other
            }
            b'(' => {
                depth += 1;
                Tok::Other
            }
            b')' => {
                depth = depth.checked_sub(1)?;
                Tok::Other
            }
            b'|' => {
                if depth == 0 {
                    return None;
                }
                Tok::Other
            }
            b'*' | b'+' | b'?' => Tok::Quant,
            b'{' => {
                while *pat.get(i)? != b'}' {
                    i += 1;
                }
                i += 1;
                Tok::Quant
            }
            b'$' => Tok::Dollar,
            b'.' | b'^' => Tok::Other,
            other => Tok::Lit(other.to_ascii_lowercase()),
        };
        // Tokens inside a group are opaque; the closing paren itself is Other
        // and may be followed by a quantifier, which breaks runs as well.
        if depth == 0 || c == b'(' {
            out.push(if depth == 0 { tok } else { Tok::Other });
        }
    }
    if depth != 0 {
        return None;
    }
    Some(out)
}

pub(crate) fn analyze(pattern: &str) -> RegexHints {
    let Some(toks) = top_level_tokens(pattern.as_bytes()) else {
        return RegexHints::default();
    };

    // Longest run of mandatory literals (a literal followed by a quantifier is
    // not mandatory as a run member).
    let mut best: Vec<u8> = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    for (i, t) in toks.iter().enumerate() {
        match t {
            Tok::Lit(b) if toks.get(i + 1) != Some(&Tok::Quant) => cur.push(*b),
            _ => {
                if cur.len() > best.len() {
                    best = std::mem::take(&mut cur);
                }
                cur.clear();
            }
        }
    }
    if cur.len() > best.len() {
        best = cur;
    }

    // Literal run right before a final `$`.
    let mut suffix_guard = None;
    if toks.last() == Some(&Tok::Dollar) {
        let mut run: Vec<u8> = toks
            .iter()
            .rev()
            .skip(1)
            .map_while(|t| match t {
                Tok::Lit(b) => Some(*b),
                _ => None,
            })
            .collect();
        run.reverse();
        if let Some(dot) = run.iter().position(|&b| b == b'.') {
            let tail = run.get(dot + 1..).unwrap_or(&[]);
            if !tail.is_empty()
                && tail.last() != Some(&b'.')
                && !tail.windows(2).any(|w| w == b"..")
            {
                suffix_guard = Some(tail.to_vec());
            }
        }
    }

    RegexHints {
        suffix_guard,
        required_literal: (best.len() >= 2).then_some(best),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn h(p: &str) -> (Option<String>, Option<String>) {
        let r = analyze(p);
        (
            r.suffix_guard.map(|v| String::from_utf8(v).unwrap()),
            r.required_literal.map(|v| String::from_utf8(v).unwrap()),
        )
    }

    #[test]
    fn hints() {
        assert_eq!(
            h(r"^cx1-[a-z]+\.regex\.invalid$"),
            (Some("regex.invalid".into()), Some(".regex.invalid".into()))
        );
        assert_eq!(
            h(r"^(.+\.)?googlevideo\.com$"),
            (Some("com".into()), Some("googlevideo.com".into()))
        );
        assert_eq!(h(r"^ad[0-9]+\."), (None, Some("ad".into())));
        assert_eq!(h(r"ads?\.example"), (None, Some(".example".into())));
        assert_eq!(h(r"a$|b$"), (None, None));
        assert_eq!(h(r"(?i)Example\.com$"), (None, None));
        assert_eq!(h(r"example\.co.$"), (None, Some("example.co".into())));
        assert_eq!(h(r"\.cn$"), (Some("cn".into()), Some(".cn".into())));
        assert_eq!(
            h(r"Foo\.Bar$"),
            (Some("bar".into()), Some("foo.bar".into()))
        );
        assert_eq!(h(r"x{2}\.y$"), (Some("y".into()), Some(".y".into())));
        assert_eq!(h(r"[a.]+\.z$"), (Some("z".into()), Some(".z".into())));
        assert_eq!(h(r"(ab"), (None, None));
        assert_eq!(h(r"a\d\.b$"), (Some("b".into()), Some(".b".into())));
    }
}
