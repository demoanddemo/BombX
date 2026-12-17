//! Files that travel with a generation next to `runtime.bin` (ADR-0024):
//! script bodies in `scripts/<sha256>.js` and downloaded Map Local data in
//! `http/<sha256>`. The publisher writes only what the generation's HTTP
//! section references, and refuses to publish when a referenced file was
//! not supplied, so the data plane never sees a generation with a hole.

use aether_runtime::{HttpEngineConfig, gen_file_rel_path};
use sha2::{Digest, Sha256};

use crate::{AetherError, ErrorCode};

/// Lower-case hex SHA-256 of `bytes`.
pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Picks, for every file `http` references, the supplied body whose
/// SHA-256 matches, and returns `(relative path, body)` pairs in reference
/// order. Supplied bodies nobody references are left out.
///
/// # Errors
/// `CompileFailed` when a reference is not a lower-case SHA-256 or no
/// supplied body has that hash.
pub(crate) fn resolve<'a>(
    http: Option<&HttpEngineConfig>,
    supplied: &[&'a [u8]],
) -> Result<Vec<(String, &'a [u8])>, AetherError> {
    let Some(http) = http else {
        return Ok(Vec::new());
    };
    let hashed: Vec<(String, &'a [u8])> = supplied.iter().map(|b| (sha256_hex(b), *b)).collect();
    let mut out = Vec::new();
    for (dir, sha) in http.referenced_files() {
        let Some(rel) = gen_file_rel_path(dir, sha) else {
            return Err(AetherError::new(
                ErrorCode::CompileFailed,
                format!("invalid file reference {sha:?} in the HTTP section"),
                false,
            ));
        };
        let Some((_, body)) = hashed.iter().find(|(h, _)| h == sha) else {
            return Err(AetherError::new(
                ErrorCode::CompileFailed,
                format!("{rel} is referenced but its content is missing"),
                false,
            ));
        };
        out.push((rel, *body));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]
    use super::*;
    use aether_runtime::{
        HttpAction, HttpMapBody, HttpMapLocal, HttpRule, HttpScript, HttpScriptKind,
        HttpScriptOrigin,
    };

    fn script(sha: String) -> HttpScript {
        HttpScript {
            name: "fixture".into(),
            kind: HttpScriptKind::Generic,
            pattern: None,
            sha256: sha,
            requires_body: false,
            binary_body_mode: false,
            max_size: 0,
            timeout_ms: 1000,
            argument: None,
            origin: HttpScriptOrigin::Surge,
            cron: None,
        }
    }

    fn map_file(sha: String) -> HttpRule {
        HttpRule {
            pattern: "^https://a\\.example\\.com/".into(),
            action: HttpAction::MapLocal(HttpMapLocal {
                body: HttpMapBody::File { sha256: sha },
                status: 200,
                headers: Vec::new(),
            }),
            source: "fixture".into(),
        }
    }

    #[test]
    fn known_digest() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn picks_referenced_bodies_only() {
        let js: &[u8] = b"$done({})";
        let data: &[u8] = b"{\"fixture\":1}";
        let extra: &[u8] = b"unused";
        let http = HttpEngineConfig {
            scripts: vec![script(sha256_hex(js))],
            rules: vec![map_file(sha256_hex(data))],
            ..HttpEngineConfig::default()
        };
        let out = resolve(Some(&http), &[extra, data, js]).unwrap();
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].0, format!("scripts/{}.js", sha256_hex(js)));
        assert_eq!(out[0].1, js);
        assert_eq!(out[1].0, format!("http/{}", sha256_hex(data)));
        assert!(resolve(None, &[js]).unwrap().is_empty());
    }

    #[test]
    fn missing_or_bad_reference_refuses() {
        let http = HttpEngineConfig {
            scripts: vec![script(sha256_hex(b"other"))],
            ..HttpEngineConfig::default()
        };
        let err = resolve(Some(&http), &[b"js".as_slice()]).unwrap_err();
        assert_eq!(err.code, ErrorCode::CompileFailed);

        let http = HttpEngineConfig {
            scripts: vec![script("../../etc/passwd".into())],
            ..HttpEngineConfig::default()
        };
        assert!(resolve(Some(&http), &[]).is_err());
    }
}
