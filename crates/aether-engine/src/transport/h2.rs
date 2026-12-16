//! V2Ray `http` (Clash `h2-opts`) transport (M4.7 T4): `PUT <path>` on a
//! pooled HTTP/2 connection, request and response bodies stream raw bytes
//! ([`super::h2stream::Framing::Raw`]). `:authority` is one of `hosts`,
//! picked at random per stream, or the server name when `hosts` is empty.

use http::{Method, Request};

use crate::EngineError;
use crate::ss2022::fill_random;

/// Picks the `:authority` for one stream.
pub fn pick_authority(hosts: &[String], default: &str) -> String {
    let usable: Vec<&String> = hosts.iter().filter(|h| !h.trim().is_empty()).collect();
    match usable.len() {
        0 => default.to_string(),
        1 => usable
            .first()
            .map_or_else(|| default.to_string(), |h| h.trim().to_string()),
        n => {
            let mut b = [0u8; 4];
            let idx = if fill_random(&mut b).is_ok() {
                (u32::from_le_bytes(b) as usize) % n
            } else {
                0
            };
            usable
                .get(idx)
                .map_or_else(|| default.to_string(), |h| h.trim().to_string())
        }
    }
}

/// Builds the `PUT` request.
pub fn h2_request(authority: &str, path: &str) -> Result<Request<()>, EngineError> {
    let path = if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    };
    Request::builder()
        .method(Method::PUT)
        .uri(format!("https://{authority}{path}"))
        .body(())
        .map_err(|e| EngineError::OutboundFailed(format!("h2 request: {e}")))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn authority_and_path() {
        assert_eq!(pick_authority(&[], "srv.example"), "srv.example");
        assert_eq!(pick_authority(&["a.example".into()], "srv"), "a.example");
        let hosts = vec!["a.example".to_string(), "b.example".to_string()];
        let mut seen = std::collections::HashSet::new();
        for _ in 0..200 {
            seen.insert(pick_authority(&hosts, "srv"));
        }
        assert_eq!(seen.len(), 2, "both hosts get picked");
        let r = h2_request("a.example", "tun").unwrap();
        assert_eq!(r.method(), Method::PUT);
        assert_eq!(r.uri().path(), "/tun");
        assert_eq!(h2_request("a", "").unwrap().uri().path(), "/");
    }
}
