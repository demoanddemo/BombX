//! gRPC "gun" transport (Xray / sing-box `grpc`, M4.7 T3).
//!
//! `POST /<service_name>/Tun` with `content-type: application/grpc` and
//! `te: trailers` on a pooled HTTP/2 connection; payload chunks travel as
//! gun `Hunk` messages ([`super::h2stream::Framing::Gun`]). A
//! `service_name` starting with `/` is used as the full path. `TunMulti` is
//! not implemented.

use http::{Method, Request};

use crate::EngineError;

/// Builds the gun request; `authority` is the `:authority` (host[:port]).
pub fn grpc_request(authority: &str, service_name: &str) -> Result<Request<()>, EngineError> {
    let path = if service_name.starts_with('/') {
        service_name.to_string()
    } else if service_name.is_empty() {
        "/Tun".to_string()
    } else {
        format!("/{service_name}/Tun")
    };
    Request::builder()
        .method(Method::POST)
        .uri(format!("https://{authority}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", "grpc-go/1.65.0")
        .body(())
        .map_err(|e| EngineError::OutboundFailed(format!("grpc request: {e}")))
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        let r = grpc_request("cdn.example.com", "svc").unwrap();
        assert_eq!(r.uri().path(), "/svc/Tun");
        assert_eq!(r.uri().authority().unwrap().as_str(), "cdn.example.com");
        assert_eq!(r.method(), Method::POST);
        assert_eq!(r.headers()["te"], "trailers");
        let r = grpc_request("a.example:8443", "/custom/path").unwrap();
        assert_eq!(r.uri().path(), "/custom/path");
        assert_eq!(grpc_request("a", "").unwrap().uri().path(), "/Tun");
    }
}
