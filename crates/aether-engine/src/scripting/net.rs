//! `$httpClient` / `$task.fetch` in the data plane (plan §2.4): each request
//! goes through the rules like any other connection, or through the policy
//! or node the script named when that name exists. HTTP/1.1 only, one
//! connection per request, gzip / deflate bodies decoded.
//!
//! The script engine calls [`ScriptNetwork::fetch`] on its own worker thread,
//! which may block; the request runs on the tunnel's tokio runtime.

use std::sync::Arc;

use aether_rules::{Action, MatchHit};
use aether_script::{FetchRequest, FetchResponse, ScriptNetwork};
use async_trait::async_trait;
use rustls::pki_types::ServerName;
use tokio::io::AsyncWriteExt;
use tokio_rustls::TlsConnector;

use crate::EngineError;
use crate::generation::{GenerationStore, SelectionStore};
use crate::http::engine::{Coding, parse_authority, split_authority, strip_scheme, url_host};
use crate::http::message::{BodyReader, Conn, ResponseHead, read_body_limited};
use crate::http::upstream_tls_config;
use crate::limits;
use crate::outbound::{BoxedStream, DirectOutbound, Outbound, OutboundRegistry, TargetAddr};

/// Opens the connection of one script request.
#[async_trait]
pub trait ScriptRouter: Send + Sync {
    /// `policy` is the script's `policy` / `node` option. A refusal by the
    /// rules is an `Io` error of kind `PermissionDenied`.
    async fn dial(
        &self,
        target: &TargetAddr,
        policy: Option<&str>,
    ) -> Result<BoxedStream, EngineError>;
}

fn refused() -> EngineError {
    EngineError::Io(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "rejected by rule",
    ))
}

/// Routes by the generation in use, like the local proxy does.
pub struct GenerationRouter {
    pub generations: Arc<GenerationStore>,
    pub selections: Arc<SelectionStore>,
}

impl GenerationRouter {
    /// The outbound a policy name stands for: `DIRECT`, `REJECT…`, a group
    /// (by name or id) or a node (by name or id). `None` when the name is
    /// not there, so the rules decide; `Some(None)` for a reject.
    fn by_policy(&self, name: &str) -> Option<Option<Arc<dyn Outbound>>> {
        if name.eq_ignore_ascii_case("DIRECT") {
            return Some(Some(Arc::new(DirectOutbound)));
        }
        if name.to_ascii_uppercase().starts_with("REJECT") {
            return Some(None);
        }
        let loaded = self.generations.current()?;
        let profile = &loaded.profile;
        if let Some(idx) = profile
            .groups
            .iter()
            .position(|g| g.name == name || g.id == name)
        {
            let hit = MatchHit {
                priority: aether_rules::format::NO_PRIORITY,
                action_id: 0,
                action: Action::ProxyGroup(u32::try_from(idx).ok()?),
            };
            return Some(crate::inbound::outbound_for_hit(
                &loaded,
                &self.selections,
                hit,
            ));
        }
        let node = profile
            .nodes
            .iter()
            .find(|n| n.name == name || n.id == name)?;
        OutboundRegistry::from_runtime_profile(profile)
            .get(&node.id)
            .map(Some)
    }
}

#[async_trait]
impl ScriptRouter for GenerationRouter {
    async fn dial(
        &self,
        target: &TargetAddr,
        policy: Option<&str>,
    ) -> Result<BoxedStream, EngineError> {
        let chosen = policy.and_then(|p| self.by_policy(p));
        let outbound = match chosen {
            Some(Some(ob)) => ob,
            Some(None) => return Err(refused()),
            None => {
                crate::inbound::pick_outbound(&self.generations, &self.selections, target, None)
                    .ok_or_else(refused)?
            }
        };
        outbound.dial_tcp(target, None).await
    }
}

/// [`ScriptNetwork`] on a tokio runtime through a [`ScriptRouter`].
pub struct EngineNetwork {
    router: Arc<dyn ScriptRouter>,
    handle: tokio::runtime::Handle,
}

impl EngineNetwork {
    #[must_use]
    pub fn new(router: Arc<dyn ScriptRouter>, handle: tokio::runtime::Handle) -> Self {
        Self { router, handle }
    }
}

impl ScriptNetwork for EngineNetwork {
    fn fetch(&self, req: FetchRequest) -> Result<FetchResponse, String> {
        // `block_on` inside a runtime thread would panic; the script worker
        // is a plain thread, so this only guards against misuse.
        if tokio::runtime::Handle::try_current().is_ok() {
            return Err("network is not available here".to_string());
        }
        let timeout = req.timeout;
        let router = Arc::clone(&self.router);
        self.handle.block_on(async move {
            match tokio::time::timeout(timeout, fetch(router.as_ref(), req)).await {
                Ok(r) => r,
                Err(_) => Err("request timed out".to_string()),
            }
        })
    }
}

/// Performs `req`, following redirects when it asks to.
pub async fn fetch(
    router: &dyn ScriptRouter,
    mut req: FetchRequest,
) -> Result<FetchResponse, String> {
    let mut hops = 0;
    loop {
        let resp = fetch_once(router, &req).await?;
        let location = resp
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            .map(|(_, v)| v.clone());
        let redirect = matches!(resp.status, 301 | 302 | 303 | 307 | 308);
        let (true, true, Some(loc)) = (req.auto_redirect, redirect, location) else {
            return Ok(resp);
        };
        if hops >= limits::SCRIPT_FETCH_REDIRECTS {
            return Ok(resp);
        }
        hops += 1;
        req.url = resolve_location(&req.url, &loc).ok_or("bad redirect location")?;
        if resp.status == 303
            || (matches!(resp.status, 301 | 302) && !req.method.eq_ignore_ascii_case("HEAD"))
        {
            req.method = "GET".to_string();
            req.body = None;
        }
    }
}

/// `loc` against `base`: absolute, scheme-relative or path.
fn resolve_location(base: &str, loc: &str) -> Option<String> {
    if strip_scheme(loc, "http://").is_some() || strip_scheme(loc, "https://").is_some() {
        return Some(loc.to_string());
    }
    let (scheme, rest) = if let Some(r) = strip_scheme(base, "https://") {
        ("https", r)
    } else {
        ("http", strip_scheme(base, "http://")?)
    };
    if let Some(r) = loc.strip_prefix("//") {
        return Some(format!("{scheme}://{r}"));
    }
    let (authority, path) = split_authority(rest);
    let path = if loc.starts_with('/') {
        loc.to_string()
    } else {
        let dir = path.split('?').next().unwrap_or("/");
        let dir = dir.rsplit_once('/').map_or("", |(d, _)| d);
        format!("{dir}/{loc}")
    };
    Some(format!("{scheme}://{authority}{path}"))
}

async fn fetch_once(
    router: &dyn ScriptRouter,
    req: &FetchRequest,
) -> Result<FetchResponse, String> {
    let (tls, rest) = if let Some(r) = strip_scheme(&req.url, "https://") {
        (true, r)
    } else if let Some(r) = strip_scheme(&req.url, "http://") {
        (false, r)
    } else {
        return Err("only http and https URLs are supported".to_string());
    };
    let (authority, path) = split_authority(rest);
    let target =
        parse_authority(&authority, if tls { 443 } else { 80 }).ok_or("invalid URL host")?;
    let raw = router
        .dial(&target, req.policy.as_deref())
        .await
        .map_err(|e| match e {
            EngineError::Io(io) if io.kind() == std::io::ErrorKind::PermissionDenied => {
                "rejected by rule".to_string()
            }
            other => format!("connection failed: {other}"),
        })?;
    let stream: BoxedStream = if tls {
        let cfg = upstream_tls_config(false).map_err(|e| e.to_string())?;
        let host = url_host(&req.url).ok_or("invalid URL host")?;
        let name = ServerName::try_from(host).map_err(|_| "invalid TLS server name")?;
        Box::new(
            TlsConnector::from(cfg)
                .connect(name, raw)
                .await
                .map_err(|e| format!("TLS failed: {e}"))?,
        )
    } else {
        raw
    };
    let authority = authority
        .rsplit_once('@')
        .map_or(authority.as_str(), |(_, h)| h)
        .to_string();

    let method = if req.method.is_empty() {
        "GET".to_string()
    } else {
        req.method.to_ascii_uppercase()
    };
    let mut head = format!("{method} {path} HTTP/1.1\r\nHost: {authority}\r\n");
    let mut has_accept_encoding = false;
    for (k, v) in &req.headers {
        let skip = ["host", "content-length", "transfer-encoding", "connection"]
            .iter()
            .any(|h| k.eq_ignore_ascii_case(h));
        if skip || k.contains(['\r', '\n', ':']) || v.contains(['\r', '\n']) {
            continue;
        }
        if k.eq_ignore_ascii_case("accept-encoding") {
            has_accept_encoding = true;
            head.push_str(&format!("{k}: gzip, deflate\r\n"));
            continue;
        }
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    if !has_accept_encoding {
        head.push_str("Accept-Encoding: gzip, deflate\r\n");
    }
    let body = req.body.as_deref().unwrap_or_default();
    if !body.is_empty() || matches!(method.as_str(), "POST" | "PUT" | "PATCH") {
        head.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    head.push_str("Connection: close\r\n\r\n");

    let mut conn = Conn::new(stream, Vec::new());
    conn.io
        .write_all(head.as_bytes())
        .await
        .map_err(|e| e.to_string())?;
    conn.io.write_all(body).await.map_err(|e| e.to_string())?;
    conn.io.flush().await.map_err(|e| e.to_string())?;

    let resp = loop {
        let raw = conn
            .read_head()
            .await
            .map_err(|e| e.to_string())?
            .ok_or("connection closed before the response")?;
        let resp = ResponseHead::parse(&raw).ok_or("invalid response")?;
        if (100..200).contains(&resp.status) {
            continue;
        }
        break resp;
    };
    let framing = resp.framing(&method).ok_or("invalid response framing")?;
    let mut reader = BodyReader::new(framing);
    let raw_body = read_body_limited(
        &mut conn,
        &mut reader,
        aether_script::limits::BODY_MAX_BYTES,
    )
    .await
    .map_err(|e| e.to_string())?
    .map_err(|_| "response body too large".to_string())?;
    let mut headers = resp.headers;
    let body = match Coding::of(&headers) {
        Some(Coding::Identity) => raw_body,
        Some(coding) => {
            let decoded = coding
                .decode(&raw_body)
                .ok_or("response body could not be decoded")?;
            headers.remove("content-encoding");
            headers.set("Content-Length", &decoded.len().to_string());
            decoded
        }
        // Unknown coding: hand the bytes over as they came.
        None => raw_body,
    };
    headers.remove("transfer-encoding");
    Ok(FetchResponse {
        status: resp.status,
        headers: headers.0,
        body,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn redirect_locations() {
        let base = "https://a.test/x/y?q=1";
        assert_eq!(
            resolve_location(base, "http://b.test/z").unwrap(),
            "http://b.test/z"
        );
        assert_eq!(
            resolve_location(base, "//c.test/").unwrap(),
            "https://c.test/"
        );
        assert_eq!(
            resolve_location(base, "/top").unwrap(),
            "https://a.test/top"
        );
        assert_eq!(
            resolve_location(base, "rel").unwrap(),
            "https://a.test/x/rel"
        );
    }
}
