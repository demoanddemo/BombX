//! Pure-Rust HTTP/1.1 + TLS subscription URL fetcher (control-plane only, Q5).
//!
//! Uses `tokio::net::TcpStream` + `tokio-rustls` + `webpki-roots` so we add
//! zero C dependencies and never pull `reqwest` into the workspace.

use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::{AetherError, ErrorCode};

/// Default User-Agent compatible with Clash / Mihomo / Shadowrocket subscription servers.
pub const DEFAULT_SUBSCRIPTION_UA: &str = "BombX/1.0 ClashMeta/1.18";

const MAX_REDIRECTS: usize = 5;
const MAX_BODY_BYTES: usize = 16 * 1024 * 1024; // 16 MiB safety cap
/// Larger cap for user-supplied GEO databases (GeoLite2 / geosite.dat are ~5-15 MiB).
const MAX_GEO_BODY_BYTES: usize = 64 * 1024 * 1024;
const GEO_FETCH_TIMEOUT: Duration = Duration::from_secs(120);
const FETCH_TIMEOUT: Duration = Duration::from_secs(30);

/// Parsed `Subscription-Userinfo` header values.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SubscriptionUserInfo {
    pub upload_bytes: Option<u64>,
    pub download_bytes: Option<u64>,
    pub total_bytes: Option<u64>,
    pub expire_unix: Option<u64>,
}

/// Result of fetching a subscription URL.
#[derive(Debug, Clone)]
pub struct FetchedSubscription {
    pub body: String,
    pub user_info: SubscriptionUserInfo,
    pub suggested_name: Option<String>,
}

/// Parses a `Subscription-Userinfo` header value such as
/// `upload=1234; download=5678; total=107374182400; expire=1800000000`.
pub fn parse_subscription_userinfo(header_value: &str) -> SubscriptionUserInfo {
    let mut info = SubscriptionUserInfo::default();
    for part in header_value.split(';') {
        let trimmed = part.trim();
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let key = k.trim().to_ascii_lowercase();
        let val_str = v.trim();
        // Some providers emit floats like `1.2e9` or decimals; parse integer first, then float.
        let parsed = val_str.parse::<u64>().ok().or_else(|| {
            val_str
                .parse::<f64>()
                .ok()
                .filter(|f| *f >= 0.0)
                .map(|f| f as u64)
        });
        match key.as_str() {
            "upload" => info.upload_bytes = parsed,
            "download" => info.download_bytes = parsed,
            "total" => info.total_bytes = parsed,
            "expire" => info.expire_unix = parsed,
            _ => {}
        }
    }
    info
}

#[derive(Debug, Clone)]
struct ParsedUrl {
    scheme: String,
    host: String,
    port: u16,
    path_and_query: String,
}

fn parse_http_url(raw: &str) -> Result<ParsedUrl, AetherError> {
    let trimmed = raw.trim();
    let (scheme, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        ("https".to_string(), r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        ("http".to_string(), r)
    } else {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "subscription URL must start with http:// or https://",
            false,
        ));
    };

    let default_port = if scheme == "https" { 443 } else { 80 };
    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => {
            let auth = &rest[..idx];
            let tail = &rest[idx..];
            let pq = if tail.starts_with('?') {
                format!("/{tail}")
            } else {
                tail.to_string()
            };
            (auth, pq)
        }
        None => (rest, "/".to_string()),
    };

    if authority.is_empty() {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "subscription URL is missing host",
            false,
        ));
    }

    // Strip optional userinfo@ if present.
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);

    let (host, port) = if let Some(bracketed) = host_port.strip_prefix('[') {
        let Some((ipv6, after)) = bracketed.split_once(']') else {
            return Err(AetherError::new(
                ErrorCode::InvalidArgument,
                "malformed IPv6 host in subscription URL",
                false,
            ));
        };
        let port = if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>().map_err(|_| {
                AetherError::new(ErrorCode::InvalidArgument, "invalid port in URL", false)
            })?
        } else {
            default_port
        };
        (ipv6.to_string(), port)
    } else if let Some((h, p)) = host_port.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| {
            AetherError::new(ErrorCode::InvalidArgument, "invalid port in URL", false)
        })?;
        (h.to_string(), port)
    } else {
        (host_port.to_string(), default_port)
    };

    if host.is_empty() {
        return Err(AetherError::new(
            ErrorCode::InvalidArgument,
            "subscription URL host is empty",
            false,
        ));
    }

    Ok(ParsedUrl {
        scheme,
        host,
        port,
        path_and_query,
    })
}

fn resolve_redirect(base: &ParsedUrl, location: &str) -> String {
    let loc = location.trim();
    if loc.starts_with("http://") || loc.starts_with("https://") {
        loc.to_string()
    } else if loc.starts_with("//") {
        format!("{}:{loc}", base.scheme)
    } else {
        let default_port = if base.scheme == "https" { 443 } else { 80 };
        let host_hdr = if base.host.contains(':') {
            format!("[{}]", base.host)
        } else {
            base.host.clone()
        };
        let port_part = if base.port == default_port {
            String::new()
        } else {
            format!(":{}", base.port)
        };
        if loc.starts_with('/') {
            format!("{}://{host_hdr}{port_part}{loc}", base.scheme)
        } else {
            format!("{}://{host_hdr}{port_part}/{loc}", base.scheme)
        }
    }
}

fn decode_chunked(mut raw: &[u8], max_body: usize) -> Result<Vec<u8>, AetherError> {
    let mut out = Vec::new();
    while let Some(crlf_pos) = raw.windows(2).position(|w| w == b"\r\n") {
        let size_line = std::str::from_utf8(&raw[..crlf_pos]).map_err(|_| {
            AetherError::new(ErrorCode::ParseFailed, "invalid chunked encoding", true)
        })?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| AetherError::new(ErrorCode::ParseFailed, "invalid chunk size", true))?;
        raw = &raw[crlf_pos + 2..];
        if chunk_len == 0 {
            break;
        }
        if raw.len() < chunk_len {
            out.extend_from_slice(raw);
            break;
        }
        out.extend_from_slice(&raw[..chunk_len]);
        if out.len() > max_body {
            return Err(AetherError::new(
                ErrorCode::ParseFailed,
                "response exceeds size limit",
                false,
            ));
        }
        raw = &raw[chunk_len..];
        if raw.starts_with(b"\r\n") {
            raw = &raw[2..];
        }
    }
    Ok(out)
}

fn parse_content_disposition_name(value: &str) -> Option<String> {
    for part in value.split(';') {
        let trimmed = part.trim();
        if let Some(rest) = trimmed
            .strip_prefix("filename*=")
            .or_else(|| trimmed.strip_prefix("FILENAME*="))
        {
            let cleaned = rest
                .split("''")
                .nth(1)
                .unwrap_or(rest)
                .trim_matches('"')
                .trim();
            if !cleaned.is_empty() {
                return Some(cleaned.to_string());
            }
        } else if let Some(rest) = trimmed
            .strip_prefix("filename=")
            .or_else(|| trimmed.strip_prefix("FILENAME="))
        {
            let cleaned = rest.trim_matches('"').trim();
            if !cleaned.is_empty() {
                return Some(cleaned.to_string());
            }
        }
    }
    None
}

async fn send_http_request<S>(
    stream: &mut S,
    parsed: &ParsedUrl,
    ua: &str,
    max_body: usize,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), AetherError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let default_port = if parsed.scheme == "https" { 443 } else { 80 };
    let host_part = if parsed.host.contains(':') {
        format!("[{}]", parsed.host)
    } else {
        parsed.host.clone()
    };
    let host_header = if parsed.port == default_port {
        host_part
    } else {
        format!("{host_part}:{}", parsed.port)
    };

    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: {ua}\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        parsed.path_and_query
    );

    stream.write_all(req.as_bytes()).await.map_err(|e| {
        AetherError::new(
            ErrorCode::InternalError,
            format!("HTTP write failed: {e}"),
            true,
        )
    })?;
    stream.flush().await.map_err(|e| {
        AetherError::new(
            ErrorCode::InternalError,
            format!("HTTP flush failed: {e}"),
            true,
        )
    })?;

    let mut buf = Vec::with_capacity(8192);
    let mut chunk = [0u8; 8192];
    loop {
        let n = stream.read(&mut chunk).await.map_err(|e| {
            AetherError::new(
                ErrorCode::InternalError,
                format!("HTTP read failed: {e}"),
                true,
            )
        })?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > max_body + 65536 {
            return Err(AetherError::new(
                ErrorCode::ParseFailed,
                "response exceeds size limit",
                false,
            ));
        }
    }

    let Some(header_end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(AetherError::new(
            ErrorCode::ParseFailed,
            "malformed HTTP response (missing header terminator)",
            true,
        ));
    };

    let header_str = std::str::from_utf8(&buf[..header_end]).map_err(|_| {
        AetherError::new(
            ErrorCode::ParseFailed,
            "non-UTF-8 HTTP response headers",
            true,
        )
    })?;
    let mut lines = header_str.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| {
            AetherError::new(
                ErrorCode::ParseFailed,
                format!("invalid HTTP status line: {status_line}"),
                true,
            )
        })?;

    let mut headers = Vec::new();
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key_lower = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key_lower == "transfer-encoding" && val.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
            headers.push((key_lower, val));
        }
    }

    let raw_body = &buf[header_end + 4..];
    let body = if is_chunked {
        decode_chunked(raw_body, max_body)?
    } else {
        raw_body.to_vec()
    };

    Ok((status_code, headers, body))
}

async fn fetch_async(url: String, ua: String) -> Result<FetchedSubscription, AetherError> {
    let (headers, body_bytes) = fetch_raw_async(url, ua, MAX_BODY_BYTES).await?;

    let user_info = headers
        .iter()
        .find(|(k, _)| k == "subscription-userinfo")
        .map(|(_, v)| parse_subscription_userinfo(v))
        .unwrap_or_default();

    let suggested_name = headers
        .iter()
        .find(|(k, _)| k == "content-disposition")
        .and_then(|(_, v)| parse_content_disposition_name(v));

    let body = String::from_utf8(body_bytes).map_err(|_| {
        AetherError::new(
            ErrorCode::ParseFailed,
            "subscription body is not valid UTF-8",
            false,
        )
    })?;

    Ok(FetchedSubscription {
        body,
        user_info,
        suggested_name,
    })
}

/// Connects to `host:port` trying resolved IPv4 addresses before IPv6 and
/// falling back to the next resolved IP when TCP connect or TLS handshake fails
/// (e.g. a single CDN edge resets TLS ClientHello).
async fn connect_and_request(
    parsed: &ParsedUrl,
    ua: &str,
    max_body: usize,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), AetherError> {
    let addr = format!("{}:{}", parsed.host, parsed.port);
    let mut addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host(&addr)
        .await
        .map_err(|e| {
            AetherError::new(
                ErrorCode::InternalError,
                format!("failed to resolve {addr}: {e}"),
                true,
            )
        })?
        .collect();
    if addrs.is_empty() {
        return Err(AetherError::new(
            ErrorCode::InternalError,
            format!("no IP addresses resolved for {addr}"),
            true,
        ));
    }
    // Prefer IPv4 first, then IPv6; cap attempts so a dead host fails promptly.
    addrs.sort_by_key(|sa| usize::from(sa.is_ipv6()));
    addrs.truncate(4);

    let tls_connector = if parsed.scheme == "https" {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let mut config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| {
                AetherError::new(
                    ErrorCode::InternalError,
                    format!("TLS config error: {e}"),
                    false,
                )
            })?
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let server_name = ServerName::try_from(parsed.host.clone()).map_err(|_| {
            AetherError::new(
                ErrorCode::InvalidArgument,
                format!("invalid TLS server name: {}", parsed.host),
                false,
            )
        })?;
        Some((TlsConnector::from(Arc::new(config)), server_name))
    } else {
        None
    };

    let mut last_err: Option<AetherError> = None;
    for sa in addrs {
        let tcp = match tokio::time::timeout(Duration::from_secs(8), TcpStream::connect(sa)).await {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                last_err = Some(AetherError::new(
                    ErrorCode::InternalError,
                    format!("failed to connect to {addr} ({sa}): {e}"),
                    true,
                ));
                continue;
            }
            Err(_) => {
                last_err = Some(AetherError::new(
                    ErrorCode::InternalError,
                    format!("connect timeout for {addr} ({sa})"),
                    true,
                ));
                continue;
            }
        };

        if let Some((ref connector, ref server_name)) = tls_connector {
            let mut tls = match tokio::time::timeout(
                Duration::from_secs(10),
                connector.connect(server_name.clone(), tcp),
            )
            .await
            {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => {
                    last_err = Some(AetherError::new(
                        ErrorCode::InternalError,
                        format!("TLS handshake failed ({sa}): {e}"),
                        true,
                    ));
                    continue;
                }
                Err(_) => {
                    last_err = Some(AetherError::new(
                        ErrorCode::InternalError,
                        format!("TLS handshake timeout ({sa})"),
                        true,
                    ));
                    continue;
                }
            };
            return send_http_request(&mut tls, parsed, ua, max_body).await;
        }
        let mut tcp = tcp;
        return send_http_request(&mut tcp, parsed, ua, max_body).await;
    }

    Err(last_err.unwrap_or_else(|| {
        AetherError::new(
            ErrorCode::InternalError,
            format!("failed to connect to {addr}"),
            true,
        )
    }))
}

/// GET with redirects; returns the final response headers and raw body bytes.
async fn fetch_raw_async(
    url: String,
    ua: String,
    max_body: usize,
) -> Result<(Vec<(String, String)>, Vec<u8>), AetherError> {
    let mut current_url = url;
    for _ in 0..=MAX_REDIRECTS {
        let parsed = parse_http_url(&current_url)?;
        let (status, headers, body_bytes) = connect_and_request(&parsed, &ua, max_body).await?;

        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            if let Some((_, loc)) = headers.iter().find(|(k, _)| k == "location") {
                current_url = resolve_redirect(&parsed, loc);
                continue;
            }
        }

        if !(200..300).contains(&status) {
            return Err(AetherError::new(
                ErrorCode::InternalError,
                format!("server returned HTTP {status}"),
                true,
            ));
        }

        return Ok((headers, body_bytes));
    }

    Err(AetherError::new(
        ErrorCode::InternalError,
        "too many HTTP redirects while fetching subscription",
        true,
    ))
}

/// Fetches a remote subscription over HTTP/HTTPS with timeout and redirect handling.
pub fn fetch_subscription_url(
    url: &str,
    user_agent: Option<&str>,
) -> Result<FetchedSubscription, AetherError> {
    let url_owned = url.trim().to_string();
    let ua_owned = user_agent
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_SUBSCRIPTION_UA)
        .to_string();

    let handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?;
        rt.block_on(async move {
            tokio::time::timeout(FETCH_TIMEOUT, fetch_async(url_owned, ua_owned))
                .await
                .map_err(|_| {
                    AetherError::new(
                        ErrorCode::InternalError,
                        "subscription fetch timed out after 15s",
                        true,
                    )
                })?
        })
    });

    handle
        .join()
        .map_err(|_| AetherError::new(ErrorCode::InternalError, "fetch thread panicked", true))?
}

/// Downloads a binary resource (e.g. a user-supplied GEO database) over
/// HTTP/HTTPS with redirects, a 64 MiB cap and a 120 s timeout.
pub fn fetch_url_bytes(url: &str) -> Result<Vec<u8>, AetherError> {
    let url_owned = url.trim().to_string();
    let handle = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?;
        rt.block_on(async move {
            let (_, body) = tokio::time::timeout(
                GEO_FETCH_TIMEOUT,
                fetch_raw_async(
                    url_owned,
                    DEFAULT_SUBSCRIPTION_UA.to_string(),
                    MAX_GEO_BODY_BYTES,
                ),
            )
            .await
            .map_err(|_| {
                AetherError::new(
                    ErrorCode::InternalError,
                    "download timed out after 120s",
                    true,
                )
            })??;
            Ok(body)
        })
    });
    handle
        .join()
        .map_err(|_| AetherError::new(ErrorCode::InternalError, "fetch thread panicked", true))?
}

/// Most remote node lists fetched for one document (M4.14 T3).
const MAX_REMOTE_LISTS: usize = 20;

/// Fetches the remote node lists a Quantumult X / Loon document refers to
/// (`[server_remote]`, `[Remote Proxy]`). Lists that fail are left out; the
/// document still imports and the report counts what was fetched.
#[must_use]
pub fn fetch_remote_lists(raw: &str) -> Vec<(String, String)> {
    aether_ir::remote_proxy_urls(raw)
        .into_iter()
        .take(MAX_REMOTE_LISTS)
        .filter_map(|r| {
            fetch_subscription_url(&r.url, None)
                .ok()
                .map(|f| (r.url, f.body))
        })
        .collect()
}

/// Largest script body downloaded (M4.15 T10). Bodies past this are
/// refused, not cut.
pub const MAX_SCRIPT_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Script downloads run at most this many at a time.
const SCRIPT_FETCH_PARALLEL: usize = 8;

/// Downloads script bodies (`script-path` URLs), several at a time, each
/// within [`FETCH_TIMEOUT`]. Returns one result per URL, in input order; a
/// body must be UTF-8 text no larger than [`MAX_SCRIPT_BODY_BYTES`].
#[must_use]
pub fn fetch_script_bodies(urls: Vec<String>) -> Vec<(String, Result<Vec<u8>, String>)> {
    if urls.is_empty() {
        return Vec::new();
    }
    let worker = std::thread::spawn(move || {
        let rt = match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            Ok(rt) => rt,
            Err(e) => {
                let why = e.to_string();
                return urls.into_iter().map(|u| (u, Err(why.clone()))).collect();
            }
        };
        rt.block_on(async move {
            let mut out = Vec::with_capacity(urls.len());
            for chunk in urls.chunks(SCRIPT_FETCH_PARALLEL) {
                let mut set = tokio::task::JoinSet::new();
                for (i, url) in chunk.iter().enumerate() {
                    let url = url.clone();
                    set.spawn(async move {
                        let got = tokio::time::timeout(
                            FETCH_TIMEOUT,
                            fetch_raw_async(
                                url,
                                DEFAULT_SUBSCRIPTION_UA.to_string(),
                                MAX_SCRIPT_BODY_BYTES,
                            ),
                        )
                        .await;
                        let res = match got {
                            Err(_) => Err(format!("timed out after {}s", FETCH_TIMEOUT.as_secs())),
                            Ok(Err(e)) => Err(e.message),
                            Ok(Ok((_, body))) if body.len() > MAX_SCRIPT_BODY_BYTES => {
                                Err(format!("script larger than {MAX_SCRIPT_BODY_BYTES} bytes"))
                            }
                            Ok(Ok((_, body))) if std::str::from_utf8(&body).is_err() => {
                                Err("script is not UTF-8 text".to_string())
                            }
                            Ok(Ok((_, body))) => Ok(body),
                        };
                        (i, res)
                    });
                }
                let mut results: Vec<Option<Result<Vec<u8>, String>>> = vec![None; chunk.len()];
                while let Some(joined) = set.join_next().await {
                    if let Ok((i, res)) = joined
                        && let Some(slot) = results.get_mut(i)
                    {
                        *slot = Some(res);
                    }
                }
                for (url, res) in chunk.iter().zip(results) {
                    out.push((
                        url.clone(),
                        res.unwrap_or_else(|| Err("download task failed".to_string())),
                    ));
                }
            }
            out
        })
    });
    worker.join().unwrap_or_default()
}
