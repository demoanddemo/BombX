//! Pure-Rust Exit IP Intelligence, AI/Streaming Unlock Detector, and
//! Cloudflare Edge Throughput Speedtest (control-plane only, zero C deps).

use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::{AetherError, ErrorCode, SpeedtestResult, UnlockCheckReport, UnlockServiceResult};

const PROBE_TIMEOUT: Duration = Duration::from_secs(7);
const SPEEDTEST_TIMEOUT: Duration = Duration::from_secs(12);
const SPEEDTEST_BYTES: usize = 5_000_000; // 5 MB edge sample

fn build_tls_connector() -> Result<TlsConnector, String> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS config error: {e}"))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

struct HttpReply {
    status: u16,
    body: String,
    elapsed_ms: u32,
}

async fn https_get(host: &str, path: &str, max_body: usize) -> Result<HttpReply, String> {
    let start = Instant::now();
    let connector = build_tls_connector()?;
    let tcp = tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect((host, 443)))
        .await
        .map_err(|_| "connect timeout".to_string())?
        .map_err(|e| e.to_string())?;
    let server_name =
        ServerName::try_from(host.to_string()).map_err(|_| "invalid server name".to_string())?;
    let mut tls = tokio::time::timeout(PROBE_TIMEOUT, connector.connect(server_name, tcp))
        .await
        .map_err(|_| "tls timeout".to_string())?
        .map_err(|e| e.to_string())?;

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    tls.write_all(req.as_bytes())
        .await
        .map_err(|e| e.to_string())?;

    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let limit = max_body.saturating_add(4096);
    loop {
        if raw.len() >= limit {
            break;
        }
        match tokio::time::timeout(Duration::from_secs(4), tls.read(&mut chunk)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => raw.extend_from_slice(&chunk[..n]),
            Ok(Err(_)) | Err(_) => break,
        }
    }

    let elapsed_ms = u32::try_from(start.elapsed().as_millis())
        .unwrap_or(u32::MAX)
        .max(1);
    let text = String::from_utf8_lossy(&raw);
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    Ok(HttpReply {
        status,
        body: body.to_string(),
        elapsed_ms,
    })
}

fn parse_cf_trace_field(body: &str, key: &str) -> Option<String> {
    for line in body.lines() {
        if let Some((k, v)) = line.split_once('=')
            && k.trim().eq_ignore_ascii_case(key)
        {
            let val = v.trim();
            if !val.is_empty() {
                return Some(val.to_string());
            }
        }
    }
    None
}

async fn check_cf_exit_ip() -> (String, String, String, u32) {
    match https_get("1.1.1.1", "/cdn-cgi/trace", 2048).await {
        Ok(rep) => {
            let ip = parse_cf_trace_field(&rep.body, "ip").unwrap_or_else(|| "Unknown".to_string());
            let loc = parse_cf_trace_field(&rep.body, "loc").unwrap_or_else(|| "--".to_string());
            let colo = parse_cf_trace_field(&rep.body, "colo").unwrap_or_else(|| "--".to_string());
            (ip, loc, colo, rep.elapsed_ms)
        }
        Err(_) => (
            "Unavailable".to_string(),
            "--".to_string(),
            "--".to_string(),
            0,
        ),
    }
}

async fn check_chatgpt() -> UnlockServiceResult {
    match https_get("chatgpt.com", "/cdn-cgi/trace", 2048).await {
        Ok(rep) => {
            let loc = parse_cf_trace_field(&rep.body, "loc").unwrap_or_default();
            let blocked_regions = ["CN", "HK", "RU", "BY", "KP", "IR", "SY", "CU"];
            if rep.status == 200 && !loc.is_empty() && !blocked_regions.contains(&loc.as_str()) {
                UnlockServiceResult {
                    service: "ChatGPT".to_string(),
                    status: "unlocked".to_string(),
                    region: loc,
                    detail: "支持完整访问".to_string(),
                    latency_ms: rep.elapsed_ms,
                }
            } else if !loc.is_empty() {
                UnlockServiceResult {
                    service: "ChatGPT".to_string(),
                    status: "blocked".to_string(),
                    region: loc,
                    detail: "当前地区受限".to_string(),
                    latency_ms: rep.elapsed_ms,
                }
            } else {
                UnlockServiceResult {
                    service: "ChatGPT".to_string(),
                    status: "limited".to_string(),
                    region: "--".to_string(),
                    detail: format!("HTTP {}", rep.status),
                    latency_ms: rep.elapsed_ms,
                }
            }
        }
        Err(e) => UnlockServiceResult {
            service: "ChatGPT".to_string(),
            status: "error".to_string(),
            region: "--".to_string(),
            detail: e,
            latency_ms: 0,
        },
    }
}

async fn check_claude() -> UnlockServiceResult {
    match https_get("claude.ai", "/cdn-cgi/trace", 2048).await {
        Ok(rep) => {
            let loc = parse_cf_trace_field(&rep.body, "loc").unwrap_or_default();
            let blocked_regions = ["CN", "HK", "MO", "RU", "BY", "KP", "IR", "SY", "CU"];
            if rep.status == 200 && !loc.is_empty() && !blocked_regions.contains(&loc.as_str()) {
                UnlockServiceResult {
                    service: "Claude".to_string(),
                    status: "unlocked".to_string(),
                    region: loc,
                    detail: "支持完整访问".to_string(),
                    latency_ms: rep.elapsed_ms,
                }
            } else {
                UnlockServiceResult {
                    service: "Claude".to_string(),
                    status: "blocked".to_string(),
                    region: if loc.is_empty() {
                        "--".to_string()
                    } else {
                        loc
                    },
                    detail: "当前地区不可用".to_string(),
                    latency_ms: rep.elapsed_ms,
                }
            }
        }
        Err(e) => UnlockServiceResult {
            service: "Claude".to_string(),
            status: "error".to_string(),
            region: "--".to_string(),
            detail: e,
            latency_ms: 0,
        },
    }
}

async fn check_gemini() -> UnlockServiceResult {
    match https_get("gemini.google.com", "/", 4096).await {
        Ok(rep) => {
            if rep.status == 200 || rep.status == 302 {
                let lower = rep.body.to_ascii_lowercase();
                if lower.contains("not available in your country") {
                    UnlockServiceResult {
                        service: "Gemini".to_string(),
                        status: "blocked".to_string(),
                        region: "--".to_string(),
                        detail: "地区不支持".to_string(),
                        latency_ms: rep.elapsed_ms,
                    }
                } else {
                    UnlockServiceResult {
                        service: "Gemini".to_string(),
                        status: "unlocked".to_string(),
                        region: "OK".to_string(),
                        detail: "可正常访问".to_string(),
                        latency_ms: rep.elapsed_ms,
                    }
                }
            } else {
                UnlockServiceResult {
                    service: "Gemini".to_string(),
                    status: "limited".to_string(),
                    region: "--".to_string(),
                    detail: format!("HTTP {}", rep.status),
                    latency_ms: rep.elapsed_ms,
                }
            }
        }
        Err(e) => UnlockServiceResult {
            service: "Gemini".to_string(),
            status: "error".to_string(),
            region: "--".to_string(),
            detail: e,
            latency_ms: 0,
        },
    }
}

async fn check_netflix() -> UnlockServiceResult {
    // Title 70143836 (Breaking Bad) tests full licensed catalog; 80018499 tests Originals.
    match https_get("www.netflix.com", "/title/70143836", 2048).await {
        Ok(rep) => {
            if rep.status == 200 {
                UnlockServiceResult {
                    service: "Netflix".to_string(),
                    status: "unlocked".to_string(),
                    region: "Full".to_string(),
                    detail: "完整解锁（含非自制剧）".to_string(),
                    latency_ms: rep.elapsed_ms,
                }
            } else if rep.status == 404 {
                UnlockServiceResult {
                    service: "Netflix".to_string(),
                    status: "limited".to_string(),
                    region: "Orig".to_string(),
                    detail: "仅解锁自制剧".to_string(),
                    latency_ms: rep.elapsed_ms,
                }
            } else {
                UnlockServiceResult {
                    service: "Netflix".to_string(),
                    status: "blocked".to_string(),
                    region: "--".to_string(),
                    detail: format!("受限 (HTTP {})", rep.status),
                    latency_ms: rep.elapsed_ms,
                }
            }
        }
        Err(e) => UnlockServiceResult {
            service: "Netflix".to_string(),
            status: "error".to_string(),
            region: "--".to_string(),
            detail: e,
            latency_ms: 0,
        },
    }
}

async fn check_youtube() -> UnlockServiceResult {
    match https_get("www.youtube.com", "/premium", 4096).await {
        Ok(rep) => {
            if rep.status == 200 || rep.status == 302 {
                let lower = rep.body.to_ascii_lowercase();
                if lower.contains("youtube premium is not available") {
                    UnlockServiceResult {
                        service: "YouTube".to_string(),
                        status: "limited".to_string(),
                        region: "--".to_string(),
                        detail: "可访问（无 Premium）".to_string(),
                        latency_ms: rep.elapsed_ms,
                    }
                } else {
                    UnlockServiceResult {
                        service: "YouTube".to_string(),
                        status: "unlocked".to_string(),
                        region: "OK".to_string(),
                        detail: "支持 Premium".to_string(),
                        latency_ms: rep.elapsed_ms,
                    }
                }
            } else {
                UnlockServiceResult {
                    service: "YouTube".to_string(),
                    status: "blocked".to_string(),
                    region: "--".to_string(),
                    detail: format!("HTTP {}", rep.status),
                    latency_ms: rep.elapsed_ms,
                }
            }
        }
        Err(e) => UnlockServiceResult {
            service: "YouTube".to_string(),
            status: "error".to_string(),
            region: "--".to_string(),
            detail: e,
            latency_ms: 0,
        },
    }
}

async fn check_disney() -> UnlockServiceResult {
    match https_get("www.disneyplus.com", "/", 2048).await {
        Ok(rep) => {
            if rep.status == 200 || rep.status == 301 || rep.status == 302 {
                UnlockServiceResult {
                    service: "Disney+".to_string(),
                    status: "unlocked".to_string(),
                    region: "OK".to_string(),
                    detail: "可正常访问".to_string(),
                    latency_ms: rep.elapsed_ms,
                }
            } else {
                UnlockServiceResult {
                    service: "Disney+".to_string(),
                    status: "blocked".to_string(),
                    region: "--".to_string(),
                    detail: format!("HTTP {}", rep.status),
                    latency_ms: rep.elapsed_ms,
                }
            }
        }
        Err(e) => UnlockServiceResult {
            service: "Disney+".to_string(),
            status: "error".to_string(),
            region: "--".to_string(),
            detail: e,
            latency_ms: 0,
        },
    }
}

/// Runs concurrent Exit IP + AI & Streaming unlock checks over the current network path.
pub fn run_unlock_check() -> Result<UnlockCheckReport, AetherError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?;

    Ok(rt.block_on(async {
        let (ip_info, chatgpt, claude, gemini, netflix, youtube, disney) = tokio::join!(
            check_cf_exit_ip(),
            check_chatgpt(),
            check_claude(),
            check_gemini(),
            check_netflix(),
            check_youtube(),
            check_disney(),
        );
        UnlockCheckReport {
            exit_ip: ip_info.0,
            country_code: ip_info.1,
            colo: ip_info.2,
            exit_latency_ms: ip_info.3,
            services: vec![chatgpt, claude, gemini, netflix, youtube, disney],
        }
    }))
}

/// Runs a real bounded 5 MB HTTPS download speedtest against Cloudflare's global edge.
pub fn run_throughput_speedtest() -> Result<SpeedtestResult, AetherError> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?;

    rt.block_on(async {
        let host = "speed.cloudflare.com";
        let start = Instant::now();
        let connector = build_tls_connector()
            .map_err(|e| AetherError::new(ErrorCode::InternalError, e, false))?;
        let tcp = tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect((host, 443)))
            .await
            .map_err(|_| AetherError::new(ErrorCode::IpcTimeout, "speedtest connect timed out", true))?
            .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?;
        let server_name = ServerName::try_from(host.to_string())
            .map_err(|_| AetherError::new(ErrorCode::InternalError, "invalid host", false))?;
        let mut tls = tokio::time::timeout(PROBE_TIMEOUT, connector.connect(server_name, tcp))
            .await
            .map_err(|_| AetherError::new(ErrorCode::IpcTimeout, "speedtest TLS timed out", true))?
            .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?;

        let req = format!(
            "GET /__down?bytes={SPEEDTEST_BYTES} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: BombX/1.0\r\nConnection: close\r\n\r\n"
        );
        tls.write_all(req.as_bytes())
            .await
            .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?;

        let mut buf = vec![0u8; 16 * 1024];
        let mut total_bytes: u64 = 0;
        let mut ttfb_ms: u32 = 0;
        let dl_start = Instant::now();

        let _ = tokio::time::timeout(SPEEDTEST_TIMEOUT, async {
            loop {
                match tls.read(&mut buf).await {
                    Ok(0) => break,
                    Ok(n) => {
                        if ttfb_ms == 0 {
                            ttfb_ms = u32::try_from(start.elapsed().as_millis())
                                .unwrap_or(u32::MAX)
                                .max(1);
                        }
                        total_bytes = total_bytes.saturating_add(n as u64);
                    }
                    Err(_) => break,
                }
            }
        })
        .await;

        let elapsed_secs = dl_start.elapsed().as_secs_f64().max(0.05);
        let mbps = (total_bytes as f64 * 8.0) / (elapsed_secs * 1_000_000.0);
        let elapsed_ms = u32::try_from(dl_start.elapsed().as_millis()).unwrap_or(u32::MAX);

        Ok(SpeedtestResult {
            download_mbps: (mbps * 100.0).round() / 100.0,
            bytes_transferred: total_bytes,
            ttfb_ms,
            elapsed_ms,
            server_name: "Cloudflare Global Edge".to_string(),
        })
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn parse_cf_trace_extracts_ip_loc_colo() {
        let sample = "fl=21f42\nh=1.1.1.1\nip=104.28.1.1\nts=1700000000\ncolo=NRT\nloc=JP\n";
        assert_eq!(
            parse_cf_trace_field(sample, "ip").as_deref(),
            Some("104.28.1.1")
        );
        assert_eq!(parse_cf_trace_field(sample, "loc").as_deref(), Some("JP"));
        assert_eq!(parse_cf_trace_field(sample, "colo").as_deref(), Some("NRT"));
    }
}
