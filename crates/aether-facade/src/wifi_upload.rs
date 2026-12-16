//! Pure-Rust LAN Wi-Fi Upload HTTP/1.1 server (Shadowrocket "Wi-Fi 上传" parity, Phase S1).
//!
//! Binds `0.0.0.0:<port>` on demand while the user is on the Wi-Fi Upload screen,
//! serves a minimal HTML file-upload page at `/`, and accepts `POST /upload` to
//! import `.conf` / `.yaml` / `.txt` configuration files directly from a computer browser.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::{AetherError, ErrorCode};

const MAX_UPLOAD_BYTES: usize = 8 * 1024 * 1024; // 8 MiB

/// Running LAN Wi-Fi upload server handle.
pub struct WifiUploadServer {
    pub url: String,
    stop_flag: Arc<AtomicBool>,
}

impl WifiUploadServer {
    pub fn stop(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
    }
}

impl Drop for WifiUploadServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Detects the device's primary LAN IPv4 address (falls back to `127.0.0.1`).
#[must_use]
pub fn detect_lan_ipv4() -> Ipv4Addr {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
        && sock.connect("192.0.2.1:80").is_ok()
        && let Ok(SocketAddr::V4(v4)) = sock.local_addr()
        && !v4.ip().is_loopback()
    {
        return *v4.ip();
    }
    Ipv4Addr::LOCALHOST
}

/// Starts the LAN Wi-Fi upload HTTP server on `0.0.0.0:<port>` (or ephemeral port if `port == 0`).
pub fn start_wifi_upload_server<F>(port: u16, on_upload: F) -> Result<WifiUploadServer, AetherError>
where
    F: Fn(String, String) -> Result<String, String> + Send + Sync + 'static,
{
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port))
        .or_else(|_| TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)))
        .map_err(|e| {
            AetherError::new(
                ErrorCode::InternalError,
                format!("failed to start Wi-Fi upload server: {e}"),
                true,
            )
        })?;
    let actual_port = listener
        .local_addr()
        .map(|a| a.port())
        .unwrap_or(port.max(8080));
    let _ = listener.set_nonblocking(true);

    let lan_ip = detect_lan_ipv4();
    let url = format!("http://{lan_ip}:{actual_port}/");
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop_flag);
    let callback = Arc::new(on_upload);

    std::thread::Builder::new()
        .name("aether-wifi-upload".to_string())
        .spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let cb = Arc::clone(&callback);
                        std::thread::spawn(move || {
                            let _ = handle_http_conn(stream, &*cb);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(40));
                    }
                    Err(_) => break,
                }
            }
        })
        .map_err(|e| AetherError::new(ErrorCode::InternalError, e.to_string(), true))?;

    Ok(WifiUploadServer { url, stop_flag })
}

fn handle_http_conn<F>(mut stream: TcpStream, on_upload: &F) -> std::io::Result<()>
where
    F: Fn(String, String) -> Result<String, String>,
{
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let header_end = loop {
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if raw.len() > 64 * 1024 {
            return Ok(());
        }
    };

    let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.split_whitespace();
    let method = parts.next().unwrap_or("GET");
    let path = parts.next().unwrap_or("/");

    let mut content_len: usize = 0;
    let mut content_type = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = v.trim().parse::<usize>().unwrap_or(0).min(MAX_UPLOAD_BYTES);
            } else if k.trim().eq_ignore_ascii_case("content-type") {
                content_type = v.trim().to_string();
            }
        }
    }

    if method.eq_ignore_ascii_case("POST") && path.starts_with("/upload") {
        let body_start = header_end + 4;
        while raw.len() < body_start + content_len {
            let n = stream.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&chunk[..n]);
            if raw.len() > body_start + MAX_UPLOAD_BYTES {
                break;
            }
        }
        let body = &raw[body_start..raw.len().min(body_start + content_len)];
        let (filename, text) = extract_uploaded_file(body, &content_type);
        let (status, msg) = match on_upload(filename, text) {
            Ok(info) => ("200 OK", format!("Uploaded & imported: {info}")),
            Err(err) => ("400 Bad Request", format!("Import failed: {err}")),
        };
        let html = format!(
            "<!doctype html><html><head><meta charset='utf-8'><title>BombX Wi-Fi Upload</title></head>\
             <body style='font-family:-apple-system,sans-serif;max-width:560px;margin:40px auto;padding:16px'>\
             <h2>BombX Wi-Fi Upload</h2><p>{msg}</p><p><a href='/'>&larr; Back</a></p></body></html>"
        );
        let resp = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
            html.len()
        );
        stream.write_all(resp.as_bytes())?;
        return Ok(());
    }

    let html = "<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>\
        <title>BombX Wi-Fi Upload</title></head>\
        <body style='font-family:-apple-system,sans-serif;max-width:560px;margin:40px auto;padding:16px'>\
        <h2>BombX Wi-Fi 上传</h2>\
        <p>上传 Shadowrocket <code>.conf</code>、Clash <code>.yaml</code>、sing-box <code>.json</code> 或节点列表文件：</p>\
        <form method='POST' action='/upload' enctype='multipart/form-data'>\
        <input type='file' name='file' required style='margin:12px 0;display:block'/>\
        <button type='submit' style='padding:10px 20px;font-size:15px'>上传并导入</button>\
        </form></body></html>";
    let resp = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{html}",
        html.len()
    );
    stream.write_all(resp.as_bytes())?;
    Ok(())
}

fn extract_uploaded_file(body: &[u8], content_type: &str) -> (String, String) {
    if let Some(b_idx) = content_type.find("boundary=") {
        let boundary = content_type[b_idx + 9..]
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"');
        if !boundary.is_empty() {
            let marker = format!("--{boundary}");
            let body_str = String::from_utf8_lossy(body);
            for part in body_str.split(&marker) {
                if let Some(hdr_end) = part.find("\r\n\r\n") {
                    let hdr = &part[..hdr_end];
                    if hdr.contains("filename=") {
                        let name = hdr
                            .split("filename=\"")
                            .nth(1)
                            .and_then(|s| s.split('"').next())
                            .unwrap_or("uploaded.conf")
                            .to_string();
                        let content = part[hdr_end + 4..]
                            .trim_end_matches("\r\n")
                            .trim_end_matches("--")
                            .to_string();
                        return (name, content);
                    }
                }
            }
        }
    }
    (
        "uploaded.conf".to_string(),
        String::from_utf8_lossy(body).to_string(),
    )
}
