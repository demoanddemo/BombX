//! Pure-Rust LAN Web Dashboard Family Console & Wi-Fi Upload HTTP/1.1 server
//! (Shadowrocket "Wi-Fi 上传" parity + PRD Phase P4 LAN Web Dashboard).
//!
//! Binds `0.0.0.0:<port>` on demand while the user opens the LAN Console / Wi-Fi Upload screen:
//! - `GET /`            -> Responsive dark/light BombX Family Console SPA (zero external CDNs)
//! - `GET /api/state`   -> Live JSON snapshot (routing mode, generation, nodes, latencies, pins)
//! - `POST /api/mode`   -> Switch routing mode (`rule` / `global` / `direct`)
//! - `POST /api/select` -> Switch active proxy node (`{"group_id": "...", "node_id": "..."}`)
//! - `POST /api/probe`  -> Trigger concurrent latency probe on all nodes
//! - `POST /upload`     -> Import `.conf` / `.yaml` / `.txt` configuration files from browser.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::{AetherError, ErrorCode};

const MAX_UPLOAD_BYTES: usize = 8 * 1024 * 1024; // 8 MiB

/// Running LAN Web Dashboard & Wi-Fi upload server handle.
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

/// Callback hooks connecting the pure-Rust HTTP server to `ControlPlaneState`.
pub struct DashboardHooks {
    pub on_upload: Box<dyn Fn(String, String) -> Result<String, String> + Send + Sync>,
    pub on_get_state: Box<dyn Fn() -> Result<String, String> + Send + Sync>,
    pub on_set_mode: Box<dyn Fn(String) -> Result<String, String> + Send + Sync>,
    pub on_select_node: Box<dyn Fn(String, String) -> Result<String, String> + Send + Sync>,
    pub on_probe_all: Box<dyn Fn() -> Result<String, String> + Send + Sync>,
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

/// Starts the LAN Web Dashboard & Wi-Fi Upload HTTP server on `0.0.0.0:<port>`
/// (or ephemeral port if `port == 0`).
pub fn start_dashboard_server(
    port: u16,
    hooks: DashboardHooks,
) -> Result<WifiUploadServer, AetherError> {
    let listener = TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port))
        .or_else(|_| TcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)))
        .map_err(|e| {
            AetherError::new(
                ErrorCode::InternalError,
                format!("failed to start LAN dashboard server: {e}"),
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
    let hooks_arc = Arc::new(hooks);

    std::thread::Builder::new()
        .name("aether-lan-dashboard".to_string())
        .spawn(move || {
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let h = Arc::clone(&hooks_arc);
                        std::thread::spawn(move || {
                            let _ = handle_http_conn(stream, &h);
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

fn read_body(
    stream: &mut TcpStream,
    raw: &mut Vec<u8>,
    header_end: usize,
    content_len: usize,
) -> std::io::Result<Vec<u8>> {
    let body_start = header_end + 4;
    let mut chunk = [0u8; 4096];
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
    let end = raw.len().min(body_start + content_len);
    Ok(raw[body_start..end].to_vec())
}

fn write_json(stream: &mut TcpStream, status: &str, json: &str) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: application/json; charset=utf-8\r\n\
         Cache-Control: no-store\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{json}",
        json.len()
    );
    stream.write_all(resp.as_bytes())
}

fn write_html(stream: &mut TcpStream, status: &str, html: &str) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Cache-Control: no-store\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\r\n{html}",
        html.len()
    );
    stream.write_all(resp.as_bytes())
}

fn handle_http_conn(mut stream: TcpStream, hooks: &DashboardHooks) -> std::io::Result<()> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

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

    if method.eq_ignore_ascii_case("GET") && path == "/api/state" {
        match (hooks.on_get_state)() {
            Ok(json) => return write_json(&mut stream, "200 OK", &json),
            Err(err) => {
                let err_json = serde_json::json!({ "error": err }).to_string();
                return write_json(&mut stream, "500 Internal Server Error", &err_json);
            }
        }
    }

    if method.eq_ignore_ascii_case("POST") && path == "/api/mode" {
        let body = read_body(&mut stream, &mut raw, header_end, content_len)?;
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        let mode = parsed
            .get("mode")
            .and_then(|v| v.as_str())
            .unwrap_or("rule")
            .to_string();
        match (hooks.on_set_mode)(mode) {
            Ok(json) => return write_json(&mut stream, "200 OK", &json),
            Err(err) => {
                let err_json = serde_json::json!({ "error": err }).to_string();
                return write_json(&mut stream, "400 Bad Request", &err_json);
            }
        }
    }

    if method.eq_ignore_ascii_case("POST") && path == "/api/select" {
        let body = read_body(&mut stream, &mut raw, header_end, content_len)?;
        let parsed: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        let group_id = parsed
            .get("group_id")
            .and_then(|v| v.as_str())
            .unwrap_or("Proxy")
            .to_string();
        let node_id = parsed
            .get("node_id")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        match (hooks.on_select_node)(group_id, node_id) {
            Ok(json) => return write_json(&mut stream, "200 OK", &json),
            Err(err) => {
                let err_json = serde_json::json!({ "error": err }).to_string();
                return write_json(&mut stream, "400 Bad Request", &err_json);
            }
        }
    }

    if method.eq_ignore_ascii_case("POST") && path == "/api/probe" {
        match (hooks.on_probe_all)() {
            Ok(json) => return write_json(&mut stream, "200 OK", &json),
            Err(err) => {
                let err_json = serde_json::json!({ "error": err }).to_string();
                return write_json(&mut stream, "500 Internal Server Error", &err_json);
            }
        }
    }

    if method.eq_ignore_ascii_case("POST") && path.starts_with("/upload") {
        let body = read_body(&mut stream, &mut raw, header_end, content_len)?;
        let (filename, text) = extract_uploaded_file(&body, &content_type);
        let (status, msg) = match (hooks.on_upload)(filename, text) {
            Ok(info) => ("200 OK", format!("Uploaded & imported: {info}")),
            Err(err) => ("400 Bad Request", format!("Import failed: {err}")),
        };
        let html = format!(
            "<!doctype html><html><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'>\
             <title>BombX LAN Console</title></head>\
             <body style='font-family:-apple-system,sans-serif;max-width:600px;margin:40px auto;padding:16px'>\
             <h2>BombX 配置上传结果</h2><p>{msg}</p><p><a href='/'>&larr; 返回家庭控制台</a></p></body></html>"
        );
        return write_html(&mut stream, status, &html);
    }

    write_html(&mut stream, "200 OK", DASHBOARD_HTML)
}

const DASHBOARD_HTML: &str = r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>BombX 家庭控制台 · LAN Web Dashboard</title>
<style>
  :root { color-scheme: light dark; --bg:#0f172a; --card:#1e293b; --fg:#f8fafc; --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --warn:#f59e0b; --border:#334155; }
  @media (prefers-color-scheme: light) {
    :root { --bg:#f8fafc; --card:#ffffff; --fg:#0f172a; --muted:#64748b; --accent:#0284c7; --ok:#16a34a; --warn:#d97706; --border:#e2e8f0; }
  }
  * { box-sizing: border-box; }
  body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--fg); }
  .wrap { max-width:960px; margin:0 auto; padding:20px 16px 48px; }
  header { display:flex; justify-content:space-between; align-items:center; flex-wrap:wrap; gap:12px; margin-bottom:20px; }
  h1 { font-size:22px; margin:0; display:flex; align-items:center; gap:8px; }
  .badge { font-size:12px; padding:3px 10px; border-radius:999px; background:rgba(56,189,248,.16); color:var(--accent); font-weight:600; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:12px; margin-bottom:18px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:14px; padding:16px; margin-bottom:16px; }
  .stat-label { font-size:12px; color:var(--muted); margin-bottom:4px; }
  .stat-val { font-size:20px; font-weight:700; }
  .seg { display:flex; gap:8px; flex-wrap:wrap; }
  button { cursor:pointer; border:1px solid var(--border); background:var(--card); color:var(--fg); padding:8px 14px; border-radius:10px; font-size:14px; font-weight:600; transition:.15s; }
  button.primary { background:var(--accent); color:#fff; border-color:transparent; }
  button.active { background:var(--accent); color:#fff; border-color:transparent; }
  button:disabled { opacity:.5; cursor:wait; }
  .nodes { display:grid; grid-template-columns:repeat(auto-fill,minmax(210px,1fr)); gap:10px; margin-top:12px; }
  .node { border:1px solid var(--border); border-radius:12px; padding:12px; cursor:pointer; display:flex; justify-content:space-between; align-items:center; gap:8px; transition:.15s; }
  .node:hover { border-color:var(--accent); }
  .node.selected { border-color:var(--ok); background:rgba(34,197,94,.08); }
  .node-name { font-size:14px; font-weight:600; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .node-sub { font-size:11px; color:var(--muted); margin-top:2px; }
  .rtt { font-size:12px; font-weight:700; font-variant-numeric:tabular-nums; }
  .rtt.fast { color:var(--ok); }
  .rtt.mid { color:var(--warn); }
  .toast { font-size:13px; color:var(--ok); min-height:18px; margin-top:6px; }
  .pin-chip { display:inline-block; font-size:12px; padding:4px 10px; border-radius:999px; border:1px solid var(--border); margin:4px 6px 0 0; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>⚡ BombX 家庭控制台 <span class="badge" id="genBadge">Gen #0</span></h1>
    <div class="seg">
      <button id="probeBtn" onclick="probeAll()">一键测速</button>
      <button onclick="loadState()">刷新状态</button>
    </div>
  </header>

  <div class="grid">
    <div class="card"><div class="stat-label">路由模式</div><div class="stat-val" id="modeStat">--</div></div>
    <div class="card"><div class="stat-label">当前节点</div><div class="stat-val" id="activeNodeStat">--</div></div>
    <div class="card"><div class="stat-label">节点总数</div><div class="stat-val" id="nodeCountStat">0</div></div>
    <div class="card"><div class="stat-label">站点固定</div><div class="stat-val" id="pinCountStat">0</div></div>
  </div>

  <div class="card">
    <div class="stat-label" style="margin-bottom:8px">全局路由模式</div>
    <div class="seg">
      <button id="btn-rule" onclick="setMode('rule')">规则分流 (Rule)</button>
      <button id="btn-global" onclick="setMode('global')">全局代理 (Global)</button>
      <button id="btn-direct" onclick="setMode('direct')">全局直连 (Direct)</button>
    </div>
    <div class="toast" id="toast"></div>
  </div>

  <div class="card">
    <div style="display:flex;justify-content:space-between;align-items:center">
      <div class="stat-label" style="margin:0">代理节点切换（点击卡片立即切换）</div>
      <span class="stat-label" id="groupLabel">Proxy</span>
    </div>
    <div class="nodes" id="nodesGrid"></div>
  </div>

  <div class="card" id="pinsCard" style="display:none">
    <div class="stat-label">已固定站点专属出口</div>
    <div id="pinsList"></div>
  </div>

  <div class="card">
    <div class="stat-label" style="margin-bottom:8px">BombX Wi-Fi 上传配置 / 订阅文件（.conf / .yaml / .json / .txt）</div>
    <form method="POST" action="/upload" enctype="multipart/form-data" style="display:flex;gap:10px;flex-wrap:wrap;align-items:center">
      <input type="file" name="file" required />
      <button type="submit" class="primary">上传并热重载</button>
    </form>
  </div>
</div>

<script>
let currentGroup = 'Proxy';
function showToast(msg) { document.getElementById('toast').textContent = msg; }
async function loadState() {
  const r = await fetch('/api/state');
  const d = await r.json();
  currentGroup = d.default_group || 'Proxy';
  document.getElementById('groupLabel').textContent = currentGroup;
  document.getElementById('genBadge').textContent = 'Gen #' + (d.generation || 0);
  document.getElementById('modeStat').textContent = d.routing_mode || 'rule';
  document.getElementById('activeNodeStat').textContent = d.active_node_name || '未选择';
  document.getElementById('nodeCountStat').textContent = (d.nodes || []).length;
  document.getElementById('pinCountStat').textContent = (d.domain_pins || []).length;
  ['rule','global','direct'].forEach(m => {
    const el = document.getElementById('btn-' + m);
    if (el) el.className = (d.routing_mode === m) ? 'active' : '';
  });
  const grid = document.getElementById('nodesGrid');
  grid.innerHTML = '';
  (d.nodes || []).forEach(n => {
    const div = document.createElement('div');
    div.className = 'node' + (n.selected ? ' selected' : '');
    const rttTxt = n.latency_ms != null ? (n.latency_ms + ' ms') : '--';
    const rttCls = n.latency_ms == null ? '' : (n.latency_ms <= 120 ? 'fast' : 'mid');
    div.innerHTML = `<div style="min-width:0"><div class="node-name">${n.name}</div><div class="node-sub">${n.protocol}</div></div><div class="rtt ${rttCls}">${rttTxt}</div>`;
    div.onclick = () => selectNode(n.id, n.name);
    grid.appendChild(div);
  });
  const pins = d.domain_pins || [];
  document.getElementById('pinsCard').style.display = pins.length ? 'block' : 'none';
  document.getElementById('pinsList').innerHTML = pins.map(p => `<span class="pin-chip">📌 ${p.domain} → ${p.node_name}</span>`).join('');
}
async function setMode(mode) {
  showToast('正在切换路由模式...');
  const r = await fetch('/api/mode', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({mode}) });
  const d = await r.json();
  showToast(d.error ? ('失败: ' + d.error) : ('已切换至 ' + mode + ' 模式'));
  await loadState();
}
async function selectNode(nodeId, name) {
  showToast('正在切换至 ' + name + '...');
  const r = await fetch('/api/select', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({group_id: currentGroup, node_id: nodeId}) });
  const d = await r.json();
  showToast(d.error ? ('失败: ' + d.error) : ('已切换节点至 ' + name));
  await loadState();
}
async function probeAll() {
  const btn = document.getElementById('probeBtn');
  btn.disabled = true; btn.textContent = '测速中...';
  try {
    await fetch('/api/probe', { method:'POST' });
    showToast('节点延迟测速已完成');
    await loadState();
  } finally {
    btn.disabled = false; btn.textContent = '一键测速';
  }
}
loadState();
</script>
</body>
</html>"#;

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
