//! Tailscale / Headscale `ts2021` HTTP/2 Control Client (ADR-0011).
//!
//! 1. `GET /key?v=105` -> fetches control server Noise public key (`mkey:...`)
//! 2. `POST /ts2021` (`Upgrade: tailscale-control-protocol`) -> Noise_IK handshake -> HTTP/2
//! 3. `POST /machine/register` -> authorizes device via `tskey-auth-...`
//! 4. `POST /machine/map` -> fetches `MapResponse` (`SelfNode` IP, `Peers`, subnets, `DERPMap`).

use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use rustls::pki_types::ServerName;
use serde::Deserialize;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::EngineError;
use crate::tailscale::keys::{TailscaleIdentity, parse_tailscale_key};
use crate::tailscale::noise_ts2021::{NoiseStream, PendingClientHandshake};

pub const DEFAULT_CONTROL_URL: &str = "https://controlplane.tailscale.com";
const CAPABILITY_VERSION: u32 = 105;

#[derive(Debug, Clone)]
pub struct DerpNodeEndpoint {
    pub region_id: u16,
    pub host_name: String,
    pub ipv4: Option<String>,
    pub port: u16,
    pub stun_port: u16,
}

#[derive(Debug, Clone, Default)]
pub struct TailscalePeer {
    pub name: String,
    pub node_pubkey: [u8; 32],
    pub disco_pubkey: Option<[u8; 32]>,
    pub addresses: Vec<String>,
    pub allowed_ips: Vec<String>,
    pub endpoints: Vec<String>,
    pub home_derp: u16,
    pub is_exit_node: bool,
}

#[derive(Debug, Clone, Default)]
pub struct TailscaleMapState {
    pub self_ipv4: Option<Ipv4Addr>,
    pub self_name: String,
    pub peers: Vec<TailscalePeer>,
    pub derp_regions: HashMap<u16, Vec<DerpNodeEndpoint>>,
}

#[derive(Debug, Deserialize)]
struct ControlKeyResponse {
    #[serde(rename = "PublicKey", alias = "publicKey")]
    public_key: String,
}

#[derive(Debug, Deserialize)]
struct RegisterResponse {
    #[serde(rename = "MachineAuthorized", default)]
    machine_authorized: bool,
    #[serde(rename = "AuthURL", default)]
    auth_url: String,
    #[serde(rename = "Error", default)]
    error: String,
}

#[derive(Debug, Deserialize)]
struct WireMapResponse {
    #[serde(rename = "Node", default)]
    node: Option<WireNode>,
    #[serde(rename = "Peers", default)]
    peers: Vec<WireNode>,
    #[serde(rename = "DERPMap", default)]
    derp_map: Option<WireDerpMap>,
}

#[derive(Debug, Deserialize, Default)]
struct WireNode {
    #[serde(rename = "Name", default)]
    name: String,
    #[serde(rename = "Key", default)]
    key: String,
    #[serde(rename = "DiscoKey", default)]
    disco_key: String,
    #[serde(rename = "Addresses", default)]
    addresses: Vec<String>,
    #[serde(rename = "AllowedIPs", default)]
    allowed_ips: Vec<String>,
    #[serde(rename = "Endpoints", default)]
    endpoints: Vec<String>,
    #[serde(rename = "DERP", default)]
    derp: String,
    #[serde(rename = "HomeDERP", default)]
    home_derp: u16,
}

#[derive(Debug, Deserialize, Default)]
struct WireDerpMap {
    #[serde(rename = "Regions", default)]
    regions: HashMap<String, WireDerpRegion>,
}

#[derive(Debug, Deserialize, Default)]
struct WireDerpRegion {
    #[serde(rename = "RegionID", default)]
    region_id: u16,
    #[serde(rename = "Nodes", default)]
    nodes: Vec<WireDerpNode>,
}

#[derive(Debug, Deserialize, Default)]
struct WireDerpNode {
    #[serde(rename = "HostName", default)]
    host_name: String,
    #[serde(rename = "IPv4", default)]
    ipv4: Option<String>,
    #[serde(rename = "DERPPort", default)]
    derp_port: u16,
    #[serde(rename = "STUNPort", default)]
    stun_port: u16,
}

fn parse_control_endpoint(control_url: &str) -> Result<(bool, String, u16), EngineError> {
    let trimmed = if control_url.trim().is_empty() {
        DEFAULT_CONTROL_URL
    } else {
        control_url.trim()
    };
    let (is_https, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        (true, trimmed)
    };
    let host_port = rest.split('/').next().unwrap_or(rest);
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (
            h.to_string(),
            p.parse::<u16>().unwrap_or(if is_https { 443 } else { 80 }),
        ),
        None => (host_port.to_string(), if is_https { 443 } else { 80 }),
    };
    if host.is_empty() {
        return Err(EngineError::OutboundFailed(
            "empty Tailscale control host".into(),
        ));
    }
    Ok((is_https, host, port))
}

fn build_tls_connector() -> Result<TlsConnector, EngineError> {
    let mut root_store = rustls::RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| EngineError::OutboundFailed(e.to_string()))?
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

enum ControlTransport {
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
    Plain(TcpStream),
}

impl AsyncRead for ControlTransport {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Tls(s) => std::pin::Pin::new(s).poll_read(cx, buf),
            Self::Plain(s) => std::pin::Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ControlTransport {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match &mut *self {
            Self::Tls(s) => std::pin::Pin::new(s).poll_write(cx, buf),
            Self::Plain(s) => std::pin::Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Tls(s) => std::pin::Pin::new(s).poll_flush(cx),
            Self::Plain(s) => std::pin::Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        match &mut *self {
            Self::Tls(s) => std::pin::Pin::new(s).poll_shutdown(cx),
            Self::Plain(s) => std::pin::Pin::new(s).poll_shutdown(cx),
        }
    }
}

async fn connect_transport(
    is_https: bool,
    host: &str,
    port: u16,
) -> Result<ControlTransport, EngineError> {
    let tcp = tokio::time::timeout(Duration::from_secs(12), TcpStream::connect((host, port)))
        .await
        .map_err(|_| EngineError::OutboundFailed("Tailscale control connect timeout".into()))?
        .map_err(EngineError::Io)?;
    if is_https {
        let connector = build_tls_connector()?;
        let sni = ServerName::try_from(host.to_string()).map_err(|_| {
            EngineError::OutboundFailed("invalid Tailscale control hostname".into())
        })?;
        let tls = tokio::time::timeout(Duration::from_secs(12), connector.connect(sni, tcp))
            .await
            .map_err(|_| EngineError::OutboundFailed("Tailscale control TLS timeout".into()))?
            .map_err(EngineError::Io)?;
        Ok(ControlTransport::Tls(Box::new(tls)))
    } else {
        Ok(ControlTransport::Plain(tcp))
    }
}

async fn fetch_server_public_key(
    is_https: bool,
    host: &str,
    port: u16,
) -> Result<[u8; 32], EngineError> {
    let mut stream = connect_transport(is_https, host, port).await?;
    let req = format!(
        "GET /key?v={CAPABILITY_VERSION} HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: BombX-Tailscale/1.0\r\n\
         Accept: application/json\r\n\
         Connection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(EngineError::Io)?;
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(12), stream.read_to_end(&mut raw))
        .await
        .map_err(|_| EngineError::OutboundFailed("Tailscale /key read timeout".into()))?
        .map_err(EngineError::Io)?;
    let text = String::from_utf8_lossy(&raw);
    let Some((_, body)) = text.split_once("\r\n\r\n") else {
        return Err(EngineError::OutboundFailed(
            "malformed /key HTTP response".into(),
        ));
    };
    let parsed: ControlKeyResponse = serde_json::from_str(body.trim())
        .map_err(|e| EngineError::OutboundFailed(format!("invalid /key JSON: {e}")))?;
    parse_tailscale_key(&parsed.public_key)
}

async fn open_ts2021_noise(
    is_https: bool,
    host: &str,
    port: u16,
    machine_priv: [u8; 32],
    server_pub: [u8; 32],
) -> Result<NoiseStream<ControlTransport>, EngineError> {
    let pending = PendingClientHandshake::prepare(machine_priv, server_pub)?;
    let hs_b64 = pending.init_frame_base64();
    let mut stream = connect_transport(is_https, host, port).await?;
    let req = format!(
        "POST /ts2021 HTTP/1.1\r\n\
         Host: {host}\r\n\
         Upgrade: tailscale-control-protocol\r\n\
         Connection: Upgrade\r\n\
         X-Tailscale-Handshake: {hs_b64}\r\n\
         Content-Length: 0\r\n\
         User-Agent: BombX-Tailscale/1.0\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(EngineError::Io)?;
    stream.flush().await.map_err(EngineError::Io)?;

    // Read HTTP 101 Switching Protocols response byte-by-byte up to \r\n\r\n so we
    // never over-read into Noise handshake bytes.
    let mut hdr = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        stream
            .read_exact(&mut byte)
            .await
            .map_err(EngineError::Io)?;
        hdr.push(byte[0]);
        if hdr.ends_with(b"\r\n\r\n") {
            break;
        }
        if hdr.len() > 8192 {
            return Err(EngineError::OutboundFailed(
                "ts2021 upgrade header too large".into(),
            ));
        }
    }
    let hdr_str = String::from_utf8_lossy(&hdr);
    if !hdr_str.contains(" 101 ") {
        let first = hdr_str.lines().next().unwrap_or("unknown");
        return Err(EngineError::OutboundFailed(format!(
            "ts2021 upgrade rejected: {first}"
        )));
    }

    pending.finish(stream).await
}

async fn h2_post_json(
    send_req: &mut h2::client::SendRequest<Bytes>,
    host: &str,
    path: &str,
    body: serde_json::Value,
    read_single_chunk: bool,
) -> Result<Vec<u8>, EngineError> {
    let payload = Bytes::from(body.to_string().into_bytes());
    let req = http::Request::builder()
        .method(http::Method::POST)
        .uri(format!("https://{host}{path}"))
        .header("content-type", "application/json")
        .header("user-agent", "BombX-Tailscale/1.0")
        .body(())
        .map_err(|e| EngineError::OutboundFailed(e.to_string()))?;

    let (response_fut, mut send_stream) = send_req
        .send_request(req, false)
        .map_err(|e| EngineError::OutboundFailed(format!("h2 send_request failed: {e}")))?;
    send_stream
        .send_data(payload, true)
        .map_err(|e| EngineError::OutboundFailed(format!("h2 send_data failed: {e}")))?;

    let response = tokio::time::timeout(Duration::from_secs(15), response_fut)
        .await
        .map_err(|_| EngineError::OutboundFailed(format!("h2 {path} response timeout")))?
        .map_err(|e| EngineError::OutboundFailed(format!("h2 {path} error: {e}")))?;

    if !response.status().is_success() {
        return Err(EngineError::OutboundFailed(format!(
            "Tailscale {path} returned HTTP {}",
            response.status()
        )));
    }

    let mut body_stream = response.into_body();
    let mut out = Vec::new();
    while let Some(chunk) = tokio::time::timeout(Duration::from_secs(12), body_stream.data())
        .await
        .map_err(|_| EngineError::OutboundFailed(format!("h2 {path} body timeout")))?
    {
        let data = chunk.map_err(|e| EngineError::OutboundFailed(format!("h2 data error: {e}")))?;
        let _ = body_stream.flow_control().release_capacity(data.len());
        out.extend_from_slice(&data);
        if read_single_chunk && out.len() >= 4 {
            // Tailscale streaming MapResponse is framed as 4-byte LE length + JSON body.
            let frame_len = u32::from_le_bytes([out[0], out[1], out[2], out[3]]) as usize;
            if out.len() >= 4 + frame_len {
                return Ok(out[4..4 + frame_len].to_vec());
            }
        }
        if out.len() > 4 * 1024 * 1024 {
            break;
        }
    }
    Ok(out)
}

/// Result of registering with Tailscale control and establishing the map stream.
pub struct TailscaleControlSession {
    pub map: TailscaleMapState,
    keepalive_task: tokio::task::JoinHandle<()>,
}

impl Drop for TailscaleControlSession {
    fn drop(&mut self) {
        self.keepalive_task.abort();
    }
}

/// Registers the device with `control_url` using `auth_key`, fetches the initial
/// `TailscaleMapState` (assigned `100.x.y.z`, peers, subnets, and DERPMap), and
/// keeps a streaming `/machine/map` connection alive so Tailscale marks the node online.
pub async fn register_and_fetch_map(
    control_url: &str,
    auth_key: &str,
    identity: &TailscaleIdentity,
) -> Result<TailscaleControlSession, EngineError> {
    let (is_https, host, port) = parse_control_endpoint(control_url)?;
    let server_pub = fetch_server_public_key(is_https, &host, port).await?;
    let noise = open_ts2021_noise(
        is_https,
        &host,
        port,
        identity.machine_secret()?,
        server_pub,
    )
    .await?;

    let (mut send_req, conn) = h2::client::handshake(noise)
        .await
        .map_err(|e| EngineError::OutboundFailed(format!("ts2021 h2 handshake failed: {e}")))?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    let node_key = identity.node_key_str()?;
    let disco_key = identity.disco_key_str()?;

    // 1. Register machine with AuthKey
    let reg_payload = serde_json::json!({
        "Version": CAPABILITY_VERSION,
        "NodeKey": node_key,
        "Auth": {
            "AuthKey": auth_key.trim(),
        },
        "Hostinfo": {
            "Hostname": "BombX",
            "OS": "iOS",
            "BackendLogID": identity.device_id,
        },
        "Followup": "",
    });
    let reg_bytes = h2_post_json(
        &mut send_req,
        &host,
        "/machine/register",
        reg_payload,
        false,
    )
    .await?;
    let reg_resp: RegisterResponse = serde_json::from_slice(&reg_bytes)
        .map_err(|e| EngineError::OutboundFailed(format!("invalid register response: {e}")))?;
    if !reg_resp.error.is_empty() {
        conn_task.abort();
        return Err(EngineError::OutboundFailed(format!(
            "Tailscale register error: {}",
            reg_resp.error
        )));
    }
    if !reg_resp.machine_authorized && !reg_resp.auth_url.is_empty() {
        conn_task.abort();
        return Err(EngineError::OutboundFailed(
            "Tailscale auth key requires interactive approval or is expired".into(),
        ));
    }

    // 2. Fetch initial MapResponse WITH NetInfo.PreferredDERP (never omit NetInfo on reconnect,
    //    otherwise Tailscale controlplane clears our HomeDERP to 0 and peers cannot reply via DERP).
    let initial_derp: u16 = 20;
    let map_payload = serde_json::json!({
        "Version": CAPABILITY_VERSION,
        "Compress": "",
        "KeepAlive": false,
        "NodeKey": node_key,
        "DiscoKey": disco_key,
        "Stream": false,
        "ReadOnly": false,
        "Hostinfo": {
            "Hostname": "BombX",
            "OS": "iOS",
            "NetInfo": {
                "PreferredDERP": initial_derp,
            },
        },
    });
    let map_bytes = h2_post_json(&mut send_req, &host, "/machine/map", map_payload, true).await?;
    let state = parse_map_response_json(&map_bytes)?;

    // 3. Open the long-lived streaming /machine/map with our peer's actual HomeDERP and
    //    await the HTTP 200 response headers before returning so controlplane has already
    //    published our PreferredDERP to all peers.
    let preferred_derp = state
        .peers
        .iter()
        .find_map(|p| (p.home_derp > 0).then_some(p.home_derp))
        .or_else(|| state.derp_regions.keys().copied().find(|&r| r > 0))
        .unwrap_or(initial_derp);
    let stream_payload = serde_json::json!({
        "Version": CAPABILITY_VERSION,
        "Compress": "",
        "KeepAlive": true,
        "NodeKey": node_key,
        "DiscoKey": disco_key,
        "Stream": true,
        "ReadOnly": false,
        "OmitPeers": true,
        "Hostinfo": {
            "Hostname": "BombX",
            "OS": "iOS",
            "NetInfo": {
                "PreferredDERP": preferred_derp,
            },
        },
    });

    let body_bytes = serde_json::to_vec(&stream_payload)
        .map_err(|e| EngineError::OutboundFailed(format!("serialize map stream failed: {e}")))?;
    let req = http::Request::builder()
        .method("POST")
        .uri(format!("https://{host}/machine/map"))
        .header("content-type", "application/json")
        .header("user-agent", "BombX-Tailscale/1.0")
        .body(())
        .map_err(|e| {
            EngineError::OutboundFailed(format!("build map stream request failed: {e}"))
        })?;
    let (resp_fut, mut send_stream) = send_req
        .send_request(req, false)
        .map_err(|e| EngineError::OutboundFailed(format!("send map stream request failed: {e}")))?;
    send_stream
        .send_data(Bytes::from(body_bytes), true)
        .map_err(|e| EngineError::OutboundFailed(format!("write map stream body failed: {e}")))?;

    // Wait for controlplane to accept the streaming MapRequest (HTTP 200) before returning.
    let stream_resp = tokio::time::timeout(Duration::from_secs(10), resp_fut)
        .await
        .map_err(|_| EngineError::OutboundFailed("Tailscale map stream response timeout".into()))?
        .map_err(|e| EngineError::OutboundFailed(format!("Tailscale map stream failed: {e}")))?;

    let keepalive_task = tokio::spawn(async move {
        let _keep_send_req = send_req;
        let mut body = stream_resp.into_body();
        while let Some(Ok(chunk)) = body.data().await {
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        conn_task.abort();
    });

    Ok(TailscaleControlSession {
        map: state,
        keepalive_task,
    })
}

/// Parses a `MapResponse` JSON payload (either raw JSON or 4-byte LE length-prefixed).
pub fn parse_map_response_json(raw: &[u8]) -> Result<TailscaleMapState, EngineError> {
    let slice = if raw.first().copied() == Some(b'{') {
        raw
    } else if raw.len() > 4 {
        let len = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
        &raw[4..raw.len().min(4 + len)]
    } else {
        raw
    };

    let wire: WireMapResponse = serde_json::from_slice(slice)
        .map_err(|e| EngineError::OutboundFailed(format!("invalid MapResponse JSON: {e}")))?;

    let mut self_ipv4 = None;
    let mut self_name = "BombX".to_string();
    if let Some(n) = wire.node {
        if !n.name.is_empty() {
            self_name = n.name.trim_end_matches('.').to_string();
        }
        for addr in n.addresses {
            let ip_part = addr.split('/').next().unwrap_or(&addr);
            if let Ok(v4) = ip_part.parse::<Ipv4Addr>() {
                self_ipv4 = Some(v4);
                break;
            }
        }
    }

    let mut peers = Vec::new();
    for p in wire.peers {
        let Ok(pubkey) = parse_tailscale_key(&p.key) else {
            continue;
        };
        let home_derp = if p.home_derp > 0 {
            p.home_derp
        } else {
            p.derp
                .rsplit(':')
                .next()
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(1)
        };
        let is_exit_node = p
            .allowed_ips
            .iter()
            .any(|cidr| cidr == "0.0.0.0/0" || cidr == "::/0");
        let disco_pubkey = parse_tailscale_key(&p.disco_key).ok();
        peers.push(TailscalePeer {
            name: p.name.trim_end_matches('.').to_string(),
            node_pubkey: pubkey,
            disco_pubkey,
            addresses: p.addresses,
            allowed_ips: p.allowed_ips,
            endpoints: p.endpoints,
            home_derp,
            is_exit_node,
        });
    }

    let mut derp_regions: HashMap<u16, Vec<DerpNodeEndpoint>> = HashMap::new();
    if let Some(dm) = wire.derp_map {
        for (k, region) in dm.regions {
            let rid = if region.region_id > 0 {
                region.region_id
            } else {
                k.parse::<u16>().unwrap_or(0)
            };
            if rid == 0 {
                continue;
            }
            let nodes = region
                .nodes
                .into_iter()
                .filter(|n| !n.host_name.is_empty())
                .map(|n| DerpNodeEndpoint {
                    region_id: rid,
                    host_name: n.host_name,
                    ipv4: n.ipv4,
                    port: if n.derp_port == 0 { 443 } else { n.derp_port },
                    stun_port: if n.stun_port == 0 { 3478 } else { n.stun_port },
                })
                .collect::<Vec<_>>();
            if !nodes.is_empty() {
                derp_regions.insert(rid, nodes);
            }
        }
    }

    Ok(TailscaleMapState {
        self_ipv4,
        self_name,
        peers,
        derp_regions,
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn parses_map_response_with_subnet_router_and_exit_node() {
        let key_hex = "a".repeat(64);
        let sample = format!(
            r#"{{
              "Node": {{ "Name": "bombx-iphone.ts.net.", "Addresses": ["100.64.0.10/32"] }},
              "Peers": [
                {{
                  "Name": "home-openwrt.ts.net.",
                  "Key": "nodekey:{key_hex}",
                  "Addresses": ["100.64.0.2/32"],
                  "AllowedIPs": ["100.64.0.2/32", "192.168.1.0/24", "0.0.0.0/0"],
                  "Endpoints": ["203.0.113.5:41641"],
                  "HomeDERP": 20
                }}
              ],
              "DERPMap": {{
                "Regions": {{
                  "20": {{
                    "RegionID": 20,
                    "Nodes": [{{ "HostName": "derp20b.tailscale.com", "DERPPort": 443 }}]
                  }}
                }}
              }}
            }}"#
        );
        let parsed = parse_map_response_json(sample.as_bytes()).unwrap();
        assert_eq!(parsed.self_ipv4, Some(Ipv4Addr::new(100, 64, 0, 10)));
        assert_eq!(parsed.peers.len(), 1);
        assert_eq!(parsed.peers[0].name, "home-openwrt.ts.net");
        assert!(parsed.peers[0].is_exit_node);
        assert_eq!(parsed.peers[0].home_derp, 20);
        assert!(parsed.derp_regions.contains_key(&20));
    }

    #[tokio::test]
    #[ignore = "live network check against controlplane.tailscale.com"]
    async fn live_ts2021_handshake_against_official_tailscale() {
        let id = TailscaleIdentity::generate("live-probe".into()).unwrap();
        let (is_https, host, port) = parse_control_endpoint(DEFAULT_CONTROL_URL).unwrap();
        let srv_pub = fetch_server_public_key(is_https, &host, port)
            .await
            .unwrap();
        let noise = open_ts2021_noise(is_https, &host, port, id.machine_secret().unwrap(), srv_pub)
            .await
            .unwrap();
        let (mut send_req, conn) = h2::client::handshake(noise).await.unwrap();
        let conn_task = tokio::spawn(async move {
            let _ = conn.await;
        });
        let reg_payload = serde_json::json!({
            "Version": CAPABILITY_VERSION,
            "NodeKey": id.node_key_str().unwrap(),
            "Hostinfo": { "Hostname": "BombX-LiveProbe", "OS": "iOS" },
            "Followup": "",
        });
        let reg_bytes = h2_post_json(
            &mut send_req,
            &host,
            "/machine/register",
            reg_payload,
            false,
        )
        .await
        .unwrap();
        let reg_resp: RegisterResponse = serde_json::from_slice(&reg_bytes).unwrap();
        assert!(
            !reg_resp.auth_url.is_empty()
                || !reg_resp.error.is_empty()
                || reg_resp.machine_authorized,
            "expected valid RegisterResponse from official Tailscale controlplane"
        );
        conn_task.abort();
    }
}
