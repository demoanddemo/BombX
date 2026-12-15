//! Shared outbound transport layers: TCP, TLS (`tokio-rustls`), and WebSocket (RFC 6455).

pub mod tls;
pub mod ws;

use aether_runtime::{TlsConfig, TransportConfig};
use tokio::net::TcpStream;

use crate::EngineError;
use crate::outbound::{BoxedStream, TargetAddr};

pub use tls::{build_tls_client_config, wrap_tls};
pub use ws::WsStream;

/// Establishes the base transport stream (TCP or `via` detour -> optional TLS -> optional WS).
pub async fn dial_transport(
    server: &TargetAddr,
    via: Option<BoxedStream>,
    transport: &TransportConfig,
    tls: Option<&TlsConfig>,
) -> Result<BoxedStream, EngineError> {
    let mut stream: BoxedStream = match via {
        Some(s) => s,
        None => {
            let tcp = match server {
                TargetAddr::Ip(sa) => TcpStream::connect(sa).await?,
                TargetAddr::Domain(host, port) => {
                    TcpStream::connect((host.as_str(), *port)).await?
                }
            };
            let _ = tcp.set_nodelay(true);
            Box::new(tcp)
        }
    };

    let server_host = match server {
        TargetAddr::Ip(sa) => sa.ip().to_string(),
        TargetAddr::Domain(h, _) => h.clone(),
    };

    if let Some(tls_cfg) = tls {
        stream = wrap_tls(stream, &server_host, tls_cfg).await?;
    }

    match transport {
        TransportConfig::Tcp => Ok(stream),
        TransportConfig::Ws {
            path,
            host,
            headers,
            ..
        } => {
            let ws_host = host.as_deref().unwrap_or(&server_host);
            let ws = WsStream::connect(stream, ws_host, path, headers).await?;
            Ok(Box::new(ws))
        }
        other => Err(EngineError::OutboundFailed(format!(
            "transport {other:?} not yet implemented"
        ))),
    }
}
