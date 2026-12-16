//! Shared outbound transport layers: TCP, TLS (`tokio-rustls`), WebSocket
//! (RFC 6455), HTTPUpgrade, and HTTP/2-based gRPC (gun) / H2 (M4.7).

pub mod h2pool;
pub mod httpupgrade;
pub mod reality;
pub mod tls;
pub mod utls;
pub mod ws;

use aether_runtime::{TlsConfig, TransportConfig};

use crate::EngineError;
use crate::outbound::{BoxedStream, DirectOutbound, Outbound, TargetAddr};

pub use httpupgrade::{PrefixedStream, connect_httpupgrade};
pub use reality::{RealityStream, connect_reality};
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
        None => DirectOutbound.dial_tcp(server, None).await?,
    };

    let server_host = match server {
        TargetAddr::Ip(sa) => sa.ip().to_string(),
        TargetAddr::Domain(h, _) => h.clone(),
    };

    if let Some(tls_cfg) = tls {
        if let Some(reality_cfg) = &tls_cfg.reality {
            let reality = connect_reality(stream, &server_host, tls_cfg, reality_cfg).await?;
            stream = Box::new(reality);
        } else {
            stream = wrap_tls(stream, &server_host, tls_cfg).await?;
        }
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
        TransportConfig::HttpUpgrade {
            path,
            host,
            headers,
        } => {
            let up_host = host.as_deref().unwrap_or(&server_host);
            let up = connect_httpupgrade(stream, up_host, path, headers).await?;
            Ok(Box::new(up))
        }
        other => Err(EngineError::OutboundFailed(format!(
            "transport {other:?} not yet implemented"
        ))),
    }
}
