//! Shared outbound transport layers: TCP, TLS (`tokio-rustls`), WebSocket
//! (RFC 6455), HTTPUpgrade, and HTTP/2-based gRPC (gun) / H2 (M4.7).

pub mod grpc;
pub mod h2;
pub mod h2pool;
pub mod h2stream;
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

/// Establishes the base transport stream (TCP or `via` detour -> optional
/// TLS -> optional WS / HTTPUpgrade), or an HTTP/2 stream for gRPC / H2.
pub async fn dial_transport(
    server: &TargetAddr,
    via: Option<BoxedStream>,
    transport: &TransportConfig,
    tls: Option<&TlsConfig>,
) -> Result<BoxedStream, EngineError> {
    if matches!(
        transport,
        TransportConfig::Grpc { .. } | TransportConfig::H2 { .. }
    ) {
        return dial_h2_transport(server, via, transport, tls).await;
    }

    let stream: BoxedStream = match via {
        Some(s) => s,
        None => DirectOutbound.dial_tcp(server, None).await?,
    };
    let server_host = host_of(server);
    let stream = wrap_security(stream, &server_host, tls).await?;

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

fn host_of(server: &TargetAddr) -> String {
    match server {
        TargetAddr::Ip(sa) => sa.ip().to_string(),
        TargetAddr::Domain(h, _) => h.clone(),
    }
}

/// Applies TLS or REALITY when configured.
async fn wrap_security(
    stream: BoxedStream,
    server_host: &str,
    tls: Option<&TlsConfig>,
) -> Result<BoxedStream, EngineError> {
    let Some(tls_cfg) = tls else {
        return Ok(stream);
    };
    if let Some(reality_cfg) = &tls_cfg.reality {
        let reality = connect_reality(stream, server_host, tls_cfg, reality_cfg).await?;
        Ok(Box::new(reality))
    } else {
        wrap_tls(stream, server_host, tls_cfg).await
    }
}

/// gRPC / H2 over a pooled HTTP/2 connection (ADR-0013). Without TLS the
/// connection is cleartext HTTP/2 with prior knowledge. A `via` detour gets
/// its own, unpooled connection.
async fn dial_h2_transport(
    server: &TargetAddr,
    via: Option<BoxedStream>,
    transport: &TransportConfig,
    tls: Option<&TlsConfig>,
) -> Result<BoxedStream, EngineError> {
    let server_host = host_of(server);
    // HTTP/2 needs ALPN `h2` when the node does not set one.
    let tls_h2: Option<TlsConfig> = tls.map(|t| {
        let mut t = t.clone();
        if t.alpn.is_empty() {
            t.alpn = vec!["h2".to_string()];
        }
        t
    });
    let default_authority = tls_h2
        .as_ref()
        .and_then(|t| t.server_name.clone())
        .unwrap_or_else(|| server_host.clone());
    let (request, framing) = match transport {
        TransportConfig::Grpc {
            service_name,
            authority,
        } => (
            grpc::grpc_request(
                authority.as_deref().unwrap_or(&default_authority),
                service_name,
            )?,
            h2stream::Framing::Gun,
        ),
        TransportConfig::H2 { path, hosts } => (
            h2::h2_request(&h2::pick_authority(hosts, &default_authority), path)?,
            h2stream::Framing::Raw,
        ),
        other => {
            return Err(EngineError::OutboundFailed(format!(
                "transport {other:?} is not HTTP/2-based"
            )));
        }
    };

    if let Some(detour) = via {
        let io = wrap_security(detour, &server_host, tls_h2.as_ref()).await?;
        let (response, send) = h2pool::handshake_unpooled(io, request).await?;
        return Ok(Box::new(h2stream::H2BodyStream::new(
            framing, send, response, None,
        )));
    }

    let key = format!("{server:?}|{tls_h2:?}");
    let dial = || {
        let server = server.clone();
        let host = server_host.clone();
        let tls = tls_h2.clone();
        async move {
            let tcp = DirectOutbound.dial_tcp(&server, None).await?;
            wrap_security(tcp, &host, tls.as_ref()).await
        }
    };
    let opened = h2pool::H2Pool::global().open(&key, dial, request).await?;
    Ok(Box::new(h2stream::H2BodyStream::new(
        framing,
        opened.send,
        opened.response,
        Some(opened.lease),
    )))
}
