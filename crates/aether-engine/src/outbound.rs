//! Outbound transport trait and recursive `detour` chain dialer (SPEC §5.3.3).

use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpStream, UdpSocket};

use crate::EngineError;

/// Destination address for an outbound connection.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum TargetAddr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl TargetAddr {
    #[must_use]
    pub fn port(&self) -> u16 {
        match self {
            Self::Ip(sa) => sa.port(),
            Self::Domain(_, p) => *p,
        }
    }
}

impl std::fmt::Display for TargetAddr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ip(sa) => write!(f, "{sa}"),
            Self::Domain(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

/// Object-safe bidirectional async byte stream returned by [`Outbound::dial_tcp`].
pub trait AsyncStream: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncStream for T {}

/// Boxed bidirectional TCP-like stream.
pub type BoxedStream = Box<dyn AsyncStream>;

/// Object-safe async UDP packet socket returned by [`Outbound::dial_udp`].
#[async_trait]
pub trait UdpOutboundSocket: Send + Sync {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<usize, EngineError>;
    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr), EngineError>;
}

/// Core outbound trait implemented by `DIRECT` and every proxy protocol (SPEC §5.3.3).
#[async_trait]
pub trait Outbound: Send + Sync {
    /// Stable node/outbound identifier.
    fn id(&self) -> &str;

    /// Optional upstream `detour` node ID for chained proxies.
    fn detour_id(&self) -> Option<&str> {
        None
    }

    /// Server endpoint of this outbound itself (used when tunneling through a `detour`).
    fn server_addr(&self) -> Option<TargetAddr> {
        None
    }

    /// Opens a TCP connection to `target`. When `via` is `Some(stream)`, the
    /// protocol handshakes over that pre-established detour stream instead of
    /// opening a fresh OS TCP socket.
    async fn dial_tcp(
        &self,
        target: &TargetAddr,
        via: Option<BoxedStream>,
    ) -> Result<BoxedStream, EngineError>;

    /// Opens a UDP association/socket for `target`.
    async fn dial_udp(
        &self,
        target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError>;
}

/// Built-in `DIRECT` outbound using OS TCP/UDP sockets.
#[derive(Debug, Default)]
pub struct DirectOutbound;

struct DirectUdpSocket {
    socket: UdpSocket,
}

#[async_trait]
impl UdpOutboundSocket for DirectUdpSocket {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<usize, EngineError> {
        let n = match target {
            TargetAddr::Ip(sa) => self.socket.send_to(payload, sa).await?,
            TargetAddr::Domain(host, port) => {
                self.socket.send_to(payload, (host.as_str(), *port)).await?
            }
        };
        Ok(n)
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr), EngineError> {
        let (n, peer) = self.socket.recv_from(buf).await?;
        Ok((n, TargetAddr::Ip(peer)))
    }
}

#[async_trait]
impl Outbound for DirectOutbound {
    fn id(&self) -> &'static str {
        "DIRECT"
    }

    async fn dial_tcp(
        &self,
        target: &TargetAddr,
        via: Option<BoxedStream>,
    ) -> Result<BoxedStream, EngineError> {
        if let Some(stream) = via {
            return Ok(stream);
        }
        let stream = match target {
            TargetAddr::Ip(sa) => TcpStream::connect(sa).await?,
            TargetAddr::Domain(host, port) => TcpStream::connect((host.as_str(), *port)).await?,
        };
        let _ = stream.set_nodelay(true);
        Ok(Box::new(stream))
    }

    async fn dial_udp(
        &self,
        target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        let bind_addr = match target {
            TargetAddr::Ip(SocketAddr::V6(_)) => {
                SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
            }
            _ => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
        };
        let socket = UdpSocket::bind(bind_addr).await?;
        Ok(Box::new(DirectUdpSocket { socket }))
    }
}

/// Registry of outbounds supporting recursive `detour` dialing with runtime cycle protection.
#[derive(Default)]
pub struct OutboundRegistry {
    outbounds: HashMap<String, Arc<dyn Outbound>>,
}

impl OutboundRegistry {
    #[must_use]
    pub fn new() -> Self {
        let mut reg = Self {
            outbounds: HashMap::new(),
        };
        reg.register(Arc::new(DirectOutbound));
        reg
    }

    pub fn register(&mut self, outbound: Arc<dyn Outbound>) {
        self.outbounds.insert(outbound.id().to_string(), outbound);
    }

    #[must_use]
    pub fn get(&self, id: &str) -> Option<Arc<dyn Outbound>> {
        self.outbounds.get(id).cloned()
    }

    /// Dials `outbound_id` toward `target`, recursively resolving any `detour_id()`
    /// chain (`A -> B -> C` dials `C` to `B.server`, then `B` to `A.server`, then `A` to `target`).
    pub async fn dial_tcp_with_detour(
        &self,
        outbound_id: &str,
        target: &TargetAddr,
    ) -> Result<(BoxedStream, Vec<String>), EngineError> {
        // Build hop chain from leaf outbound to outermost detour while guarding against cycles.
        let mut chain: Vec<Arc<dyn Outbound>> = Vec::new();
        let mut visited: HashSet<String> = HashSet::new();
        let mut cur_id = outbound_id.to_string();

        loop {
            if !visited.insert(cur_id.clone()) {
                return Err(EngineError::DetourCycle(cur_id));
            }
            let ob = self
                .outbounds
                .get(&cur_id)
                .cloned()
                .ok_or_else(|| EngineError::DetourTargetMissing(cur_id.clone()))?;
            let next_detour = ob.detour_id().map(str::to_string);
            chain.push(ob);
            match next_detour {
                Some(next) => cur_id = next,
                None => break,
            }
        }

        // Dial from outermost hop back to the requested leaf outbound.
        let mut via: Option<BoxedStream> = None;
        let mut path_ids: Vec<String> = Vec::with_capacity(chain.len());

        for idx in (0..chain.len()).rev() {
            let Some(hop) = chain.get(idx) else {
                break;
            };
            path_ids.push(hop.id().to_string());
            let hop_target = if idx == 0 {
                target.clone()
            } else {
                chain
                    .get(idx - 1)
                    .and_then(|child| child.server_addr())
                    .ok_or_else(|| {
                        EngineError::OutboundFailed(format!(
                            "detour child of '{}' has no server_addr",
                            hop.id()
                        ))
                    })?
            };
            let stream = hop.dial_tcp(&hop_target, via).await?;
            via = Some(stream);
        }

        let final_stream =
            via.ok_or_else(|| EngineError::OutboundFailed("empty outbound chain".to_string()))?;
        Ok((final_stream, path_ids))
    }
}
