//! User-space [`WireGuardOutbound`] implementing [`Outbound`] over `boringtun`
//! + `smoltcp` virtual IP stack (M2e T2).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant as StdInstant};

use async_trait::async_trait;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{self, Socket as TcpSocket, SocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::UdpSocket;
use tokio::sync::{Mutex, mpsc, oneshot};

use crate::EngineError;
use crate::limits::{TCP_BUFFER_DEFAULT, UDP_NAT_CAPACITY};
use crate::outbound::{BoxedStream, Outbound, TargetAddr, UdpOutboundSocket};
use crate::tun::{
    IP_PROTO_TCP, IP_PROTO_UDP, build_ipv4_udp_packet, parse_ip_meta, parse_udp_datagram,
};
use crate::wireguard::{WireGuardConfig, WireGuardTunnel};

// ---------------------------------------------------------------------------
// In-memory smoltcp IP device bridged to WireGuardTunnel
// ---------------------------------------------------------------------------

struct WgIpDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl WgIpDevice {
    fn new(mtu: usize) -> Self {
        Self {
            mtu,
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
        }
    }
}

struct WgRxToken(Vec<u8>);
impl RxToken for WgRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct WgTxToken<'a>(&'a mut VecDeque<Vec<u8>>);
impl TxToken for WgTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let res = f(&mut buf);
        self.0.push_back(buf);
        res
    }
}

impl Device for WgIpDevice {
    type RxToken<'a> = WgRxToken;
    type TxToken<'a> = WgTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.rx_queue
            .pop_front()
            .map(|pkt| (WgRxToken(pkt), WgTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(WgTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

// ---------------------------------------------------------------------------
// Background WireGuard + smoltcp reactor
// ---------------------------------------------------------------------------

enum ReactorCmd {
    OpenTcp {
        target: SocketAddrV4,
        reply: oneshot::Sender<Result<DuplexStream, EngineError>>,
    },
    RegisterUdp {
        local_port: u16,
        tx: mpsc::Sender<(Vec<u8>, TargetAddr)>,
    },
    SendUdp {
        local_port: u16,
        target: SocketAddrV4,
        payload: Vec<u8>,
    },
}

struct ActiveTcp {
    handle: SocketHandle,
    bridge_tx: mpsc::Sender<Vec<u8>>,
    bridge_rx: mpsc::Receiver<Vec<u8>>,
    pending_tx: VecDeque<u8>,
    established: bool,
    reply: Option<oneshot::Sender<Result<DuplexStream, EngineError>>>,
    client_stream: Option<DuplexStream>,
}

struct WireGuardSession {
    cmd_tx: mpsc::Sender<ReactorCmd>,
    next_udp_port: AtomicU16,
}

impl WireGuardSession {
    async fn start(cfg: WireGuardConfig, peer_addr: SocketAddr) -> Result<Self, EngineError> {
        let bind_addr = match peer_addr {
            SocketAddr::V4(_) => SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
            SocketAddr::V6(_) => SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0),
        };
        let udp = UdpSocket::bind(bind_addr).await?;
        let tunnel = WireGuardTunnel::new(&cfg, udp, peer_addr)?;

        let (cmd_tx, cmd_rx) = mpsc::channel(256);
        tokio::spawn(run_wireguard_reactor(cfg, tunnel, cmd_rx));

        Ok(Self {
            cmd_tx,
            next_udp_port: AtomicU16::new(30000),
        })
    }
}

async fn run_wireguard_reactor(
    cfg: WireGuardConfig,
    mut tunnel: WireGuardTunnel,
    mut cmd_rx: mpsc::Receiver<ReactorCmd>,
) {
    let start = StdInstant::now();
    let now_smol =
        |s: StdInstant| -> SmolInstant { SmolInstant::from_millis(s.elapsed().as_millis() as i64) };

    let mut device = WgIpDevice::new(usize::from(cfg.mtu));
    let iface_cfg = Config::new(HardwareAddress::Ip);
    let mut iface = Interface::new(iface_cfg, &mut device, now_smol(start));
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::Ipv4(cfg.local_ipv4), 0));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));

    let mut sockets = SocketSet::new(vec![]);
    let mut tcp_conns: Vec<ActiveTcp> = Vec::new();
    let mut udp_map: HashMap<u16, mpsc::Sender<(Vec<u8>, TargetAddr)>> = HashMap::new();
    let mut next_tcp_port: u16 = 40000;

    let mut ip_buf = vec![0u8; 65536];
    let mut poll_tick = tokio::time::interval(Duration::from_millis(5));
    let mut wg_timer = tokio::time::interval(Duration::from_secs(1));

    loop {
        tokio::select! {
            recv_res = tunnel.recv_ip_packet(&mut ip_buf) => {
                if let Ok(Some(n)) = recv_res {
                    let pkt = &ip_buf[..n];
                    if let Some(meta) = parse_ip_meta(pkt) {
                        match meta.proto {
                            IP_PROTO_UDP => {
                                if let Some((src, dst, payload)) = parse_udp_datagram(pkt) {
                                    if let Some(tx) = udp_map.get(&dst.port()) {
                                        let _ = tx.try_send((payload.to_vec(), TargetAddr::Ip(src)));
                                    }
                                }
                            }
                            IP_PROTO_TCP => {
                                device.rx_queue.push_back(pkt.to_vec());
                            }
                            _ => {}
                        }
                    }
                }
            }
            maybe_cmd = cmd_rx.recv() => {
                let Some(cmd) = maybe_cmd else {
                    break;
                };
                match cmd {
                    ReactorCmd::OpenTcp { target, reply } => {
                        let local_port = next_tcp_port;
                        next_tcp_port = if next_tcp_port >= 60000 { 40000 } else { next_tcp_port + 1 };

                        let rx_buf = SocketBuffer::new(vec![0u8; TCP_BUFFER_DEFAULT]);
                        let tx_buf = SocketBuffer::new(vec![0u8; TCP_BUFFER_DEFAULT]);
                        let mut sock = TcpSocket::new(rx_buf, tx_buf);
                        if let Err(e) = sock.connect(iface.context(), (*target.ip(), target.port()), local_port) {
                            let _ = reply.send(Err(EngineError::OutboundFailed(format!("smoltcp connect: {e:?}"))));
                            continue;
                        }
                        let handle = sockets.add(sock);
                        let (client_end, reactor_end) = tokio::io::duplex(TCP_BUFFER_DEFAULT);
                        let (mut r_half, mut w_half) = tokio::io::split(reactor_end);
                        let (bridge_tx, mut to_client_rx) = mpsc::channel::<Vec<u8>>(64);
                        let (from_client_tx, bridge_rx) = mpsc::channel::<Vec<u8>>(64);

                        tokio::spawn(async move {
                            while let Some(chunk) = to_client_rx.recv().await {
                                if w_half.write_all(&chunk).await.is_err() {
                                    break;
                                }
                            }
                            let _ = w_half.shutdown().await;
                        });
                        tokio::spawn(async move {
                            let mut buf = vec![0u8; 4096];
                            while let Ok(n) = r_half.read(&mut buf).await {
                                if n == 0 {
                                    break;
                                }
                                if from_client_tx.send(buf[..n].to_vec()).await.is_err() {
                                    break;
                                }
                            }
                        });

                        tcp_conns.push(ActiveTcp {
                            handle,
                            bridge_tx,
                            bridge_rx,
                            pending_tx: VecDeque::new(),
                            established: false,
                            reply: Some(reply),
                            client_stream: Some(client_end),
                        });
                    }
                    ReactorCmd::RegisterUdp { local_port, tx } => {
                        if udp_map.len() < UDP_NAT_CAPACITY {
                            udp_map.insert(local_port, tx);
                        }
                    }
                    ReactorCmd::SendUdp { local_port, target, payload } => {
                        let src = SocketAddrV4::new(cfg.local_ipv4, local_port);
                        if let Some(pkt) = build_ipv4_udp_packet(src, target, &payload) {
                            let _ = tunnel.send_ip_packet(&pkt).await;
                        }
                    }
                }
            }
            _ = poll_tick.tick() => {}
            _ = wg_timer.tick() => {
                let _ = tunnel.tick_timers().await;
            }
        }

        // Drive smoltcp interface and pump active TCP sockets.
        let ts = now_smol(start);
        iface.poll(ts, &mut device, &mut sockets);

        tcp_conns.retain_mut(|conn| {
            let sock = sockets.get_mut::<TcpSocket<'_>>(conn.handle);
            if !conn.established && sock.state() == tcp::State::Established {
                conn.established = true;
                if let (Some(reply), Some(stream)) = (conn.reply.take(), conn.client_stream.take())
                {
                    let _ = reply.send(Ok(stream));
                }
            }

            // Drain incoming data from client duplex -> smoltcp TX.
            while let Ok(chunk) = conn.bridge_rx.try_recv() {
                conn.pending_tx.extend(chunk);
            }
            if sock.can_send() && !conn.pending_tx.is_empty() {
                let slice: Vec<u8> = conn.pending_tx.iter().copied().collect();
                if let Ok(sent) = sock.send_slice(&slice) {
                    conn.pending_tx.drain(..sent);
                }
            }

            // Drain smoltcp RX -> client duplex.
            if sock.can_recv() {
                let mut tmp = [0u8; 4096];
                if let Ok(n) = sock.recv_slice(&mut tmp) {
                    if n > 0 {
                        let _ = conn.bridge_tx.try_send(tmp[..n].to_vec());
                    }
                }
            }

            if sock.state() == tcp::State::Closed {
                if let Some(reply) = conn.reply.take() {
                    let _ = reply.send(Err(EngineError::OutboundFailed(
                        "WireGuard TCP connection closed before established".into(),
                    )));
                }
                sockets.remove(conn.handle);
                return false;
            }
            true
        });

        iface.poll(now_smol(start), &mut device, &mut sockets);
        while let Some(out_pkt) = device.tx_queue.pop_front() {
            let _ = tunnel.send_ip_packet(&out_pkt).await;
        }
    }
}

// ---------------------------------------------------------------------------
// WireGuardUdpSocket & WireGuardOutbound
// ---------------------------------------------------------------------------

pub struct WireGuardUdpSocket {
    local_port: u16,
    cmd_tx: mpsc::Sender<ReactorCmd>,
    rx: Mutex<mpsc::Receiver<(Vec<u8>, TargetAddr)>>,
}

#[async_trait]
impl UdpOutboundSocket for WireGuardUdpSocket {
    async fn send_to(&self, payload: &[u8], target: &TargetAddr) -> Result<usize, EngineError> {
        let dst_v4 = resolve_target_v4(target).await?;
        self.cmd_tx
            .send(ReactorCmd::SendUdp {
                local_port: self.local_port,
                target: dst_v4,
                payload: payload.to_vec(),
            })
            .await
            .map_err(|_| EngineError::OutboundFailed("WireGuard session closed".into()))?;
        Ok(payload.len())
    }

    async fn recv_from(&self, buf: &mut [u8]) -> Result<(usize, TargetAddr), EngineError> {
        let mut rx = self.rx.lock().await;
        let (data, peer) = rx
            .recv()
            .await
            .ok_or_else(|| EngineError::OutboundFailed("WireGuard UDP channel closed".into()))?;
        let copy_len = data.len().min(buf.len());
        buf[..copy_len].copy_from_slice(&data[..copy_len]);
        Ok((copy_len, peer))
    }
}

async fn resolve_target_v4(target: &TargetAddr) -> Result<SocketAddrV4, EngineError> {
    match target {
        TargetAddr::Ip(SocketAddr::V4(v4)) => Ok(*v4),
        TargetAddr::Ip(SocketAddr::V6(_)) => Err(EngineError::OutboundFailed(
            "WireGuard user-space IPv6 target not yet enabled".into(),
        )),
        TargetAddr::Domain(host, port) => {
            for sa in tokio::net::lookup_host((host.as_str(), *port)).await? {
                if let SocketAddr::V4(v4) = sa {
                    return Ok(v4);
                }
            }
            Err(EngineError::OutboundFailed(format!(
                "no IPv4 address resolved for {host}"
            )))
        }
    }
}

/// WireGuard (`boringtun`) outbound implementing [`Outbound`].
#[derive(Clone)]
pub struct WireGuardOutbound {
    pub id: String,
    pub server: TargetAddr,
    pub config: WireGuardConfig,
    pub detour: Option<String>,
    session: Arc<Mutex<Option<Arc<WireGuardSession>>>>,
}

impl WireGuardOutbound {
    #[must_use]
    pub fn new(
        id: String,
        server: TargetAddr,
        config: WireGuardConfig,
        detour: Option<String>,
    ) -> Self {
        Self {
            id,
            server,
            config,
            detour,
            session: Arc::new(Mutex::new(None)),
        }
    }

    async fn get_or_start_session(&self) -> Result<Arc<WireGuardSession>, EngineError> {
        let mut guard = self.session.lock().await;
        if let Some(s) = guard.as_ref() {
            if !s.cmd_tx.is_closed() {
                return Ok(Arc::clone(s));
            }
        }
        let peer_addr = match &self.server {
            TargetAddr::Ip(sa) => *sa,
            TargetAddr::Domain(host, port) => tokio::net::lookup_host((host.as_str(), *port))
                .await?
                .next()
                .ok_or_else(|| {
                    EngineError::OutboundFailed(format!("DNS resolve failed for {host}"))
                })?,
        };
        let sess = Arc::new(WireGuardSession::start(self.config.clone(), peer_addr).await?);
        *guard = Some(Arc::clone(&sess));
        Ok(sess)
    }
}

#[async_trait]
impl Outbound for WireGuardOutbound {
    fn id(&self) -> &str {
        &self.id
    }

    fn detour_id(&self) -> Option<&str> {
        self.detour.as_deref()
    }

    fn server_addr(&self) -> Option<TargetAddr> {
        Some(self.server.clone())
    }

    async fn dial_tcp(
        &self,
        target: &TargetAddr,
        _via: Option<BoxedStream>,
    ) -> Result<BoxedStream, EngineError> {
        let sess = self.get_or_start_session().await?;
        let dst_v4 = resolve_target_v4(target).await?;
        let (reply_tx, reply_rx) = oneshot::channel();
        sess.cmd_tx
            .send(ReactorCmd::OpenTcp {
                target: dst_v4,
                reply: reply_tx,
            })
            .await
            .map_err(|_| EngineError::OutboundFailed("WireGuard session closed".into()))?;
        let stream = tokio::time::timeout(Duration::from_secs(10), reply_rx)
            .await
            .map_err(|_| EngineError::OutboundFailed("WireGuard TCP dial timed out".into()))?
            .map_err(|_| EngineError::OutboundFailed("WireGuard TCP dial cancelled".into()))??;
        Ok(Box::new(stream))
    }

    async fn dial_udp(
        &self,
        _target: &TargetAddr,
    ) -> Result<Box<dyn UdpOutboundSocket>, EngineError> {
        let sess = self.get_or_start_session().await?;
        let local_port = sess.next_udp_port.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(64);
        sess.cmd_tx
            .send(ReactorCmd::RegisterUdp { local_port, tx })
            .await
            .map_err(|_| EngineError::OutboundFailed("WireGuard session closed".into()))?;
        Ok(Box::new(WireGuardUdpSocket {
            local_port,
            cmd_tx: sess.cmd_tx.clone(),
            rx: Mutex::new(rx),
        }))
    }
}
