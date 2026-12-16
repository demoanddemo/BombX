//! Pure-Rust `smoltcp` IP-medium TCP stack for TUN packet reassembly (ADR-0006).
//!
//! Strictly binds per-connection TCP buffers to [`limits::TCP_BUFFER_DEFAULT`]
//! and shrinks to [`limits::TCP_BUFFER_CONSTRAINED`] on `PressureLevel::Critical`.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};

use aether_ipc::PressureLevel;
use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer as TcpSocketBuffer};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpEndpoint, Ipv4Address, Ipv6Address};

use crate::dns::should_block_ipv6_packet;
use crate::limits;
use crate::tun::packet::{parse_ip_meta, parse_tcp_syn_info};

/// In-memory IP-layer `smoltcp::phy::Device` bridging raw TUN packets to `smoltcp`.
pub struct VirtualIpDevice {
    mtu: usize,
    rx_queue: VecDeque<Vec<u8>>,
    tx_queue: VecDeque<Vec<u8>>,
}

impl VirtualIpDevice {
    #[must_use]
    pub fn new(mtu: usize) -> Self {
        Self {
            mtu: mtu.max(576),
            rx_queue: VecDeque::new(),
            tx_queue: VecDeque::new(),
        }
    }

    pub fn set_mtu(&mut self, mtu: usize) {
        self.mtu = mtu.max(576);
    }

    pub fn push_rx(&mut self, pkt: Vec<u8>) {
        self.rx_queue.push_back(pkt);
    }

    pub fn drain_tx(&mut self) -> Vec<Vec<u8>> {
        self.tx_queue.drain(..).collect()
    }
}

pub struct VecRxToken(Vec<u8>);

impl RxToken for VecRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

pub struct VecTxToken<'a>(&'a mut VecDeque<Vec<u8>>);

impl<'a> TxToken for VecTxToken<'a> {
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

impl Device for VirtualIpDevice {
    type RxToken<'a> = VecRxToken;
    type TxToken<'a> = VecTxToken<'a>;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let pkt = self.rx_queue.pop_front()?;
        Some((VecRxToken(pkt), VecTxToken(&mut self.tx_queue)))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(VecTxToken(&mut self.tx_queue))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps
    }
}

/// Newly accepted TCP flow from the TUN stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcceptedTcpFlow {
    pub handle: SocketHandle,
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub buffer_size: usize,
}

/// User-space `smoltcp` IP-layer TCP stack (ADR-0006, SPEC §5.3.2).
pub struct TunTcpStack {
    device: VirtualIpDevice,
    iface: Interface,
    sockets: SocketSet<'static>,
    pressure: PressureLevel,
    ipv6_enabled: bool,
    active_flows: HashMap<(SocketAddr, SocketAddr), SocketHandle>,
    newly_accepted: VecDeque<AcceptedTcpFlow>,
}

impl TunTcpStack {
    /// Creates a new `smoltcp` TUN TCP stack with `any_ip = true`.
    #[must_use]
    pub fn new(mtu: usize, ipv6_enabled: bool) -> Self {
        let mut device = VirtualIpDevice::new(mtu);
        let mut cfg = Config::new(HardwareAddress::Ip);
        cfg.random_seed = 0xA37E_2026;
        let mut iface = Interface::new(cfg, &mut device, SmolInstant::from_millis(0));
        iface.set_any_ip(true);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(0, 0, 0, 1)),
                0,
            ));
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv6(Ipv6Address::new(0, 0, 0, 0, 0, 0, 0, 1)),
                0,
            ));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(0, 0, 0, 1));
        let _ = iface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Address::new(0, 0, 0, 0, 0, 0, 0, 1));

        Self {
            device,
            iface,
            sockets: SocketSet::new(Vec::new()),
            pressure: PressureLevel::Normal,
            ipv6_enabled,
            active_flows: HashMap::new(),
            newly_accepted: VecDeque::new(),
        }
    }

    /// Updates memory pressure level; `Critical` switches new TCP buffers to `TCP_BUFFER_CONSTRAINED`.
    pub fn set_memory_pressure(&mut self, level: PressureLevel) {
        self.pressure = level;
    }

    /// Returns the per-connection TCP RX/TX buffer size currently in effect.
    #[must_use]
    pub const fn current_tcp_buffer_size(&self) -> usize {
        match self.pressure {
            PressureLevel::Critical => limits::TCP_BUFFER_CONSTRAINED,
            PressureLevel::Normal | PressureLevel::Warning => limits::TCP_BUFFER_DEFAULT,
        }
    }

    /// Updates MTU (e.g. cellular 1280-1400, Wi-Fi 1500 per SPEC §6.1).
    pub fn set_mtu(&mut self, mtu: usize) {
        self.device.set_mtu(mtu);
    }

    /// Feeds an incoming raw IP packet from TUN into the stack.
    ///
    /// Returns `false` if the packet was dropped (e.g. IPv6 blocked when disabled).
    pub fn inject_packet(&mut self, pkt: Vec<u8>) -> bool {
        let Some(meta) = parse_ip_meta(&pkt) else {
            return false;
        };
        if should_block_ipv6_packet(self.ipv6_enabled, meta.dst) {
            return false;
        }

        if let Some((src, dst, is_syn_only)) = parse_tcp_syn_info(&pkt)
            && is_syn_only
            && !self.active_flows.contains_key(&(src, dst))
        {
            let buf_size = self.current_tcp_buffer_size();
            let mut socket = TcpSocket::new(
                TcpSocketBuffer::new(vec![0u8; buf_size]),
                TcpSocketBuffer::new(vec![0u8; buf_size]),
            );
            let listen_ep = to_smol_endpoint(dst);
            if socket.listen(listen_ep).is_ok() {
                let handle = self.sockets.add(socket);
                self.active_flows.insert((src, dst), handle);
                self.newly_accepted.push_back(AcceptedTcpFlow {
                    handle,
                    src,
                    dst,
                    buffer_size: buf_size,
                });
            }
        }

        self.device.push_rx(pkt);
        true
    }

    /// Advances the `smoltcp` state machine and returns all outbound IP packets to write to TUN.
    pub fn poll(&mut self, now_ms: i64) -> Vec<Vec<u8>> {
        let _ = self.iface.poll(
            SmolInstant::from_millis(now_ms),
            &mut self.device,
            &mut self.sockets,
        );
        self.device.drain_tx()
    }

    /// Pops the next newly accepted TCP flow, if any.
    pub fn next_accepted(&mut self) -> Option<AcceptedTcpFlow> {
        self.newly_accepted.pop_front()
    }

    /// Reads available bytes from an established `smoltcp` TCP socket.
    pub fn recv_tcp(&mut self, handle: SocketHandle, buf: &mut [u8]) -> usize {
        let sock = self.sockets.get_mut::<TcpSocket<'static>>(handle);
        if !sock.can_recv() {
            return 0;
        }
        sock.recv_slice(buf).unwrap_or(0)
    }

    /// Writes bytes to an established `smoltcp` TCP socket.
    pub fn send_tcp(&mut self, handle: SocketHandle, data: &[u8]) -> usize {
        let sock = self.sockets.get_mut::<TcpSocket<'static>>(handle);
        if !sock.can_send() {
            return 0;
        }
        sock.send_slice(data).unwrap_or(0)
    }

    /// Returns whether the socket currently has readable bytes buffered.
    #[must_use]
    pub fn can_recv(&self, handle: SocketHandle) -> bool {
        self.sockets.get::<TcpSocket<'static>>(handle).can_recv()
    }

    /// Returns whether the socket can accept more outbound bytes.
    #[must_use]
    pub fn can_send(&self, handle: SocketHandle) -> bool {
        self.sockets.get::<TcpSocket<'static>>(handle).can_send()
    }

    /// Returns whether the peer may still send data (not yet FIN/Closed).
    #[must_use]
    pub fn may_recv(&self, handle: SocketHandle) -> bool {
        self.sockets.get::<TcpSocket<'static>>(handle).may_recv()
    }

    /// Initiates a graceful TCP close on `handle`.
    pub fn close_tcp(&mut self, handle: SocketHandle) {
        self.sockets.get_mut::<TcpSocket<'static>>(handle).close();
    }

    /// Returns whether the TCP socket has reached `Closed` state.
    #[must_use]
    pub fn is_closed(&self, handle: SocketHandle) -> bool {
        self.sockets.get::<TcpSocket<'static>>(handle).state()
            == smoltcp::socket::tcp::State::Closed
    }

    /// Removes closed sockets to reclaim memory promptly and returns the pruned handles.
    pub fn prune_closed(&mut self) -> Vec<SocketHandle> {
        let closed_keys: Vec<(SocketAddr, SocketAddr)> = self
            .active_flows
            .iter()
            .filter_map(|(&k, &h)| {
                let sock = self.sockets.get::<TcpSocket<'static>>(h);
                if sock.state() == smoltcp::socket::tcp::State::Closed {
                    Some(k)
                } else {
                    None
                }
            })
            .collect();
        let mut pruned = Vec::with_capacity(closed_keys.len());
        for k in &closed_keys {
            if let Some(h) = self.active_flows.remove(k) {
                self.sockets.remove(h);
                pruned.push(h);
            }
        }
        pruned
    }

    /// Returns whether `handle` is still live in `SocketSet`.
    #[must_use]
    pub fn contains_handle(&self, handle: SocketHandle) -> bool {
        self.active_flows.values().any(|&h| h == handle)
    }
}

fn to_smol_endpoint(sa: SocketAddr) -> IpEndpoint {
    let addr = match sa.ip() {
        IpAddr::V4(v4) => IpAddress::Ipv4(v4),
        IpAddr::V6(v6) => IpAddress::Ipv6(v6),
    };
    IpEndpoint::new(addr, sa.port())
}
