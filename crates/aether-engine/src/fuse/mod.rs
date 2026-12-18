//! Fuse (引信) device-mesh data plane (M4.16, ADR-0027).
//!
//! Reuses `boringtun` (WireGuard X25519), `smoltcp`, and the STUN/Disco
//! NAT-traversal primitives from [`crate::tailscale::disco`].
//!
//! - [`path`]: 3-tier path ladder (L1 LAN Direct → L2 P2P Direct → L3 optional
//!   user-selected UDP proxy relay) with idle zero-probe power saving.
//! - [`transport`]: STUN IPv4/IPv6 probing, Disco Ping/Pong multiplexing, and
//!   L3 UDP proxy relay socket abstraction.

pub mod path;
pub mod transport;

pub use path::{
    FuseActivePath, FusePathChange, FusePathChangeReason, FusePathKind, FusePathLadder,
    classify_endpoint, is_lan_ip,
};
pub use transport::{
    FuseInboundDatagram, FuseRelayDialer, FuseUdpTransport, parse_stun_binding_response_any,
    stun_probe_addr,
};
