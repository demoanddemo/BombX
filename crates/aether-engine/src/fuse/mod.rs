//! Fuse (引信) device-mesh data plane (M4.16, ADR-0027).
//!
//! Reuses `boringtun` (WireGuard X25519), `smoltcp`, and the STUN/Disco
//! NAT-traversal primitives from [`crate::tailscale::disco`].
//!
//! - [`dns`]: `<device>.fuse` internal DNS resolution (`100.127.0.0/16`).
//! - [`path`]: 3-tier path ladder (L1 LAN Direct → L2 P2P Direct → L3 optional
//!   user-selected UDP proxy relay) with idle zero-probe power saving.
//! - [`transport`]: STUN IPv4/IPv6 probing, Disco Ping/Pong multiplexing, and
//!   L3 UDP proxy relay socket abstraction.
//! - [`tunnel`]: `boringtun` + `smoltcp` Client outbound (`FUSE:<device>`) and
//!   macOS Host policy-gated forwarding server.

pub mod dns;
pub mod path;
pub mod runtime;
pub mod transport;
pub mod tunnel;

pub use dns::{FuseDnsTable, parse_fuse_domain};
pub use path::{
    FuseActivePath, FusePathChange, FusePathChangeReason, FusePathKind, FusePathLadder,
    classify_endpoint, is_lan_ip,
};
pub use runtime::{EngineFuseRelayDialer, FuseRuntime};
pub use transport::{
    FuseInboundDatagram, FuseRelayDialer, FuseUdpTransport, parse_stun_binding_response_any,
    stun_probe_addr,
};
pub use tunnel::{
    DefaultHostDialer, FuseAuthorizedPeer, FuseClientPeerConfig, FuseClientTunnel,
    FuseForwardDecision, FuseHostConfig, FuseHostDialer, FuseHostPolicy, FuseHostServer,
    FusePeerStatusSnapshot,
};
