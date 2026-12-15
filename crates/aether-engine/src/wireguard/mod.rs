//! WireGuard (`boringtun`) tunnel and user-space outbound (M2e).

pub mod outbound;
pub mod tunnel;

pub use outbound::{WireGuardOutbound, WireGuardUdpSocket};
pub use tunnel::{WireGuardConfig, WireGuardTunnel, decode_wg_key};
