//! Failure phases and the replay safety rules (spec "失败重试的安全规则", S4).

use crate::limits;

/// Where a connection attempt failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FailPhase {
    /// TCP to the proxy server: timeout, refused, DNS failure.
    Connect,
    /// Proxy protocol handshake: TLS, auth, REALITY verification.
    Handshake,
    /// Tunnel up, remote closed before sending its first byte.
    BeforeFirstByte,
    /// Remote had already sent data.
    AfterFirstByte,
    /// UDP / QUIC: no reply within `limits::SMART_UDP_NO_REPLY_MS`.
    UdpNoReply,
}

impl FailPhase {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Connect => "connect",
            Self::Handshake => "handshake",
            Self::BeforeFirstByte => "before_first_byte",
            Self::AfterFirstByte => "after_first_byte",
            Self::UdpNoReply => "udp_no_reply",
        }
    }
}

/// Whether the first client bytes are a TLS ClientHello record.
#[must_use]
pub fn is_tls_client_hello(first: &[u8]) -> bool {
    first.len() >= 6 && first[0] == 0x16 && first[1] == 0x03 && first[5] == 0x01
}

/// Whether the first client bytes start an idempotent plain HTTP request.
#[must_use]
pub fn is_idempotent_http(first: &[u8]) -> bool {
    first.starts_with(b"GET ") || first.starts_with(b"HEAD ") || first.starts_with(b"OPTIONS ")
}

/// May a connection that failed in `phase`, having buffered `first` client
/// bytes (`overflowed` = more than the replay buffer was sent), be replayed
/// on another node?
#[must_use]
pub fn replayable(phase: FailPhase, first: &[u8], overflowed: bool) -> bool {
    match phase {
        FailPhase::Connect | FailPhase::Handshake => true,
        FailPhase::BeforeFirstByte => {
            !overflowed
                && first.len() <= limits::SMART_REPLAY_BUFFER_BYTES
                && (first.is_empty() || is_tls_client_hello(first) || is_idempotent_http(first))
        }
        FailPhase::AfterFirstByte => false,
        // The QUIC client resends its first packet; the flow just moves.
        FailPhase::UdpNoReply => true,
    }
}

/// Adaptive connect timeout: 3 x recent p95, clamped (S4).
#[must_use]
pub fn connect_timeout_ms(p95_ms: Option<f64>) -> u64 {
    match p95_ms {
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        Some(p) if p.is_finite() && p > 0.0 => ((p * 3.0) as u64).clamp(
            limits::SMART_CONNECT_TIMEOUT_MIN_MS,
            limits::SMART_CONNECT_TIMEOUT_MAX_MS,
        ),
        _ => limits::SMART_CONNECT_TIMEOUT_MAX_MS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_table() {
        assert!(replayable(FailPhase::Connect, b"POST /", false));
        assert!(replayable(FailPhase::Handshake, b"", false));
        let hello = [0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00];
        assert!(replayable(FailPhase::BeforeFirstByte, &hello, false));
        assert!(replayable(
            FailPhase::BeforeFirstByte,
            b"GET / HTTP/1.1\r\n",
            false
        ));
        assert!(replayable(
            FailPhase::BeforeFirstByte,
            b"HEAD / HTTP/1.1\r\n",
            false
        ));
        assert!(!replayable(
            FailPhase::BeforeFirstByte,
            b"POST / HTTP/1.1\r\n",
            false
        ));
        assert!(!replayable(
            FailPhase::BeforeFirstByte,
            b"\x00\x01binary",
            false
        ));
        assert!(!replayable(FailPhase::BeforeFirstByte, &hello, true));
        assert!(!replayable(FailPhase::AfterFirstByte, &hello, false));
        assert!(replayable(FailPhase::UdpNoReply, b"", false));
    }

    #[test]
    fn timeout_clamp() {
        assert_eq!(connect_timeout_ms(None), 5000);
        assert_eq!(connect_timeout_ms(Some(100.0)), 1500);
        assert_eq!(connect_timeout_ms(Some(1000.0)), 3000);
        assert_eq!(connect_timeout_ms(Some(9000.0)), 5000);
    }
}
