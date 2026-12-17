//! Active probe budget (spec "主动测速预算", S6).
//!
//! There is no periodic timer: the data plane asks for probes only when user
//! traffic happens (`SmartCore::note_traffic`), so probes ride the radio's
//! high-power tail after real traffic and a locked, idle phone never probes.

use super::NetKind;
use crate::limits;

/// What kind of active probing is allowed right now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeMode {
    /// Nothing (no recent user traffic, or asleep).
    None,
    /// Only recovery probes of dead nodes.
    RecoveryOnly,
    /// Recovery probes plus refresh rounds within the budget.
    Full,
}

/// Power and network conditions reported by the platform shell.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Conditions {
    pub net: NetKind,
    pub low_power: bool,
    pub low_data: bool,
    pub asleep: bool,
}

/// Allowed probing given the conditions and the last user traffic.
#[must_use]
pub fn mode(c: &Conditions, now_ms: u64, last_traffic_ms: Option<u64>) -> ProbeMode {
    if c.asleep {
        return ProbeMode::None;
    }
    match last_traffic_ms {
        Some(t) if now_ms.saturating_sub(t) <= limits::SMART_IDLE_STOP_MS => {}
        _ => return ProbeMode::None,
    }
    if c.low_power || c.low_data {
        ProbeMode::RecoveryOnly
    } else {
        ProbeMode::Full
    }
}

/// Minimum time between refresh rounds of one group.
#[must_use]
pub fn round_period_ms(net: NetKind) -> u64 {
    match net {
        NetKind::Cellular => limits::SMART_PROBE_ROUND_CELL_MS,
        NetKind::Wifi | NetKind::Wired => limits::SMART_PROBE_ROUND_WIFI_MS,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn budget_table() {
        let c = Conditions::default();
        assert_eq!(mode(&c, 1000, Some(900)), ProbeMode::Full);
        assert_eq!(
            mode(&c, 1000 + limits::SMART_IDLE_STOP_MS + 1, Some(1000)),
            ProbeMode::None
        );
        assert_eq!(mode(&c, 1000, None), ProbeMode::None);
        let lp = Conditions {
            low_power: true,
            ..c
        };
        assert_eq!(mode(&lp, 1000, Some(900)), ProbeMode::RecoveryOnly);
        let ld = Conditions {
            low_data: true,
            ..c
        };
        assert_eq!(mode(&ld, 1000, Some(900)), ProbeMode::RecoveryOnly);
        let asleep = Conditions { asleep: true, ..c };
        assert_eq!(mode(&asleep, 1000, Some(999)), ProbeMode::None);
        assert_eq!(
            round_period_ms(NetKind::Cellular),
            limits::SMART_PROBE_ROUND_CELL_MS
        );
    }
}
