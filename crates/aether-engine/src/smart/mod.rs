//! Smart routing (docs/prd/smart-routing.md, ADR-0017).
//!
//! Pure decision logic: every function takes the current time in
//! milliseconds (`now_ms`) instead of reading a clock, so tests drive it
//! with a deterministic clock ([`clock::ManualClock`]). The data plane owns
//! one [`SmartCore`] behind a mutex and feeds it passive measurements, probe
//! results and platform events.

pub mod clock;
pub mod core;
pub mod health;
pub mod measure;
pub mod probe;
pub mod retry;
pub mod runtime;
pub mod scheduler;
pub mod score;
pub mod site_key;
pub mod stats;
pub mod testkit;

pub use self::core::{
    Candidate, PinMode, ProbeTask, SelectReason, Selection, SmartConfig, SmartCore, SmartPin,
};
pub use clock::{Clock, ManualClock, SystemClock};
pub use health::Health;
pub use retry::{FailPhase, replayable};
pub use site_key::{SiteScope, site_key};
pub use stats::StatsTable;

/// Network the device is on, as reported by the platform shell.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NetKind {
    #[default]
    Wifi,
    Cellular,
    Wired,
}
