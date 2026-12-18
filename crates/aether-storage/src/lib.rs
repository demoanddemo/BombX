//! SQLite persistence, `LogRedactor`, and E2EE sync (control-plane only).
//!
//! Crate rules: `crates/aether-storage/AGENTS.md`.

#![forbid(unsafe_code)]

pub mod db;
pub mod redactor;
pub mod sync;
pub mod versions;

pub use db::{
    DailyTraffic, Storage, StorageError, StoredFusePeer, StoredHttpRule, StoredModule,
    StoredRewriteRule, StoredScriptFile, StoredSubscription, UserOverrideRule,
};
pub use redactor::{LogRedactor, REDACTED_PLACEHOLDER};
pub use sync::{SyncSnapshot, SyncSubscription, decrypt_snapshot, encrypt_snapshot};
pub use versions::{CONFIG_SNAPSHOT_VERSION, ConfigSnapshot, ConfigVersionRow};
