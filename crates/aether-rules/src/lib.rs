//! `rules.arule` compiler (feature `compiler`) and read-only mmap matcher
//! (feature `mmap-reader`).
//!
//! The binary layout and the first-match semantics are normative in
//! `docs/ARULE_FORMAT.md`; the constants in [`format`] mirror that document
//! byte for byte. Crate rules: `crates/aether-rules/AGENTS.md`.

#![deny(unsafe_code)] // the mmap call site is the only allowed exception, with a SAFETY comment
#![deny(clippy::indexing_slicing)]

pub mod types;

#[cfg(feature = "compiler")]
pub mod compiler;

#[cfg(feature = "mmap-reader")]
pub mod reader;

pub use types::{
    Action, AruleError, AruleHeader, CompileWarning, CompileWarningCode, GeoSiteEntry,
    MAX_DOMAIN_LEN, MatchDecision, MatchHit, REVERSED_KEY_BUF_LEN, SectionSlot, SourceRule,
    host_contains_keyword_ci, write_reversed_domain_key,
};

#[cfg(feature = "compiler")]
pub use compiler::{CompileOptions, CompileOutput, compile_rules};

#[cfg(feature = "mmap-reader")]
pub use reader::{Ipv4Entry, Ipv6Entry, RuleMatcher};

/// Layout constants for `rules.arule` v1 (docs/ARULE_FORMAT.md §2–§3).
/// All integers little-endian; IP addresses in network byte order.
pub mod format {
    pub const MAGIC: [u8; 4] = *b"ARUL";
    pub const FORMAT_VERSION: u16 = 1;
    pub const HEADER_SIZE: usize = 256;
    pub const SECTION_ALIGN: usize = 16;
    pub const SECTION_SLOTS: usize = 8;
    pub const SECTION_SLOT_SIZE: usize = 16;
    pub const CHECKSUM_LEN: usize = 32;
    /// Sentinel for "no such rule" in priority fields.
    pub const NO_PRIORITY: u32 = u32::MAX;

    /// Byte offsets of header fields.
    pub mod offset {
        pub const MAGIC: usize = 0;
        pub const FORMAT_VERSION: usize = 4;
        pub const HEADER_SIZE: usize = 6;
        pub const FILE_SIZE: usize = 8;
        pub const GENERATION: usize = 16;
        pub const RULE_COUNT: usize = 24;
        pub const ACTION_COUNT: usize = 28;
        pub const FINAL_PRIORITY: usize = 32;
        pub const FINAL_ACTION_ID: usize = 36;
        pub const FIRST_RESOLVING_IP_PRIORITY: usize = 40;
        pub const SECTION_COUNT: usize = 44;
        pub const CHECKSUM: usize = 64;
        pub const SECTION_TABLE: usize = 96;
    }

    #[repr(u32)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum SectionKind {
        DomainFst = 1,
        Keywords = 2,
        Ipv4All = 3,
        Ipv4PostResolve = 4,
        Ipv6All = 5,
        Ipv6PostResolve = 6,
        Actions = 7,
    }

    /// Number of sections a v1 file MUST contain.
    pub const SECTION_COUNT_V1: u32 = 7;

    pub const KEYWORD_ENTRY_SIZE: usize = 16;
    pub const IPV4_ENTRY_SIZE: usize = 16;
    pub const IPV6_ENTRY_SIZE: usize = 40;
    pub const ACTION_ENTRY_SIZE: usize = 8;

    /// FST key prefix byte for exact-domain entries.
    pub const FST_KEY_EXACT: u8 = b'E';
    /// FST key prefix byte for domain-suffix entries.
    pub const FST_KEY_SUFFIX: u8 = b'S';

    #[repr(u8)]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ActionKind {
        Direct = 0,
        Reject = 1,
        RejectDrop = 2,
        ProxyGroup = 3,
    }
}

// The v2.0 spec asked for a 64-byte header that could not hold its own fields
// (82 bytes needed). This block makes any such inconsistency a build error.
const _: () = {
    use format::offset;
    assert!(offset::SECTION_COUNT + 4 <= offset::CHECKSUM);
    assert!(offset::CHECKSUM + format::CHECKSUM_LEN <= offset::SECTION_TABLE);
    assert!(
        offset::SECTION_TABLE + format::SECTION_SLOTS * format::SECTION_SLOT_SIZE
            <= format::HEADER_SIZE
    );
    assert!(format::HEADER_SIZE % format::SECTION_ALIGN == 0);
    assert!(format::SECTION_COUNT_V1 as usize <= format::SECTION_SLOTS);
};
