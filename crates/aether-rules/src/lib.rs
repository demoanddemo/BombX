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

#[cfg(feature = "mmap-reader")]
mod complex_index;

#[cfg(feature = "mmap-reader")]
mod regex_hint;

pub use types::{
    Action, AruleError, AruleHeader, CompileWarning, CompileWarningCode, GeoSiteEntry,
    MAX_DOMAIN_LEN, MatchDecision, MatchHit, MatchInput, Network, REVERSED_KEY_BUF_LEN, RuleExpr,
    SectionSlot, SourceRule, host_contains_keyword_ci, user_agent_matches,
    write_reversed_domain_key,
};

#[cfg(feature = "compiler")]
pub use compiler::{CompileOptions, CompileOutput, compile_rules};

#[cfg(feature = "mmap-reader")]
pub use reader::{Ipv4Entry, Ipv6Entry, RuleMatcher};

/// Layout constants for `rules.arule` v2 (docs/ARULE_FORMAT.md §2–§3, ADR-0012).
/// All integers little-endian; IP addresses in network byte order.
pub mod format {
    pub const MAGIC: [u8; 4] = *b"ARUL";
    /// Version the compiler writes.
    pub const FORMAT_VERSION: u16 = 2;
    /// Previous version, still accepted by the reader for one release cycle.
    pub const FORMAT_VERSION_V1: u16 = 1;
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
        /// v2 only: logical / port / network / regex rules (§3.6).
        Complex = 8,
    }

    /// Number of sections a v1 file MUST contain.
    pub const SECTION_COUNT_V1: u32 = 7;
    /// Number of sections a v2 file MUST contain.
    pub const SECTION_COUNT_V2: u32 = 8;

    pub const KEYWORD_ENTRY_SIZE: usize = 16;
    pub const IPV4_ENTRY_SIZE: usize = 16;
    pub const IPV6_ENTRY_SIZE: usize = 40;
    pub const ACTION_ENTRY_SIZE: usize = 8;
    pub const COMPLEX_ENTRY_SIZE: usize = 24;

    /// `COMPLEX` entry flag: the program has an IP leaf without `no-resolve`
    /// (the rule takes part in `p_r`).
    pub const COMPLEX_FLAG_RESOLVING_IP: u32 = 1;
    /// All flag bits a reader understands; any other bit rejects the file.
    pub const COMPLEX_FLAGS_KNOWN: u32 = COMPLEX_FLAG_RESOLVING_IP;

    /// Evaluation stack depth (fixed-size array on the lookup path).
    pub const COMPLEX_MAX_STACK: usize = 32;
    /// Maximum bytes in one rule's program.
    pub const COMPLEX_MAX_PROGRAM_LEN: usize = 8192;
    /// Maximum number of `COMPLEX` entries in one file.
    pub const COMPLEX_MAX_RULES: u32 = 16_384;
    /// Maximum number of regex leaves in one file.
    pub const COMPLEX_MAX_REGEX: usize = 2048;
    /// Maximum bytes of one regex pattern.
    pub const COMPLEX_MAX_REGEX_LEN: usize = 1024;

    /// Program opcodes (§3.6). Leaves push one bool; operators pop and push.
    pub mod op {
        pub const AND: u8 = 0x01;
        pub const OR: u8 = 0x02;
        pub const NOT: u8 = 0x03;
        /// `u16` len + bytes (lowercase ASCII).
        pub const DOMAIN: u8 = 0x10;
        pub const DOMAIN_SUFFIX: u8 = 0x11;
        pub const DOMAIN_KEYWORD: u8 = 0x12;
        /// `u16` len + UTF-8 pattern, compiled at load with `regex-lite`.
        pub const DOMAIN_REGEX: u8 = 0x13;
        /// `u8` flags (bit 0 = no-resolve) + 4 B address + `u8` prefix.
        pub const IP_CIDR4: u8 = 0x20;
        /// `u8` flags (bit 0 = no-resolve) + 16 B address + `u8` prefix.
        pub const IP_CIDR6: u8 = 0x21;
        /// `u16` count + count x (`u16` lo, `u16` hi), inclusive.
        pub const DST_PORT: u8 = 0x30;
        /// `u8`: 1 = TCP, 2 = UDP.
        pub const NETWORK: u8 = 0x31;
        /// `u16` len + bytes, exact and case-sensitive.
        pub const PROCESS_NAME: u8 = 0x40;
        /// `u16` len + bytes, `*` wildcard, ASCII case-insensitive.
        pub const USER_AGENT: u8 = 0x41;
    }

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
    assert!(format::SECTION_COUNT_V2 as usize <= format::SECTION_SLOTS);
};
