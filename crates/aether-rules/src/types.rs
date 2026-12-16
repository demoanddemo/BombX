//! Shared types, errors, header structures, and zero-allocation domain helpers
//! for `rules.arule` v1 / v2 (docs/ARULE_FORMAT.md).

use std::net::IpAddr;

use thiserror::Error;

use crate::format::{ActionKind, SectionKind};

/// Resolved routing action stored in the `ACTIONS` section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Action {
    Direct,
    Reject,
    RejectDrop,
    ProxyGroup(u32),
}

impl Action {
    /// Encodes `(kind, group_index)` per `ARULE_FORMAT.md §3.5`.
    #[must_use]
    pub const fn to_raw(self) -> (u8, u32) {
        match self {
            Self::Direct => (ActionKind::Direct as u8, 0),
            Self::Reject => (ActionKind::Reject as u8, 0),
            Self::RejectDrop => (ActionKind::RejectDrop as u8, 0),
            Self::ProxyGroup(idx) => (ActionKind::ProxyGroup as u8, idx),
        }
    }

    /// Decodes `(kind, group_index)` per `ARULE_FORMAT.md §3.5`.
    pub fn from_raw(kind: u8, group_index: u32) -> Result<Self, AruleError> {
        match kind {
            0 if group_index == 0 => Ok(Self::Direct),
            1 if group_index == 0 => Ok(Self::Reject),
            2 if group_index == 0 => Ok(Self::RejectDrop),
            3 => Ok(Self::ProxyGroup(group_index)),
            _ => Err(AruleError::InvalidActionTable(format!(
                "invalid action entry kind={kind} group_index={group_index}"
            ))),
        }
    }
}

/// A winning rule match result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MatchHit {
    /// 0-based priority of the winning rule, or `NO_PRIORITY` (`u32::MAX`) if default.
    pub priority: u32,
    pub action_id: u32,
    pub action: Action,
}

/// Transport of a connection, for `NETWORK` leaves.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Network {
    Tcp,
    Udp,
}

/// Everything the matcher may look at for one connection (ARULE_FORMAT §4.1).
///
/// A field that is `None` is unknown: every leaf that needs it evaluates to
/// false (and `NOT` of that leaf to true), as in mihomo.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct MatchInput<'a> {
    pub host: Option<&'a str>,
    /// Real destination IP known before matching (`None` for Fake-IP flows).
    pub dst_ip: Option<IpAddr>,
    pub dst_port: Option<u16>,
    pub network: Option<Network>,
    pub process: Option<&'a str>,
    pub user_agent: Option<&'a str>,
}

impl<'a> MatchInput<'a> {
    /// Input with only host and IP, as the v1 `decide(host, ip)` takes.
    #[must_use]
    pub const fn host_ip(host: Option<&'a str>, dst_ip: Option<IpAddr>) -> Self {
        Self {
            host,
            dst_ip,
            dst_port: None,
            network: None,
            process: None,
            user_agent: None,
        }
    }
}

/// Decision returned by the first-stage matcher (ARULE_FORMAT §4.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchDecision {
    /// Final decision without DNS resolution.
    Decided(MatchHit),
    /// Caller should resolve `host` to an IP and then call `decide_after_resolve`.
    NeedResolve(MatchHit),
}

/// Decoded section descriptor from the 256-byte file header (§2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SectionSlot {
    pub kind: SectionKind,
    pub entry_count: u32,
    pub offset: u32,
    pub length: u32,
}

/// Decoded 256-byte `rules.arule` v1 header (§2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AruleHeader {
    pub file_size: u64,
    pub generation: u64,
    pub rule_count: u32,
    pub action_count: u32,
    pub final_priority: u32,
    pub final_action_id: u32,
    pub first_resolving_ip_priority: u32,
    pub section_count: u32,
    pub checksum: [u8; 32],
    /// Section slots in table order. A v1 file has no `COMPLEX` section: its
    /// eighth slot reads as `COMPLEX` with zero entries, offset and length.
    pub sections: [SectionSlot; 8],
}

/// Machine-readable reason a rule was skipped or altered at compile time (§5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CompileWarningCode {
    UnsupportedRuleType,
    UnsupportedMatcher,
    DeadRuleAfterMatch,
    UnknownTarget,
    GeoDataUnavailable,
    EmptyRuleSet,
    /// Compiled, but contains a `PROCESS-NAME` / `USER-AGENT` leaf whose field
    /// is often unknown at match time (iOS TUN, HTTPS); an unknown field makes
    /// the leaf false (M4.6, ARULE_FORMAT §5).
    ApproximateMatch,
}

/// Non-fatal diagnostic emitted by the `rules.arule` compiler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompileWarning {
    pub rule_index: u32,
    pub code: CompileWarningCode,
    pub detail: String,
}

/// Expanded entry inside a `GEOSITE` database (when configured).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GeoSiteEntry {
    Full(String),
    Domain(String),
    Keyword(String),
    Regexp(String),
}

/// Boolean expression of a `COMPLEX` rule (ARULE_FORMAT §3.6, §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleExpr {
    And(Vec<RuleExpr>),
    Or(Vec<RuleExpr>),
    Not(Box<RuleExpr>),
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    DomainRegex(String),
    IpCidr {
        cidr: String,
        no_resolve: bool,
    },
    /// Inclusive `(lo, hi)` ranges; a single port is `(p, p)`.
    DstPort(Vec<(u16, u16)>),
    Network(Network),
    ProcessName(String),
    UserAgent(String),
}

/// Top-level ordered source rule fed into the `rules.arule` compiler.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceRule {
    DomainExact {
        domain: String,
        target: String,
    },
    DomainSuffix {
        suffix: String,
        target: String,
    },
    DomainKeyword {
        keyword: String,
        target: String,
    },
    IpCidr {
        cidr: String,
        target: String,
        no_resolve: bool,
    },
    GeoIp {
        code: String,
        target: String,
        no_resolve: bool,
    },
    GeoSite {
        code: String,
        target: String,
    },
    /// `IP-ASN`: expanded like `GEOIP` from `CompileOptions::asn` (ARULE_FORMAT §5).
    IpAsn {
        asn: u32,
        target: String,
        no_resolve: bool,
    },
    RuleSet {
        name: String,
        target: String,
    },
    /// `AND` / `OR` / `NOT`, `DST-PORT`, `NETWORK`, `DOMAIN-REGEX`,
    /// `PROCESS-NAME`, `USER-AGENT`: stored in the `COMPLEX` section (v2).
    Complex {
        expr: RuleExpr,
        target: String,
    },
    Final {
        target: String,
    },
    Unsupported {
        raw: String,
    },
}

/// Errors produced when compiling or validating/loading `rules.arule`.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum AruleError {
    #[error("file too small: {actual} bytes (minimum {minimum})")]
    FileTooSmall { actual: usize, minimum: usize },

    #[error("file size mismatch: header says {header}, actual is {actual}")]
    FileSizeMismatch { header: u64, actual: usize },

    #[error("invalid magic: {0:?}")]
    InvalidMagic([u8; 4]),

    #[error("unsupported format version: {0}")]
    UnsupportedVersion(u16),

    #[error("invalid header size: {0}")]
    InvalidHeaderSize(u16),

    #[error("BLAKE3 checksum mismatch")]
    ChecksumMismatch,

    #[error("invalid section count: {0}")]
    InvalidSectionCount(u32),

    #[error("invalid section kind: {0}")]
    InvalidSectionKind(u32),

    #[error("duplicate section kind: {0:?}")]
    DuplicateSectionKind(SectionKind),

    #[error("invalid section bounds for {kind:?}: offset={offset}, length={length}")]
    InvalidSectionBounds {
        kind: SectionKind,
        offset: u32,
        length: u32,
    },

    #[error("overlapping sections in header")]
    OverlappingSections,

    #[error("invalid section length for {kind:?}: length={length}, entry_count={entry_count}")]
    InvalidSectionLength {
        kind: SectionKind,
        length: u32,
        entry_count: u32,
    },

    #[error("invalid KEYWORDS section: {0}")]
    InvalidKeywordsSection(String),

    #[error("invalid IP section: {0}")]
    InvalidIpSection(String),

    #[error("invalid ACTIONS section: {0}")]
    InvalidActionTable(String),

    #[error("action_id {action_id} out of range (action_count={action_count})")]
    InvalidActionId { action_id: u32, action_count: u32 },

    #[error("invalid COMPLEX section: {0}")]
    InvalidComplexSection(String),

    #[error("invalid DOMAIN_FST section: {0}")]
    InvalidFst(String),

    #[error("generation mismatch: expected {expected}, found {found}")]
    GenerationMismatch { expected: u64, found: u64 },

    #[error("I/O error: {0}")]
    Io(String),

    #[error("compile failed: {0}")]
    CompileFailed(String),
}

/// Maximum normalized domain length accepted by the stack-buffer matcher (§4.3).
pub const MAX_DOMAIN_LEN: usize = 256;

/// Stack buffer size: 1-byte FST prefix (`b'E'` / `b'S'`) + [`MAX_DOMAIN_LEN`].
pub const REVERSED_KEY_BUF_LEN: usize = 1 + MAX_DOMAIN_LEN;

/// Normalizes `host` (trims whitespace, strips trailing dots, lowercases ASCII)
/// and reverses its dot-separated labels into `buf` with `prefix` at byte 0.
///
/// Zero heap allocations. Returns `Some(total_len)` on success, or `None` if
/// the domain is empty, exceeds 256 bytes, or has empty labels (e.g. `a..b`).
#[must_use]
pub fn write_reversed_domain_key(
    host: &str,
    prefix: u8,
    buf: &mut [u8; REVERSED_KEY_BUF_LEN],
) -> Option<usize> {
    let trimmed = host.trim().trim_end_matches('.');
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_DOMAIN_LEN {
        return None;
    }

    *buf.first_mut()? = prefix;

    let mut write_pos = 1usize;
    let mut end = bytes.len();
    let mut first_label = true;

    while end > 0 {
        // Find previous '.' in bytes[..end] without indexing.
        let mut start = end;
        while start > 0 {
            if bytes.get(start - 1) == Some(&b'.') {
                break;
            }
            start -= 1;
        }
        let label = bytes.get(start..end)?;
        if label.is_empty() {
            return None;
        }
        if !first_label {
            let dot_slot = buf.get_mut(write_pos)?;
            *dot_slot = b'.';
            write_pos += 1;
        }
        first_label = false;

        for &b in label {
            let slot = buf.get_mut(write_pos)?;
            *slot = b.to_ascii_lowercase();
            write_pos += 1;
        }

        if start == 0 {
            break;
        }
        end = start - 1;
        // Reject leading dot (e.g. `.example.com`).
        if end == 0 {
            return None;
        }
    }

    Some(write_pos)
}

/// Zero-allocation ASCII case-insensitive substring check of `needle_lower`
/// inside normalized `host` (trimmed, trailing `.` stripped).
#[must_use]
pub fn host_contains_keyword_ci(host: &str, needle_lower: &[u8]) -> bool {
    let hay = host.trim().trim_end_matches('.').as_bytes();
    let nlen = needle_lower.len();
    if nlen == 0 || nlen > hay.len() {
        return false;
    }
    let max_start = hay.len() - nlen;
    let mut i = 0usize;
    while i <= max_start {
        let mut matched = true;
        let mut j = 0usize;
        while j < nlen {
            let hb = hay.get(i + j).map(u8::to_ascii_lowercase);
            let nb = needle_lower.get(j).copied();
            if hb != nb {
                matched = false;
                break;
            }
            j += 1;
        }
        if matched {
            return true;
        }
        i += 1;
    }
    false
}

/// Zero-allocation `USER-AGENT` wildcard match: `*` matches any run of bytes,
/// everything else compares ASCII case-insensitively.
#[must_use]
pub fn user_agent_matches(pattern: &[u8], ua: &[u8]) -> bool {
    let (mut p, mut u) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None;
    while u < ua.len() {
        let pc = pattern.get(p).copied();
        let uc = ua.get(u).copied();
        match (pc, uc) {
            (Some(b'*'), _) => {
                star = Some((p, u));
                p += 1;
            }
            (Some(a), Some(b)) if a.eq_ignore_ascii_case(&b) => {
                p += 1;
                u += 1;
            }
            _ => match star {
                Some((sp, su)) => {
                    p = sp + 1;
                    u = su + 1;
                    star = Some((sp, su + 1));
                }
                None => return false,
            },
        }
    }
    while pattern.get(p) == Some(&b'*') {
        p += 1;
    }
    p == pattern.len()
}
