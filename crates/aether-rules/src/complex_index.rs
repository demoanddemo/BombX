//! Load-time prefilter for the `COMPLEX` section (ADR-0012, ARULE_FORMAT §4.5).
//!
//! Built once when a file is loaded (allocation is allowed there). At lookup
//! time it narrows the entries that must be evaluated, without allocating:
//!
//! - every entry has a *field mask*: input fields its program cannot be true
//!   without (an `AND` needs all of its children's fields, an `OR` only the
//!   ones all children share, a `NOT` none);
//! - an entry whose program can only be true for one exact host, or for hosts
//!   under one suffix, is filed under that host / suffix and is only visited
//!   when the connection's host could match;
//! - every other entry is in the `unguarded` list.
//!
//! Each guard and mask is a necessary condition, so skipping an entry never
//! changes the result of first-match evaluation.

use std::collections::HashMap;

/// Field-mask bits.
pub(crate) const NEED_HOST: u8 = 1;
pub(crate) const NEED_IP: u8 = 2;
pub(crate) const NEED_PORT: u8 = 4;
pub(crate) const NEED_NETWORK: u8 = 8;
pub(crate) const NEED_PROCESS: u8 = 16;
pub(crate) const NEED_USER_AGENT: u8 = 32;

/// Host condition an entry cannot be true without.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Guard {
    /// The lowercased host equals this.
    Exact(Vec<u8>),
    /// The lowercased host equals this or ends with `.` + this.
    Suffix(Vec<u8>),
}

/// Necessary conditions of one (sub)expression.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Need {
    pub mask: u8,
    pub guard: Option<Guard>,
}

impl Need {
    pub fn leaf(mask: u8, guard: Option<Guard>) -> Self {
        Self { mask, guard }
    }

    /// Both must hold: union of fields, the more selective guard.
    pub fn and(a: Self, b: Self) -> Self {
        let guard = match (a.guard, b.guard) {
            (Some(Guard::Exact(x)), _) | (_, Some(Guard::Exact(x))) => Some(Guard::Exact(x)),
            (Some(Guard::Suffix(x)), Some(Guard::Suffix(y))) => {
                Some(Guard::Suffix(if y.len() > x.len() { y } else { x }))
            }
            (g @ Some(_), None) | (None, g @ Some(_)) => g,
            (None, None) => None,
        };
        Self {
            mask: a.mask | b.mask,
            guard,
        }
    }

    /// Either may hold: only the fields both need, no guard.
    pub fn or(a: &Self, b: &Self) -> Self {
        Self {
            mask: a.mask & b.mask,
            guard: None,
        }
    }
}

/// One validated `COMPLEX` entry, decoded once at load.
#[derive(Debug, Clone, Copy)]
pub(crate) struct CxEntry {
    pub priority: u32,
    pub action_id: u32,
    /// Program range relative to the start of the section.
    pub prog_off: usize,
    pub prog_len: usize,
    pub need_mask: u8,
}

/// A regex leaf compiled at load, with an optional required literal.
pub(crate) struct RegexLeaf {
    /// Byte offset of the leaf's opcode inside the section.
    pub offset: usize,
    pub regex: regex_lite::Regex,
    pub required_literal: Option<Box<[u8]>>,
}

#[derive(Default)]
pub(crate) struct ComplexIndex {
    pub entries: Vec<CxEntry>,
    pub unguarded: Vec<u32>,
    pub exact: HashMap<Box<[u8]>, Vec<u32>>,
    pub suffix: HashMap<Box<[u8]>, Vec<u32>>,
    /// Sorted by `offset`.
    pub regexes: Vec<RegexLeaf>,
}

impl ComplexIndex {
    pub fn push(&mut self, entry: CxEntry, guard: Option<Guard>) {
        let idx = self.entries.len() as u32;
        self.entries.push(entry);
        match guard {
            Some(Guard::Exact(k)) => self.exact.entry(k.into()).or_default().push(idx),
            Some(Guard::Suffix(k)) => self.suffix.entry(k.into()).or_default().push(idx),
            None => self.unguarded.push(idx),
        }
    }

    pub fn regex(&self, offset: usize) -> Option<&RegexLeaf> {
        let i = self
            .regexes
            .binary_search_by_key(&offset, |r| r.offset)
            .ok()?;
        self.regexes.get(i)
    }
}

/// ASCII case-insensitive substring test (`needle` is lowercase).
pub(crate) fn contains(hay_lower: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    hay_lower.windows(needle.len()).any(|w| w == needle)
}
