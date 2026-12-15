//! `runtime.bin` schema (see `docs/SPEC.md` §5.1 and ADR-0004).
//!
//! This crate exists so that `aether-engine` (data plane) can decode
//! `runtime.bin` without depending on `aether-ir`, which carries the YAML /
//! JSON subscription parsers. It MUST stay types-only: no parsers, no I/O
//! beyond decoding a byte slice, no SQLite.
//!
//! Milestone 1 adds the `RuntimeProfile` types and postcard encode/decode.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]

/// File magic for `runtime.bin`.
pub const MAGIC: [u8; 4] = *b"ARTB";

/// Bump on any breaking change to the encoded schema.
pub const SCHEMA_VERSION: u16 = 1;
