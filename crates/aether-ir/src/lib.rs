//! Canonical IR and subscription parsers (control-plane only).
//!
//! Scope (Milestone 1): five input formats -> `ProfileIR`, per-node fault
//! tolerance (`ParseWarning`), dedup, detour cycle detection, and the
//! `runtime.bin` writer (schema lives in `aether-runtime`).
//!
//! Crate rules: `crates/aether-ir/AGENTS.md`.

#![forbid(unsafe_code)]
#![deny(clippy::indexing_slicing)]
