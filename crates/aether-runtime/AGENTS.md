# aether-runtime — crate rules

`runtime.bin` schema shared by the writer (`aether-ir`, control plane) and the reader (`aether-engine`, data plane). See ADR-0004 and SPEC §5.1.

- Types plus postcard encode/decode **only**: no parsers, no file or network I/O, no SQLite, no YAML.
- Dependencies allowed: `serde`, `postcard`, `thiserror`. Anything else needs an ADR (this crate lands in the iOS tunnel).
- The file starts with `MAGIC`, `SCHEMA_VERSION`, `generation`; decoding MUST reject a mismatch with an error, never panic.
- Any breaking schema change bumps `SCHEMA_VERSION` and adds a round-trip test.
- `#![deny(clippy::indexing_slicing)]` stays at the top of `lib.rs` (gate-checked).
