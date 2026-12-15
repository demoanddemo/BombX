# aether-ir — crate rules (control plane only)

Normative spec: SPEC §5.1. Fixtures: `test-fixtures/subscriptions/` + `manifest.json`.

- Per-entry fault tolerance is the core requirement: one bad node, group, or rule produces a `ParseWarning` (facade `ParseWarningCode`), never a whole-import failure, never a panic. Only an unrecognizable or unparsable *document* returns `ParseFailed`.
- Warning `index` semantics per format are defined in SPEC §5.1; tests assert them through `manifest.json`.
- Rules keep source order (order = priority). Unsupported rule kinds are kept as `Unsupported { raw }`; the compiler warns, not the parser.
- Detour cycles → `CircularDetour` with the full cycle path in the message.
- Writes `runtime.bin` through `aether-runtime` types only.
- Every bug fix adds a fixture file and a manifest entry first (red), then the fix (green).
- `tests/fixtures.rs` iterates `manifest.json`; fuzz targets live in `fuzz/` (one per format entry point).
- `#![deny(clippy::indexing_slicing)]` stays (gate-checked). Never log raw node lines: they contain credentials.
