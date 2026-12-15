# aether-rules — crate rules

Normative spec: `docs/ARULE_FORMAT.md` (layout, semantics, validation, tests). Background: ADR-0001.

- Feature `compiler` = control plane; feature `mmap-reader` = data plane. The reader MUST NOT depend on anything only the compiler needs (gate: `check_feature_isolation.sh`).
- The constants in `src/lib.rs::format` mirror ARULE_FORMAT byte for byte. Change them only together with the doc and an ADR; the `const` block enforces header self-consistency at build time.
- Lookup path: zero heap allocation; domain reversal in a stack buffer of at most 256 bytes; integers via `from_le_bytes`; no pointer casts.
- The only `unsafe` is the `Mmap::map` call, with a `// SAFETY:` comment explaining the immutable-file invariant (SPEC §5.7).
- Validate everything listed in ARULE_FORMAT §7 before trusting any offset.
- Required tests: `priority_vectors`, `oracle_equivalence` (against `reference::NaiveMatcher`, test-only), `corrupt_files`, fuzz `arule_load`, example `arule_bench` (JSON output).
