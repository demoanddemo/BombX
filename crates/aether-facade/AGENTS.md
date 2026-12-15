# aether-facade — crate rules

This crate's `src/lib.rs` **is** the cross-language contract. Rules and rationale: `docs/FACADE_API.md`. Generated index: `docs/generated/FACADE_INDEX.md` (the PostToolUse hook regenerates it; gates check freshness).

- Public types stay in the UniFFI + FRB subset (FACADE_API §1). From M0 on, both binding generators are the judge.
- Every fallible entry returns `Result<_, AetherError>` with a redacted message. Unimplemented methods return `AetherError::not_yet(..)`.
- Role-specific code sits behind `#[cfg(feature = "control-plane")]` / `#[cfg(feature = "data-plane")]`. Run the data-plane-only clippy before finishing: helpers used by one role become dead code in the other.
- Breaking changes after M0 need an ADR; additions are recorded in `STATUS.md`.
- No business logic here: it orchestrates the inner crates and maps types.
