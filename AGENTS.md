# AGENTS.md — Project Aether

Always-loaded context. Kept short on purpose: the details live in `docs/` and are read **on demand**.
When this file and a spec disagree, the spec wins; record the conflict in `docs/OPEN_QUESTIONS.md`.

## 0. Start of every session
1. Read `STATUS.md` (current task, last gate result, next step, blockers).
2. Read only the spec sections the current task needs (map in §2). Do not read ahead into future milestones; do not build hooks "for later".
3. When working inside a crate, its `crates/<name>/AGENTS.md` also applies.

## 1. Red lines (one line each; normative text in the linked section)
- **Core-heavy, shell-thin**: no business logic in Swift / Dart / Kotlin. (SPEC §3)
- **Role isolation**: data-plane binaries never link `aether-ir`, `aether-storage`, SQLite, YAML, `reqwest`, jemalloc; the UI process never links `aether-engine`. Release artifacts are built per package, never with `--workspace`. Gate: `scripts/check_feature_isolation.sh`. (SPEC §3.2, ADR-0003)
- **iOS tunnel memory**: budgets in `budgets.toml` (`ios_tunnel_*`); read-only mmap rules; system allocator; constrained tokio per `aether_engine::limits`. (SPEC §5.3)
- **Facade contract** = `crates/aether-facade/src/lib.rs`; types stay in the UniFFI + FRB subset; no panic across FFI. (FACADE_API)
- **No per-packet FFI / IPC callbacks**; telemetry is aggregated and droppable. (IPC_PROTOCOL §4)
- **Never modify a published `shared/gen-*` file**; publish by write-temp + rename. (SPEC §5.7)
- **Rule semantics** = ordered first-match, exactly as `docs/ARULE_FORMAT.md` §4.
- **Privacy**: no bundled nodes / subscriptions / telemetry SDKs; secrets only in the OS keychain; redact before logging. (SPEC §5.4)

## 2. Where things are
| Need | File |
|---|---|
| Scope, non-goals, KPI measurement, architecture, per-crate rules, state ownership | `docs/SPEC.md` |
| `rules.arule` layout + matching semantics | `docs/ARULE_FORMAT.md` |
| IPC frames and messages | `docs/IPC_PROTOCOL.md` |
| Facade rules (method list: `docs/generated/FACADE_INDEX.md`) | `docs/FACADE_API.md` |
| Milestones, gate labels, owner prerequisites | `docs/MILESTONES.md` |
| Thresholds (numbers) | `budgets.toml` |
| Decisions / open questions | `docs/adr/`, `docs/OPEN_QUESTIONS.md` |
| Test data | `test-fixtures/` (see its README) |

## 3. Commands
```bash
./scripts/gates/baseline.sh            # must pass before every commit; CI runs it
./scripts/gates/m<N>.sh                # milestone gate: exit 0 PASS / 1 FAIL / 2 INCOMPLETE (not a pass)
./scripts/check_feature_isolation.sh   # role isolation only
python3 scripts/gen_facade_index.py    # the PostToolUse hook runs this after facade edits
cargo clippy -p aether-facade --no-default-features --features data-plane --all-targets -- -D warnings
```
Gate reports land in `target/gates/<gate>.txt`. Quote the RESULT line and exit code in `STATUS.md`.

## 4. Workflow
1. Milestones strictly in order. A milestone is done only when its gate exits 0 **and** the owner has signed every `[H]` item in `STATUS.md`. Never tick an `[H]` item yourself.
2. Starting a milestone: write `docs/plans/M<n>.md` from `docs/plans/TEMPLATE.md` (and `docs/plans/M<n>/gate_proposal.sh` if no gate script exists), then **stop for owner review**.
3. One task at a time; run `baseline.sh` after each task.
4. **Protected paths** (do not edit; propose changes in `OPEN_QUESTIONS.md`): `budgets.toml`, `scripts/gates/`, `scripts/lib/`, `scripts/check_feature_isolation.sh`, `scripts/gen_facade_index.py`, `docs/generated/`, `.claude/`, `.github/workflows/`.
5. **Never** make a gate pass by weakening a test, adding `#[ignore]`, lowering a threshold, or skipping a step. Report the failure in `STATUS.md` instead.
6. Every parser bug gets a regression fixture in `test-fixtures/` plus a manifest entry.
7. Stubs return `AetherError` (never `todo!()`); `unwrap` / `expect` / `panic!` are denied by workspace lints. Tests may `#[allow(...)]` them locally.

## 5. When the spec is silent, ambiguous, or contradictory
1. Add an entry to `docs/OPEN_QUESTIONS.md`: context, options, your recommended default.
2. If it touches a red line, the facade API, a file or wire format, or a budget: **stop and ask**.
3. Otherwise continue with your recommended default and mark it `(provisional, Qn)` in a code comment and in `STATUS.md`.
4. A significant design choice (crate selection, algorithm, format) gets an ADR in `docs/adr/` with status `Proposed`; only the owner sets `Accepted`.

## 6. End of every session (the Stop hook checks this)
Update `STATUS.md`: current milestone and task, what changed, last gate command with exit code, known failures, next step, questions raised.
