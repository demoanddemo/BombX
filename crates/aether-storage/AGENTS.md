# aether-storage — crate rules (control plane only)

Normative spec: SPEC §5.4, §5.8.

- SQLite via `rusqlite` (bundled). Migrations are versioned and tested from an empty DB and from each previous version.
- User override rules live in their own table and are never touched by subscription refresh.
- `LogRedactor`: the field list in SPEC §5.4 is the minimum. Tests seed known secrets into every supported format and assert none survive.
- Secrets (E2EE master key, credentials) are never stored in SQLite; they go to the OS keychain through the shell.
- E2EE (M4) is blocked until OPEN_QUESTIONS Q9 is answered and an ADR is accepted.
