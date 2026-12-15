# aether-ipc — crate rules

Normative spec: `docs/IPC_PROTOCOL.md`. Constants in `src/lib.rs` mirror it.

- Feature `client` = control plane, `server` = data plane (the server must not pull client-only code).
- Check the length bounds before allocating; check the version byte before decoding; close on violations (no error frame for bad lengths).
- Every request carries an `id`; responses echo it; events carry no id.
- The telemetry queue is bounded (`TELEMETRY_QUEUE_FRAMES`), drops the oldest, and never blocks the caller. Response frames are never dropped.
- Cannot depend on `aether-facade` (the dependency points the other way): define protocol types here; the facade maps them.
- Required tests: IPC_PROTOCOL §5 (round-trip, bad lengths, version mismatch, slow consumer, fuzz `ipc_decode`).
