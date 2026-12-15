# aether-engine — crate rules (data plane only; runs inside the iOS tunnel)

Normative spec: SPEC §5.3, §5.7, §5.8. Memory budgets: `budgets.toml` (`ios_tunnel_*`).

- Design constants live in `src/lib.rs::limits`; reference them, never repeat literals.
- Never depend on `aether-ir`, `aether-storage`, SQLite, YAML, `reqwest`, or jemalloc (gate-checked).
- Forwarding path: no blocking, no unbounded queues, no per-packet allocation in steady state, no per-packet IPC or FFI.
- Telemetry: aggregate, bound to `limits::CONNECTION_RING_CAPACITY`, drop the oldest when full.
- Reload = switch to a new generation via an atomic pointer swap; on any validation failure keep serving the old generation.
- Failover only affects new connections; never reset existing ones.
- Fake-IP connections: match rules with the reverse-mapped host and `dst_ip = None` (ARULE_FORMAT §4.1).
- Before M2a: ADRs for the TCP stack and the DoH client (SPEC §8). Before M2c / M2d: TLS-stack and congestion-control ADRs.
