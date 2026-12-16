# ADR-0011: Pure-Rust Native Tailscale / Headscale Client in `aether-engine`

- **Status**: Proposed
- **Date**: 2026-12-17
- **Context**: Users need to reach home soft routers (OpenWrt / NAS / LAN subnets like `192.168.x.0/24`) and Tailscale peers (`100.64.0.0/10`) or Exit Nodes from cellular / CGNAT networks while simultaneously running standard proxy outbounds (e.g. Shadowsocks / VLESS / Trojan / Hysteria2) inside BombX's single iOS `NEPacketTunnelProvider`.
- **Constraints**:
  - iOS `PacketTunnel` Jetsam limit (`ios_tunnel_*` in `budgets.toml`, 50 MiB ceiling). Embedding Go `tsnet` would add a Go runtime + GC heap (~20–30 MiB) and break our pure-Rust single-runtime architecture.
  - Strict `data-plane` dependency isolation (`scripts/check_feature_isolation.sh`: no `reqwest`, `rusqlite`, YAML, or `aether-storage`).

## Decision
Implement a lightweight, pure-Rust Tailscale / Headscale client directly inside `crates/aether-engine/src/tailscale/`:
1. **Identity & Control (`keys.rs`, `noise_ts2021.rs`, `control.rs`)**:
   - Persistent X25519 `MachineKey`, `NodeKey`, and `DiscoKey` stored under `shared/state/tailscale_identity.json`.
   - Pure-Rust `Noise_IK_25519_ChaChaPoly_BLAKE2s` handshake (`x25519-dalek` + `blake2` + `chacha20poly1305`) over `POST /ts2021` (`Upgrade: tailscale-control-protocol`), carrying HTTP/2 (`h2`) requests for `/machine/register` (Auth Key) and `/machine/map` (`MapResponse`).
2. **DERP Relay & Multi-Peer WireGuard (`derp.rs`, `router.rs`)**:
   - Pure-Rust DERP-over-TLS (`Upgrade: DERP` + `crypto_box` NaCl Box handshake + `FrameSendPacket`/`FrameRecvPacket`) for CGNAT traversal and `always_derp` mode.
   - Reuses `aether-engine`'s existing `boringtun` WireGuard + `smoltcp` TCP/UDP stack to route `100.64.0.0/10`, advertised peer subnets (`use_subnets`), and optional `exit_node` peers over Direct UDP or DERP relay.
3. **Config & Status Bridge**:
   - `ControlPlaneFacade` atomically publishes `shared/state/tailscale.conf` (write-temp + rename, credentials redacted from logs).
   - `DataPlaneFacade` reads `tailscale.conf`, maintains the live `TailscaleManager`, and writes a redacted runtime snapshot (`shared/state/tailscale_status.json`: assigned `100.x.y.z`, peer list, advertised subnets, DERP region, last error) so the SwiftUI `Tailscale` settings screen displays live status without per-packet IPC.

## Consequences
- Zero Go runtime overhead; `PacketTunnel` memory stays well below 50 MiB.
- Works with both official `controlplane.tailscale.com` and self-hosted Headscale servers.
- Passes `scripts/check_feature_isolation.sh` with zero banned crates.
