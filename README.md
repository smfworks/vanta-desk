<p align="center"><img src="docs/assets/vanta-desk-hero.jpg" alt="Vanta Desk — Clean-Room Cross-Platform Computer-Use Engine" width="100%"></p>

# Vanta Desk

**Vanta Desk** is a clean-room, cross-platform computer-use engine written in Rust. It lets an AI agent or human operator observe a desktop, inspect its accessibility tree, and execute actions across Computer, Browser, and Terminal planes under deny-by-default scopes, observation-bound freshness checks, exact-argument approvals, and a tamper-evident audit log.

One native binary per OS and architecture (`linux`, `macos`, `windows` × `amd64`/`arm64`) — no Python runtime, no PyInstaller bundles, and no mandatory Docker, WSL2, or VM wrapper.

## Deployment Modes

- **Standalone mode:** Run `vanta-desk` directly on a host with local loopback TLS/mTLS HTTPS, MCP (stdio & Streamable HTTP), and CLI controls so any external agent can drive it.
- **Vanta Prime integrated mode:** Plugs into Vanta Prime as a `vanta.desk/v1` extension while keeping Vanta Prime's 17 core selectors untouched, reusing exact-argument approvals, and anchoring redacted observation hashes into the audit chain.

## Security Model

- **Models propose, runtime decides:** Every action passes session validity, deny-by-default scope checks (14 scopes, all `Off` by default), observation freshness checks, sensitive-surface guards, and exact-argument HMAC approvals before dispatch.
- **Observation-bound GUI actions:** Every GUI action cites an `observation_id`. Stale focus, moved/changed targets, expired snapshots, password fields, or protected apps are rejected before input is synthesized.
- **Write-ahead journal (reconcile, never blind replay):** Every intent is committed to SQLite WAL before dispatch. After a crash, `in_flight` actions transition to `uncertain` so the runtime verifies via a fresh observation rather than replaying side effects.
- **Tamper-evident audit log:** Every decision and execution appends to a SHA-256 hash-chained audit log that detects modification, deletion, or chain breaks.

## Quickstart (Slice 0)

```bash
# Format, lint, and run all workspace tests (including JSON Schema validation)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Run the CLI
cargo run --bin vanta-desk -- version
cargo run --bin vanta-desk -- doctor
cargo run --bin vanta-desk -- conformance
```

## Workspace Layout

- `crates/vanta-desk-protocol` — `vanta.desk/v1` protocol types, canonical JSON hashing, capability scopes, error codes, and Draft 2020-12 JSON Schema verification.
- `crates/vanta-desk-journal` — SQLite WAL write-ahead action journal, crash recovery (`in_flight` -> `uncertain`), and SHA-256 hash-chained audit log.
- `crates/vanta-desk-core` — Platform adapter traits, observation freshness & staleness guard, exact-argument approval authority, runtime executor, and shared conformance suite.
- `crates/vanta-desk-mock` — Deterministic in-memory mock adapter with fault injection for cross-platform testing.
- `crates/vanta-desk` — Native CLI binary (`version`, `doctor`, `conformance`).
- `schemas/v1/` — Normative JSON Schema Draft 2020-12 definitions.
- `docs/ARCHITECTURE.md` — Full clean-room architecture specification.

## Roadmap

- **Slice 0 (current):** Workspace scaffold, `vanta.desk/v1` protocol & JSON Schemas, SQLite WAL journal & hash-chained audit log, observation guard & approval validator, mock adapter, conformance suite, 6-target CI matrix.
- **Slice 1:** Terminal plane (PTY + ConPTY), revocable session tokens, local approval prompts, OS keychains.
- **Slice 2:** Linux Computer plane (Wayland Portal/PipeWire/EIS first, X11 fallback, AT-SPI2).
- **Slice 3:** macOS Computer plane (ScreenCaptureKit, Accessibility, Keychain).
- **Slice 4:** Windows Computer plane (Windows Graphics Capture, UI Automation, `SendInput`, Credential Manager).
- **Slice 5:** Browser plane (direct CDP), host model router, evidence-gated loop, MCP server.
- **Slice 6:** Vanta Prime gateway integration, live view, approval cards, benchmark harness, signed releases.

## License

MIT — Copyright (c) 2026 SMF Works. See [LICENSE](LICENSE).
