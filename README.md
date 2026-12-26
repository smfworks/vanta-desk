<p align="center"><img src="docs/assets/vanta-desk-hero.jpg" alt="Vanta Desk — Clean-Room Cross-Platform Computer-Use Engine" width="100%"></p>

# Vanta Desk

**Vanta Desk** is a clean-room, cross-platform computer-use engine written in Rust. It lets an AI agent or human operator observe a desktop, inspect its accessibility tree, and execute actions across Computer, Browser, and Terminal planes under deny-by-default scopes, observation-bound freshness checks, exact-argument approvals, and a tamper-evident audit log.

One native binary per OS and architecture (`linux`, `macos`, `windows` × `amd64`/`arm64`) — no Python runtime, no PyInstaller bundles, and no mandatory Docker, WSL2, or VM wrapper.

## Deployment Modes

- **Standalone mode:** Run `vanta-desk` directly on a host with MCP stdio (`vanta-desk mcp serve`), the built-in evidence-gated agent loop (`vanta-desk agent run`), and CLI controls so any external agent can drive it.
- **Vanta Prime integrated mode:** Plugs into Vanta Prime as a `vanta.desk/v1` extension while keeping Vanta Prime's 17 core selectors untouched, reusing exact-argument approvals, and anchoring redacted observation hashes into the audit chain.

## Security Model

- **Models propose, runtime decides:** Every action passes session validity, deny-by-default scope checks (14 scopes, all `Off` by default), observation freshness checks, sensitive-surface guards, and exact-argument HMAC approvals before dispatch.
- **Observation-bound GUI & Browser actions:** Every GUI or browser action cites an `observation_id`. Stale focus, moved/changed targets, expired snapshots, password fields, or protected apps are rejected before input is synthesized.
- **Write-ahead journal (reconcile, never blind replay):** Every intent is committed to SQLite WAL before dispatch. After a crash, `in_flight` actions transition to `uncertain` so the runtime verifies via a fresh observation rather than replaying side effects.
- **Tamper-evident audit log:** Every decision and execution appends to a SHA-256 hash-chained audit log that detects edits and interior deletions. Detecting removal of a valid trailing suffix requires an independently trusted chain head.

## Quickstart

```bash
# Format, lint, and run all workspace tests (including JSON Schema validation)
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace

# Run the CLI
cargo run --bin vanta-desk -- version
cargo run --bin vanta-desk -- doctor
cargo run --bin vanta-desk -- conformance

# Run the evidence-gated agent loop in deterministic mock mode
cargo run --bin vanta-desk -- agent run --mock --goal "Click save button"

# Probe a local Chromium/Chrome CDP endpoint (loopback-only by default)
cargo run --bin vanta-desk -- browser probe --endpoint http://127.0.0.1:9222

# Start the standards-compliant MCP stdio server (fail-closed by default)
cargo run --bin vanta-desk -- mcp serve
```

## Workspace Layout

- `crates/vanta-desk-protocol` — `vanta.desk/v1` protocol types, canonical JSON hashing, capability scopes, error codes, and Draft 2020-12 JSON Schema verification.
- `crates/vanta-desk-journal` — SQLite WAL write-ahead action journal, crash recovery (`in_flight` -> `uncertain`), and SHA-256 hash-chained audit log.
- `crates/vanta-desk-secrets` — Zeroizing `SecretValue`, secret redaction, OS keychain integration, and in-memory secret store.
- `crates/vanta-desk-core` — Platform adapter traits, observation freshness & staleness guard, exact-argument approval authority, runtime executor, and shared conformance suite.
- `crates/vanta-desk-terminal` — Governed PTY/ConPTY terminal plane with cwd allowlists, env scrubbing, timeouts, output redaction, and mid-stream cancellation.
- `crates/vanta-desk-linux` — Linux Computer plane (Wayland Portal/PipeWire/EIS, Hyprland IPC, X11 fallback, AT-SPI2, sensitive-surface redaction).
- `crates/vanta-desk-macos` — macOS Computer plane (CoreGraphics/ScreenCaptureKit, AXUIElement, CGEvent, TCC fail-closed checks, Retina scaling).
- `crates/vanta-desk-windows` — Windows Computer plane (GDI `BitBlt` display capture, UI Automation, `SendInput`, UIPI/Secure Desktop guards).
- `crates/vanta-desk-browser` — Pure-Rust CDP Browser plane (loopback guard, URL/domain policy, password DOM/PNG redaction, RFC 6455 WebSocket client & mock CDP server).
- `crates/vanta-desk-router` — OpenAI-compatible host model router (local loopback & cloud providers, secret redaction, token/step/latency budgets, 429/5xx retries, mock provider).
- `crates/vanta-desk-agent` — Evidence-gated Observe -> Plan -> Policy -> Approve -> Act -> Verify agent loop with stale-observation rejection, HITL seam, loop detector, and audit verification.
- `crates/vanta-desk-mcp` — Standards-compliant MCP JSON-RPC 2.0 stdio server exposing 7 policy-gated Vanta Desk tools.
- `crates/vanta-desk-gateway` — Pure-Rust `vanta.desk/v1` loopback HTTP/1.1 + SSE gateway daemon with Bearer auth, Live View console, and HITL Approval Cards.
- `crates/vanta-desk-bench` — Deterministic 6-task cross-platform benchmark harness reporting run count, spread (min/p50/p95/max), and limiter.
- `crates/vanta-desk-mock` — Deterministic in-memory mock adapter with fault injection for cross-platform testing.
- `crates/vanta-desk` — Native CLI binary (`version`, `doctor`, `observe`, `conformance`, `audit`, `terminal`, `browser`, `agent`, `mcp`, `serve`, `bench`).
- `schemas/v1/` — Normative JSON Schema Draft 2020-12 definitions.
- `docs/ARCHITECTURE.md` — Full clean-room architecture specification.
- `docs/BROWSER-AND-MCP.md` — Browser CDP guardrails, host model router, evidence-gated agent loop, and MCP client integration guide.
- `docs/RELEASE-AND-INTEGRATION.md` — Vanta Prime `vanta.desk/v1` gateway integration, Live View & Approval Cards, benchmark methodology, and signed release verification.

## Roadmap

- **Slice 0 (shipped):** Workspace scaffold, `vanta.desk/v1` protocol & JSON Schemas, SQLite WAL journal & hash-chained audit log, observation guard & approval validator, mock adapter, conformance suite, 6-target CI matrix.
- **Slice 1 (shipped):** Terminal plane (PTY + ConPTY), revocable session tokens, local approval prompts, OS keychains.
- **Slice 2 (shipped):** Linux Computer plane (Wayland Portal/PipeWire/EIS first, Hyprland, X11 fallback, AT-SPI2).
- **Slice 3 (shipped):** macOS Computer plane (CoreGraphics, AXUIElement, CGEvent, TCC guards).
- **Slice 4 (shipped):** Windows Computer plane (display capture, UI Automation, `SendInput`, UIPI/Secure Desktop guards).
- **Slice 5 (shipped):** Browser plane (pure-Rust direct CDP), host model router, evidence-gated agent loop, MCP stdio server.
- **Slice 6 (shipped):** Vanta Prime `vanta.desk/v1` loopback gateway daemon, Live View & Approval Cards console, native OS adapter wiring for `serve`/`mcp serve`, OSWorld-style benchmark harness, and signed 6-target release pipeline.

## License

MIT — Copyright (c) 2026 SMF Works. See [LICENSE](LICENSE).
