# Release Verification & Vanta Prime Integration Guide

This guide covers:
1. Running the **Vanta Prime `vanta.desk/v1` loopback gateway daemon** (with Live View & Approval Cards)
2. Running the **cross-platform benchmark harness** (`vanta-desk bench`) and reading scorecards
3. Verifying **signed 6-target release archives** (`SHA256SUMS.txt` and GitHub build-provenance attestations)

---

## 1. Vanta Prime `vanta.desk/v1` Loopback Gateway Daemon

Start the pure-Rust loopback HTTP/1.1 + SSE daemon:

```bash
# Recommended: provide an explicit 32+ byte Bearer token via environment variable
export VANTA_DESK_GATEWAY_TOKEN="$(openssl rand -hex 32)"
vanta-desk serve --bind 127.0.0.1:8787 --audit-db ./vanta-desk-audit.db
```

If `VANTA_DESK_GATEWAY_TOKEN` is unset, `vanta-desk serve` generates a fresh 32-byte CSPRNG hex token on startup and prints it once to `stderr`.

### Security Defaults (Fail-Closed)
- **Loopback-only bind:** Refuses non-loopback addresses (`0.0.0.0`, LAN IPs) unless `--allow-non-loopback` is explicitly passed.
- **Constant-time Bearer auth:** Every `POST /rpc` and `GET /events` request requires `Authorization: Bearer <token>` checked in constant time. Missing or invalid tokens return `401 Unauthorized`.
- **Minimal health check:** `GET /healthz` returns `{"status":"ok","protocol":"vanta.desk/v1"}` without leaking tokens, sessions, or screen content.
- **Deny-by-default sessions:** Every session created via `desk.session.create` starts with all 14 capability scopes `off` unless explicitly granted `allow` or `ask`.
- **Native OS adapter by default:** Both `vanta-desk serve` and `vanta-desk mcp serve` select the host's native Computer adapter (Linux Wayland/X11, macOS CoreGraphics/AX/CGEvent, Windows GDI `BitBlt`/UIA/SendInput). Pass `--mock` for deterministic offline testing.

### JSON-RPC 2.0 Methods (`POST /rpc`)

| Method | Purpose |
| --- | --- |
| `desk.doctor` | Host OS, arch, active adapter label, protocol version, active sessions, pending approvals |
| `desk.session.create` | Create a revocable capability-scoped session (deny-by-default) |
| `desk.session.list` | List currently active sessions (session id, caller, scopes, expiry; never bearer tokens) |
| `desk.session.revoke` | Immediately revoke a session and cancel any pending Approval Cards for that session |
| `desk.observe` | Return a redacted observation and broadcast it over SSE, or request Linux capture approval as described below |
| `desk.act` | Execute a policy-gated action; when policy is `ask`, creates a pending **Approval Card** and broadcasts `approval_requested` instead of executing |
| `desk.approvals.list` | List pending (or resolved) Approval Cards; automatically expires stale cards |
| `desk.approvals.resolve` | Resolve an action card (`approve` or `deny`), mint a single-use HMAC approval token on `approve`, optionally execute immediately (`execute: true`), and log to the SHA-256 audit chain |
| `desk.audit.verify` | Verify SQLite WAL SHA-256 hash chain integrity and monotonic row IDs |

### Live View & Approval Console (`GET /` + `GET /events`)

Open `http://127.0.0.1:8787/` in a local browser:
- Zero external CDN links, fonts, or scripts.
- Paste the gateway Bearer token into the header bar (held strictly in page memory; never written to browser storage or URL query strings).
- Streams live `observation`, `approval_requested`, `approval_resolved`, and `audit_event` Server-Sent Events over `GET /events`.
- Displays the latest redacted screenshot, pending Approval Cards with **Approve & Execute / Approve Token / Deny** actions, and live audit-chain verification status.

### One-time Linux screen capture without accessibility evidence

X11 and Wayland require accessibility evidence even for a blank desktop. If AT-SPI is unavailable, the native gateway can ask a human operator to authorize one full-screen capture. **Passwords and other sensitive content may be visible.** Close sensitive windows first. The backend still redacts detected private windows, protected applications and known password fields. Wayland compositor or portal consent may also be required.

1. Configure `VANTA_DESK_CAPTURE_OPERATOR_TOKEN` in the daemon environment before starting `serve`. Use a separate random secret such as 32 random bytes encoded as hex. Unset, short (under 32 bytes), whitespace-padded or gateway-identical credentials disable the fallback. Keep the operator credential and daemon environment inaccessible to agents. Use a trusted operator console outside agent control and a persistent `--audit-db` for audit retention across restarts.
2. Request `desk.observe` with `desk.screen.observe` set to `allow`. When evidence is missing the response contains `result.approval_card` with a unique ID, session, backend and 60-second deadline. No frame is returned at this stage.
3. Review the session and request in Live View. Choose **Approve one capture** or **Deny**, enter the separate operator token and confirm. The console clears the field before sending the decision. Each capture requires a fresh decision.

For direct JSON-RPC use, send the usual gateway bearer and the additional `X-Desk-Capture-Operator` header on the resolution request only. Use the pending card ID in this request.

```json
{"jsonrpc":"2.0","id":2,"method":"desk.approvals.resolve","params":{"approval_id":"<card-id>","decision":"approve","execute":true}}
```

Use `"decision":"deny"` to refuse. Approval executes immediately and returns `result.observation` only to the resolving operator. The frame stays out of shared SSE history and the action cache. Unknown sensitivity remains unknown. Accessibility trees still require `desk.accessibility.read` set to `allow`. The card cannot authorize input, follow-up captures or session changes.

The journal links the request, decision and successful observation by capture ID. Refusal, expiry, revocation, emergency stop and audit failure block delivery. An expired card is recorded when approvals are next listed or resolved. Direct adapter and MCP requests without the operator workflow remain closed when evidence is missing.

---

## 2. Benchmark Harness (`vanta-desk bench`)

Run the deterministic 6-task cross-platform benchmark suite covering all planes:

```bash
# Markdown scorecard (5 runs per task)
vanta-desk bench --runs 5 --format markdown

# JSON scorecard saved to disk
vanta-desk bench --runs 5 --format json --out scorecard.json
```

### Tasks Covered
1. `computer_observe_and_redaction` — observation SHA-256 hashing + sensitive-surface fail-closed guard
2. `policy_fail_closed_and_hitl` — deny-by-default `Off` scope enforcement + single-use HMAC approval token & replay rejection
3. `terminal_confinement_and_redaction` — PTY/ConPTY working-directory confinement + secret canary redaction
4. `browser_cdp_guardrails_and_redaction` — loopback/scheme/domain checks + password DOM/PNG redaction over loopback `MockCdpServer`
5. `agent_evidence_gated_multistep` — Observe -> Plan -> Policy -> HITL -> Act -> Verify loop completion + audit verification
6. `audit_chain_verification` — 50-event SQLite WAL SHA-256 hash-chain burst + full verification

### Reporting Standard
Every scorecard (CLI text, Markdown, and JSON) reports:
- **Run count** (`runs` per task and total runs)
- **Pass rate** (`passed / runs`)
- **Spread** (`min / p50 / p95 / max` in milliseconds)
- **Limiting factor** (`limiter` per task and overall `methodology_limiter`, making clear that the built-in harness measures in-process/loopback runtime overhead rather than real GUI compositor latency)

For full OSWorld VM benchmarking on disposable Linux/macOS/Windows VMs, run `vanta-desk serve` inside the disposable VM with the native OS adapter and record VM hardware, compositor, run count, spread, and limiter alongside every published score.

---

## 3. Verifying Signed 6-Target Releases

Every tagged release (`v*`) builds and packages all 6 targets via `.github/workflows/release.yml`:
- `x86_64-unknown-linux-gnu` (`.tar.gz`)
- `aarch64-unknown-linux-gnu` (`.tar.gz`)
- `x86_64-apple-darwin` (`.tar.gz`)
- `aarch64-apple-darwin` (`.tar.gz`)
- `x86_64-pc-windows-msvc` (`.zip`)
- `aarch64-pc-windows-msvc` (`.zip`)

### Step 1: Verify SHA-256 Checksum
```bash
sha256sum -c SHA256SUMS.txt --ignore-missing
```

### Step 2: Verify SLSA / Sigstore Build Provenance Attestation
```bash
gh attestation verify vanta-desk-v0.1.1-aarch64-apple-darwin.tar.gz \
  --repo smfworks/vanta-desk
```

Verification confirms the archive was built directly from the tagged commit in `smfworks/vanta-desk` by GitHub Actions without tampering.
