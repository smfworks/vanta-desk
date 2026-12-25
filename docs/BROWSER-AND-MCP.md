# Browser CDP Plane, Host Model Router, Evidence-Gated Agent Loop & MCP Server

This document covers the Slice 5 components of **Vanta Desk**:

1. **Browser CDP Plane** (`crates/vanta-desk-browser`)
2. **Host Model Router** (`crates/vanta-desk-router`)
3. **Evidence-Gated Agent Loop** (`crates/vanta-desk-agent`)
4. **MCP Stdio Server** (`crates/vanta-desk-mcp` and `vanta-desk mcp serve`)

---

## 1. Browser CDP Plane (`vanta-desk-browser`)

Vanta Desk talks directly to Chromium-based browsers (Chrome, Chromium, Edge) over the **Chrome DevTools Protocol (CDP)** using a pure-Rust HTTP/1.1 + RFC 6455 WebSocket client built on `std::net::TcpStream`. This avoids OpenSSL/C-toolchain issues across all 6 release targets (`x86_64`/`aarch64` × Linux/macOS/Windows) and requires no external Playwright or Node.js runtime.

### Guardrails (Fail-Closed)

- **Loopback-only default:** CDP endpoints must resolve to `127.0.0.1`, `localhost`, or `[::1]`. Non-loopback endpoints are refused with `DESK_DOMAIN_NOT_ALLOWED` unless `allow_non_loopback` is explicitly opted in.
- **Scheme filtering:** Only `http://` and `https://` navigation URLs are allowed by default. Unsafe schemes (`file://`, `chrome://`, `chrome-extension://`, `javascript:`, `data:`, `about:`, `blob:`, `vbscript:`) are rejected fail-closed.
- **Domain allowlist & denylist:** Supports exact domain and wildcard (`*.example.com`) rules. When `domain_allowlist` is non-empty, any navigation outside the list is blocked with `DESK_DOMAIN_NOT_ALLOWED`.
- **Sensitive domains:** Auth, banking, and password-manager domains (e.g., `1password.com`, `bitwarden.com`, `accounts.google.com`, `login.microsoftonline.com`, `appleid.apple.com`, major banks) are automatically flagged as sensitive (`SensitiveState::ProtectedAppFocused`).
- **Password & credential redaction:** DOM inputs with `type="password"` or sensitive `autocomplete` tokens (`current-password`, `new-password`, `cc-number`, `cc-csc`, `one-time-code`) and password AX nodes have their values stripped to `[REDACTED]` and their bounding boxes painted solid black in captured PNG screenshots **before** `screen_hash` / `page_state_hash` is computed.
- **`Runtime.evaluate` disabled by default:** `BrowserAction::Eval` returns `DESK_SCOPE_DENIED` unless `BrowserPolicy::allow_eval = true` is explicitly configured.

### CLI Usage

```bash
# Read-only CDP discovery probe (/json/version and /json/list)
vanta-desk browser probe --endpoint http://127.0.0.1:9222
```

---

## 2. Host Model Router (`vanta-desk-router`)

`vanta-desk-router` provides an OpenAI-compatible `/v1/chat/completions` client and provider registry:

- **Local OpenAI-compatible endpoints:** Connects directly over loopback HTTP to local servers such as `llama.cpp`, Ollama, vLLM, or LM Studio (`http://127.0.0.1:<port>/v1/chat/completions`).
- **Cloud OpenAI-compatible endpoints:** Resolves API keys lazily via `vanta-desk-secrets::SecretStore` (OS keychain or memory store) or a configured environment variable name (e.g., `VANTA_DESK_API_KEY`). Keys are wrapped in `SecretValue` (zeroized on drop), never stored in config structs, never logged, and always scrubbed via `redact_secrets` from error messages and audit output.
- **Strict budgets:** `BudgetConfig` caps `max_steps`, `max_total_tokens`, and `max_latency_ms` fail-closed.
- **Retries:** Transient HTTP `429` and `5xx` responses retry with exponential backoff (`max_retries`, `base_backoff_ms`).
- **Offline testing:** `MockModelProvider` replays deterministic `ChatResponse` sequences for unit tests, integration tests, and CLI `--mock` dry-runs.

---

## 3. Evidence-Gated Agent Loop (`vanta-desk-agent`)

The built-in loop enforces the invariant **Observe -> Plan -> Policy Gate -> Approve -> Act -> Verify**:

1. **Evidence freshness gate:** Every mutating `act` call must cite the latest observation's `observation_id` and `screen_hash` (plus optional `window_hash` / `dom_hash`). Missing or stale citations fail closed with `DESK_STALE_OBSERVATION`, log the rejection to the audit chain, and force a fresh observation before re-planning.
2. **Policy & HITL approval seam:** Every action runs through `DeskRuntime`'s tri-state scope policy (`Off` / `Ask` / `Allow`). For `Ask` scopes, `AgentLoop` invokes the injectable `ApprovalHandler` trait (defaulting to fail-closed `DenyAllApprovalHandler` in non-interactive runs). When approved, an HMAC-SHA256 single-use approval token bound to `(action_type, args_sha256, observation_id, session_id)` is minted and verified by `DeskRuntime`.
3. **Loop & budget guards:** Enforces `max_steps`, canonicalized repeated-action loop detection (`max_repeated_actions`), wall-clock timeout (`max_wall_clock_ms`), and an atomic cancellation flag.
4. **Assessor verification gate:** Refuses task completion (`finish_task`) unless the model cites an existing `observation_id` captured during the current run.
5. **Hash-chained audit trail:** Every observation, stale rejection, approval decision, action result, and verification step is appended to the SQLite WAL SHA-256 audit journal and verified with `verify_audit_chain()`.

### CLI Usage

```bash
# Deterministic offline mock dry-run with full audit verification
vanta-desk agent run --mock --goal "Click save button"

# Run against a local OpenAI-compatible model server
vanta-desk agent run \
  --endpoint http://127.0.0.1:8080/v1/chat/completions \
  --model local-model \
  --max-steps 10 \
  --goal "Inspect desktop state"
```

---

## 4. MCP Stdio Server (`vanta-desk-mcp` + `vanta-desk mcp serve`)

Vanta Desk exposes a standards-compliant **Model Context Protocol (MCP) JSON-RPC 2.0** server over newline-delimited stdin/stdout (diagnostic logs go strictly to stderr).

### Supported Methods

- `initialize` (advertises protocol `2024-11-05` and `tools` capability)
- `notifications/initialized`
- `ping`
- `tools/list`
- `tools/call`

### Exposed Tools (7)

| Tool | Plane | Default Policy |
| --- | --- | --- |
| `desk_doctor` | Control | Read-only (allowed when `--allow-read-only=true`) |
| `desk_audit_verify` | Control | Read-only (allowed when `--allow-read-only=true`) |
| `desk_observe` | Computer | Deny-by-default (`--allow-observe`) |
| `desk_act` | Computer | Deny-by-default (`--allow-computer`) |
| `desk_terminal_exec` | Terminal | Deny-by-default (`--allow-terminal`) |
| `desk_browser_observe` | Browser | Deny-by-default (`--allow-browser`) |
| `desk_browser_act` | Browser | Deny-by-default (`--allow-browser`) |

**Security invariant:** MCP tools **never** self-approve actions. All tool calls route through `DeskRuntime`'s policy engine, secret redaction, and SHA-256 audit journal.

### Example MCP Client Configuration

```json
{
  "mcpServers": {
    "vanta-desk": {
      "command": "vanta-desk",
      "args": ["mcp", "serve", "--audit-db", "/path/to/vanta-desk-audit.db"]
    }
  }
}
```
