# Vanta Desk — Clean-Room Architecture Specification

**Project:** Vanta Desk (`smfworks/vanta-desk`, binary `vanta-desk`)
**Status:** Accepted baseline (Slice 0), Dec 24, 2026
**License target:** MIT (SMF Works)
**Protocol version:** `vanta.desk/v1`
**Grounding:** the public NVIDIA/NOCA repository and docs audit (design ideas only), and the Vanta Prime source at `fa589ea` (integration seams).

> **Clean-room statement.** This is an original design. It uses only publicly described architectural ideas: proposal/authority separation, observation-bound actions, exact-action approvals, reconcile-don't-replay, host-held credentials, evidence-based completion, and a model-free "drive it yourself" mode. No NOCA source code, schema text, file layout, asset, or name is copied. The implementation must be written from this spec and public OS API documentation, not from NOCA sources. The result carries no Apache-2.0, MPL-2.0, or GPL/LGPL obligations from that project.

---

## 0. Naming and reading guide

### 0.1 Scope

A native computer-use engine that lets an AI agent (or a human) **see** a desktop, **read** its accessibility tree, and **act** on the screen, a browser, and a terminal, under deny-by-default policy, exact-argument approvals, and a tamper-evident audit log. It runs first-class on Linux (Wayland and X11), macOS, and Windows, on both `amd64` and `arm64`, with no mandatory container, VM, or service manager.

### 0.2 Name proposals

| # | Name | Why | Trade-off |
| --- | --- | --- | --- |
| 1 | **Vanta Desk** | Ties it to the Vanta Prime family; reads as "the desktop arm of Vanta". | Slightly implies it only works with Vanta Prime, though standalone mode is first-class. |
| 2 | **DeskEngine** | Generic and descriptive; neutral for standalone use by any agent. | Less distinctive; weaker brand link. |
| 3 | **Deskhand** | Short and friendly; suggests "hands on the desktop"; works standalone or integrated. | Needs a quick name/trademark availability check before publishing. |

The binary and CLI name is `vanta-desk`, and the protocol is `vanta.desk/v1`.

### 0.3 Terms

- **Host**: the machine running the engine daemon. In v1 the host is also the **target** desktop it controls. Remote targets over an authenticated channel are a post-v1 extension (§8).
- **Caller**: whatever drives the engine: an external coding agent, the built-in agent loop, a human at the CLI, or Vanta Prime.
- **Session**: a capability-scoped, revocable grant held by a caller.
- **Observation**: one captured snapshot of the desktop (image + accessibility tree + window list + hashes), identified by `observation_id`.
- **Plane**: one of Computer, Browser, Terminal.

---

## 1. Executive vision and dual deployment modes

### 1.1 Vision

Build a computer-use layer that is **safer by construction** and **native everywhere**:

1. **Models propose, the runtime decides.** Every action passes capability checks, observation freshness checks, sensitive-surface guards, and approval checks before any input reaches the OS.
2. **One native binary per OS and architecture.** No Python runtime, no PyInstaller bundles, no required Docker, WSL2, Multipass, systemd, or vendor sandbox runtime.
3. **Wayland first on Linux**, with X11 as the fallback, so modern compositors (Hyprland/wlroots, GNOME, KDE) are supported rather than excluded.
4. **Governed like Vanta Prime.** Deny-by-default scopes with the same Off / Ask me / Allow semantics, exact-argument approvals, secret redaction, and a hash-chained audit log with an external anchor.
5. **Any agent can drive it.** A clean HTTPS + MCP surface lets Claude Code, Codex, Grok CLI, or a custom agent use it without adopting our agent loop.

### 1.2 Where the design improves on the audited baseline

| Audited baseline weakness | This design |
| --- | --- |
| Linux targets are X11 only; Wayland desktops unsupported | Wayland-first capture and input via `xdg-desktop-portal` + PipeWire + RemoteDesktop/libei, X11 fallback (§3.2) |
| No native Windows operator; Windows only via WSL2 | Native Windows binary (`amd64` + `arm64`), Windows service / Scheduled Task lifecycle, Credential Manager (§2, §3.4) |
| Intel macOS has no managed runtime | macOS `arm64` and `amd64` both first-class; no container runtime needed (§3.3) |
| Requires Docker, OpenShell, a systemd user session, and Multipass for VMs | None required; containers and VMs are an optional isolation tier (§4.9) |
| Python controllers packaged with PyInstaller | Single Rust binary with thin OS FFI; optional Playwright driver only if later justified (§2, §3.6) |
| Unlinking a sandbox does not revoke its target token | Session revocation is checked on every request and every open stream; unlink/stop revokes immediately (§4.1) |
| Audit events recorded, but no tamper-evident chain | Hash-chained SQLite audit log with an external mode-`0600` anchor and verification (§4.5) |
| CLI/TUI only, no GUI | CLI plus the Vanta Prime web UI live view and approval cards (§1.4) |
| Apache-2.0 plus a large third-party notice set with open review items | MIT, small dependency set, license gate in CI (§2.5) |

### 1.3 Standalone Mode

`desk serve` starts one native daemon on the host:

- **Local HTTPS API** on loopback (default port chosen in Slice 0, configurable). TLS uses a locally generated certificate whose fingerprint the CLI prints and clients pin. Callers authenticate with a capability-scoped session token (§4.1). Optional **mTLS** for callers on another machine over a private network; non-loopback binds are off by default.
- **MCP server** on two transports: stdio (`desk mcp`, for agents that launch MCP servers as child processes) and Streamable HTTP on the same loopback listener (`/mcp`).
- **CLI** for humans: `desk observe`, `desk act`, `desk sessions ...`, `desk approve ...`, `desk audit verify`, `desk doctor`.
- **Local approval prompt**: when no UI is attached, "Ask me" decisions go to the controlling terminal or a small native OS dialog/notification; approvals can also be granted from the CLI.
- **Optional built-in agent loop** (`desk run "task"`) using the host model router (§3.11). Off unless a model alias is configured.
- **Lifecycle without a service manager**: runs in the foreground, or optionally registers as a systemd user unit (Linux), a launchd agent (macOS), or a per-user Scheduled Task / Windows Service (Windows). None is required.

This rebuilds the "any agent drives the controllers" idea natively, with policy, approvals, and audit always in the path. There is no mode that bypasses policy.

### 1.4 Vanta Prime Integrated Mode

The same daemon registers with a local Vanta Prime gateway as a **governed computer-use node**:

- **Transport.** Loopback HTTPS to the daemon, authenticated with a node credential stored in the OS keychain. The gateway never hands the daemon credential to a bot.
- **Discovery.** A new additive extension, `vanta.desk/v1`, advertised the same way `vanta.bots/v1` is advertised at `/api/bots/v1/capabilities`. The frozen 1.0 RPC catalog (`FROZEN_RPC_METHODS_V1`) and `api-compat-1.0.test.ts` stay untouched.
- **Tools.** The gateway exposes desk tools (`desk_observe`, `desk_act`, `desk_browser_*`, `desk_terminal_*`) to bots. Each tool call passes through Vanta Prime's `PolicyEngine` hooks first, then the daemon's own policy. Both must allow (intersection, never union).
- **Approvals.** "Ask me" decisions surface as Vanta Prime approval cards through the existing `ApprovalBroker` (`approval.list`, `approval.respond`, events `approval.requested` / `approval.resolved`). The card shows the exact action, canonical arguments, a redacted thumbnail of the cited observation with the target highlighted, and the expiry. The broker already carries `argsSha256` and a default 300 s timeout, which fits exact-argument binding (§4.2).
- **Live view.** A first-party console panel streams redacted frames and the action timeline over SSE. It must be first-party because plugin UI panels only get the read-only bridge methods `panel.ready`, `panel.resize`, and `panel.getMetadata`.
- **Audit.** Every desk decision and action is appended to the daemon's own chain **and** mirrored into Vanta Prime's hash-chained audit log, with the redacted screenshot hash in `evidenceSha256`. If Vanta Prime is in Integrity Lockdown, mutating desk calls are refused.
- **Multi-bot fleet.** Each bot gets its own desk session with its own scopes. A bot can use only a node that an operator attached to it. Subagents and relayed requests receive the intersection of scopes (non-escalation), matching Vanta Prime's existing rule. Fleet cards can show a "computer-use active" indicator per bot.
- **Stop.** Vanta Prime's server-side Stop (`Esc`) for a run also stops that run's desk session input (§4.7).

### 1.5 Mode comparison

| | Standalone | Vanta Prime Integrated |
| --- | --- | --- |
| Driver | Any MCP/HTTPS agent, CLI, built-in loop | Vanta Prime bots and console |
| Policy | Daemon policy (deny-by-default) | Vanta Prime policy ∩ daemon policy |
| Approvals | Terminal/native prompt or CLI | Web UI approval cards (+ local fallback) |
| Audit | Daemon hash chain | Daemon chain + mirrored Vanta Prime chain |
| UI | CLI, optional local prompt | Live view, approval cards, fleet indicators |
| Install | One binary | One binary + gateway extension |

---

## 2. Language and packaging decision

### 2.1 Decision

**Rust, one Cargo workspace, producing one native binary `desk` per target**: `x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `x86_64-apple-darwin`, `aarch64-apple-darwin`, `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc`. OS integration goes through thin, well-maintained FFI crates. No Python, no PyInstaller, no bundled language runtime.

### 2.2 Why Rust over the alternatives

| Criterion | Rust | Go + native helpers | Node/TypeScript + native addons |
| --- | --- | --- | --- |
| Windows Graphics Capture, UI Automation (COM) | First-class `windows` crate | COM interop via `syscall` or cgo; workable but verbose | Native addon or helper binary |
| macOS ScreenCaptureKit, Accessibility (Objective-C APIs) | `objc2` framework crates | cgo required; hurts cross-compilation | Native addon or helper binary |
| Wayland portal / PipeWire / libei | `ashpd` (portals over zbus), `pipewire`, `reis` (libei) | D-Bus is fine in pure Go; PipeWire/libei need cgo or a subprocess | Native addon |
| Single binary, no runtime | Yes | Yes | Needs the Node runtime |
| Memory safety on untrusted image/tree parsing | Yes | Yes (GC) | Yes (GC) |
| Building all six targets in CI | Good (`cross`/`cargo-zigbuild` for Linux; native runners for macOS/Windows) | Excellent | Good |
| Language match with Vanta Prime (TypeScript) | Different | Different | Same |

Go is a reasonable second choice and builds quickly, but the three hardest integrations (COM on Windows, Objective-C frameworks on macOS, PipeWire/libei on Linux) push Go toward cgo or hand-written syscalls, while Rust has maintained bindings for each. Node matches Vanta Prime's language but cannot do native capture and input without addons or helper binaries, which recreates the multi-artifact packaging problem.

**Cost accepted:** Rust is a second language next to Vanta Prime's TypeScript. Mitigation: the integration seam is a network protocol (`vanta.desk/v1`), so Vanta Prime only needs a small TypeScript client, generated from the JSON Schemas.

### 2.3 Workspace layout

```
desk/
  crates/
    desk-proto/        # protocol types, JSON Schema generation, canonical JSON, error codes
    desk-core/         # sessions, tokens, policy, approvals, journal, audit chain, redaction, assessor
    desk-platform/     # traits: Capture, Input, Accessibility, Windows, Clipboard, Secrets, Guards
    desk-linux/        # Wayland portal/PipeWire/EIS, X11 XShm/XTest, AT-SPI2, Secret Service, uinput (opt-in)
    desk-macos/        # ScreenCaptureKit, AXUIElement, CGEvent, Keychain
    desk-windows/      # WGC, UIA, SendInput, ConPTY, Credential Manager
    desk-terminal/     # PTY (Unix) + ConPTY, command policy, output streaming
    desk-browser/      # CDP client, isolated profiles, domain allowlist
    desk-router/       # host-side model router and keychain-backed provider secrets
    desk-agent/        # optional built-in observe -> propose -> decide -> act -> assess loop
    desk-server/       # HTTPS + SSE + MCP transports
    desk-cli/          # the `desk` binary
    desk-mock/         # deterministic mock target adapter for tests
  schemas/             # generated JSON Schemas (checked in, diffed in CI)
  sdk/typescript/      # generated client for Vanta Prime integration
  xtask/               # packaging, license gate, schema check
```

### 2.4 Candidate crates (confirm license and maintenance in Slice 0)

| Need | Candidate | Notes |
| --- | --- | --- |
| Async runtime, HTTP, TLS | `tokio`, `axum`, `rustls` | rustls avoids an OpenSSL dependency |
| SQLite | `rusqlite` with bundled SQLite | one file format across OSes |
| Schemas | `serde`, `schemars` | generate JSON Schema from types |
| Hashing / tokens | `sha2`, `hmac`, `subtle` | constant-time comparison |
| Linux portals | `ashpd` | ScreenCast, RemoteDesktop |
| PipeWire | `pipewire` | frame capture |
| libei | `reis` | EIS input when the portal offers ConnectToEIS |
| X11 | `x11rb` | XShm, XTest |
| AT-SPI2 | `atspi` (zbus) | accessibility tree |
| macOS | `objc2` + framework crates, ScreenCaptureKit bindings | pin versions |
| Windows | `windows` | WGC, UIA, SendInput, DPAPI |
| PTY | `portable-pty` | Unix PTY and ConPTY |
| Secrets | `keyring` or direct platform APIs | Secret Service, Keychain, Credential Manager |
| MCP | official Rust MCP SDK if stable at Slice 0, otherwise a minimal in-house JSON-RPC layer | decide in Slice 0 |

### 2.5 Packaging and supply chain

- Release artifacts: `.tar.gz` plus `.deb` / `.rpm` / AppImage (Linux); signed and notarized `.pkg` or a Homebrew formula (macOS); signed `.msi` or a winget manifest (Windows). Signing identities are an owner decision at release time.
- Every artifact ships SHA-256 checksums and an SPDX SBOM. A CI license gate fails on any dependency outside an allowlist: MIT, Apache-2.0, BSD-2/3, ISC, Zlib, Unicode-3.0; MPL-2.0 only if unmodified and dynamically linked; never GPL/LGPL-linked code.
- The binary is self-contained apart from OS libraries that desktops already provide (PipeWire, D-Bus, system frameworks).

---

## 3. Core runtime architecture ("Models Propose, Runtime Decides")

### 3.1 Component overview

```
  Callers: external agents (MCP/HTTPS) | built-in agent loop | CLI | Vanta Prime gateway
                 |
                 v
  +------------------------ desk daemon --------------------------+
  | Transport (HTTPS/SSE/MCP) -> Session auth -> Rate limits       |
  |                                                                |
  | Decision pipeline (every action):                              |
  |  1 capability scope        2 session app/window/root scope     |
  |  3 observation freshness   4 sensitive-surface guard           |
  |  5 argument policy (paths, domains, commands)                  |
  |  6 approval (Off / Ask / Allow, exact-argument token)          |
  |  7 write-ahead journal -> dispatch -> result -> post-observe   |
  |                                                                |
  | Planes:  Computer          Browser            Terminal         |
  |          capture+AX+IO     CDP profiles       PTY/ConPTY       |
  |                                                                |
  | Stores: SQLite (journal, sessions, approvals, audit chain)     |
  |         artifact store (redacted frames, owner-only)           |
  | Host model router + OS keychain (secrets never leave host)     |
  +-----------------------------+----------------------------------+
                                v
                 OS adapters behind desk-platform traits
        Linux (Wayland | X11)    macOS    Windows    Mock
```

The decision pipeline fails closed: any check that errors, times out, or returns an unknown result blocks the action and writes an audit event.

### 3.2 Linux adapter (Wayland first, X11 fallback)

**Session detection.** At startup the adapter reads the session type. If a Wayland display is present, use the Wayland backend; otherwise, if an X11 display is present, use X11. `desk doctor` reports which backend is active and why.

**Wayland capture.**
- Use the `xdg-desktop-portal` **ScreenCast** interface to open a PipeWire stream for a monitor or window. The portal asks the user for consent on first use; a restore token is saved (owner-only) so later starts can skip the prompt where the portal supports restore tokens.
- Frames arrive as PipeWire buffers (shared memory or DMA-BUF). Convert to RGBA, then encode PNG for observations. Record the scale factor and logical vs physical pixel sizes.

**Wayland input.**
- Preferred: the portal **RemoteDesktop** interface, requesting pointer and keyboard devices together with ScreenCast.
- If the RemoteDesktop session offers `ConnectToEIS`, send input through **libei/EIS**. Otherwise use the portal's `NotifyPointer*` / `NotifyKeyboard*` methods.
- Key input uses keysyms/keycodes with an explicit keymap. Text entry prefers an accessibility "set value" path on the target element; clipboard paste is used only when clipboard scopes allow it.
- **Opt-in fallback:** `uinput` virtual devices, only if the operator enables it and the process can access `/dev/uinput`. It is never enabled silently, because it injects below the compositor's permission model.

**Compositor notes.**

| Compositor | Capture | Input | Notes |
| --- | --- | --- | --- |
| GNOME (Mutter) | portal ScreenCast | RemoteDesktop via portal | Consent dialog on first use; restore tokens supported. |
| KDE Plasma (KWin) | portal ScreenCast | RemoteDesktop via portal | Consent dialog on first use. |
| Hyprland | ScreenCast through the Hyprland portal (wlroots screencopy) | Verify RemoteDesktop support in the installed portal version during Slice 2; otherwise opt-in `uinput` | Record exact portal versions tested. Do not assume RemoteDesktop exists. |
| Other wlroots (Sway, etc.) | ScreenCast through the wlroots portal | Same verification as Hyprland | Same rule. |

Slice 2 must produce a compatibility table from real runs on each compositor, not from assumptions.

**X11 fallback.**
- Capture with `XShm` (fallback `XGetImage`), per monitor (RandR) or per window.
- Input with the `XTest` extension.
- Window list and focus from EWMH properties (`_NET_CLIENT_LIST`, `_NET_ACTIVE_WINDOW`).

**Accessibility.** AT-SPI2 over D-Bus for both Wayland and X11: roles, names, states, bounds, actions, text, and the password-text role used by the sensitive-field guard. Some toolkits need accessibility enabled (`org.a11y.Status.IsEnabled`); `desk doctor` reports this.

**Terminal:** Unix PTY. **Secrets:** Secret Service (GNOME Keyring, KWallet) over D-Bus. **Sandbox (optional):** bubblewrap and/or Landlock for terminal commands; Docker/Podman if present.

### 3.3 macOS adapter (arm64 and amd64)

- **Capture:** ScreenCaptureKit (`SCScreenshotManager` / `SCStream`), per display or per window. Requires the Screen Recording permission; `desk doctor` checks it and explains how to grant it.
- **Accessibility:** `AXUIElement` tree, attributes, actions, and secure text fields (`AXSecureTextField`). Requires the Accessibility permission.
- **Input:** `CGEvent` posting for mouse, keyboard, and scroll; Unicode text through `CGEventKeyboardSetUnicodeString`. Requires Accessibility.
- **Windows/focus:** `CGWindowListCopyWindowInfo` plus AX focused-window attributes.
- **Terminal:** Unix PTY. **Secrets:** macOS Keychain.
- **Sandbox (optional):** a restricted user, the Apple Virtualization framework, or Docker. None required.
- **Retina:** record the backing scale factor; all action coordinates use a declared coordinate space (§5.4).

### 3.4 Windows adapter (amd64 and arm64)

- **Capture:** Windows Graphics Capture (WGC), per monitor or per window. Fall back to DXGI Desktop Duplication or GDI only if WGC is unavailable, and report the fallback.
- **Accessibility:** UI Automation (UIA) control tree, patterns (Invoke, Value, Toggle, Selection), and `IsPassword`.
- **Input:** `SendInput`, with per-monitor DPI awareness v2 set on the process so coordinates match captured pixels. Input cannot reach windows at a higher integrity level (UIPI), and the secure desktop (UAC prompt, lock screen) is deliberately unreachable. Both are returned as structured errors, and UAC/secure-desktop moments trigger the sensitive-surface guard.
- **Windows/focus:** `EnumWindows`, `GetForegroundWindow`.
- **Terminal:** ConPTY, PowerShell or cmd. **Secrets:** Windows Credential Manager; DPAPI for local files.
- **Sandbox (optional):** AppContainer / Job Objects; WSL2 or Docker only if the operator chooses.
- Only the interactive, unlocked user session is controllable; session 0 and locked sessions are refused.

### 3.5 Platform trait surface

```rust
trait Capture       { fn displays(&self) -> Vec<DisplayInfo>; fn capture(&self, t: CaptureTarget) -> Result<Frame>; }
trait Windows       { fn list(&self) -> Vec<WindowInfo>; fn focused(&self) -> Option<WindowInfo>; }
trait Accessibility { fn tree(&self, w: &WindowInfo, depth: u32) -> Result<AxNode>; fn element_at(&self, p: Point) -> Option<AxNode>; }
trait Input         { fn pointer(&self, e: PointerEvent) -> Result<()>; fn key(&self, e: KeyEvent) -> Result<()>;
                      fn text(&self, s: &str) -> Result<()>; fn release_all(&self) -> Result<()>; }
trait Clipboard     { fn read(&self) -> Result<String>; fn write(&self, s: &str) -> Result<()>; }
trait Secrets       { fn get(&self, name: &str) -> Result<Secret>; fn set(&self, name: &str, s: Secret) -> Result<()>; }
trait Guards        { fn sensitive_state(&self) -> SensitiveState; fn register_emergency_stop(&self, cb: StopCallback) -> Result<HotkeyHandle>; }
```

Every trait has a mock implementation (`desk-mock`) with scripted frames and trees and fault injection, so core logic is tested identically on all CI operating systems.

### 3.6 The three planes

**Computer plane** (screen + accessibility tree + mouse/keyboard + windows + clipboard)
- `observe`: capture frame(s), window list, focused window, depth-limited accessibility tree, sensitive-surface state.
- `act`: click, double-click, right-click, move, drag, scroll, key, hotkey, type text, set value on an element, invoke an element action, focus window, clipboard read/write (separate scopes).

**Browser plane** (CDP hybrid of DOM + accessibility + visual)
- Launches or attaches to Chrome/Chromium/Edge with a **dedicated isolated profile** owned by the engine; never the user's everyday profile unless the operator explicitly attaches one.
- Page state = DOM snapshot + browser accessibility tree + screenshot, returned as one observation with a `page_state_hash`.
- Element targeting by DOM/AX reference first, coordinates second.
- **Domain allowlist** per session; top-level navigations and redirects outside it are blocked. Downloads and uploads are confined to session download/upload directories.
- Browser actions are observation-bound exactly like desktop actions.
- **Playwright:** direct CDP is the default and needs no extra runtime. Playwright is an optional driver only if a later slice shows it is needed for coverage; if added, it runs as a separate optional component, not inside the core binary.

**Terminal plane** (PTY / ConPTY)
- Persistent shell sessions or one-shot commands, with structured results: `exit_code`, `signal`, `duration_ms`, `timed_out`, `truncated`.
- Streaming output over SSE with byte offsets so a caller can resume.
- **cwd confinement** to allowed roots (canonicalized, symlinks resolved), **environment allowlist** (no inherited secrets), output size and time limits, and secret redaction on output.
- Command policy: deny-by-default scope, optional command allowlist, and a destructive-command interceptor (recursive deletes, raw disk writes, privilege escalation) that always requires approval.

### 3.7 Observation-bound actions

1. Every `observe` returns an `observation_id`, `captured_at`, a `screen_hash`, per-window `window_hash` values, the focused window id, geometry, and scale.
2. Every GUI or browser action **must** cite the `observation_id` it was planned from. A missing citation returns `DESK_OBSERVATION_REQUIRED`.
3. Immediately before dispatch, the runtime runs a fresh check (a cheap focused-window and geometry check, then a targeted re-capture of the target window or region) and compares:
   - observation older than the session freshness limit (default 30 s, configurable): `DESK_OBSERVATION_EXPIRED`;
   - focused window changed, target window moved/resized/closed, or display layout/scale changed: `DESK_OBSERVATION_STALE`;
   - target-region pixels changed beyond a small tolerance (known volatile regions such as a blinking caret or a clock can be masked; tolerance configurable, default strict): `DESK_OBSERVATION_STALE`;
   - accessibility target element missing, or its role/name/bounds changed: `DESK_TARGET_CHANGED`.
4. A stale rejection returns a fresh observation so the caller can re-plan. Nothing is dispatched.
5. Observations are stored (redacted) for the audit trail and the assessor, with retention limits.

### 3.8 Hybrid accessibility + vision targeting

An action target is one of:

- `element`: an accessibility reference (`element_ref`) from the cited observation. Preferred. The runtime resolves it to bounds and uses the element's own action (invoke, set value) when the platform supports it; otherwise it clicks the element's center.
- `browser_ref`: a DOM/AX reference in the browser plane.
- `point`: coordinates in a declared space, for canvases, games, remote-desktop views, and custom-drawn widgets without a usable tree.

Rules: if an element reference is given but cannot be resolved, the action fails with `DESK_TARGET_NOT_FOUND` rather than guessing coordinates. If a point falls on a known accessibility element, the result reports that element (`hit_element`) so the audit trail records what was actually hit. Choosing coordinates from the image (vision grounding) is the caller's job; the runtime verifies the result.

### 3.9 Write-ahead action journal and safe recovery

SQLite table `action_journal`:

| Column | Meaning |
| --- | --- |
| `action_id` | unique id; also the idempotency key supplied by the caller |
| `session_id`, `caller` | who asked |
| `plane`, `action_type` | what |
| `canonical_args`, `args_sha256` | exact arguments (RFC 8785 canonical JSON) |
| `observation_id` | cited observation |
| `decision`, `approval_id` | policy outcome |
| `state` | `proposed -> approved -> intent_logged -> dispatched -> succeeded \| failed \| uncertain -> reconciled` |
| `pre_hash`, `post_hash` | redacted frame hashes before and after |
| timestamps | proposed, dispatched, finished |

Rules:
- The intent row is committed (`intent_logged`) **before** any OS input is sent.
- After dispatch, the runtime records the result and a post-action observation.
- On crash, restart, or timeout, any row left in `dispatched` becomes `uncertain`. Recovery takes a fresh observation and classifies the effect as applied, not applied, or unknown. It **never** blindly re-executes a side effect. The caller receives `DESK_ACTION_UNCERTAIN` with the reconciliation evidence.
- A repeated `action_id` with the same arguments returns the recorded result instead of running again; the same id with different arguments is rejected (`DESK_IDEMPOTENCY_CONFLICT`).

### 3.10 Evidence-gated completion assessor

- A task is a list of **requirements**, each with a verification hint (for example "window X shows text Y", "file exists", "exit code 0").
- The agent may only **propose** completion. A separate assessor step checks each requirement against **recorded observations** and terminal results, and must cite `observation_id`s or journal entries as evidence.
- The assessor can be a model call (through the host router) or a deterministic check. Either way, a requirement without cited, existing evidence stays unmet.
- Task states: `running`, `awaiting_approval`, `paused`, `proposed_complete`, `verified_complete`, `failed`, `stopped`. Only the assessor can set `verified_complete`.
- Budgets: max steps, max wall time, and max model tokens per task.

### 3.11 Host-side credential and model router

- Provider keys live in the OS keychain (Secret Service, Keychain, Credential Manager) and are read only by the router inside the daemon.
- Callers and agents refer to models by **alias** (for example `planner`, `assessor`, `grounder`). The router maps aliases to providers: any OpenAI-compatible endpoint, Anthropic (with all required fields, including output token limits), and local servers (Ollama, llama.cpp, vLLM, LM Studio). Local-first defaults.
- Optional guardrails run on text **and** images before content is sent to or returned from a model.
- Secrets never appear in tool results, observations, logs, or audit rows; the redactor runs on every outbound payload (§4.6).
- Sandboxed terminal commands and browser profiles receive no provider keys and no daemon tokens in their environment.

---

## 4. Security, policy, and audit model

### 4.1 Capability-scoped, revocable sessions

- A session is created by the local operator (CLI) or by the Vanta Prime gateway. It carries scopes, allowed apps/windows, allowed terminal roots, a browser domain allowlist, an expiry, and the caller identity.
- The token is 256-bit random, shown once, and stored only as a SHA-256 hash. Comparisons are constant-time.
- **Every** request, and every open SSE/MCP stream on a heartbeat (at most 1 s apart), re-checks session state. Revoking a session (`desk sessions revoke`, unlink, stop, expiry, emergency stop) closes its streams, cancels its pending approvals, releases held keys and buttons, and refuses further actions immediately. This closes the audited gap where unlinking left a target token valid.
- Tokens are short-lived (default 1 h, renewable by the operator) and bound to the daemon instance id, so an operator can invalidate all outstanding tokens by rotating the instance id.
- Transport: loopback by default; TLS always; optional mTLS for remote callers.

### 4.2 Exact-argument approval tokens

- When a scope is "Ask me", the runtime creates an approval request containing `action_type`, canonical arguments, `args_sha256`, `observation_id`, session id, risk level, a redacted preview, and an expiry (default 300 s, matching Vanta Prime's broker default).
- Approving mints a single-use **approval token**: HMAC-SHA-256 over `action_type + canonical_args + observation_id + session_id + expiry + nonce`, keyed by a daemon secret held in the OS keychain.
- At dispatch the runtime recomputes the binding. Any change in action, arguments, or cited observation, any reuse, or expiry returns `DESK_APPROVAL_INVALID`.
- If the observation goes stale while waiting for approval, the approval is void, and the caller must re-observe and re-propose.
- Overwrites (file overwrite, destructive terminal commands, clipboard overwrite) always require approval regardless of the scope setting, unless the operator explicitly configures otherwise.
- There is no "approve all future actions" grant in v1. Time-boxed grants for one action type within one session are a possible later decision; if added, they stay bounded by scope.

### 4.3 Deny-by-default scopes and mapping to Vanta Prime

Desk scopes use the same three states as Vanta Prime: **Off** (deny), **Ask me**, **Allow**. All start Off.

The 17 Vanta Prime selectors stay as they are. Desk scopes are a parallel set with identical semantics, enforced by the daemon. Where an action overlaps an existing Vanta Prime selector, **both** must allow.

| Desk scope | Covers | Risk | Default when enabled | Vanta Prime selector also required (integrated) |
| --- | --- | --- | --- | --- |
| `desk.screen.observe` | screenshots, window list | medium | ask | none (new desk scope) |
| `desk.accessibility.read` | accessibility tree | medium | ask | none |
| `desk.input.pointer` | mouse move/click/drag/scroll | high | ask | none |
| `desk.input.keyboard` | keys, hotkeys, text entry | high | ask | none |
| `desk.clipboard.read` | read clipboard | high | ask | none |
| `desk.clipboard.write` | write clipboard | medium | ask | none |
| `desk.window.manage` | focus/move/resize/close windows | medium | ask | none |
| `desk.browser.control` | isolated-profile browser actions | high | ask | `browser.automation` |
| `desk.browser.navigate` | navigation to allowlisted domains | medium | ask | `browser.automation` + `network.outboundHttp` |
| `desk.terminal.exec` | PTY/ConPTY commands | high | ask | `shell.localExec` |
| `desk.files.read` | read files in allowed roots | low | allow | `filesystem.readWorkspace` |
| `desk.files.write` | write files in allowed roots | medium | ask | `filesystem.writeWorkspace` |
| `desk.files.delete` | delete single files in allowed roots | high | ask | `filesystem.deleteWorkspace` |
| `desk.sandbox.container` | run terminal commands in Docker/Podman | high | ask | `backends.docker` |

This keeps the frozen 17-selector model and its UI intact while giving desktop control its own deny-by-default scopes. Adding desktop selectors to Vanta Prime's own list later is possible but would be a separate, explicit product decision.

Presets mirror Vanta Prime's: **Locked down** (all Off), **Observer** (observe + accessibility read, no input), **Assisted operator** (input on Ask), **Benchmark VM** (Allow only inside a disposable VM; never the default).

Scope narrowing: a session can restrict apps (bundle id / executable / `WM_CLASS`), window titles, displays, terminal roots, and domains. Anything outside the narrowed scope is denied even if the scope is Allow.

Non-escalation: a child session or delegated bot can receive only a subset of its parent's scopes and can never turn Ask into Allow.

### 4.4 Policy evaluation order

1. Session valid and not revoked.
2. Capability scope (Off means deny; unknown scope means deny).
3. Session narrowing (app, window, display, root, domain).
4. Observation freshness (GUI and browser actions).
5. Sensitive-surface guard (§4.6).
6. Argument policy: path canonicalization and root confinement, symlink checks, domain allowlist, destructive-command interceptor.
7. Approval requirement (Ask means pending approval; exact-argument token verified).
8. Write-ahead journal, dispatch, result, post-observation, audit.

In integrated mode, Vanta Prime's `PolicyEngine` runs its own ordered hooks before step 1. A deny on either side is final.

### 4.5 Hash-chained audit log

- SQLite table `audit_log` with `prev_hash` and `entry_hash`, where `entry_hash = SHA-256(prev_hash || canonical(row including id))`, and the genesis hash is 64 zeros. This is the same pattern Vanta Prime uses.
- An external anchor file (mode `0600` on Unix, owner-only ACL on Windows) is updated atomically after each commit, with periodic checkpoints. `desk audit verify` detects row edits, rewrites, and tail truncation.
- On verification failure the daemon enters **Integrity Lockdown**: mutating actions are refused; read-only audit, export, and verification stay available.
- Screenshots are never stored raw in audit rows. Rows hold the SHA-256 of the **redacted** frame; redacted frames live in an owner-only artifact store with retention limits.
- Export: JSON and CSV.
- Integrated mode mirrors each desk audit event into Vanta Prime's chain with `evidenceSha256` set to the redacted frame hash, so one console view shows both.

### 4.6 Sensitive-surface guardrails and redaction

- **Password fields:** if the focused element is a password field (AT-SPI password-text role, `AXSecureTextField`, UIA `IsPassword`), agent typing is refused unless the operator approves that exact action, and the field's region is masked in stored and returned frames.
- **Password managers and OS auth dialogs:** if the focused app is on the protected-app list (password managers, system keychain prompts, polkit dialogs, UAC / secure desktop, macOS authorization dialogs), the session **auto-pauses**, input is refused, and frames of that window are fully masked.
- **User-designated private windows/apps:** an operator list; same masking, and observation of those windows is refused or masked depending on the setting.
- **Secret redaction:** accessibility text, terminal output, browser text, and audit reasons are scrubbed for common token shapes and for exact configured secrets before leaving the daemon.
- A guard check that fails or times out pauses the session (fail closed).

### 4.7 Live emergency stop

- **Global hotkey**, registered by the daemon through OS APIs; default `Ctrl+Alt+Shift+Esc`, configurable.
- **`Esc`** stops input when the local approval prompt or operator console has focus. In integrated mode, Vanta Prime's server-side Stop (`Esc`) stops the run's desk session. Bare `Esc` is **not** captured globally, because it is a normal key in ordinary apps.
- **Web UI kill switch** in the Vanta Prime live view, and `desk stop --all` in the CLI.
- Effect: stop dispatching immediately; release held mouse buttons and modifier keys (`release_all`); cancel pending approvals; pause or revoke affected sessions (configurable); terminate running terminal commands and their process groups; write an audit event. Target latency: under 250 ms from trigger to input halted, measured in tests.

### 4.8 Prompt-injection posture

Screen, accessibility, browser, and terminal content is **untrusted data**. The engine labels observed content as untrusted in tool results, never treats on-screen text as instructions that change policy, and requires approval for actions that send data outward (uploads, external sends) when policy says Ask. Guardrails (§3.11) can flag suspicious content.

### 4.9 Isolation tiers (all optional except tier 0)

| Tier | Description | Linux | macOS | Windows |
| --- | --- | --- | --- | --- |
| 0 | Trusted local host with approvals (default) | yes | yes | yes |
| 1 | Native sandbox for terminal commands | bubblewrap / Landlock | restricted user / VM | AppContainer / Job Objects |
| 2 | Container | Docker / Podman | Docker | Docker / WSL2 |
| 3 | Disposable VM target (benchmarks) | VM | Apple Virtualization / VM | Hyper-V / VM |

No tier above 0 is required to install or run.

---

## 5. Protocol and API surface

### 5.1 Conventions

- Base path `/v1`; JSON requests and responses; SSE for streams; MCP exposes the same operations as tools.
- Auth: `Authorization: Bearer <session token>`. Operator endpoints (create/revoke sessions, approve) require the operator credential, never a caller session token.
- Errors: `{ "error": { "code": "DESK_...", "message": "...", "details": {...}, "fresh_observation": {...} } }`.
- Unknown fields are rejected on write requests. Ids are random, unguessable strings with a type prefix (`obs_`, `act_`, `ses_`, `apr_`).

### 5.2 REST / SSE endpoints

| Method and path | Purpose | Auth |
| --- | --- | --- |
| `GET /v1/health` | liveness, version, active backend, audit chain status | none (minimal fields) or session |
| `GET /v1/capabilities` | protocol version, planes, platform features, scopes | session |
| `POST /v1/sessions` | create a scoped session | operator |
| `GET /v1/sessions` | list sessions | operator |
| `POST /v1/sessions/{id}/revoke` | revoke immediately | operator |
| `POST /v1/observe` | capture an observation | session (`desk.screen.observe`) |
| `GET /v1/observations/{id}` | observation metadata and redacted frame | session |
| `POST /v1/act` | propose/execute a Computer-plane action | session |
| `GET /v1/actions/{id}` | action state, including uncertain/reconciled | session |
| `POST /v1/browser/sessions` | open an isolated browser session | session (`desk.browser.control`) |
| `POST /v1/browser/{id}/observe`, `/act`, `/close` | browser plane | session |
| `POST /v1/terminal/sessions` | open a terminal session | session (`desk.terminal.exec`) |
| `POST /v1/terminal/{id}/exec`, `/input`, `/close` | terminal plane | session |
| `GET /v1/terminal/{id}/stream` | SSE output with offsets | session |
| `GET /v1/approvals` | list pending approvals | operator |
| `POST /v1/approvals/{id}/approve` or `/deny` | decide an approval | operator |
| `GET /v1/events` | SSE: actions, approvals, stops, revocations, guard pauses | session or operator |
| `POST /v1/stop` | emergency stop (one session or all) | operator (a session may stop itself) |
| `GET /v1/audit`, `POST /v1/audit/verify`, `GET /v1/audit/export` | audit | operator |
| `POST /v1/tasks`, `GET /v1/tasks/{id}`, `POST /v1/tasks/{id}/assess` | built-in loop and assessor | session or operator |

### 5.3 MCP tools

`desk_observe`, `desk_act`, `desk_action_status`, `desk_browser_open`, `desk_browser_observe`, `desk_browser_act`, `desk_browser_close`, `desk_terminal_open`, `desk_terminal_exec`, `desk_terminal_read`, `desk_terminal_close`, `desk_session_info`, `desk_stop`.

MCP tools never approve anything. Approvals are operator-only and outside the model's reach. Tool results include redacted images as MCP image content plus structured JSON.

### 5.4 Coordinate spaces

Every observation declares `coordinate_space` (`physical_px` or `logical_px`), the origin display, and `scale_factor`. Every point target must declare its space; the runtime converts and rejects mismatches (`DESK_COORDINATE_SPACE_MISMATCH`). This avoids Retina/DPI click offsets.

### 5.5 JSON Schemas (normative shapes; generated from the Rust types and checked in)

Checked-in schemas live under `schemas/v1/` and are validated against Rust protocol fixtures in CI.

**Observation**

```json
{
  "$id": "https://github.com/smfworks/vanta-desk/schemas/v1/observation.schema.json",
  "type": "object",
  "required": ["observation_id", "session_id", "plane", "captured_at", "coordinate_space", "displays", "focused_window_id", "screen_hash", "windows", "sensitive_state"],
  "properties": {
    "observation_id": { "type": "string", "pattern": "^obs_" },
    "session_id": { "type": "string", "pattern": "^ses_" },
    "plane": { "enum": ["computer", "browser"] },
    "captured_at": { "type": "string", "format": "date-time" },
    "expires_at": { "type": "string", "format": "date-time" },
    "coordinate_space": { "enum": ["physical_px", "logical_px"] },
    "scale_factor": { "type": "number", "exclusiveMinimum": 0 },
    "displays": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["display_id", "x", "y", "width", "height"],
        "properties": {
          "display_id": { "type": "string" },
          "x": { "type": "integer" }, "y": { "type": "integer" },
          "width": { "type": "integer" }, "height": { "type": "integer" },
          "primary": { "type": "boolean" }
        }
      }
    },
    "focused_window_id": { "type": ["string", "null"] },
    "screen_hash": { "type": "string", "pattern": "^[a-f0-9]{64}$", "description": "SHA-256 of the redacted frame" },
    "frame": {
      "type": "object",
      "properties": {
        "media_type": { "enum": ["image/png", "image/jpeg"] },
        "width": { "type": "integer" },
        "height": { "type": "integer" },
        "data_base64": { "type": "string" },
        "artifact_ref": { "type": "string" },
        "redactions": { "type": "array", "items": { "$ref": "#/$defs/rect" } }
      }
    },
    "windows": {
      "type": "array",
      "items": {
        "type": "object",
        "required": ["window_id", "app_id", "bounds", "window_hash"],
        "properties": {
          "window_id": { "type": "string" },
          "app_id": { "type": "string" },
          "title": { "type": "string" },
          "bounds": { "$ref": "#/$defs/rect" },
          "window_hash": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
          "minimized": { "type": "boolean" },
          "protected": { "type": "boolean" }
        }
      }
    },
    "accessibility_tree": { "$ref": "#/$defs/ax_node" },
    "browser": {
      "type": "object",
      "properties": {
        "browser_session_id": { "type": "string" },
        "url": { "type": "string" },
        "page_state_hash": { "type": "string" }
      }
    },
    "sensitive_state": { "enum": ["clear", "password_field_focused", "protected_app_focused", "private_window_focused", "secure_desktop", "unknown"] },
    "backend": { "enum": ["wayland-portal", "x11", "screencapturekit", "wgc", "cdp", "mock"] }
  },
  "$defs": {
    "rect": {
      "type": "object",
      "required": ["x", "y", "width", "height"],
      "properties": {
        "x": { "type": "integer" }, "y": { "type": "integer" },
        "width": { "type": "integer" }, "height": { "type": "integer" }
      }
    },
    "ax_node": {
      "type": "object",
      "required": ["element_ref", "role"],
      "properties": {
        "element_ref": { "type": "string" },
        "role": { "type": "string" },
        "name": { "type": "string" },
        "value": { "type": "string" },
        "states": { "type": "array", "items": { "type": "string" } },
        "bounds": { "$ref": "#/$defs/rect" },
        "actions": { "type": "array", "items": { "type": "string" } },
        "is_password": { "type": "boolean" },
        "children": { "type": "array", "items": { "$ref": "#/$defs/ax_node" } }
      }
    }
  }
}
```

**ActionRequest**

```json
{
  "$id": "https://github.com/smfworks/vanta-desk/schemas/v1/action-request.schema.json",
  "type": "object",
  "required": ["action_id", "plane", "action_type", "args"],
  "properties": {
    "action_id": { "type": "string", "pattern": "^act_", "description": "Caller-generated idempotency key" },
    "plane": { "enum": ["computer", "browser", "terminal"] },
    "action_type": {
      "enum": ["pointer.move", "pointer.click", "pointer.double_click", "pointer.right_click", "pointer.drag", "pointer.scroll",
               "key.press", "key.hotkey", "text.type", "element.invoke", "element.set_value", "window.focus",
               "clipboard.read", "clipboard.write",
               "browser.navigate", "browser.click", "browser.type", "browser.select", "browser.scroll", "browser.upload",
               "terminal.exec", "terminal.input"]
    },
    "observation_id": { "type": "string", "pattern": "^obs_", "description": "Required for computer and browser GUI actions" },
    "target": {
      "oneOf": [
        { "type": "object", "required": ["kind", "element_ref"], "properties": { "kind": { "const": "element" }, "element_ref": { "type": "string" } } },
        { "type": "object", "required": ["kind", "browser_ref"], "properties": { "kind": { "const": "browser_ref" }, "browser_ref": { "type": "string" } } },
        { "type": "object", "required": ["kind", "x", "y", "coordinate_space"], "properties": { "kind": { "const": "point" }, "x": { "type": "number" }, "y": { "type": "number" }, "coordinate_space": { "enum": ["physical_px", "logical_px"] }, "display_id": { "type": "string" } } }
      ]
    },
    "args": { "type": "object", "description": "Action-specific arguments; canonicalized with RFC 8785 before hashing" },
    "approval_token": { "type": "string", "description": "Present only when retrying after an operator approval" },
    "reason": { "type": "string", "maxLength": 500, "description": "Caller's stated intent, recorded in the journal" },
    "timeout_ms": { "type": "integer", "minimum": 1, "maximum": 600000 }
  }
}
```

**ActionResult**

```json
{
  "$id": "https://github.com/smfworks/vanta-desk/schemas/v1/action-result.schema.json",
  "type": "object",
  "required": ["action_id", "state", "decision"],
  "properties": {
    "action_id": { "type": "string" },
    "state": { "enum": ["succeeded", "failed", "denied", "awaiting_approval", "rejected_stale", "uncertain", "reconciled", "stopped"] },
    "decision": { "enum": ["allow", "deny", "require_approval"] },
    "scope": { "type": "string" },
    "approval_id": { "type": "string" },
    "args_sha256": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "hit_element": { "type": "object", "description": "Accessibility element actually under a point target, if any" },
    "pre_observation_id": { "type": "string" },
    "post_observation": { "$ref": "Observation.json" },
    "terminal": {
      "type": "object",
      "properties": {
        "exit_code": { "type": ["integer", "null"] },
        "signal": { "type": ["string", "null"] },
        "duration_ms": { "type": "integer" },
        "timed_out": { "type": "boolean" },
        "truncated": { "type": "boolean" },
        "stdout": { "type": "string" },
        "stderr": { "type": "string" }
      }
    },
    "reconciliation": {
      "type": "object",
      "properties": {
        "effect": { "enum": ["applied", "not_applied", "unknown"] },
        "evidence_observation_ids": { "type": "array", "items": { "type": "string" } }
      }
    },
    "error": {
      "type": "object",
      "properties": { "code": { "type": "string" }, "message": { "type": "string" } }
    },
    "audit_entry_hash": { "type": "string" }
  }
}
```

**AuditEvent**

```json
{
  "$id": "https://github.com/smfworks/vanta-desk/schemas/v1/audit-event.schema.json",
  "type": "object",
  "required": ["id", "timestamp", "session_id", "caller", "event_type", "outcome", "prev_hash", "entry_hash"],
  "properties": {
    "id": { "type": "integer" },
    "timestamp": { "type": "string", "format": "date-time" },
    "session_id": { "type": "string" },
    "caller": { "type": "string", "description": "Caller identity, e.g. MCP client name or Vanta Prime bot id" },
    "bot_id": { "type": "string" },
    "event_type": { "enum": ["session.created", "session.revoked", "observe", "action.decided", "action.dispatched", "action.finished", "action.reconciled", "approval.requested", "approval.granted", "approval.denied", "approval.expired", "guard.paused", "stop.triggered", "audit.lockdown", "node.registered"] },
    "plane": { "enum": ["computer", "browser", "terminal", "control"] },
    "action_type": { "type": "string" },
    "scope": { "type": "string" },
    "outcome": { "enum": ["allow", "block", "require_approval", "modify"] },
    "code": { "type": "string" },
    "reason": { "type": "string", "description": "Redacted" },
    "action_id": { "type": "string" },
    "observation_id": { "type": "string" },
    "args_sha256": { "type": "string" },
    "evidence_sha256": { "type": "string", "description": "SHA-256 of the redacted frame or output" },
    "prev_hash": { "type": "string", "pattern": "^[a-f0-9]{64}$" },
    "entry_hash": { "type": "string", "pattern": "^[a-f0-9]{64}$" }
  }
}
```

### 5.6 Error codes

`DESK_UNAUTHENTICATED`, `DESK_SESSION_REVOKED`, `DESK_SESSION_EXPIRED`, `DESK_SCOPE_DENIED`, `DESK_OUT_OF_SESSION_SCOPE`, `DESK_OBSERVATION_REQUIRED`, `DESK_OBSERVATION_EXPIRED`, `DESK_OBSERVATION_STALE`, `DESK_TARGET_CHANGED`, `DESK_TARGET_NOT_FOUND`, `DESK_COORDINATE_SPACE_MISMATCH`, `DESK_APPROVAL_REQUIRED`, `DESK_APPROVAL_INVALID`, `DESK_APPROVAL_EXPIRED`, `DESK_SENSITIVE_SURFACE`, `DESK_ACTION_UNCERTAIN`, `DESK_IDEMPOTENCY_CONFLICT`, `DESK_STOPPED`, `DESK_AUDIT_LOCKDOWN`, `DESK_PERMISSION_MISSING` (an OS grant such as Screen Recording), `DESK_BACKEND_UNAVAILABLE`, `DESK_PATH_OUTSIDE_ROOT`, `DESK_DOMAIN_NOT_ALLOWED`.

---

## 6. Phased build roadmap (Slices 0–6)

Rules for every slice: one PR per slice; write a spec, have the coding agent write the code, then review, test, and merge. Each PR lists honest gaps. CI covers Linux `amd64`/`arm64`, macOS `arm64`/`amd64`, and Windows `amd64`/`arm64` (arm64 where hosted runners exist; otherwise cross-compile plus a documented manual run). No slice is called done until its verification criteria pass on real runs.

### Slice 0 — Scaffold, protocol, journal, mock adapter, CI

**Deliverables**
- Cargo workspace (§2.3), MIT license, README, clean-room note, contribution guide.
- `desk-proto`: all protocol types, error codes, RFC 8785 canonical JSON, generated JSON Schemas checked in.
- `desk-core`: SQLite write-ahead action journal with its state machine and idempotency; observation store.
- `desk-mock`: scripted frames and trees, fault injection (crash between dispatch and result, stale screen, protected window).
- `desk serve` skeleton on loopback with TLS and `GET /v1/health`.
- CI matrix for six targets: format, lint with warnings denied, tests, schema drift check, license gate, SBOM.

**Tests:** journal state transitions; crash recovery marks `dispatched` rows `uncertain`; idempotent replay; canonical JSON stability (key order, Unicode, numbers); schema snapshots.
**Done when:** CI is green on all targets, and a mock end-to-end `observe -> act` works through the daemon.

### Slice 1 — Terminal plane, sessions, revocation, audit chain

**Deliverables**
- PTY (Linux/macOS) and ConPTY (Windows) terminal sessions; structured exit codes; SSE streaming with offsets; cwd confinement; environment allowlist; output limits; redaction.
- Capability-scoped session tokens (hashed at rest), expiry, and immediate revocation checked per request and per stream heartbeat.
- Desk scopes with Off / Ask me / Allow; local approval prompt; exact-argument approval tokens.
- Hash-chained audit log, anchor, `desk audit verify`, lockdown, JSON/CSV export.
- OS keychain secret store on all three OSes; `desk doctor` v1.

**Tests:** PTY/ConPTY exit codes and timeouts on each OS; a revoked token is refused on the next request and its open stream closes within 1 s; an approval fails when arguments change; overwrites require approval; audit tampering, rewrites, and truncation are detected; a canary secret never appears in outputs; path and symlink escapes are refused.
**Done when:** an external MCP/HTTPS client can run scoped terminal commands on all three OSes with approvals and a verifiable audit chain.

### Slice 2 — Linux Computer plane (Wayland first, X11 fallback, AT-SPI2)

**Deliverables**
- Wayland: portal ScreenCast + PipeWire capture; RemoteDesktop input through libei/EIS or the portal notify methods; restore tokens; opt-in `uinput` fallback.
- X11: `XShm` capture, `XTest` input, EWMH window list and focus.
- AT-SPI2 tree, element actions, password-role detection.
- Observation-bound action checks; hybrid element/point targeting; coordinate spaces and scale.
- Sensitive-surface guard; emergency-stop hotkey on Linux.
- Compositor compatibility table from real runs (Hyprland, GNOME, KDE, one other wlroots compositor, an X11 session).

**Tests:** mock-based unit tests for staleness logic; integration tests in CI under Xvfb for X11 and a headless compositor where feasible; a manual-run script with recorded results for Wayland portals, since portal consent cannot be fully automated.
**Done when:** on a Wayland Hyprland session and an X11 session, `observe` returns frame + tree, element and point clicks land correctly, a changed screen causes the stale action to be rejected, and emergency stop halts input within 250 ms.

### Slice 3 — macOS Computer plane

**Deliverables:** ScreenCaptureKit capture (display/window), `AXUIElement` tree and actions, `CGEvent` input, Keychain integration confirmed, permission checks in `desk doctor`, secure-field guard, global hotkey, Retina coordinate handling. Builds and runs on `arm64` and `amd64`.
**Tests:** the shared conformance suite (§6.1, same scenarios as Slice 2) on macOS; missing permissions return `DESK_PERMISSION_MISSING` with guidance.
**Done when:** the conformance suite passes on Apple Silicon and Intel macOS (Intel may be a manual run if no hosted runner is available).

### Slice 4 — Windows Computer plane

**Deliverables:** WGC capture, UIA tree and patterns, `SendInput` with per-monitor DPI awareness v2, Credential Manager/DPAPI, `IsPassword` guard, UIPI and secure-desktop structured errors, global hotkey, locked-session refusal. `amd64` and `arm64`.
**Tests:** the shared conformance suite on Windows; DPI scaling at 100/150/200 %; arm64 native run or a documented manual run.
**Done when:** the conformance suite passes on Windows 11 `amd64`, and on `arm64` where available.

### Slice 5 — Browser plane, host model router, evidence-gated loop, MCP

**Deliverables**
- CDP browser plane with isolated profiles, DOM + AX + visual observations, domain allowlist, confined downloads and uploads.
- Host model router with aliases, keychain-backed keys, OpenAI-compatible + Anthropic + local providers, and an image-capable guardrail hook.
- Built-in agent loop with tasks, budgets, pause/resume, and the evidence-gated assessor.
- MCP server over stdio and Streamable HTTP with the tools in §5.3.

**Tests:** browser actions are observation-bound; off-allowlist navigation is blocked; the everyday browser profile is never touched by default; the router never returns keys (canary test); Anthropic requests include required fields; the assessor refuses completion without cited, existing evidence; MCP conformance with at least two external clients.
**Done when:** an external agent drives all three planes through MCP, and the built-in loop completes a scripted multi-step task only after assessor verification.

### Slice 6 — Vanta Prime integration and benchmark harness

**Deliverables**
- `vanta.desk/v1` additive extension and node registration; TypeScript client generated from the schemas.
- Gateway policy bridge (intersection with the 17 selectors per §4.3), per-bot desk sessions, non-escalation for subagents and relays.
- First-party live view panel (redacted frames, action timeline, kill switch) and exact-argument approval cards through `ApprovalBroker`.
- Audit mirroring into Vanta Prime's chain; lockdown respected; run Stop propagation.
- Benchmark harness for OSWorld-style tasks in disposable Linux VMs, plus documented procedures for macOS and Windows task sets. Results are always reported with run count, spread, and limiting factor.
- Packaging: signed release artifacts per OS (§2.5) and install docs.

**Tests:** frozen `api-compat-1.0.test.ts` untouched and passing; desk tools denied when either policy denies; the approval card shows exact arguments and the observation thumbnail; mirrored audit entries verify in both chains; the kill switch stops input; accessibility checks (axe-core, dark and light) for new panels.
**Done when:** a Vanta Prime bot performs a governed computer-use task end to end with approval cards and a verified audit trail, and benchmark numbers are published with their methodology.

### 6.1 Cross-platform conformance suite

One scenario set runs against every platform adapter: observe returns frame + tree + hashes; element click; point click at several scale factors; typing into a text field; stale observation rejected; password field guarded; protected app pauses the session; revoked session refused; emergency-stop latency; a crash mid-action becomes `uncertain` and reconciles without replay. Platform gaps are recorded in the compatibility table, not hidden.

---

## 7. Resolved pre-Slice 0 decisions

1. **Name:** **Resolved — Vanta Desk** (`vanta-desk`, protocol `vanta.desk/v1`).
2. **Repository:** **Resolved — Standalone MIT repository** (`smfworks/vanta-desk`), with the optional Vanta Prime extension living in `smfworks/vanta-prime`.
3. **Implementation language:** **Resolved — Rust** (single Cargo workspace, one native binary per OS across Linux, macOS, and Windows × `amd64`/`arm64`).
4. **First desktop OS priority:** **Resolved — Linux (Wayland + X11) first** in Slice 2, followed by macOS in Slice 3 and Windows in Slice 4.

---

## 8. Out of scope for v1 (possible later work)

- Remote targets controlled over an authenticated network channel (v1 controls the host's own desktop).
- Mobile platforms.
- Time-boxed "approve similar actions" grants.
- Multi-user hosts.
- Safari automation.

## 9. Honest risks

- **Wayland input on wlroots/Hyprland** depends on the portal's RemoteDesktop support; the opt-in `uinput` fallback may be needed. Slice 2 must verify this on real sessions.
- **Portal consent dialogs** limit fully automated Wayland tests; results will include manual runs.
- **macOS permissions** (Screen Recording, Accessibility) need user grants and can reset across OS updates.
- **Windows UIPI and the secure desktop** intentionally block input to elevated or secure surfaces; this is reported, not bypassed.
- **Pixel-based staleness** can be noisy (animations, video). Tolerance and region masking need tuning per slice, with defaults kept strict.
- **Rust** adds a second language next to a TypeScript codebase.
