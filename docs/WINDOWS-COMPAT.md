# Windows Compatibility & Architecture (`vanta-desk-windows`)

Vanta Desk runs **natively** on Windows 10 (1903+) and Windows 11 across both **`x86_64-pc-windows-msvc`** and **`aarch64-pc-windows-msvc`** as a single static Rust binary — **no WSL2, Docker Desktop, Python, or PyInstaller required**.

## Supported Capabilities

| Subsystem | Implementation | Notes |
| --- | --- | --- |
| **Display & DPI Enumeration** | `EnumDisplayMonitors`, `GetMonitorInfoW` (`MONITORINFOEXW`), `GetDpiForMonitor` (`MDT_EFFECTIVE_DPI`) | Multi-monitor aware, including negative-origin secondary displays and per-monitor DPI scaling (96 DPI = `1.0x`, 144 DPI = `1.5x`, 192 DPI = `2.0x`). |
| **Screen Capture** | Win32 GDI `BitBlt` (`SRCCOPY \| CAPTUREBLT`) + `GetDIBits` (32-bit top-down `BI_RGB`) | Works reliably on both interactive desktops and headless CI sessions. Converts BGRA -> opaque RGBA8, applies sensitive-surface redactions, encodes deterministic PNG, and computes SHA-256 `screen_hash` / `evidence_sha256`. |
| **WGC Runtime Probe** | `LoadLibraryW("Windows.Graphics.Capture.dll")` | Reported in `vanta-desk doctor`. GDI `BitBlt` serves as the universal baseline; WGC streaming capture can layer on top when an interactive compositor session is active. |
| **Window Enumeration** | `EnumWindows`, `IsWindowVisible`, `GetWindowTextW`, `GetWindowRect`, `GetForegroundWindow`, `QueryFullProcessImageNameW` | Computes deterministic `window_hash` per window and tags protected processes. |
| **Accessibility Tree** | COM UI Automation (`CUIAutomation` / `IUIAutomation` + `ControlViewWalker`, `COINIT_MULTITHREADED`) | Bounded depth/node traversal extracting control type, name, automation ID, bounding rect, enabled/focused/offscreen states, and `CurrentIsPassword`. **Never** reads `ValuePattern` on password fields. |
| **Input Injection** | Win32 `SendInput` (`INPUT_MOUSE`, `INPUT_KEYBOARD`) | Multi-monitor `0..=65535` virtual-desktop normalization (`MOUSEEVENTF_ABSOLUTE \| MOUSEEVENTF_VIRTUALDESK`), `VK_*` key table with `KEYEVENTF_EXTENDEDKEY`, reverse-release hotkey chords, `KEYEVENTF_UNICODE` UTF-16 text entry, and held-key/button `release_all()` on emergency stop or `Drop`. |
| **Terminal Plane** | Native Windows **ConPTY** (`vanta-desk-terminal` via `portable-pty`) | Full root-confinement, environment scrubbing, secret redaction before output capping, and instant process-tree termination on session revocation. |
| **Secrets & Keychain** | Windows **Credential Manager** / DPAPI (`vanta-desk-secrets`) | Provider keys and session secrets remain in the OS credential store, never exposed to agent sandboxes. |

## Security Boundaries: UIPI, UAC & Sensitive Surfaces

Windows enforces **User Interface Privilege Isolation (UIPI)** and the **Secure Desktop** to prevent lower-privilege processes from driving elevated administrative windows or UAC elevation prompts:

- **UIPI Fail-Closed Guard:** Before dispatching `SendInput`, `WindowsComputerAdapter` inspects the foreground window's owning process token (`OpenProcessToken` + `TokenElevation`). If `vanta-desk` is running unelevated and the foreground window is elevated (or `OpenProcess` returns `ERROR_ACCESS_DENIED`), Vanta Desk refuses input cleanly with `DESK_PERMISSION_MISSING` instead of silently dropping events.
- **Secure Desktop / UAC Prompts:** Foreground processes matching `consent.exe`, `logonui.exe`, `credentialuibroker.exe`, or `winlogon.exe` are always classified as `SensitiveState::SecureDesktop` and refused fail-closed with `DESK_PERMISSION_MISSING`.
- **Password Fields & Protected Apps:** UIA nodes with `CurrentIsPassword == true` (or Win32 Edit controls with `ES_PASSWORD`) have their `value` unconditionally stripped (`None`), their bounding boxes redacted to solid black in captured PNGs, and automated input refused with `DESK_SENSITIVE_SURFACE`. Known password managers (`1password.exe`, `bitwarden.exe`, `keepass.exe`, `keepassxc.exe`, etc.) and security dialogs trigger `SensitiveState::ProtectedAppFocused` and window-level screenshot redaction.

## Diagnostics & Verification

```powershell
# Check desktop session, displays, per-monitor DPI, elevation, UIA, and WGC availability
vanta-desk.exe doctor

# Capture a redacted PNG and JSON observation snapshot (primary display, or --display 2)
vanta-desk.exe observe --out screen.png

# Run the full cross-platform conformance suite (including Windows UIPI, DPI, VK, UIA & PNG checks)
vanta-desk.exe conformance
```

## Known Caveats

- **Locked Workstation / Session 0 Services:** Running `vanta-desk` inside a non-interactive Windows Service (Session 0) or while the workstation is locked (`Win+L`) cannot capture the interactive desktop or inject input; run `vanta-desk` inside the logged-in interactive user session.
- **Elevated Windows:** To automate an Administrator window, `vanta-desk` must be intentionally launched with matching privilege (or the target application run unelevated). Vanta Desk never attempts to bypass UAC or UIPI.
- **Hardware-Accelerated / Protected DRM Content:** GDI `BitBlt` captures standard desktop and DWM-composited windows reliably (including headless CI), while DRM-protected surfaces (e.g., `WDA_EXCLUDEFROMCAPTURE`) render blank by Windows design.
