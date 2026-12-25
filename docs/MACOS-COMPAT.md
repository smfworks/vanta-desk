# macOS Compatibility & Permissions Guide

Vanta Desk's macOS Computer plane (`crates/vanta-desk-macos`) ships as a single native Rust binary for both **Apple Silicon (`aarch64-apple-darwin`)** and **Intel (`x86_64-apple-darwin`)** with direct C-ABI bindings to `CoreFoundation`, `CoreGraphics`, and `ApplicationServices`.

## Supported Architectures & macOS Versions

| Architecture | Target Triple | Status |
| --- | --- | --- |
| Apple Silicon (M1–M4) | `aarch64-apple-darwin` | Supported & CI-verified |
| Intel Mac | `x86_64-apple-darwin` | Supported & CI-verified |

- **Capture:** Uses `/usr/sbin/screencapture -x -t png -D <display>` (backed by ScreenCaptureKit / WindowServer on macOS 12.3–15+), avoiding the deprecated `CGDisplayCreateImage` API removed in macOS 15 SDKs.
- **Window & Display Enumeration:** `CGGetActiveDisplayList`, `CGDisplayBounds`, `CGDisplayCopyDisplayMode`, and `CGWindowListCopyWindowInfo`.
- **Accessibility:** `AXUIElement` (`AXUIElementCreateSystemWide`, `AXFocusedApplication`, `AXFocusedWindow`, bounded `AXChildren` traversal).
- **Input Dispatch:** `CGEvent` (`CGEventCreateMouseEvent`, `CGEventCreateScrollWheelEvent2`, `CGEventCreateKeyboardEvent`, `CGEventKeyboardSetUnicodeString`, `CGEventPost` on `kCGHIDEventTap`) with held-key/button tracking and automatic `release_all()` cleanup on cancel or drop.
- **Secrets:** Native macOS Keychain via `vanta-desk-secrets`.

## Required macOS TCC Permissions

Vanta Desk **fails closed** with `DESK_PERMISSION_MISSING` whenever a required macOS TCC permission is not granted.

1. **Screen Recording (required for `observe`):**
   - Path: `System Settings -> Privacy & Security -> Screen & System Audio Recording`
   - Checked via `CGPreflightScreenCaptureAccess()`.
   - Grant access to the terminal or host app launching `vanta-desk`.

2. **Accessibility (required for `AXUIElement` tree & `CGEvent` input):**
   - Path: `System Settings -> Privacy & Security -> Accessibility`
   - Checked via `AXIsProcessTrusted()`.
   - If Screen Recording is granted without Accessibility, `vanta-desk observe` still captures redacted screenshots and window lists, while input actions fail closed with `DESK_PERMISSION_MISSING`.

Run `vanta-desk doctor` on macOS to inspect live TCC permissions, active displays, and Retina scale factors.

## Retina Logical vs. Physical Coordinates

- Observations report `coordinate_space: "logical_px"` and `scale_factor` (e.g. `2.0` on Retina displays), matching CoreGraphics `CGEvent` and `AXUIElement` logical point coordinates.
- Captured PNG frames are native Retina resolution (`pixel_width x pixel_height`).
- Sensitive-surface redaction rectangles in logical points are automatically translated relative to the captured display origin and scaled by `scale_factor` before black-box redaction and SHA-256 hashing.
- If a caller passes `ActionTarget::Point` in `physical_px`, Vanta Desk converts it to logical points using the observation's `scale_factor` before posting `CGEvent`s.

## Sensitive-Surface & Password Guardrails

- **`AXSecureTextField`:** `AXValue` is **never queried or retained** on any `AXSecureTextField` or password role/subrole. Its bounds are automatically redacted in the captured PNG before hashing, and when focused the observation reports `sensitive_state: "password_field_focused"`.
- **Protected Apps:** Windows belonging to `1Password`, `Keychain Access`, `SecurityAgent`, `CoreServicesUIAgent`, `LocalAuthentication`, `Passwords`, `Bitwarden`, `KeePassXC`, `Enpass`, `Dashlane`, `LastPass`, and `Proton Pass` are automatically redacted and report `protected_app_focused` when frontmost.
- **Private Browsing:** Windows with private/incognito titles are automatically redacted and report `private_window_focused` when frontmost.
