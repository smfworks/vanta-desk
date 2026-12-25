# Linux Compatibility & Backend Guide

Vanta Desk's Linux Computer plane (`vanta-desk-linux`) is **Wayland-first with X11 fallback** and uses **100% pure-Rust dependencies** (`zbus` for D-Bus portals and AT-SPI2, `x11rb` for X11/RandR/EWMH/XTest, and `png` for redacted frame encoding). No native C development headers (`libpipewire-dev`, `libx11-dev`, `libdbus-1-dev`) are required to build or cross-compile.

## Session Detection (`vanta-desk doctor`)

At startup `LinuxSessionProbe::detect()` inspects:

1. `WAYLAND_DISPLAY`, `DISPLAY`, `XDG_SESSION_TYPE`, `XDG_CURRENT_DESKTOP`, `HYPRLAND_INSTANCE_SIGNATURE`, `SWAYSOCK`, and `DBUS_SESSION_BUS_ADDRESS`.
2. `org.freedesktop.portal.Desktop` over the D-Bus session bus:
   - `org.freedesktop.portal.ScreenCast` (`version`, `AvailableSourceTypes`)
   - `org.freedesktop.portal.RemoteDesktop` (`version`, `AvailableDeviceTypes`, and EIS readiness when `version >= 2`)
3. `org.a11y.Bus` / `org.a11y.Status` (`IsEnabled`, `ScreenReaderEnabled`).
4. Optional helpers on `PATH` (`grim`, `ydotool`, `wtype`, `pw-record`) and whether `/dev/uinput` is readable/writable by the current user.

### Backend Selection Rule

- If `WAYLAND_DISPLAY` (or `XDG_SESSION_TYPE=wayland`) is set **and** `org.freedesktop.portal.ScreenCast` is reachable, Vanta Desk selects **`wayland-portal`**.
- If Wayland is set but ScreenCast portal is unreachable and `DISPLAY` is available, Vanta Desk warns and falls back to **`x11`**.
- If only `DISPLAY` is set (X11 session or headless `Xvfb`), Vanta Desk selects **`x11`**.
- If neither is set, `vanta-desk observe` fails closed with `DESK_BACKEND_UNAVAILABLE`.

## Compositor Matrix

| Compositor | Screen Capture | Input Synthesis | Notes |
| --- | --- | --- | --- |
| **GNOME (Mutter)** | `xdg-desktop-portal` ScreenCast (PipeWire) | `RemoteDesktop` portal (`ConnectToEIS` on v2+, D-Bus `Notify*` on v1) | First-use consent dialog; supports `restore_token` persistence. |
| **KDE Plasma (KWin)** | `xdg-desktop-portal` ScreenCast (PipeWire) | `RemoteDesktop` portal (`ConnectToEIS` / D-Bus `Notify*`) | First-use consent dialog; supports `restore_token` persistence. |
| **Hyprland (wlroots)** | `xdg-desktop-portal-hyprland` ScreenCast | Introspected at runtime — **never assumed**. If `RemoteDesktop` is absent, Vanta Desk returns `DESK_BACKEND_UNAVAILABLE` unless opt-in `uinput` is explicitly enabled. | Live verification on a Hyprland desktop session is tracked alongside Slice 2. |
| **Sway / wlroots** | `xdg-desktop-portal-wlr` ScreenCast | Same rule as Hyprland: introspects `RemoteDesktop`, never silently fakes input. | `grim` availability is reported by `vanta-desk doctor`. |
| **X11 / Xvfb** | `x11rb` `GetImage` (`ZPixmap`) + RandR display enumeration + EWMH window/focus | `x11rb` `XTest` (`FakeInput` pointer, scroll, keysyms, hotkeys, text) | Verified end-to-end on headless `Xvfb` (`x11_live_capture_and_xtest_pointer_on_xvfb`). |

## AT-SPI2 Accessibility & Sensitive-Surface Guards

Vanta Desk queries `org.a11y.Bus` -> `org.a11y.atspi.Registry` over pure-Rust `zbus` with a bounded traversal budget (default max depth 6, max 256 nodes) to build `AxNode` snapshots with deterministic `element_ref` hashes (`ax_<12-hex>`).

- **Enabling toolkit accessibility:** If `vanta-desk doctor` reports `IsEnabled=false`, enable desktop accessibility in your session (e.g., `gsettings set org.gnome.desktop.interface toolkit-accessibility true` or `GTK_MODULES=gail:atk-bridge` / `QT_ACCESSIBILITY=1`).
- **Automatic pause & redaction:**
  - Any AT-SPI2 node with role `password text` / `PasswordText` is flagged `is_password: true`, its screen bounds are blacked out in the captured RGBA frame before PNG encoding and SHA-256 hashing, and if focused the observation reports `SensitiveState::PasswordFieldFocused`.
  - Any window whose `WM_CLASS` / `app_id` matches a protected credential manager or auth prompt (`1password`, `bitwarden`, `keepassxc`, `polkit`, `gpg-agent`, `pinentry`, `ssh-askpass`, `gnome-keyring`, `kwallet`, `seahorse`, etc.) has its bounds redacted and reports `SensitiveState::ProtectedAppFocused` when focused.
  - Private/incognito browser windows are redacted and report `SensitiveState::PrivateWindowFocused` when focused.

## Opt-In `/dev/uinput` Security Note

Some wlroots/Hyprland portal builds expose `ScreenCast` without `RemoteDesktop`. Because `/dev/uinput` injects kernel input events below the compositor's permission boundary:

- Vanta Desk **never enables `uinput` silently**.
- Operators must explicitly set `wayland.uinput_fallback.enabled = true` and ensure the user has permission to open `/dev/uinput` (e.g. via a dedicated `uinput` udev group).
- If `uinput_fallback.enabled` is `true` but `/dev/uinput` cannot be opened read/write, Vanta Desk fails closed with `DESK_PERMISSION_MISSING`.

## Live Observation CLI

```bash
# Inspect Linux session, compositor, portals, AT-SPI2, and helpers
vanta-desk doctor

# Capture a live observation JSON and write the redacted PNG screenshot
vanta-desk observe --out /tmp/vanta-observation.png

# Target a specific X11 / Xvfb display explicitly
vanta-desk observe --display :99 --out /tmp/xvfb-frame.png
```
