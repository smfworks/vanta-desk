# Linux Compatibility & Backend Guide

Vanta Desk's Linux Computer plane (`vanta-desk-linux`) is **Wayland-first with X11 fallback** and uses **100% pure-Rust crate dependencies** (`zbus` for D-Bus portals and AT-SPI2, `libc` for Linux `/dev/uinput` ioctls, `x11rb` for X11/RandR/EWMH/XTest, and `png` for redacted frame decoding/encoding). No native C development headers (`libpipewire-dev`, `libx11-dev`, `libdbus-1-dev`) are required to build or cross-compile across all six OS/architecture CI targets.

## Session Detection (`vanta-desk doctor`)

At startup `LinuxSessionProbe::detect()` inspects:

1. `WAYLAND_DISPLAY`, `DISPLAY`, `XDG_SESSION_TYPE`, `XDG_CURRENT_DESKTOP`, `HYPRLAND_INSTANCE_SIGNATURE`, `SWAYSOCK`, and `DBUS_SESSION_BUS_ADDRESS`.
2. `org.freedesktop.portal.Desktop` over the D-Bus session bus:
   - `org.freedesktop.portal.ScreenCast` (`version`, `AvailableSourceTypes`)
   - `org.freedesktop.portal.RemoteDesktop` (`version`, `AvailableDeviceTypes`, and EIS readiness when `version >= 2`)
3. `org.a11y.Bus` / `org.a11y.Status` (`IsEnabled`, `ScreenReaderEnabled`).
4. Runtime helpers & IPC endpoints:
   - `hyprland_ipc` (`$XDG_RUNTIME_DIR/hypr/$HYPRLAND_INSTANCE_SIGNATURE/.socket.sock`)
   - `gstreamer_pipewire` (`gst-launch-1.0` with `pipewiresrc` plugin for Portal ScreenCast frame capture)
   - `grim` (fast non-interactive wlroots/Hyprland/Sway PNG capture)
   - `uinput_writable` (whether `/dev/uinput` is readable/writable by the current user)
   - `ydotool`, `wtype`, `pw-record`

### Backend Selection Rule

- If `WAYLAND_DISPLAY` (or `XDG_SESSION_TYPE=wayland`) is set **and** either `org.freedesktop.portal.ScreenCast` is reachable or (on Hyprland/Sway) `grim` is available, Vanta Desk selects **`wayland-portal`**.
- Within `wayland-portal`:
  - **Hyprland / Sway (wlroots):** Uses `grim -t png -` for fast non-interactive capture (when `allow_wlroots_grim_helper` is enabled, the default) plus pure-Rust Hyprland Unix socket IPC (`j/monitors`, `j/clients`, `j/activewindow`, `dispatch focuswindow`) for exact display geometry, scale factor, window list, and active focus.
  - **GNOME / KDE / generic portals:** Runs the full `org.freedesktop.portal.ScreenCast` D-Bus lifecycle (`CreateSession` -> `SelectSources` with `persist_mode=2` & optional `restore_token` -> `Start` awaiting `Request::Response` -> `OpenPipeWireRemote`), then captures a single frame from the PipeWire stream via `gst-launch-1.0 pipewiresrc`.
  - Every captured Wayland PNG is decoded to RGBA8, passed through AT-SPI2 + sensitive-surface redaction, re-encoded to PNG, and hashed (SHA-256) identically to X11.
- If Wayland is set but neither ScreenCast nor `grim` is available and `DISPLAY` is set, Vanta Desk warns and falls back to **`x11`**.
- If only `DISPLAY` is set (X11 session or headless `Xvfb`), Vanta Desk selects **`x11`**.
- If neither is set, `vanta-desk observe` fails closed with `DESK_BACKEND_UNAVAILABLE`.

## Compositor Matrix

| Compositor | Screen Capture | Window / Monitor Metadata | Input Synthesis | Notes |
| --- | --- | --- | --- | --- |
| **GNOME (Mutter)** | `xdg-desktop-portal` ScreenCast + PipeWire (`gst-launch-1.0 pipewiresrc`) | Frame dimensions + AT-SPI2 tree | `RemoteDesktop` portal D-Bus `Notify*` (pointer motion/buttons/scroll, evdev keycodes & keysyms) | First-use consent dialog; supports `restore_token` persistence. |
| **KDE Plasma (KWin)** | `xdg-desktop-portal` ScreenCast + PipeWire (`gst-launch-1.0 pipewiresrc`) | Frame dimensions + AT-SPI2 tree | `RemoteDesktop` portal D-Bus `Notify*` | First-use consent dialog; supports `restore_token` persistence. |
| **Hyprland (wlroots / Arch / Omarchy)** | `grim -t png -` (fast, non-interactive) or `xdg-desktop-portal-hyprland` ScreenCast + PipeWire | Pure-Rust Hyprland Unix socket IPC (`j/monitors`, `j/clients`, `j/activewindow`) + AT-SPI2 | Introspected at runtime: `RemoteDesktop` `Notify*` if exposed, or explicit opt-in pure-Rust `/dev/uinput` (`allow_uinput = true`); `window.focus` via Hyprland IPC | Never assumes `RemoteDesktop` is present; fails closed when absent and `uinput` is not opted in. |
| **Sway / wlroots** | `grim -t png -` or `xdg-desktop-portal-wlr` ScreenCast + PipeWire | Frame dimensions + AT-SPI2 tree | Same rule as Hyprland: `RemoteDesktop` `Notify*` when exposed, or explicit opt-in `/dev/uinput` | Never silently fakes input. |
| **X11 / Xvfb** | `x11rb` `GetImage` (`ZPixmap`) | RandR display enumeration + EWMH window/focus + AT-SPI2 | `x11rb` `XTest` (`FakeInput` pointer, scroll, keysyms, hotkeys, text) | Verified end-to-end on headless `Xvfb` (`x11_live_capture_and_xtest_pointer_on_xvfb`). |

## AT-SPI2 Accessibility & Sensitive-Surface Guards

Vanta Desk queries `org.a11y.Bus` -> `org.a11y.atspi.Registry` over pure-Rust `zbus` with a bounded traversal budget (default max depth 6, max 256 nodes) to build `AxNode` snapshots with deterministic `element_ref` hashes (`ax_<12-hex>`).

- **Enabling toolkit accessibility:** If `vanta-desk doctor` reports `IsEnabled=false`, enable desktop accessibility in your session (e.g., `gsettings set org.gnome.desktop.interface toolkit-accessibility true` or `GTK_MODULES=gail:atk-bridge` / `QT_ACCESSIBILITY=1`).
- **Automatic pause & redaction:**
  - Any AT-SPI2 node with role `password text` / `PasswordText` is flagged `is_password: true`, its screen bounds are blacked out in the captured RGBA frame before PNG encoding and SHA-256 hashing, and if focused the observation reports `SensitiveState::PasswordFieldFocused`.
  - Any window whose `WM_CLASS` / Wayland `app_id` matches a protected credential manager or auth prompt (`1password`, `bitwarden`, `keepassxc`, `polkit`, `gpg-agent`, `pinentry`, `ssh-askpass`, `gnome-keyring`, `kwallet`, `seahorse`, etc.) has its bounds redacted and reports `SensitiveState::ProtectedAppFocused` when focused.
  - Private/incognito browser windows are redacted and report `SensitiveState::PrivateWindowFocused` when focused.

## Opt-In `/dev/uinput` Security Note

Some wlroots/Hyprland portal builds expose `ScreenCast` without `RemoteDesktop`. Because `/dev/uinput` injects kernel input events below the compositor's permission boundary:

- Vanta Desk **never enables `uinput` silently**.
- Operators must explicitly opt in (`config.set_allow_uinput(true)` / `wayland.uinput_fallback.enabled = true`) and ensure the user has permission to open `/dev/uinput` (e.g., via a dedicated `uinput` udev group).
- If `uinput` is disabled or `/dev/uinput` cannot be opened read/write, `UinputInjector::open` fails closed with `DESK_PERMISSION_MISSING`.
- When active, `UinputInjector` tracks held keys/buttons for `release_all()` and automatically destroys the virtual device (`UI_DEV_DESTROY`) on `Drop`.

## Live Observation CLI

```bash
# Inspect Linux session, compositor, portals, Hyprland IPC, GStreamer, grim, uinput, and AT-SPI2
vanta-desk doctor

# Capture a live observation JSON and write the redacted PNG screenshot
vanta-desk observe --out /tmp/vanta-observation.png

# Target a specific X11 / Xvfb display explicitly
vanta-desk observe --display :99 --out /tmp/xvfb-frame.png
```
