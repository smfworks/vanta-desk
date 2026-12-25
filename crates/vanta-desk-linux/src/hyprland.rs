//! Pure-Rust Hyprland Unix socket IPC client and JSON parsers.
//!
//! Queries `$XDG_RUNTIME_DIR/hypr/$HYPRLAND_INSTANCE_SIGNATURE/.socket.sock` directly
//! for monitor geometry/scale, client windows, and active window focus with zero subprocess overhead.

use std::path::PathBuf;

use serde::Deserialize;
use vanta_desk_core::DeskError;
use vanta_desk_protocol::{DisplayInfo, ErrorCode, Rect, WindowInfo, sha256_hex};

use crate::sensitive::is_protected_app_id;

/// Resolves the Hyprland IPC control socket path from environment values.
#[must_use]
pub fn hyprland_socket_path(
    xdg_runtime_dir: Option<&str>,
    instance_signature: Option<&str>,
) -> Option<PathBuf> {
    let sig = instance_signature?.trim();
    if sig.is_empty() {
        return None;
    }
    if let Some(runtime_dir) = xdg_runtime_dir.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(
            PathBuf::from(runtime_dir)
                .join("hypr")
                .join(sig)
                .join(".socket.sock"),
        );
    }
    Some(PathBuf::from("/tmp/hypr").join(sig).join(".socket.sock"))
}

/// Returns true if a live Hyprland IPC socket is present for the current process environment.
#[must_use]
pub fn is_hyprland_ipc_available() -> bool {
    let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
    let sig = std::env::var("HYPRLAND_INSTANCE_SIGNATURE").ok();
    hyprland_socket_path(xdg.as_deref(), sig.as_deref()).is_some_and(|p| p.exists())
}

#[derive(Debug, Deserialize)]
struct HyprMonitorJson {
    name: String,
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    #[serde(default = "default_scale")]
    scale: f64,
    #[serde(default)]
    focused: bool,
}

const fn default_scale() -> f64 {
    1.0
}

#[derive(Debug, Deserialize)]
struct HyprClientJson {
    address: String,
    #[serde(default)]
    class: String,
    #[serde(default)]
    title: String,
    #[serde(default)]
    at: [i32; 2],
    #[serde(default)]
    size: [i32; 2],
    #[serde(default = "default_true")]
    mapped: bool,
    #[serde(default)]
    hidden: bool,
    #[serde(rename = "focusHistoryID", default)]
    focus_history_id: Option<i32>,
}

const fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
struct HyprActiveWindowJson {
    #[serde(default)]
    address: Option<String>,
}

/// Parses `hyprctl -j monitors` / `j/monitors` JSON into protocol `DisplayInfo` records
/// plus the primary/focused monitor's scale factor.
pub fn parse_hyprland_monitors(json: &str) -> Result<(Vec<DisplayInfo>, f64), DeskError> {
    let raw: Vec<HyprMonitorJson> = serde_json::from_str(json).map_err(|e| {
        DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            format!("failed to parse Hyprland monitors JSON: {e}"),
        )
    })?;

    let mut primary_scale = 1.0_f64;
    let mut found_focused = false;
    let displays = raw
        .into_iter()
        .enumerate()
        .map(|(idx, m)| {
            let scale = if m.scale.is_finite() && m.scale > 0.0 {
                m.scale
            } else {
                1.0
            };
            if m.focused {
                primary_scale = scale;
                found_focused = true;
            } else if idx == 0 && !found_focused {
                primary_scale = scale;
            }
            DisplayInfo {
                display_id: format!("hypr:{}", m.name),
                x: m.x,
                y: m.y,
                width: m.width,
                height: m.height,
                primary: Some(m.focused || idx == 0),
            }
        })
        .collect();

    Ok((displays, primary_scale))
}

/// Parses `j/clients` and optional `j/activewindow` JSON into `(windows, focused_window_id)`.
pub fn parse_hyprland_clients(
    clients_json: &str,
    active_window_json: Option<&str>,
) -> Result<(Vec<WindowInfo>, Option<String>), DeskError> {
    let raw_clients: Vec<HyprClientJson> = serde_json::from_str(clients_json).map_err(|e| {
        DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            format!("failed to parse Hyprland clients JSON: {e}"),
        )
    })?;

    let active_addr = active_window_json
        .and_then(|s| serde_json::from_str::<HyprActiveWindowJson>(s).ok())
        .and_then(|a| a.address)
        .map(|a| a.trim().to_string())
        .filter(|a| !a.is_empty() && a != "0x0");

    let mut focus_history_zero: Option<String> = None;
    let mut windows = Vec::new();
    for c in raw_clients {
        if !c.mapped || c.size[0] <= 0 || c.size[1] <= 0 {
            continue;
        }
        let window_id = format!("hypr:{}", c.address);
        if c.focus_history_id == Some(0) && focus_history_zero.is_none() {
            focus_history_zero = Some(window_id.clone());
        }
        let app_id = if c.class.trim().is_empty() {
            format!("hypr-window-{}", c.address)
        } else {
            c.class.clone()
        };
        let title = if c.title.is_empty() {
            None
        } else {
            Some(c.title.clone())
        };
        let bounds = Rect {
            x: c.at[0],
            y: c.at[1],
            width: c.size[0],
            height: c.size[1],
        };
        let protected = is_protected_app_id(&app_id);
        let window_hash = sha256_hex(
            format!(
                "{window_id}:{app_id}:{}:{}:{}:{}:{}",
                title.as_deref().unwrap_or(""),
                bounds.x,
                bounds.y,
                bounds.width,
                bounds.height
            )
            .as_bytes(),
        );
        windows.push(WindowInfo {
            window_id,
            app_id,
            title,
            bounds,
            window_hash,
            minimized: Some(c.hidden),
            protected: if protected { Some(true) } else { None },
        });
    }

    let focused_window_id = active_addr
        .map(|addr| format!("hypr:{addr}"))
        .filter(|id| windows.iter().any(|w| w.window_id == *id))
        .or(focus_history_zero);

    Ok((windows, focused_window_id))
}

/// Live Unix-socket IPC client for Hyprland (Linux only).
#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub struct HyprlandIpcClient {
    socket_path: PathBuf,
}

#[cfg(target_os = "linux")]
impl HyprlandIpcClient {
    /// Connects to the active Hyprland session socket if present in the environment.
    #[must_use]
    pub fn from_env() -> Option<Self> {
        let xdg = std::env::var("XDG_RUNTIME_DIR").ok();
        let sig = std::env::var("HYPRLAND_INSTANCE_SIGNATURE").ok();
        let path = hyprland_socket_path(xdg.as_deref(), sig.as_deref())?;
        if path.exists() {
            Some(Self { socket_path: path })
        } else {
            None
        }
    }

    /// Sends one Hyprland IPC command (e.g. `"j/monitors"`) and returns the UTF-8 response.
    pub fn query(&self, command: &str) -> Result<String, DeskError> {
        use std::io::{Read, Write};
        use std::net::Shutdown;
        use std::os::unix::net::UnixStream;
        use std::time::Duration;

        let mut stream = UnixStream::connect(&self.socket_path).map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!(
                    "failed to connect to Hyprland IPC socket {}: {e}",
                    self.socket_path.display()
                ),
            )
        })?;
        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));

        stream.write_all(command.as_bytes()).map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("Hyprland IPC write '{command}' failed: {e}"),
            )
        })?;
        let _ = stream.shutdown(Shutdown::Write);

        let mut response = String::new();
        stream.read_to_string(&mut response).map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("Hyprland IPC read '{command}' failed: {e}"),
            )
        })?;
        Ok(response)
    }

    /// Queries connected monitors and primary scale factor via `j/monitors`.
    pub fn displays_and_scale(&self) -> Result<(Vec<DisplayInfo>, f64), DeskError> {
        let json = self.query("j/monitors")?;
        parse_hyprland_monitors(&json)
    }

    /// Queries mapped windows and active focus via `j/clients` + `j/activewindow`.
    pub fn windows_and_focus(&self) -> Result<(Vec<WindowInfo>, Option<String>), DeskError> {
        let clients_json = self.query("j/clients")?;
        let active_json = self.query("j/activewindow").ok();
        parse_hyprland_clients(&clients_json, active_json.as_deref())
    }

    /// Focuses a Hyprland window by `window_id` (`"hypr:0x..."` or raw `"0x..."`).
    pub fn focus_window(&self, window_id: &str) -> Result<(), DeskError> {
        let addr = window_id.strip_prefix("hypr:").unwrap_or(window_id).trim();
        if addr.is_empty() {
            return Err(DeskError::protocol(
                ErrorCode::DeskTargetNotFound,
                "window.focus requires non-empty Hyprland window address",
            ));
        }
        let resp = self.query(&format!("dispatch focuswindow address:{addr}"))?;
        if resp.trim().eq_ignore_ascii_case("ok") || resp.trim().is_empty() {
            Ok(())
        } else {
            Err(DeskError::protocol(
                ErrorCode::DeskTargetNotFound,
                format!("Hyprland focuswindow returned: {}", resp.trim()),
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_hyprland_socket_path_from_xdg_runtime_dir() {
        let path = hyprland_socket_path(Some("/run/user/1000"), Some("abc123")).unwrap();
        assert_eq!(
            path,
            PathBuf::from("/run/user/1000/hypr/abc123/.socket.sock")
        );
        assert!(hyprland_socket_path(Some("/run/user/1000"), None).is_none());
    }

    #[test]
    fn parses_hyprland_monitors_with_scale_and_primary() {
        let json = r#"[
            {"name":"DP-1","x":0,"y":0,"width":2560,"height":1440,"scale":1.25,"focused":true},
            {"name":"HDMI-A-1","x":2560,"y":0,"width":1920,"height":1080,"scale":1.0,"focused":false}
        ]"#;
        let (displays, scale) = parse_hyprland_monitors(json).unwrap();
        assert_eq!(displays.len(), 2);
        assert_eq!(displays[0].display_id, "hypr:DP-1");
        assert_eq!(displays[0].width, 2560);
        assert_eq!(displays[0].primary, Some(true));
        assert_eq!(displays[1].display_id, "hypr:HDMI-A-1");
        assert_eq!(displays[1].primary, Some(false));
        assert!((scale - 1.25).abs() < f64::EPSILON);
    }

    #[test]
    fn parses_hyprland_clients_active_window_and_protected_flag() {
        let clients = r#"[
            {"address":"0x111","class":"Alacritty","title":"Terminal","at":[20,40],"size":[1200,800],"mapped":true,"hidden":false,"focusHistoryID":0},
            {"address":"0x222","class":"1Password","title":"1Password Vault","at":[100,100],"size":[800,600],"mapped":true,"hidden":false,"focusHistoryID":1},
            {"address":"0x333","class":"Ghost","title":"Unmapped","at":[0,0],"size":[0,0],"mapped":false,"hidden":true,"focusHistoryID":2}
        ]"#;
        let active = r#"{"address":"0x111","class":"Alacritty","title":"Terminal"}"#;
        let (windows, focused) = parse_hyprland_clients(clients, Some(active)).unwrap();
        assert_eq!(windows.len(), 2);
        assert_eq!(focused.as_deref(), Some("hypr:0x111"));
        assert_eq!(windows[0].app_id, "Alacritty");
        assert_eq!(windows[0].protected, None);
        assert_eq!(windows[1].app_id, "1Password");
        assert_eq!(windows[1].protected, Some(true));
    }
}
