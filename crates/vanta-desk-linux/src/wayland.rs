//! Pure-Rust Wayland `xdg-desktop-portal` client (`ScreenCast` & `RemoteDesktop`) over `zbus`.
//!
//! Design rules:
//! - Always introspect portal capabilities honestly; never assume a compositor supports `RemoteDesktop`.
//! - Never silently fall back to `/dev/uinput`; `uinput` requires explicit opt-in configuration.

use serde::{Deserialize, Serialize};
use vanta_desk_core::DeskError;
use vanta_desk_protocol::ErrorCode;

use crate::probe::{LinuxCompositor, PortalCapabilities};

/// Explicit opt-in configuration for `/dev/uinput` fallback on Wayland compositors
/// whose portal does not expose `org.freedesktop.portal.RemoteDesktop`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UinputFallbackConfig {
    /// Must be explicitly set to `true` by the operator; defaults to `false`.
    pub enabled: bool,
    /// Optional explicit device path (defaults to `/dev/uinput`).
    pub device_path: Option<String>,
}

/// Configuration for the Wayland portal backend.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaylandPortalConfig {
    /// Optional saved ScreenCast restore token (owner-only).
    pub restore_token: Option<String>,
    /// Explicit opt-in uinput fallback configuration (disabled by default).
    pub uinput_fallback: UinputFallbackConfig,
    /// Allow `grim` screenshot helper on wlroots/Hyprland when a PipeWire stream is not yet active.
    pub allow_wlroots_grim_helper: bool,
}

/// Evaluates whether Wayland input can proceed for a given compositor + portal probe + config.
/// Returns a clean structured `DeskError` when the portal lacks `RemoteDesktop` and `uinput`
/// has not been explicitly opted in.
pub fn validate_wayland_input_readiness(
    compositor: LinuxCompositor,
    portal: &PortalCapabilities,
    config: &WaylandPortalConfig,
    uinput_accessible: bool,
) -> Result<&'static str, DeskError> {
    if portal.remote_desktop_version.is_some() {
        if portal.remote_desktop_eis_supported {
            return Ok("portal-remote-desktop-eis");
        }
        return Ok("portal-remote-desktop-dbus");
    }

    if config.uinput_fallback.enabled {
        if uinput_accessible {
            return Ok("opt-in-uinput");
        }
        return Err(DeskError::protocol(
            ErrorCode::DeskPermissionMissing,
            "opt-in uinput fallback is enabled, but /dev/uinput is not readable/writable by this user",
        ));
    }

    Err(DeskError::protocol(
        ErrorCode::DeskBackendUnavailable,
        format!(
            "{} portal does not expose org.freedesktop.portal.RemoteDesktop; enable opt-in uinput fallback explicitly or use a RemoteDesktop-capable portal",
            compositor.as_str()
        ),
    ))
}

/// Probes `org.freedesktop.portal.Desktop` over the D-Bus session bus using pure-Rust `zbus`.
#[cfg(target_os = "linux")]
#[must_use]
pub fn probe_portal_capabilities() -> PortalCapabilities {
    let conn = match zbus::blocking::Connection::session() {
        Ok(c) => c,
        Err(e) => {
            return PortalCapabilities {
                dbus_session_bus: false,
                probe_error: Some(format!("session D-Bus unavailable: {e}")),
                ..Default::default()
            };
        }
    };

    let mut caps = PortalCapabilities {
        dbus_session_bus: true,
        ..Default::default()
    };

    let sc_proxy = zbus::blocking::Proxy::new(
        &conn,
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.ScreenCast",
    );
    if let Ok(proxy) = sc_proxy {
        if let Ok(ver) = proxy.get_property::<u32>("version") {
            caps.portal_desktop_present = true;
            caps.screen_cast_version = Some(ver);
            caps.available_source_types = proxy.get_property::<u32>("AvailableSourceTypes").ok();
        }
    }

    let rd_proxy = zbus::blocking::Proxy::new(
        &conn,
        "org.freedesktop.portal.Desktop",
        "/org/freedesktop/portal/desktop",
        "org.freedesktop.portal.RemoteDesktop",
    );
    if let Ok(proxy) = rd_proxy {
        if let Ok(ver) = proxy.get_property::<u32>("version") {
            caps.portal_desktop_present = true;
            caps.remote_desktop_version = Some(ver);
            caps.remote_desktop_eis_supported = ver >= 2;
            caps.available_device_types = proxy.get_property::<u32>("AvailableDeviceTypes").ok();
        }
    }

    caps
}

/// Pure-Rust D-Bus client for `org.freedesktop.portal.ScreenCast` and `RemoteDesktop`.
#[cfg(target_os = "linux")]
pub struct PortalClient {
    conn: zbus::blocking::Connection,
}

#[cfg(target_os = "linux")]
impl PortalClient {
    /// Connects to the user's D-Bus session bus.
    pub fn connect() -> Result<Self, DeskError> {
        let conn = zbus::blocking::Connection::session().map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("failed to connect to D-Bus session bus: {e}"),
            )
        })?;
        Ok(Self { conn })
    }

    /// Calls `org.freedesktop.portal.ScreenCast.CreateSession` and returns the portal request object path.
    pub fn screen_cast_create_session(
        &self,
        handle_token: &str,
        session_handle_token: &str,
    ) -> Result<String, DeskError> {
        use std::collections::HashMap;
        use zbus::zvariant::Value;

        let proxy = zbus::blocking::Proxy::new(
            &self.conn,
            "org.freedesktop.portal.Desktop",
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.ScreenCast",
        )
        .map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("ScreenCast proxy creation failed: {e}"),
            )
        })?;

        let mut opts: HashMap<&str, Value<'_>> = HashMap::new();
        opts.insert("handle_token", Value::from(handle_token));
        opts.insert("session_handle_token", Value::from(session_handle_token));

        let req_path: zbus::zvariant::OwnedObjectPath =
            proxy.call("CreateSession", &(opts,)).map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("ScreenCast.CreateSession failed: {e}"),
                )
            })?;
        Ok(req_path.to_string())
    }

    /// Calls `org.freedesktop.portal.ScreenCast.SelectSources`.
    pub fn screen_cast_select_sources(
        &self,
        session_handle: &str,
        handle_token: &str,
        source_types: u32,
        restore_token: Option<&str>,
    ) -> Result<String, DeskError> {
        use std::collections::HashMap;
        use zbus::zvariant::Value;

        let proxy = zbus::blocking::Proxy::new(
            &self.conn,
            "org.freedesktop.portal.Desktop",
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.ScreenCast",
        )
        .map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("ScreenCast proxy creation failed: {e}"),
            )
        })?;

        let session_path = zbus::zvariant::ObjectPath::try_from(session_handle).map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("invalid portal session handle: {e}"),
            )
        })?;

        let mut opts: HashMap<&str, Value<'_>> = HashMap::new();
        opts.insert("handle_token", Value::from(handle_token));
        opts.insert("types", Value::from(source_types));
        opts.insert("cursor_mode", Value::from(2u32)); // Embedded cursor
        opts.insert("persist_mode", Value::from(2u32)); // Persist until revoked
        if let Some(tok) = restore_token {
            opts.insert("restore_token", Value::from(tok));
        }

        let req_path: zbus::zvariant::OwnedObjectPath = proxy
            .call("SelectSources", &(session_path, opts))
            .map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("ScreenCast.SelectSources failed: {e}"),
                )
            })?;
        Ok(req_path.to_string())
    }

    /// Calls `org.freedesktop.portal.ScreenCast.Start`.
    pub fn screen_cast_start(
        &self,
        session_handle: &str,
        handle_token: &str,
    ) -> Result<String, DeskError> {
        use std::collections::HashMap;
        use zbus::zvariant::Value;

        let proxy = zbus::blocking::Proxy::new(
            &self.conn,
            "org.freedesktop.portal.Desktop",
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.ScreenCast",
        )
        .map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("ScreenCast proxy creation failed: {e}"),
            )
        })?;

        let session_path = zbus::zvariant::ObjectPath::try_from(session_handle).map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("invalid portal session handle: {e}"),
            )
        })?;

        let mut opts: HashMap<&str, Value<'_>> = HashMap::new();
        opts.insert("handle_token", Value::from(handle_token));

        let req_path: zbus::zvariant::OwnedObjectPath = proxy
            .call("Start", &(session_path, "", opts))
            .map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("ScreenCast.Start failed: {e}"),
                )
            })?;
        Ok(req_path.to_string())
    }

    /// Calls `org.freedesktop.portal.ScreenCast.OpenPipeWireRemote` and returns the PipeWire FD.
    pub fn screen_cast_open_pipewire_remote(
        &self,
        session_handle: &str,
    ) -> Result<zbus::zvariant::OwnedFd, DeskError> {
        use std::collections::HashMap;
        use zbus::zvariant::Value;

        let proxy = zbus::blocking::Proxy::new(
            &self.conn,
            "org.freedesktop.portal.Desktop",
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.ScreenCast",
        )
        .map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("ScreenCast proxy creation failed: {e}"),
            )
        })?;

        let session_path = zbus::zvariant::ObjectPath::try_from(session_handle).map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("invalid portal session handle: {e}"),
            )
        })?;

        let opts: HashMap<&str, Value<'_>> = HashMap::new();
        proxy
            .call("OpenPipeWireRemote", &(session_path, opts))
            .map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("ScreenCast.OpenPipeWireRemote failed: {e}"),
                )
            })
    }

    /// Calls `org.freedesktop.portal.RemoteDesktop.CreateSession`.
    pub fn remote_desktop_create_session(
        &self,
        handle_token: &str,
        session_handle_token: &str,
    ) -> Result<String, DeskError> {
        use std::collections::HashMap;
        use zbus::zvariant::Value;

        let proxy = zbus::blocking::Proxy::new(
            &self.conn,
            "org.freedesktop.portal.Desktop",
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.RemoteDesktop",
        )
        .map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("RemoteDesktop proxy creation failed: {e}"),
            )
        })?;

        let mut opts: HashMap<&str, Value<'_>> = HashMap::new();
        opts.insert("handle_token", Value::from(handle_token));
        opts.insert("session_handle_token", Value::from(session_handle_token));

        let req_path: zbus::zvariant::OwnedObjectPath =
            proxy.call("CreateSession", &(opts,)).map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("RemoteDesktop.CreateSession failed: {e}"),
                )
            })?;
        Ok(req_path.to_string())
    }

    /// Calls `org.freedesktop.portal.RemoteDesktop.SelectDevices`.
    pub fn remote_desktop_select_devices(
        &self,
        session_handle: &str,
        handle_token: &str,
        device_types: u32,
    ) -> Result<String, DeskError> {
        use std::collections::HashMap;
        use zbus::zvariant::Value;

        let proxy = zbus::blocking::Proxy::new(
            &self.conn,
            "org.freedesktop.portal.Desktop",
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.RemoteDesktop",
        )
        .map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("RemoteDesktop proxy creation failed: {e}"),
            )
        })?;

        let session_path = zbus::zvariant::ObjectPath::try_from(session_handle).map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("invalid portal session handle: {e}"),
            )
        })?;

        let mut opts: HashMap<&str, Value<'_>> = HashMap::new();
        opts.insert("handle_token", Value::from(handle_token));
        opts.insert("types", Value::from(device_types));

        let req_path: zbus::zvariant::OwnedObjectPath = proxy
            .call("SelectDevices", &(session_path, opts))
            .map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("RemoteDesktop.SelectDevices failed: {e}"),
                )
            })?;
        Ok(req_path.to_string())
    }

    /// Calls `org.freedesktop.portal.RemoteDesktop.NotifyPointerMotionAbsolute`.
    pub fn notify_pointer_motion_absolute(
        &self,
        session_handle: &str,
        stream: u32,
        x: f64,
        y: f64,
    ) -> Result<(), DeskError> {
        use std::collections::HashMap;
        use zbus::zvariant::Value;

        let proxy = self.remote_desktop_proxy()?;
        let session_path = Self::parse_session_path(session_handle)?;
        let opts: HashMap<&str, Value<'_>> = HashMap::new();
        proxy
            .call::<_, _, ()>(
                "NotifyPointerMotionAbsolute",
                &(session_path, opts, stream, x, y),
            )
            .map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("RemoteDesktop.NotifyPointerMotionAbsolute failed: {e}"),
                )
            })
    }

    /// Calls `org.freedesktop.portal.RemoteDesktop.NotifyPointerButton`.
    pub fn notify_pointer_button(
        &self,
        session_handle: &str,
        button: i32,
        state: u32,
    ) -> Result<(), DeskError> {
        use std::collections::HashMap;
        use zbus::zvariant::Value;

        let proxy = self.remote_desktop_proxy()?;
        let session_path = Self::parse_session_path(session_handle)?;
        let opts: HashMap<&str, Value<'_>> = HashMap::new();
        proxy
            .call::<_, _, ()>("NotifyPointerButton", &(session_path, opts, button, state))
            .map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("RemoteDesktop.NotifyPointerButton failed: {e}"),
                )
            })
    }

    /// Calls `org.freedesktop.portal.RemoteDesktop.NotifyPointerAxis`.
    pub fn notify_pointer_axis(
        &self,
        session_handle: &str,
        dx: f64,
        dy: f64,
    ) -> Result<(), DeskError> {
        use std::collections::HashMap;
        use zbus::zvariant::Value;

        let proxy = self.remote_desktop_proxy()?;
        let session_path = Self::parse_session_path(session_handle)?;
        let opts: HashMap<&str, Value<'_>> = HashMap::new();
        proxy
            .call::<_, _, ()>("NotifyPointerAxis", &(session_path, opts, dx, dy))
            .map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("RemoteDesktop.NotifyPointerAxis failed: {e}"),
                )
            })
    }

    /// Calls `org.freedesktop.portal.RemoteDesktop.NotifyKeyboardKeycode`.
    pub fn notify_keyboard_keycode(
        &self,
        session_handle: &str,
        keycode: i32,
        state: u32,
    ) -> Result<(), DeskError> {
        use std::collections::HashMap;
        use zbus::zvariant::Value;

        let proxy = self.remote_desktop_proxy()?;
        let session_path = Self::parse_session_path(session_handle)?;
        let opts: HashMap<&str, Value<'_>> = HashMap::new();
        proxy
            .call::<_, _, ()>(
                "NotifyKeyboardKeycode",
                &(session_path, opts, keycode, state),
            )
            .map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("RemoteDesktop.NotifyKeyboardKeycode failed: {e}"),
                )
            })
    }

    /// Calls `org.freedesktop.portal.RemoteDesktop.NotifyKeyboardKeysym`.
    pub fn notify_keyboard_keysym(
        &self,
        session_handle: &str,
        keysym: i32,
        state: u32,
    ) -> Result<(), DeskError> {
        use std::collections::HashMap;
        use zbus::zvariant::Value;

        let proxy = self.remote_desktop_proxy()?;
        let session_path = Self::parse_session_path(session_handle)?;
        let opts: HashMap<&str, Value<'_>> = HashMap::new();
        proxy
            .call::<_, _, ()>("NotifyKeyboardKeysym", &(session_path, opts, keysym, state))
            .map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("RemoteDesktop.NotifyKeyboardKeysym failed: {e}"),
                )
            })
    }

    /// Calls `org.freedesktop.portal.RemoteDesktop.ConnectToEIS` (RemoteDesktop v2+).
    pub fn connect_to_eis(
        &self,
        session_handle: &str,
    ) -> Result<zbus::zvariant::OwnedFd, DeskError> {
        use std::collections::HashMap;
        use zbus::zvariant::Value;

        let proxy = self.remote_desktop_proxy()?;
        let session_path = Self::parse_session_path(session_handle)?;
        let opts: HashMap<&str, Value<'_>> = HashMap::new();
        proxy
            .call("ConnectToEIS", &(session_path, opts))
            .map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("RemoteDesktop.ConnectToEIS failed: {e}"),
                )
            })
    }

    fn remote_desktop_proxy(&self) -> Result<zbus::blocking::Proxy<'_>, DeskError> {
        zbus::blocking::Proxy::new(
            &self.conn,
            "org.freedesktop.portal.Desktop",
            "/org/freedesktop/portal/desktop",
            "org.freedesktop.portal.RemoteDesktop",
        )
        .map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("RemoteDesktop proxy creation failed: {e}"),
            )
        })
    }

    fn parse_session_path(
        session_handle: &str,
    ) -> Result<zbus::zvariant::ObjectPath<'_>, DeskError> {
        zbus::zvariant::ObjectPath::try_from(session_handle).map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("invalid portal session handle: {e}"),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_wayland_input_when_remote_desktop_absent_and_uinput_not_opted_in() {
        let caps = PortalCapabilities {
            dbus_session_bus: true,
            portal_desktop_present: true,
            screen_cast_version: Some(4),
            remote_desktop_version: None,
            ..Default::default()
        };
        let err = validate_wayland_input_readiness(
            LinuxCompositor::Hyprland,
            &caps,
            &WaylandPortalConfig::default(),
            true,
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::DeskBackendUnavailable);
    }

    #[test]
    fn allows_wayland_input_when_remote_desktop_v2_eis_present() {
        let caps = PortalCapabilities {
            dbus_session_bus: true,
            portal_desktop_present: true,
            screen_cast_version: Some(4),
            remote_desktop_version: Some(2),
            remote_desktop_eis_supported: true,
            ..Default::default()
        };
        let mode = validate_wayland_input_readiness(
            LinuxCompositor::GnomeMutter,
            &caps,
            &WaylandPortalConfig::default(),
            false,
        )
        .unwrap();
        assert_eq!(mode, "portal-remote-desktop-eis");
    }

    #[test]
    fn allows_opt_in_uinput_only_when_explicitly_enabled_and_accessible() {
        let caps = PortalCapabilities::default();
        let cfg = WaylandPortalConfig {
            uinput_fallback: UinputFallbackConfig {
                enabled: true,
                device_path: None,
            },
            ..Default::default()
        };
        assert_eq!(
            validate_wayland_input_readiness(LinuxCompositor::Hyprland, &caps, &cfg, true).unwrap(),
            "opt-in-uinput"
        );
        let err = validate_wayland_input_readiness(LinuxCompositor::Hyprland, &caps, &cfg, false)
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::DeskPermissionMissing);
    }
}
