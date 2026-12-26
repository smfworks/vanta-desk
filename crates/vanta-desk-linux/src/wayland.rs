//! Pure-Rust Wayland Computer-plane backend:
//! - `xdg-desktop-portal` (`ScreenCast` + PipeWire capture, `RemoteDesktop` `Notify*` input) over `zbus`
//! - Fast wlroots/Hyprland native capture (`grim`) + Hyprland Unix IPC metadata
//! - Strict opt-in `/dev/uinput` fallback when `RemoteDesktop` is absent
//!
//! Design rules:
//! - Always introspect portal capabilities honestly; never assume a compositor supports `RemoteDesktop`.
//! - Never silently fall back to `/dev/uinput`; `uinput` requires explicit opt-in configuration.

use std::io::Cursor;

use serde::{Deserialize, Serialize};
use vanta_desk_core::DeskError;
use vanta_desk_protocol::ErrorCode;

use crate::probe::{HelperTools, LinuxCompositor, PortalCapabilities};

/// Explicit opt-in configuration for `/dev/uinput` fallback on Wayland compositors
/// whose portal does not expose `org.freedesktop.portal.RemoteDesktop`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct UinputFallbackConfig {
    /// Must be explicitly set to `true` by the operator; defaults to `false`.
    pub enabled: bool,
    /// Optional explicit device path (defaults to `/dev/uinput`).
    pub device_path: Option<String>,
}

/// Configuration for the Wayland backend.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaylandPortalConfig {
    /// Optional saved ScreenCast restore token (owner-only).
    pub restore_token: Option<String>,
    /// Explicit opt-in uinput fallback configuration (disabled by default).
    pub uinput_fallback: UinputFallbackConfig,
    /// Allow `grim` screenshot helper on wlroots/Hyprland for fast non-interactive capture.
    pub allow_wlroots_grim_helper: bool,
}

impl WaylandPortalConfig {
    /// Default runtime configuration: enables fast wlroots `grim` capture when present,
    /// while keeping `uinput_fallback.enabled = false` (fail-closed).
    #[must_use]
    pub fn with_defaults() -> Self {
        Self {
            restore_token: None,
            uinput_fallback: UinputFallbackConfig::default(),
            allow_wlroots_grim_helper: true,
        }
    }
}

/// Selected Wayland frame capture transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum WaylandCaptureMode {
    /// Fast non-interactive wlroots/Hyprland capture via `grim -t png -`.
    WlrootsGrim,
    /// `xdg-desktop-portal` ScreenCast + PipeWire stream frame capture.
    PortalPipeWire,
}

/// Metadata for one PipeWire stream returned by `ScreenCast.Start`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortalStreamInfo {
    pub node_id: u32,
    pub width: Option<i32>,
    pub height: Option<i32>,
    pub source_type: Option<u32>,
}

/// Selects the Wayland capture mode from compositor, portal capabilities, helpers, and config.
pub fn select_wayland_capture_mode(
    compositor: LinuxCompositor,
    portal: &PortalCapabilities,
    helpers: &HelperTools,
    config: &WaylandPortalConfig,
) -> Result<WaylandCaptureMode, DeskError> {
    let is_wlroots = matches!(
        compositor,
        LinuxCompositor::Hyprland | LinuxCompositor::SwayWlroots
    );
    if is_wlroots && config.allow_wlroots_grim_helper && helpers.grim {
        return Ok(WaylandCaptureMode::WlrootsGrim);
    }
    if portal.screen_cast_version.is_some() {
        return Ok(WaylandCaptureMode::PortalPipeWire);
    }
    if config.allow_wlroots_grim_helper && helpers.grim {
        return Ok(WaylandCaptureMode::WlrootsGrim);
    }
    Err(DeskError::protocol(
        ErrorCode::DeskBackendUnavailable,
        format!(
            "{}: neither xdg-desktop-portal ScreenCast nor grim capture helper is available",
            compositor.as_str()
        ),
    ))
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

/// Maps an `org.freedesktop.portal.Request::Response` status code to a `DeskError`.
/// Per the XDG Desktop Portal spec: 0 = success, 1 = user cancelled, 2 = other failure.
pub fn parse_portal_response_code(response: u32, operation: &str) -> Result<(), DeskError> {
    match response {
        0 => Ok(()),
        1 => Err(DeskError::protocol(
            ErrorCode::DeskPermissionMissing,
            format!("xdg-desktop-portal {operation} was cancelled or denied by the user"),
        )),
        other => Err(DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            format!("xdg-desktop-portal {operation} failed with response code {other}"),
        )),
    }
}

/// Computes the deterministic XDG Desktop Portal `Request` object path for a D-Bus unique name
/// and `handle_token`, allowing callers to subscribe to `Response` before invoking the method.
#[must_use]
pub fn predict_portal_request_path(unique_name: &str, handle_token: &str) -> String {
    let sender = unique_name.trim_start_matches(':').replace('.', "_");
    format!("/org/freedesktop/portal/desktop/request/{sender}/{handle_token}")
}

/// Decodes a PNG byte slice into packed RGBA8 `(width, height, rgba_bytes)` so sensitive-surface
/// redaction and SHA-256 hashing work identically across Wayland and X11.
pub fn decode_png_to_rgba(png_bytes: &[u8]) -> Result<(u32, u32, Vec<u8>), DeskError> {
    let mut decoder = png::Decoder::new(Cursor::new(png_bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().map_err(|e| {
        DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            format!("failed to read captured PNG header: {e}"),
        )
    })?;
    let mut buf = vec![0u8; reader.output_buffer_size()];
    let info = reader.next_frame(&mut buf).map_err(|e| {
        DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            format!("failed to decode captured PNG frame: {e}"),
        )
    })?;
    let raw = &buf[..info.buffer_size()];
    let pixel_count = (info.width as usize)
        .checked_mul(info.height as usize)
        .ok_or_else(|| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "PNG frame dimensions overflow",
            )
        })?;

    let rgba = match info.color_type {
        png::ColorType::Rgba => raw.to_vec(),
        png::ColorType::Rgb => {
            let mut out = Vec::with_capacity(pixel_count * 4);
            for chunk in raw.chunks_exact(3) {
                out.push(chunk[0]);
                out.push(chunk[1]);
                out.push(chunk[2]);
                out.push(255);
            }
            out
        }
        png::ColorType::Grayscale => {
            let mut out = Vec::with_capacity(pixel_count * 4);
            for &g in raw {
                out.push(g);
                out.push(g);
                out.push(g);
                out.push(255);
            }
            out
        }
        png::ColorType::GrayscaleAlpha => {
            let mut out = Vec::with_capacity(pixel_count * 4);
            for chunk in raw.chunks_exact(2) {
                out.push(chunk[0]);
                out.push(chunk[0]);
                out.push(chunk[0]);
                out.push(chunk[1]);
            }
            out
        }
        other => {
            return Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("unsupported decoded PNG color type: {other:?}"),
            ));
        }
    };

    Ok((info.width, info.height, rgba))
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

/// Active `ScreenCast` portal session holding the PipeWire remote FD and stream metadata.
#[cfg(target_os = "linux")]
pub struct ScreenCastSession {
    pub session_handle: String,
    pub stream: PortalStreamInfo,
    pub restore_token: Option<String>,
    pub pipewire_fd: std::os::fd::OwnedFd,
}

/// Active `RemoteDesktop` portal session handle.
#[cfg(target_os = "linux")]
#[derive(Debug, Clone)]
pub struct RemoteDesktopSession {
    pub session_handle: String,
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

    fn unique_name(&self) -> Result<String, DeskError> {
        self.conn
            .unique_name()
            .map(|n| n.as_str().to_string())
            .ok_or_else(|| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    "D-Bus session connection has no unique name",
                )
            })
    }

    fn subscribe_request_response(
        &self,
        request_path: &str,
    ) -> Result<zbus::blocking::proxy::SignalIterator<'_>, DeskError> {
        let req_proxy = zbus::blocking::Proxy::new(
            &self.conn,
            "org.freedesktop.portal.Desktop",
            request_path,
            "org.freedesktop.portal.Request",
        )
        .map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("portal Request proxy failed: {e}"),
            )
        })?;
        req_proxy.receive_signal("Response").map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("portal Request::Response subscribe failed: {e}"),
            )
        })
    }

    fn wait_request_response(
        mut signals: zbus::blocking::proxy::SignalIterator<'_>,
        operation: &str,
    ) -> Result<std::collections::HashMap<String, zbus::zvariant::OwnedValue>, DeskError> {
        use std::collections::HashMap;
        use zbus::zvariant::OwnedValue;

        let msg = signals.next().ok_or_else(|| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("portal Request::Response stream closed during {operation}"),
            )
        })?;
        let (code, results): (u32, HashMap<String, OwnedValue>) =
            msg.body().deserialize().map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("failed to decode portal Response for {operation}: {e}"),
                )
            })?;
        parse_portal_response_code(code, operation)?;
        Ok(results)
    }

    /// Calls `org.freedesktop.portal.ScreenCast.CreateSession` and awaits `Request::Response`.
    pub fn screen_cast_create_session(
        &self,
        handle_token: &str,
        session_handle_token: &str,
    ) -> Result<String, DeskError> {
        use std::collections::HashMap;
        use zbus::zvariant::Value;

        let predicted = predict_portal_request_path(&self.unique_name()?, handle_token);
        let signals = self.subscribe_request_response(&predicted)?;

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

        let _req_path: zbus::zvariant::OwnedObjectPath =
            proxy.call("CreateSession", &(opts,)).map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("ScreenCast.CreateSession failed: {e}"),
                )
            })?;

        let results = Self::wait_request_response(signals, "ScreenCast.CreateSession")?;
        results
            .get("session_handle")
            .and_then(|v| <&str>::try_from(v).ok().map(ToString::to_string))
            .ok_or_else(|| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    "ScreenCast.CreateSession response missing session_handle",
                )
            })
    }

    /// Calls `org.freedesktop.portal.ScreenCast.SelectSources` and awaits `Request::Response`.
    pub fn screen_cast_select_sources(
        &self,
        session_handle: &str,
        handle_token: &str,
        source_types: u32,
        restore_token: Option<&str>,
    ) -> Result<(), DeskError> {
        use std::collections::HashMap;
        use zbus::zvariant::Value;

        let predicted = predict_portal_request_path(&self.unique_name()?, handle_token);
        let signals = self.subscribe_request_response(&predicted)?;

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
        opts.insert("multiple", Value::from(false));
        opts.insert("persist_mode", Value::from(2u32));
        if let Some(tok) = restore_token {
            opts.insert("restore_token", Value::from(tok));
        }

        let _req_path: zbus::zvariant::OwnedObjectPath = proxy
            .call("SelectSources", &(session_path, opts))
            .map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("ScreenCast.SelectSources failed: {e}"),
                )
            })?;

        let _ = Self::wait_request_response(signals, "ScreenCast.SelectSources")?;
        Ok(())
    }

    /// Runs the full `ScreenCast` lifecycle (`CreateSession` -> `SelectSources` -> `Start` -> `OpenPipeWireRemote`).
    pub fn start_screen_cast_session(
        &self,
        restore_token: Option<&str>,
    ) -> Result<ScreenCastSession, DeskError> {
        use std::collections::HashMap;
        use zbus::zvariant::{OwnedFd, OwnedValue, Value};

        let id = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let session_handle =
            self.screen_cast_create_session(&format!("vanta_sc_{id}"), &format!("vanta_s_{id}"))?;
        self.screen_cast_select_sources(
            &session_handle,
            &format!("vanta_sel_{id}"),
            1, // Monitor
            restore_token,
        )?;

        let start_token = format!("vanta_start_{id}");
        let predicted = predict_portal_request_path(&self.unique_name()?, &start_token);
        let signals = self.subscribe_request_response(&predicted)?;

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
        let session_path =
            zbus::zvariant::ObjectPath::try_from(session_handle.as_str()).map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("invalid ScreenCast session handle: {e}"),
                )
            })?;

        let mut start_opts: HashMap<&str, Value<'_>> = HashMap::new();
        start_opts.insert("handle_token", Value::from(start_token.as_str()));
        let _req: zbus::zvariant::OwnedObjectPath = proxy
            .call("Start", &(session_path.clone(), "", start_opts))
            .map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("ScreenCast.Start failed: {e}"),
                )
            })?;

        let results = Self::wait_request_response(signals, "ScreenCast.Start")?;
        let new_restore = results
            .get("restore_token")
            .and_then(|v| <&str>::try_from(v).ok().map(ToString::to_string));

        let streams_val = results.get("streams").ok_or_else(|| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "ScreenCast.Start response contained no PipeWire streams",
            )
        })?;
        let raw_streams: Vec<(u32, HashMap<String, OwnedValue>)> =
            streams_val.clone().try_into().map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("failed to parse ScreenCast PipeWire streams: {e}"),
                )
            })?;
        let (node_id, props) = raw_streams.into_iter().next().ok_or_else(|| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "ScreenCast.Start returned empty PipeWire stream list",
            )
        })?;
        let size: Option<(i32, i32)> = props.get("size").and_then(|v| v.clone().try_into().ok());
        let source_type: Option<u32> = props.get("source_type").and_then(|v| u32::try_from(v).ok());

        let empty_opts: HashMap<&str, Value<'_>> = HashMap::new();
        let pw_fd: OwnedFd = proxy
            .call("OpenPipeWireRemote", &(session_path, empty_opts))
            .map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("ScreenCast.OpenPipeWireRemote failed: {e}"),
                )
            })?;

        Ok(ScreenCastSession {
            session_handle,
            stream: PortalStreamInfo {
                node_id,
                width: size.map(|s| s.0),
                height: size.map(|s| s.1),
                source_type,
            },
            restore_token: new_restore,
            pipewire_fd: pw_fd.into(),
        })
    }

    /// Runs the full `RemoteDesktop` lifecycle (`CreateSession` -> `SelectDevices` -> `Start`).
    pub fn start_remote_desktop_session(&self) -> Result<RemoteDesktopSession, DeskError> {
        use std::collections::HashMap;
        use zbus::zvariant::Value;

        let id = &uuid::Uuid::new_v4().simple().to_string()[..8];
        let create_tok = format!("vanta_rdc_{id}");
        let predicted = predict_portal_request_path(&self.unique_name()?, &create_tok);
        let signals = self.subscribe_request_response(&predicted)?;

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
        opts.insert("handle_token", Value::from(create_tok.as_str()));
        opts.insert(
            "session_handle_token",
            Value::from(format!("vanta_rds_{id}")),
        );
        let _req: zbus::zvariant::OwnedObjectPath =
            proxy.call("CreateSession", &(opts,)).map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("RemoteDesktop.CreateSession failed: {e}"),
                )
            })?;
        let create_res = Self::wait_request_response(signals, "RemoteDesktop.CreateSession")?;
        let session_handle = create_res
            .get("session_handle")
            .and_then(|v| <&str>::try_from(v).ok().map(ToString::to_string))
            .ok_or_else(|| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    "RemoteDesktop.CreateSession response missing session_handle",
                )
            })?;
        let session_path =
            zbus::zvariant::ObjectPath::try_from(session_handle.as_str()).map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("invalid RemoteDesktop session handle: {e}"),
                )
            })?;

        // SelectDevices: bit 1 = keyboard, bit 2 = pointer (3 = both).
        let sel_tok = format!("vanta_rdsel_{id}");
        let sel_signals = self.subscribe_request_response(&predict_portal_request_path(
            &self.unique_name()?,
            &sel_tok,
        ))?;
        let mut sel_opts: HashMap<&str, Value<'_>> = HashMap::new();
        sel_opts.insert("handle_token", Value::from(sel_tok.as_str()));
        sel_opts.insert("types", Value::from(3u32));
        sel_opts.insert("persist_mode", Value::from(2u32));
        let _req: zbus::zvariant::OwnedObjectPath = proxy
            .call("SelectDevices", &(session_path.clone(), sel_opts))
            .map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("RemoteDesktop.SelectDevices failed: {e}"),
                )
            })?;
        let _ = Self::wait_request_response(sel_signals, "RemoteDesktop.SelectDevices")?;

        // Start
        let start_tok = format!("vanta_rdst_{id}");
        let start_signals = self.subscribe_request_response(&predict_portal_request_path(
            &self.unique_name()?,
            &start_tok,
        ))?;
        let mut start_opts: HashMap<&str, Value<'_>> = HashMap::new();
        start_opts.insert("handle_token", Value::from(start_tok.as_str()));
        let _req: zbus::zvariant::OwnedObjectPath = proxy
            .call("Start", &(session_path, "", start_opts))
            .map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("RemoteDesktop.Start failed: {e}"),
                )
            })?;
        let _ = Self::wait_request_response(start_signals, "RemoteDesktop.Start")?;

        Ok(RemoteDesktopSession { session_handle })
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

    /// Calls `RemoteDesktop.NotifyPointerMotionAbsolute`.
    pub fn notify_pointer_motion_absolute(
        &self,
        session_handle: &str,
        stream_node_id: u32,
        x: f64,
        y: f64,
    ) -> Result<(), DeskError> {
        use std::collections::HashMap;
        use zbus::zvariant::Value;
        let proxy = self.remote_desktop_proxy()?;
        let path = zbus::zvariant::ObjectPath::try_from(session_handle)
            .map_err(|e| DeskError::protocol(ErrorCode::DeskBackendUnavailable, e.to_string()))?;
        let opts: HashMap<&str, Value<'_>> = HashMap::new();
        proxy
            .call::<_, _, ()>(
                "NotifyPointerMotionAbsolute",
                &(path, opts, stream_node_id, x, y),
            )
            .map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("RemoteDesktop.NotifyPointerMotionAbsolute failed: {e}"),
                )
            })
    }

    /// Calls `RemoteDesktop.NotifyPointerButton` (`button` is Linux evdev `BTN_*`, `state` is 0/1).
    pub fn notify_pointer_button(
        &self,
        session_handle: &str,
        button: i32,
        pressed: bool,
    ) -> Result<(), DeskError> {
        use std::collections::HashMap;
        use zbus::zvariant::Value;
        let proxy = self.remote_desktop_proxy()?;
        let path = zbus::zvariant::ObjectPath::try_from(session_handle)
            .map_err(|e| DeskError::protocol(ErrorCode::DeskBackendUnavailable, e.to_string()))?;
        let opts: HashMap<&str, Value<'_>> = HashMap::new();
        let state: u32 = u32::from(pressed);
        proxy
            .call::<_, _, ()>("NotifyPointerButton", &(path, opts, button, state))
            .map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("RemoteDesktop.NotifyPointerButton failed: {e}"),
                )
            })
    }

    /// Calls `RemoteDesktop.NotifyPointerAxisDiscrete` (axis 0 = vertical, 1 = horizontal).
    pub fn notify_pointer_axis_discrete(
        &self,
        session_handle: &str,
        axis: u32,
        steps: i32,
    ) -> Result<(), DeskError> {
        use std::collections::HashMap;
        use zbus::zvariant::Value;
        let proxy = self.remote_desktop_proxy()?;
        let path = zbus::zvariant::ObjectPath::try_from(session_handle)
            .map_err(|e| DeskError::protocol(ErrorCode::DeskBackendUnavailable, e.to_string()))?;
        let opts: HashMap<&str, Value<'_>> = HashMap::new();
        proxy
            .call::<_, _, ()>("NotifyPointerAxisDiscrete", &(path, opts, axis, steps))
            .map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("RemoteDesktop.NotifyPointerAxisDiscrete failed: {e}"),
                )
            })
    }

    /// Calls `RemoteDesktop.NotifyKeyboardKeycode` (`keycode` is Linux evdev keycode).
    pub fn notify_keyboard_keycode(
        &self,
        session_handle: &str,
        keycode: i32,
        pressed: bool,
    ) -> Result<(), DeskError> {
        use std::collections::HashMap;
        use zbus::zvariant::Value;
        let proxy = self.remote_desktop_proxy()?;
        let path = zbus::zvariant::ObjectPath::try_from(session_handle)
            .map_err(|e| DeskError::protocol(ErrorCode::DeskBackendUnavailable, e.to_string()))?;
        let opts: HashMap<&str, Value<'_>> = HashMap::new();
        let state: u32 = u32::from(pressed);
        proxy
            .call::<_, _, ()>("NotifyKeyboardKeycode", &(path, opts, keycode, state))
            .map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("RemoteDesktop.NotifyKeyboardKeycode failed: {e}"),
                )
            })
    }

    /// Calls `RemoteDesktop.NotifyKeyboardKeysym` (`keysym` is X11 keysym).
    pub fn notify_keyboard_keysym(
        &self,
        session_handle: &str,
        keysym: i32,
        pressed: bool,
    ) -> Result<(), DeskError> {
        use std::collections::HashMap;
        use zbus::zvariant::Value;
        let proxy = self.remote_desktop_proxy()?;
        let path = zbus::zvariant::ObjectPath::try_from(session_handle)
            .map_err(|e| DeskError::protocol(ErrorCode::DeskBackendUnavailable, e.to_string()))?;
        let opts: HashMap<&str, Value<'_>> = HashMap::new();
        let state: u32 = u32::from(pressed);
        proxy
            .call::<_, _, ()>("NotifyKeyboardKeysym", &(path, opts, keysym, state))
            .map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("RemoteDesktop.NotifyKeyboardKeysym failed: {e}"),
                )
            })
    }
}

/// Captures a single PNG frame from a PipeWire ScreenCast FD using `gst-launch-1.0` + `pipewiresrc`.
#[cfg(target_os = "linux")]
pub fn capture_pipewire_frame_png(
    pw_fd: &std::os::fd::OwnedFd,
    node_id: u32,
) -> Result<Vec<u8>, DeskError> {
    use std::os::fd::AsRawFd;
    use std::process::{Command, Stdio};

    // Duplicate the PipeWire FD without FD_CLOEXEC so the child gst-launch-1.0 process inherits it.
    // SAFETY: `pw_fd` is a valid open file descriptor.
    let dup_fd = unsafe { libc::dup(pw_fd.as_raw_fd()) };
    if dup_fd < 0 {
        return Err(DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            format!(
                "failed to dup PipeWire FD for GStreamer capture: {}",
                std::io::Error::last_os_error()
            ),
        ));
    }
    // SAFETY: `dup_fd` is a freshly duplicated FD owned by this function.
    let _ = unsafe { libc::fcntl(dup_fd, libc::F_SETFD, 0) };

    let out_res = Command::new("gst-launch-1.0")
        .args([
            "-q",
            "pipewiresrc",
            &format!("fd={dup_fd}"),
            &format!("path={node_id}"),
            "num-buffers=1",
            "!",
            "videoconvert",
            "!",
            "pngenc",
            "!",
            "fdsink",
            "fd=1",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();

    // SAFETY: Close our parent copy of the duplicated FD.
    unsafe {
        libc::close(dup_fd);
    }

    let output = out_res.map_err(|e| {
        DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            format!(
                "PipeWire frame capture requires gstreamer (gst-launch-1.0 + pipewiresrc plugin): {e}"
            ),
        )
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            format!(
                "gstreamer pipewiresrc capture failed (status {}): {}",
                output.status,
                stderr.trim()
            ),
        ));
    }
    if output.stdout.len() < 8 || &output.stdout[..8] != b"\x89PNG\r\n\x1a\n" {
        return Err(DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            "gstreamer pipewiresrc capture returned non-PNG output",
        ));
    }
    Ok(output.stdout)
}

/// Captures a full-output Wayland PNG screenshot using `grim -t png -` (wlroots/Hyprland/Sway).
#[cfg(target_os = "linux")]
pub fn capture_grim_png() -> Result<Vec<u8>, DeskError> {
    use std::process::{Command, Stdio};

    let output = Command::new("grim")
        .args(["-t", "png", "-"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("failed to execute grim for Wayland capture: {e}"),
            )
        })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            format!(
                "grim capture failed (status {}): {}",
                output.status,
                stderr.trim()
            ),
        ));
    }
    if output.stdout.len() < 8 || &output.stdout[..8] != b"\x89PNG\r\n\x1a\n" {
        return Err(DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            "grim returned non-PNG output",
        ));
    }
    Ok(output.stdout)
}

/// End-to-end Linux Wayland Computer-plane backend holding live portal/uinput state.
#[cfg(target_os = "linux")]
pub struct WaylandBackend {
    probe: crate::probe::LinuxSessionProbe,
    config: WaylandPortalConfig,
    screen_cast: Option<ScreenCastSession>,
    remote_desktop: Option<RemoteDesktopSession>,
    uinput: Option<crate::uinput::live::UinputInjector>,
    held_portal_buttons: Vec<i32>,
    held_portal_keycodes: Vec<i32>,
}

#[cfg(target_os = "linux")]
impl WaylandBackend {
    /// Constructs a new Wayland backend from a session probe and config.
    #[must_use]
    pub fn new(probe: crate::probe::LinuxSessionProbe, config: WaylandPortalConfig) -> Self {
        Self {
            probe,
            config,
            screen_cast: None,
            remote_desktop: None,
            uinput: None,
            held_portal_buttons: Vec::new(),
            held_portal_keycodes: Vec::new(),
        }
    }

    /// Captures a live Wayland observation and returns `(Observation, redacted_png_bytes)`.
    pub fn observe_with_png(
        &mut self,
        session_id: &str,
        ax_tree: Option<vanta_desk_protocol::AxNode>,
        embed_base64: bool,
    ) -> Result<(vanta_desk_protocol::Observation, Vec<u8>), DeskError> {
        self.capture(session_id, ax_tree, embed_base64, false)
    }
    pub(crate) fn capture(
        &mut self,
        session_id: &str,
        ax_tree: Option<vanta_desk_protocol::AxNode>,
        embed_base64: bool,
        approved: bool,
    ) -> Result<(vanta_desk_protocol::Observation, Vec<u8>), DeskError> {
        use base64::Engine;
        use chrono::{Duration, Utc};
        use vanta_desk_protocol::{
            BackendKind, CoordinateSpace, DisplayInfo, FrameInfo, FrameMediaType, Observation,
            Plane,
        };

        use crate::hyprland::HyprlandIpcClient;
        use crate::sensitive::{classify_sensitive_state, redact_rgba_and_encode_png};

        if ax_tree.is_none() && !approved {
            return Err(DeskError::protocol(
                ErrorCode::DeskSensitiveSurface,
                vanta_desk_core::MISSING_ACCESSIBILITY,
            ));
        }

        let capture_mode = select_wayland_capture_mode(
            self.probe.compositor,
            &self.probe.portal,
            &self.probe.helpers,
            &self.config,
        )?;

        let raw_png = match capture_mode {
            WaylandCaptureMode::WlrootsGrim => capture_grim_png()?,
            WaylandCaptureMode::PortalPipeWire => {
                if self.screen_cast.is_none() {
                    let client = PortalClient::connect()?;
                    let session =
                        client.start_screen_cast_session(self.config.restore_token.as_deref())?;
                    self.screen_cast = Some(session);
                }
                let sc = self.screen_cast.as_ref().expect("screen_cast initialized");
                capture_pipewire_frame_png(&sc.pipewire_fd, sc.stream.node_id)?
            }
        };

        let (width, height, mut rgba) = decode_png_to_rgba(&raw_png)?;

        let (displays, scale_factor, windows, focused_window_id) =
            if let Some(hypr) = HyprlandIpcClient::from_env() {
                let (d, s) = hypr.displays_and_scale().unwrap_or_else(|_| {
                    (
                        vec![DisplayInfo {
                            display_id: "wayland:0".to_string(),
                            x: 0,
                            y: 0,
                            width: width as i32,
                            height: height as i32,
                            primary: Some(true),
                        }],
                        1.0,
                    )
                });
                let (w, f) = hypr.windows_and_focus().unwrap_or_default();
                (d, s, w, f)
            } else {
                let fallback_display = DisplayInfo {
                    display_id: "wayland:0".to_string(),
                    x: 0,
                    y: 0,
                    width: width as i32,
                    height: height as i32,
                    primary: Some(true),
                };
                (vec![fallback_display], 1.0, Vec::new(), None)
            };

        let (sensitive_state, redactions) =
            classify_sensitive_state(&windows, focused_window_id.as_deref(), ax_tree.as_ref());
        let (png_bytes, screen_hash) =
            redact_rgba_and_encode_png(width, height, &mut rgba, &redactions)?;

        let now = Utc::now();
        let data_base64 = if embed_base64 {
            Some(base64::engine::general_purpose::STANDARD.encode(&png_bytes))
        } else {
            None
        };

        let obs = Observation {
            observation_id: format!("obs_wl_{}", uuid::Uuid::new_v4().simple()),
            session_id: session_id.to_string(),
            plane: Plane::Computer,
            captured_at: now,
            expires_at: Some(now + Duration::seconds(30)),
            coordinate_space: CoordinateSpace::LogicalPx,
            scale_factor: Some(scale_factor),
            displays,
            focused_window_id,
            screen_hash: screen_hash.clone(),
            frame: Some(FrameInfo {
                media_type: Some(FrameMediaType::ImagePng),
                width: Some(width as i32),
                height: Some(height as i32),
                data_base64,
                artifact_ref: Some(format!("sha256:{screen_hash}")),
                redactions: Some(redactions),
            }),
            windows,
            accessibility_tree: ax_tree,
            browser: None,
            sensitive_state,
            backend: Some(BackendKind::WaylandPortal),
        };
        Ok((obs, png_bytes))
    }

    /// Dispatches a Wayland computer-plane action using either Portal `RemoteDesktop` `Notify*`
    /// or explicit opt-in `/dev/uinput`.
    pub fn dispatch_action(
        &mut self,
        req: &vanta_desk_protocol::ActionRequest,
        resolved_point: Option<(f64, f64)>,
        display_bounds: vanta_desk_protocol::Rect,
    ) -> Result<(), DeskError> {
        use vanta_desk_protocol::ActionType;

        if req.action_type == ActionType::WindowFocus {
            let win_id = req
                .args
                .get("window_id")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(|| {
                    DeskError::protocol(
                        ErrorCode::DeskTargetNotFound,
                        "window.focus requires string args.window_id",
                    )
                })?;
            if let Some(hypr) = crate::hyprland::HyprlandIpcClient::from_env() {
                return hypr.focus_window(win_id);
            }
            return Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "window.focus on Wayland requires Hyprland IPC or compositor-specific focus support",
            ));
        }

        let mode = validate_wayland_input_readiness(
            self.probe.compositor,
            &self.probe.portal,
            &self.config,
            self.probe.helpers.uinput_accessible,
        )?;

        if mode == "opt-in-uinput" {
            if self.uinput.is_none() {
                let injector = crate::uinput::live::UinputInjector::open(
                    self.config.uinput_fallback.enabled,
                    self.config.uinput_fallback.device_path.as_deref(),
                    display_bounds,
                )?;
                self.uinput = Some(injector);
            }
            let injector = self.uinput.as_mut().expect("uinput initialized");
            injector.set_bounds(display_bounds);
            return injector.dispatch_action(req, resolved_point);
        }

        // Portal RemoteDesktop Notify* dispatch.
        let client = PortalClient::connect()?;
        if self.remote_desktop.is_none() {
            let session = client.start_remote_desktop_session()?;
            self.remote_desktop = Some(session);
        }
        let session_handle = self
            .remote_desktop
            .as_ref()
            .expect("remote_desktop initialized")
            .session_handle
            .clone();
        let stream_node_id = self.screen_cast.as_ref().map_or(0, |sc| sc.stream.node_id);

        self.dispatch_portal_action(
            &client,
            &session_handle,
            stream_node_id,
            req,
            resolved_point,
        )
    }

    fn dispatch_portal_action(
        &mut self,
        client: &PortalClient,
        session_handle: &str,
        stream_node_id: u32,
        req: &vanta_desk_protocol::ActionRequest,
        resolved_point: Option<(f64, f64)>,
    ) -> Result<(), DeskError> {
        use vanta_desk_protocol::ActionType;

        use crate::uinput::{
            BTN_LEFT, BTN_RIGHT, KEY_LEFTSHIFT, char_to_evdev, key_name_to_evdev,
            plan_hotkey_events,
        };
        use crate::x11::key_name_to_keysym;

        let click_btn = |this: &mut Self, btn: i32| -> Result<(), DeskError> {
            client.notify_pointer_button(session_handle, btn, true)?;
            this.held_portal_buttons.push(btn);
            let res = client.notify_pointer_button(session_handle, btn, false);
            this.held_portal_buttons.retain(|&b| b != btn);
            res
        };

        match req.action_type {
            ActionType::PointerMove => {
                let (x, y) = resolved_point.ok_or_else(|| {
                    DeskError::protocol(
                        ErrorCode::DeskTargetNotFound,
                        "pointer.move requires a target point or element",
                    )
                })?;
                client.notify_pointer_motion_absolute(session_handle, stream_node_id, x, y)
            }
            ActionType::PointerClick => {
                if let Some((x, y)) = resolved_point {
                    client.notify_pointer_motion_absolute(session_handle, stream_node_id, x, y)?;
                }
                click_btn(self, i32::from(BTN_LEFT))
            }
            ActionType::PointerDoubleClick => {
                if let Some((x, y)) = resolved_point {
                    client.notify_pointer_motion_absolute(session_handle, stream_node_id, x, y)?;
                }
                click_btn(self, i32::from(BTN_LEFT))?;
                click_btn(self, i32::from(BTN_LEFT))
            }
            ActionType::PointerRightClick => {
                if let Some((x, y)) = resolved_point {
                    client.notify_pointer_motion_absolute(session_handle, stream_node_id, x, y)?;
                }
                click_btn(self, i32::from(BTN_RIGHT))
            }
            ActionType::PointerDrag => {
                let (x0, y0) = resolved_point.ok_or_else(|| {
                    DeskError::protocol(
                        ErrorCode::DeskTargetNotFound,
                        "pointer.drag requires a start target",
                    )
                })?;
                let x1 = req
                    .args
                    .get("to_x")
                    .and_then(serde_json::Value::as_f64)
                    .ok_or_else(|| {
                        DeskError::protocol(
                            ErrorCode::DeskTargetNotFound,
                            "pointer.drag requires numeric args.to_x",
                        )
                    })?;
                let y1 = req
                    .args
                    .get("to_y")
                    .and_then(serde_json::Value::as_f64)
                    .ok_or_else(|| {
                        DeskError::protocol(
                            ErrorCode::DeskTargetNotFound,
                            "pointer.drag requires numeric args.to_y",
                        )
                    })?;
                let left = i32::from(BTN_LEFT);
                client.notify_pointer_motion_absolute(session_handle, stream_node_id, x0, y0)?;
                client.notify_pointer_button(session_handle, left, true)?;
                self.held_portal_buttons.push(left);
                client.notify_pointer_motion_absolute(session_handle, stream_node_id, x1, y1)?;
                let res = client.notify_pointer_button(session_handle, left, false);
                self.held_portal_buttons.retain(|&b| b != left);
                res
            }
            ActionType::PointerScroll => {
                if let Some((x, y)) = resolved_point {
                    client.notify_pointer_motion_absolute(session_handle, stream_node_id, x, y)?;
                }
                let dy = req
                    .args
                    .get("delta_y")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0);
                let dx = req
                    .args
                    .get("delta_x")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(0);
                if dy != 0 {
                    client.notify_pointer_axis_discrete(
                        session_handle,
                        0,
                        dy.clamp(-20, 20) as i32,
                    )?;
                }
                if dx != 0 {
                    client.notify_pointer_axis_discrete(
                        session_handle,
                        1,
                        dx.clamp(-20, 20) as i32,
                    )?;
                }
                Ok(())
            }
            ActionType::KeyPress => {
                let key = req
                    .args
                    .get("key")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        DeskError::protocol(
                            ErrorCode::DeskTargetNotFound,
                            "key.press requires string args.key",
                        )
                    })?;
                if let Some(stroke) = key_name_to_evdev(key) {
                    if stroke.shift {
                        client.notify_keyboard_keycode(
                            session_handle,
                            i32::from(KEY_LEFTSHIFT),
                            true,
                        )?;
                        self.held_portal_keycodes.push(i32::from(KEY_LEFTSHIFT));
                    }
                    let kc = i32::from(stroke.keycode);
                    client.notify_keyboard_keycode(session_handle, kc, true)?;
                    self.held_portal_keycodes.push(kc);
                    client.notify_keyboard_keycode(session_handle, kc, false)?;
                    self.held_portal_keycodes.retain(|&k| k != kc);
                    if stroke.shift {
                        let _ = client.notify_keyboard_keycode(
                            session_handle,
                            i32::from(KEY_LEFTSHIFT),
                            false,
                        );
                        self.held_portal_keycodes
                            .retain(|&k| k != i32::from(KEY_LEFTSHIFT));
                    }
                    return Ok(());
                }
                let keysym = key_name_to_keysym(key).ok_or_else(|| {
                    DeskError::protocol(
                        ErrorCode::DeskTargetNotFound,
                        format!("unrecognized key name: {key}"),
                    )
                })?;
                client.notify_keyboard_keysym(session_handle, keysym as i32, true)?;
                client.notify_keyboard_keysym(session_handle, keysym as i32, false)
            }
            ActionType::KeyHotkey => {
                let raw = req
                    .args
                    .get("keys")
                    .and_then(serde_json::Value::as_array)
                    .ok_or_else(|| {
                        DeskError::protocol(
                            ErrorCode::DeskTargetNotFound,
                            "key.hotkey requires string array args.keys",
                        )
                    })?;
                let mut names = Vec::with_capacity(raw.len());
                for val in raw {
                    let s = val.as_str().ok_or_else(|| {
                        DeskError::protocol(
                            ErrorCode::DeskTargetNotFound,
                            "key.hotkey entries must be strings",
                        )
                    })?;
                    names.push(s);
                }
                let plan = plan_hotkey_events(&names)?;
                for (kc, pressed) in plan {
                    let k = i32::from(kc);
                    client.notify_keyboard_keycode(session_handle, k, pressed)?;
                    if pressed {
                        self.held_portal_keycodes.push(k);
                    } else {
                        self.held_portal_keycodes.retain(|&x| x != k);
                    }
                }
                Ok(())
            }
            ActionType::TextType => {
                let text = req
                    .args
                    .get("text")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        DeskError::protocol(
                            ErrorCode::DeskTargetNotFound,
                            "text.type requires string args.text",
                        )
                    })?;
                for ch in text.chars() {
                    if let Some(stroke) = char_to_evdev(ch) {
                        if stroke.shift {
                            client.notify_keyboard_keycode(
                                session_handle,
                                i32::from(KEY_LEFTSHIFT),
                                true,
                            )?;
                        }
                        let kc = i32::from(stroke.keycode);
                        client.notify_keyboard_keycode(session_handle, kc, true)?;
                        client.notify_keyboard_keycode(session_handle, kc, false)?;
                        if stroke.shift {
                            let _ = client.notify_keyboard_keycode(
                                session_handle,
                                i32::from(KEY_LEFTSHIFT),
                                false,
                            );
                        }
                    } else {
                        let keysym = (0x0100_0000_u32 | (ch as u32)) as i32;
                        client.notify_keyboard_keysym(session_handle, keysym, true)?;
                        client.notify_keyboard_keysym(session_handle, keysym, false)?;
                    }
                }
                Ok(())
            }
            other => Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("Wayland RemoteDesktop does not handle action type {other:?}"),
            )),
        }
    }

    /// Releases any held keys or pointer buttons on both Portal RemoteDesktop and uinput.
    pub fn release_all(&mut self) -> Result<(), DeskError> {
        if let Some(uinput) = self.uinput.as_mut() {
            let _ = uinput.release_all();
        }
        if let Some(rd) = &self.remote_desktop {
            if let Ok(client) = PortalClient::connect() {
                for kc in self.held_portal_keycodes.drain(..).rev() {
                    let _ = client.notify_keyboard_keycode(&rd.session_handle, kc, false);
                }
                for btn in self.held_portal_buttons.drain(..).rev() {
                    let _ = client.notify_pointer_button(&rd.session_handle, btn, false);
                }
            }
        }
        Ok(())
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

    #[test]
    fn selects_grim_on_hyprland_and_pipewire_on_gnome() {
        let helpers = HelperTools {
            grim: true,
            ..Default::default()
        };
        let portal = PortalCapabilities {
            screen_cast_version: Some(4),
            ..Default::default()
        };
        let cfg = WaylandPortalConfig::with_defaults();

        assert_eq!(
            select_wayland_capture_mode(LinuxCompositor::Hyprland, &portal, &helpers, &cfg)
                .unwrap(),
            WaylandCaptureMode::WlrootsGrim
        );
        assert_eq!(
            select_wayland_capture_mode(LinuxCompositor::GnomeMutter, &portal, &helpers, &cfg)
                .unwrap(),
            WaylandCaptureMode::PortalPipeWire
        );
        let err = select_wayland_capture_mode(
            LinuxCompositor::GnomeMutter,
            &PortalCapabilities::default(),
            &HelperTools::default(),
            &cfg,
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::DeskBackendUnavailable);
    }

    #[test]
    fn parses_portal_response_codes_and_predicts_request_path() {
        assert!(parse_portal_response_code(0, "Start").is_ok());
        assert_eq!(
            parse_portal_response_code(1, "Start").unwrap_err().code(),
            ErrorCode::DeskPermissionMissing
        );
        assert_eq!(
            parse_portal_response_code(2, "Start").unwrap_err().code(),
            ErrorCode::DeskBackendUnavailable
        );
        assert_eq!(
            predict_portal_request_path(":1.42", "vanta_tok"),
            "/org/freedesktop/portal/desktop/request/1_42/vanta_tok"
        );
    }

    #[test]
    fn decodes_png_to_rgba_roundtrip() {
        let mut rgba = vec![
            10, 20, 30, 255, 40, 50, 60, 255, 70, 80, 90, 255, 100, 110, 120, 255,
        ];
        let (png_bytes, _) =
            crate::sensitive::redact_rgba_and_encode_png(2, 2, &mut rgba, &[]).unwrap();
        let (w, h, decoded) = decode_png_to_rgba(&png_bytes).unwrap();
        assert_eq!((w, h), (2, 2));
        assert_eq!(decoded, rgba);
    }
}
