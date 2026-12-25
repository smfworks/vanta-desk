//! Linux display server, compositor, portal, AT-SPI2, and helper session probing.

use serde::{Deserialize, Serialize};
use vanta_desk_protocol::BackendKind;

/// Identified Linux compositor or display environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LinuxCompositor {
    GnomeMutter,
    KdeKwin,
    Hyprland,
    SwayWlroots,
    X11Only,
    Headless,
    Unknown,
}

impl LinuxCompositor {
    /// Human-readable display label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::GnomeMutter => "GNOME (Mutter)",
            Self::KdeKwin => "KDE Plasma (KWin)",
            Self::Hyprland => "Hyprland (wlroots)",
            Self::SwayWlroots => "Sway / wlroots",
            Self::X11Only => "X11",
            Self::Headless => "headless",
            Self::Unknown => "unknown",
        }
    }
}

/// Recommended Linux Computer-plane backend from session probing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RecommendedBackend {
    WaylandPortal,
    X11,
    None,
}

impl RecommendedBackend {
    /// Converts to protocol `BackendKind` when a real backend is available.
    #[must_use]
    pub const fn to_backend_kind(self) -> Option<BackendKind> {
        match self {
            Self::WaylandPortal => Some(BackendKind::WaylandPortal),
            Self::X11 => Some(BackendKind::X11),
            Self::None => None,
        }
    }
}

/// Raw environment variables observed for session detection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionEnvSnapshot {
    pub wayland_display: Option<String>,
    pub display: Option<String>,
    pub xdg_session_type: Option<String>,
    pub xdg_current_desktop: Option<String>,
    pub hyprland_instance_signature: Option<String>,
    pub swaysock: Option<String>,
    pub dbus_session_bus_address: Option<String>,
}

impl SessionEnvSnapshot {
    /// Captures display/session environment variables from the current process.
    #[must_use]
    pub fn from_process() -> Self {
        let non_empty = |key: &str| {
            std::env::var(key)
                .ok()
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        Self {
            wayland_display: non_empty("WAYLAND_DISPLAY"),
            display: non_empty("DISPLAY"),
            xdg_session_type: non_empty("XDG_SESSION_TYPE"),
            xdg_current_desktop: non_empty("XDG_CURRENT_DESKTOP"),
            hyprland_instance_signature: non_empty("HYPRLAND_INSTANCE_SIGNATURE"),
            swaysock: non_empty("SWAYSOCK"),
            dbus_session_bus_address: non_empty("DBUS_SESSION_BUS_ADDRESS"),
        }
    }
}

/// Introspected `org.freedesktop.portal.Desktop` capability snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortalCapabilities {
    pub dbus_session_bus: bool,
    pub portal_desktop_present: bool,
    pub screen_cast_version: Option<u32>,
    pub remote_desktop_version: Option<u32>,
    /// True when `RemoteDesktop` version >= 2 (which introduces `ConnectToEIS`).
    pub remote_desktop_eis_supported: bool,
    pub available_source_types: Option<u32>,
    pub available_device_types: Option<u32>,
    pub probe_error: Option<String>,
}

/// AT-SPI2 accessibility bus availability snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtSpiStatus {
    pub a11y_bus_present: bool,
    pub a11y_bus_address: Option<String>,
    pub is_enabled: Option<bool>,
    pub screen_reader_enabled: Option<bool>,
    pub probe_error: Option<String>,
}

/// Optional external Linux desktop helpers found on `PATH` or `/dev`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperTools {
    pub hyprland_ipc: bool,
    pub gstreamer_pipewire: bool,
    pub grim: bool,
    pub ydotool: bool,
    pub wtype: bool,
    pub pw_record: bool,
    pub uinput_accessible: bool,
}

/// Complete Linux session probe report used by `vanta-desk doctor` and `LinuxComputerAdapter`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinuxSessionProbe {
    pub env: SessionEnvSnapshot,
    pub compositor: LinuxCompositor,
    pub portal: PortalCapabilities,
    pub atspi: AtSpiStatus,
    pub helpers: HelperTools,
    pub recommended_backend: RecommendedBackend,
    pub recommendation_reason: String,
    pub warnings: Vec<String>,
}

impl LinuxSessionProbe {
    /// Builds a deterministic probe report from pre-collected environment and capability checks.
    #[must_use]
    pub fn from_parts(
        env: SessionEnvSnapshot,
        portal: PortalCapabilities,
        atspi: AtSpiStatus,
        helpers: HelperTools,
    ) -> Self {
        let compositor = detect_compositor(&env);
        let has_wayland = env.wayland_display.is_some()
            || env
                .xdg_session_type
                .as_deref()
                .is_some_and(|s| s.eq_ignore_ascii_case("wayland"));
        let has_x11 = env.display.is_some();

        let mut warnings = Vec::new();
        let (recommended_backend, recommendation_reason) = if has_wayland {
            if portal.screen_cast_version.is_some() {
                if portal.remote_desktop_version.is_none() {
                    warnings.push(format!(
                        "{}: ScreenCast portal is available (v{}), but RemoteDesktop portal was not detected; Wayland input requires either a RemoteDesktop-capable portal or explicit opt-in uinput.",
                        compositor.as_str(),
                        portal.screen_cast_version.unwrap_or(0)
                    ));
                }
                (
                    RecommendedBackend::WaylandPortal,
                    format!(
                        "Wayland session detected ({}) with xdg-desktop-portal ScreenCast v{}",
                        compositor.as_str(),
                        portal.screen_cast_version.unwrap_or(0)
                    ),
                )
            } else if matches!(
                compositor,
                LinuxCompositor::Hyprland | LinuxCompositor::SwayWlroots
            ) && helpers.grim
            {
                if portal.remote_desktop_version.is_none() {
                    warnings.push(format!(
                        "{}: native grim capture is available, but RemoteDesktop portal was not detected; Wayland input requires either a RemoteDesktop-capable portal or explicit opt-in uinput.",
                        compositor.as_str(),
                    ));
                }
                (
                    RecommendedBackend::WaylandPortal,
                    format!(
                        "Wayland session detected ({}) with wlroots grim capture{}",
                        compositor.as_str(),
                        if helpers.hyprland_ipc {
                            " + Hyprland IPC"
                        } else {
                            ""
                        }
                    ),
                )
            } else if has_x11 {
                warnings.push(
                    "Wayland display is set, but xdg-desktop-portal ScreenCast is unavailable; falling back to X11/XWayland."
                        .to_string(),
                );
                (
                    RecommendedBackend::X11,
                    "Wayland portal unavailable; X11 DISPLAY fallback active".to_string(),
                )
            } else {
                warnings.push(
                    "Wayland display is set, but xdg-desktop-portal ScreenCast was not reachable over D-Bus."
                        .to_string(),
                );
                (
                    RecommendedBackend::WaylandPortal,
                    format!(
                        "Wayland session detected ({}); portal ScreenCast not yet reachable",
                        compositor.as_str()
                    ),
                )
            }
        } else if has_x11 {
            (
                RecommendedBackend::X11,
                format!(
                    "X11 DISPLAY={} detected (no WAYLAND_DISPLAY)",
                    env.display.as_deref().unwrap_or("")
                ),
            )
        } else {
            (
                RecommendedBackend::None,
                "Headless environment: neither WAYLAND_DISPLAY nor DISPLAY is set".to_string(),
            )
        };

        if !atspi.a11y_bus_present {
            warnings.push(
                "AT-SPI2 accessibility bus is not reachable; semantic element targeting and password-field role detection will be degraded."
                    .to_string(),
            );
        } else if atspi.is_enabled == Some(false) {
            warnings.push(
                "AT-SPI2 bus is present but org.a11y.Status.IsEnabled is false; enable toolkit accessibility for full semantic trees."
                    .to_string(),
            );
        }

        Self {
            env,
            compositor,
            portal,
            atspi,
            helpers,
            recommended_backend,
            recommendation_reason,
            warnings,
        }
    }

    /// Probes the live host environment. On non-Linux targets this returns a clean headless report.
    #[must_use]
    pub fn detect() -> Self {
        let env = SessionEnvSnapshot::from_process();
        #[cfg(target_os = "linux")]
        {
            let portal = crate::wayland::probe_portal_capabilities();
            let atspi = crate::atspi::probe_atspi_status();
            let helpers = probe_helpers();
            Self::from_parts(env, portal, atspi, helpers)
        }
        #[cfg(not(target_os = "linux"))]
        {
            Self::from_parts(
                env,
                PortalCapabilities::default(),
                AtSpiStatus::default(),
                HelperTools::default(),
            )
        }
    }
}

/// Classifies the Linux compositor from standard session environment variables.
#[must_use]
pub fn detect_compositor(env: &SessionEnvSnapshot) -> LinuxCompositor {
    if env.hyprland_instance_signature.is_some() {
        return LinuxCompositor::Hyprland;
    }
    if env.swaysock.is_some() {
        return LinuxCompositor::SwayWlroots;
    }
    if let Some(desktop) = env.xdg_current_desktop.as_deref() {
        let lower = desktop.to_ascii_lowercase();
        if lower.contains("hyprland") {
            return LinuxCompositor::Hyprland;
        }
        if lower.contains("sway") || lower.contains("wlroots") || lower.contains("river") {
            return LinuxCompositor::SwayWlroots;
        }
        if lower.contains("gnome") || lower.contains("ubuntu") {
            return LinuxCompositor::GnomeMutter;
        }
        if lower.contains("kde") || lower.contains("plasma") {
            return LinuxCompositor::KdeKwin;
        }
    }
    if env.wayland_display.is_some() {
        return LinuxCompositor::Unknown;
    }
    if env.display.is_some() {
        return LinuxCompositor::X11Only;
    }
    LinuxCompositor::Headless
}

#[cfg(target_os = "linux")]
fn probe_helpers() -> HelperTools {
    let has_bin = |name: &str| {
        std::env::var_os("PATH").is_some_and(|paths| {
            std::env::split_paths(&paths).any(|dir| {
                let candidate = dir.join(name);
                candidate.is_file()
            })
        })
    };
    let uinput_accessible = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/uinput")
        .is_ok();
    let gstreamer_pipewire = has_bin("gst-launch-1.0")
        && (!has_bin("gst-inspect-1.0")
            || std::process::Command::new("gst-inspect-1.0")
                .arg("pipewiresrc")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status()
                .is_ok_and(|s| s.success()));
    HelperTools {
        hyprland_ipc: crate::hyprland::is_hyprland_ipc_available(),
        gstreamer_pipewire,
        grim: has_bin("grim"),
        ydotool: has_bin("ydotool"),
        wtype: has_bin("wtype"),
        pw_record: has_bin("pw-record"),
        uinput_accessible,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_wayland_when_both_wayland_and_x11_present_with_portal() {
        let env = SessionEnvSnapshot {
            wayland_display: Some("wayland-1".to_string()),
            display: Some(":0".to_string()),
            xdg_session_type: Some("wayland".to_string()),
            xdg_current_desktop: Some("Hyprland".to_string()),
            hyprland_instance_signature: Some("sig123".to_string()),
            ..Default::default()
        };
        let portal = PortalCapabilities {
            dbus_session_bus: true,
            portal_desktop_present: true,
            screen_cast_version: Some(4),
            remote_desktop_version: None,
            remote_desktop_eis_supported: false,
            ..Default::default()
        };
        let probe = LinuxSessionProbe::from_parts(
            env,
            portal,
            AtSpiStatus::default(),
            HelperTools::default(),
        );
        assert_eq!(probe.compositor, LinuxCompositor::Hyprland);
        assert_eq!(probe.recommended_backend, RecommendedBackend::WaylandPortal);
        assert!(probe.warnings.iter().any(|w| w.contains("RemoteDesktop")));
    }

    #[test]
    fn falls_back_to_x11_when_only_display_is_set() {
        let env = SessionEnvSnapshot {
            display: Some(":99".to_string()),
            xdg_session_type: Some("x11".to_string()),
            ..Default::default()
        };
        let probe = LinuxSessionProbe::from_parts(
            env,
            PortalCapabilities::default(),
            AtSpiStatus::default(),
            HelperTools::default(),
        );
        assert_eq!(probe.compositor, LinuxCompositor::X11Only);
        assert_eq!(probe.recommended_backend, RecommendedBackend::X11);
    }

    #[test]
    fn reports_headless_when_no_display_env_set() {
        let probe = LinuxSessionProbe::from_parts(
            SessionEnvSnapshot::default(),
            PortalCapabilities::default(),
            AtSpiStatus::default(),
            HelperTools::default(),
        );
        assert_eq!(probe.compositor, LinuxCompositor::Headless);
        assert_eq!(probe.recommended_backend, RecommendedBackend::None);
    }
}
