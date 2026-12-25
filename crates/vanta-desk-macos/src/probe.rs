//! macOS TCC permission probing (Screen Recording + Accessibility) and display detection.

use serde::{Deserialize, Serialize};
use vanta_desk_core::DeskError;
use vanta_desk_protocol::ErrorCode;

/// System Settings path for Screen Recording permission on macOS 13+.
pub const SCREEN_RECORDING_SETTINGS_PATH: &str =
    "System Settings -> Privacy & Security -> Screen & System Audio Recording";

/// System Settings path for Accessibility permission on macOS 13+.
pub const ACCESSIBILITY_SETTINGS_PATH: &str =
    "System Settings -> Privacy & Security -> Accessibility";

/// macOS TCC permission state for screen capture and input/accessibility.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacosPermissionStatus {
    pub screen_recording: bool,
    pub accessibility: bool,
}

/// Summary of an active macOS display including logical points, physical pixels, and Retina scale.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MacosDisplaySummary {
    pub display_id: u32,
    pub x: i32,
    pub y: i32,
    pub logical_width: i32,
    pub logical_height: i32,
    pub pixel_width: i32,
    pub pixel_height: i32,
    pub scale_factor: f64,
    pub primary: bool,
}

/// High-level readiness classification for the macOS Computer plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MacosReadiness {
    Ready,
    CaptureOnly,
    InputOnly,
    PermissionsMissing,
    UnsupportedHost,
}

/// Diagnostic snapshot of macOS Computer-plane permissions, displays, and capture tooling.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MacosSessionProbe {
    pub is_macos: bool,
    pub permissions: MacosPermissionStatus,
    pub displays: Vec<MacosDisplaySummary>,
    pub screencapture_available: bool,
    pub readiness: MacosReadiness,
    pub warnings: Vec<String>,
}

impl MacosSessionProbe {
    /// Builds a deterministic probe from explicit parts (used for unit and conformance tests
    /// on all platforms without requiring a live macOS desktop session).
    #[must_use]
    pub fn from_parts(
        is_macos: bool,
        permissions: MacosPermissionStatus,
        displays: Vec<MacosDisplaySummary>,
        screencapture_available: bool,
    ) -> Self {
        let mut warnings = Vec::new();
        let readiness = if !is_macos {
            warnings.push("macOS Computer plane requires a macOS host".to_string());
            MacosReadiness::UnsupportedHost
        } else {
            if !permissions.screen_recording {
                warnings.push(format!(
                    "Screen Recording TCC permission not granted; enable in {SCREEN_RECORDING_SETTINGS_PATH}"
                ));
            }
            if !permissions.accessibility {
                warnings.push(format!(
                    "Accessibility TCC permission not granted; enable in {ACCESSIBILITY_SETTINGS_PATH}"
                ));
            }
            if !screencapture_available {
                warnings.push("/usr/sbin/screencapture not found on host".to_string());
            }
            if displays.is_empty() {
                warnings.push(
                    "No active displays reported by CoreGraphics (headless or locked session)"
                        .to_string(),
                );
            }

            match (
                permissions.screen_recording && screencapture_available,
                permissions.accessibility,
            ) {
                (true, true) => MacosReadiness::Ready,
                (true, false) => MacosReadiness::CaptureOnly,
                (false, true) => MacosReadiness::InputOnly,
                (false, false) => MacosReadiness::PermissionsMissing,
            }
        };

        Self {
            is_macos,
            permissions,
            displays,
            screencapture_available,
            readiness,
            warnings,
        }
    }

    /// Probes the live host environment.
    #[must_use]
    pub fn detect() -> Self {
        #[cfg(target_os = "macos")]
        {
            let screen_recording = unsafe { crate::cf::CGPreflightScreenCaptureAccess() };
            let accessibility = unsafe { crate::cf::AXIsProcessTrusted() != 0 };
            let screencapture_available = std::path::Path::new("/usr/sbin/screencapture").is_file();
            let displays = crate::capture::enumerate_displays()
                .unwrap_or_default()
                .into_iter()
                .map(|d| MacosDisplaySummary {
                    display_id: d.display_id,
                    x: d.x,
                    y: d.y,
                    logical_width: d.logical_width,
                    logical_height: d.logical_height,
                    pixel_width: d.pixel_width,
                    pixel_height: d.pixel_height,
                    scale_factor: d.scale_factor,
                    primary: d.primary,
                })
                .collect();

            Self::from_parts(
                true,
                MacosPermissionStatus {
                    screen_recording,
                    accessibility,
                },
                displays,
                screencapture_available,
            )
        }
        #[cfg(not(target_os = "macos"))]
        {
            Self::from_parts(false, MacosPermissionStatus::default(), Vec::new(), false)
        }
    }

    /// Validates that Screen Recording permission and screencapture tooling are available,
    /// failing closed with DESK_PERMISSION_MISSING and exact System Settings guidance.
    pub fn validate_capture_permission(&self) -> Result<(), DeskError> {
        if !self.is_macos {
            return Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "macOS Computer plane is only available on macOS hosts",
            ));
        }
        if !self.permissions.screen_recording {
            return Err(DeskError::protocol(
                ErrorCode::DeskPermissionMissing,
                format!(
                    "macOS Screen Recording permission is required to observe the screen; grant access in {SCREEN_RECORDING_SETTINGS_PATH}"
                ),
            ));
        }
        if !self.screencapture_available {
            return Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "macOS /usr/sbin/screencapture tool is unavailable",
            ));
        }
        Ok(())
    }

    /// Validates that Accessibility permission is granted for CGEvent input and AXUIElement,
    /// failing closed with DESK_PERMISSION_MISSING and exact System Settings guidance.
    pub fn validate_input_permission(&self) -> Result<(), DeskError> {
        if !self.is_macos {
            return Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "macOS Computer plane is only available on macOS hosts",
            ));
        }
        if !self.permissions.accessibility {
            return Err(DeskError::protocol(
                ErrorCode::DeskPermissionMissing,
                format!(
                    "macOS Accessibility permission is required to inject input or read AXUIElement; grant access in {ACCESSIBILITY_SETTINGS_PATH}"
                ),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fail_closed_when_permissions_missing() {
        let probe = MacosSessionProbe::from_parts(
            true,
            MacosPermissionStatus {
                screen_recording: false,
                accessibility: false,
            },
            vec![],
            true,
        );
        assert_eq!(probe.readiness, MacosReadiness::PermissionsMissing);

        let cap_err = probe
            .validate_capture_permission()
            .expect_err("capture must fail closed");
        assert_eq!(cap_err.code(), ErrorCode::DeskPermissionMissing);
        assert!(
            cap_err
                .to_string()
                .contains("Screen & System Audio Recording")
        );

        let inp_err = probe
            .validate_input_permission()
            .expect_err("input must fail closed");
        assert_eq!(inp_err.code(), ErrorCode::DeskPermissionMissing);
        assert!(inp_err.to_string().contains("Accessibility"));
    }

    #[test]
    fn capture_only_allows_observe_but_blocks_input() {
        let probe = MacosSessionProbe::from_parts(
            true,
            MacosPermissionStatus {
                screen_recording: true,
                accessibility: false,
            },
            vec![],
            true,
        );
        assert_eq!(probe.readiness, MacosReadiness::CaptureOnly);
        assert!(probe.validate_capture_permission().is_ok());
        assert_eq!(
            probe
                .validate_input_permission()
                .expect_err("input must be blocked")
                .code(),
            ErrorCode::DeskPermissionMissing
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_macos_probe_runs_cleanly() {
        let probe = MacosSessionProbe::detect();
        assert!(probe.is_macos);
        assert!(probe.screencapture_available);
    }
}
