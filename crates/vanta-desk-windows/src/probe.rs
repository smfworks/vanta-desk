//! Windows session, display/DPI, UAC/UIPI elevation, UI Automation, and WGC capability probing.

use serde::{Deserialize, Serialize};
use vanta_desk_core::DeskError;
use vanta_desk_protocol::ErrorCode;

use crate::sensitive::is_secure_desktop_app;

/// Overall readiness classification for the Windows Computer plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WindowsReadiness {
    /// Interactive desktop session and at least one display are available.
    Ready,
    /// No active interactive desktop or display was detected.
    NoInteractiveDesktop,
    /// Target foreground surface is across a UIPI / Secure Desktop boundary.
    UipiBlocked,
    /// Running on a non-Windows host.
    NotWindows,
}

/// Summary of an active Windows display monitor with per-monitor DPI scaling.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WindowsDisplaySummary {
    pub display_id: String,
    pub device_name: String,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub dpi_x: u32,
    pub dpi_y: u32,
    pub scale_factor: f64,
    pub primary: bool,
}

/// Elevation and UAC token status of the current `vanta-desk` process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct WindowsElevationStatus {
    /// True if the process token is elevated (Administrator / UAC elevated).
    pub is_elevated: bool,
    /// True if querying the process token succeeded.
    pub token_queried: bool,
}

/// Snapshot of Windows Computer-plane capabilities and session diagnostics.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WindowsSessionProbe {
    pub is_windows: bool,
    pub desktop_window_present: bool,
    pub input_desktop_accessible: bool,
    pub displays: Vec<WindowsDisplaySummary>,
    pub elevation: WindowsElevationStatus,
    pub uia_available: bool,
    pub wgc_available: bool,
    pub readiness: WindowsReadiness,
    pub warnings: Vec<String>,
}

impl WindowsSessionProbe {
    /// Constructs a probe result deterministically from component facts (used in tests and conformance).
    #[must_use]
    pub fn from_parts(
        is_windows: bool,
        desktop_window_present: bool,
        input_desktop_accessible: bool,
        displays: Vec<WindowsDisplaySummary>,
        elevation: WindowsElevationStatus,
        uia_available: bool,
        wgc_available: bool,
    ) -> Self {
        let mut warnings = Vec::new();
        let readiness = if !is_windows {
            warnings.push("not running on Windows; Windows Computer plane unavailable".to_string());
            WindowsReadiness::NotWindows
        } else if !desktop_window_present || displays.is_empty() {
            warnings.push(
                "no active Windows desktop or display detected (headless service session without display)"
                    .to_string(),
            );
            WindowsReadiness::NoInteractiveDesktop
        } else {
            if !input_desktop_accessible {
                warnings.push(
                    "OpenInputDesktop did not grant DESKTOP_READOBJECTS; session may be locked, Secure Desktop, or non-interactive CI"
                        .to_string(),
                );
            }
            if !uia_available {
                warnings.push(
                    "UI Automation COM (CUIAutomation) unavailable; accessibility tree will fall back to Win32 window metadata"
                        .to_string(),
                );
            }
            if !wgc_available {
                warnings.push(
                    "Windows.Graphics.Capture runtime not detected; using Win32 GDI BitBlt capture"
                        .to_string(),
                );
            }
            if !elevation.is_elevated {
                warnings.push(
                    "running unelevated (standard user): UIPI will block input to elevated Administrator windows and UAC prompts"
                        .to_string(),
                );
            }
            WindowsReadiness::Ready
        };

        Self {
            is_windows,
            desktop_window_present,
            input_desktop_accessible,
            displays,
            elevation,
            uia_available,
            wgc_available,
            readiness,
            warnings,
        }
    }

    /// Probes the current host session for Windows Computer-plane readiness.
    #[must_use]
    pub fn detect() -> Self {
        #[cfg(target_os = "windows")]
        {
            win32_probe::detect_windows_session()
        }
        #[cfg(not(target_os = "windows"))]
        {
            Self::from_parts(
                false,
                false,
                false,
                Vec::new(),
                WindowsElevationStatus::default(),
                false,
                false,
            )
        }
    }

    /// Validates that screen capture is available on this session.
    ///
    /// # Errors
    /// Returns `DESK_BACKEND_UNAVAILABLE` if not on Windows or no display is present.
    pub fn validate_capture_ready(&self) -> Result<(), DeskError> {
        if !self.is_windows {
            return Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "Windows Computer plane requires a Windows host",
            ));
        }
        if !self.desktop_window_present || self.displays.is_empty() {
            return Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "no active Windows desktop or display detected for capture",
            ));
        }
        Ok(())
    }

    /// Validates that input injection is permitted against a target window, enforcing Windows UIPI
    /// and Secure Desktop boundaries fail-closed.
    ///
    /// # Errors
    /// Returns `DESK_PERMISSION_MISSING` if UIPI or Secure Desktop blocks input, or
    /// `DESK_BACKEND_UNAVAILABLE` if no interactive Windows desktop is present.
    pub fn validate_input_ready(
        &self,
        target_elevated: bool,
        target_app: Option<&str>,
    ) -> Result<(), DeskError> {
        self.validate_capture_ready()?;
        check_uipi_boundary(self.elevation.is_elevated, target_elevated, target_app)
    }
}

/// Checks Windows UIPI (User Interface Privilege Isolation) and Secure Desktop boundaries.
///
/// Refuses input fail-closed with `DESK_PERMISSION_MISSING` when:
/// - the target process is a Secure Desktop / UAC prompt (`consent.exe`, `logonui.exe`,
///   `credentialuibroker.exe`, `winlogon.exe`), or
/// - `vanta-desk` is running unelevated while the target foreground window is elevated.
///
/// # Errors
/// Returns `DESK_PERMISSION_MISSING` with actionable guidance when blocked.
pub fn check_uipi_boundary(
    self_elevated: bool,
    target_elevated: bool,
    target_app: Option<&str>,
) -> Result<(), DeskError> {
    if let Some(app) = target_app {
        if is_secure_desktop_app(app) {
            return Err(DeskError::protocol(
                ErrorCode::DeskPermissionMissing,
                format!(
                    "Windows Secure Desktop / UAC process '{app}' is focused; automated input is blocked by Windows security policy"
                ),
            ));
        }
    }
    if !self_elevated && target_elevated {
        let app_desc = target_app.unwrap_or("unknown elevated process");
        return Err(DeskError::protocol(
            ErrorCode::DeskPermissionMissing,
            format!(
                "UIPI boundary: foreground window '{app_desc}' is running elevated (Administrator) while vanta-desk is unelevated; Windows blocks SendInput across privilege levels"
            ),
        ));
    }
    Ok(())
}

#[cfg(target_os = "windows")]
mod win32_probe {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::null_mut;

    use windows_sys::Win32::Foundation::{CloseHandle, FreeLibrary, HANDLE};
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::LibraryLoader::LoadLibraryW;
    use windows_sys::Win32::System::StationsAndDesktops::{CloseDesktop, OpenInputDesktop};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    use windows_sys::Win32::UI::WindowsAndMessaging::GetDesktopWindow;

    use super::{WindowsElevationStatus, WindowsSessionProbe};
    use crate::capture::enumerate_displays;
    use crate::uia::probe_uia_available;

    const DESKTOP_READOBJECTS: u32 = 0x0001;

    pub fn detect_windows_session() -> WindowsSessionProbe {
        let desktop_window_present = unsafe { !GetDesktopWindow().is_null() };
        let input_desktop_accessible = unsafe {
            let hdesk = OpenInputDesktop(0, 0, DESKTOP_READOBJECTS);
            if hdesk.is_null() {
                false
            } else {
                let _ = CloseDesktop(hdesk);
                true
            }
        };
        let displays = enumerate_displays();
        let elevation = query_current_process_elevation();
        let uia_available = probe_uia_available();
        let wgc_available = probe_wgc_available();

        WindowsSessionProbe::from_parts(
            true,
            desktop_window_present,
            input_desktop_accessible,
            displays,
            elevation,
            uia_available,
            wgc_available,
        )
    }

    pub fn query_current_process_elevation() -> WindowsElevationStatus {
        unsafe {
            let mut token: HANDLE = null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
                return WindowsElevationStatus {
                    is_elevated: false,
                    token_queried: false,
                };
            }
            let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
            let mut ret_len: u32 = 0;
            let ok = GetTokenInformation(
                token,
                TokenElevation,
                (&mut elevation as *mut TOKEN_ELEVATION).cast::<c_void>(),
                size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            );
            let _ = CloseHandle(token);
            WindowsElevationStatus {
                is_elevated: ok != 0 && elevation.TokenIsElevated != 0,
                token_queried: ok != 0,
            }
        }
    }

    fn probe_wgc_available() -> bool {
        // Probe for the Windows Graphics Capture runtime DLL (Windows 10 1903+ / Windows 11).
        let dll_wide: Vec<u16> = "Windows.Graphics.Capture.dll\0".encode_utf16().collect();
        unsafe {
            let hmod = LoadLibraryW(dll_wide.as_ptr());
            if hmod.is_null() {
                false
            } else {
                let _ = FreeLibrary(hmod);
                true
            }
        }
    }
}
