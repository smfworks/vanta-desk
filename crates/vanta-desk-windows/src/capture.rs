//! Windows display enumeration, per-monitor DPI, window enumeration, and GDI screen capture.

use vanta_desk_core::DeskError;
use vanta_desk_protocol::{ErrorCode, Rect, WindowInfo, canonical_args_sha256};

use crate::probe::WindowsDisplaySummary;
use crate::sensitive::redact_rgba_and_encode_png;

/// Standard Windows 100% DPI baseline (96 DPI).
pub const WINDOWS_DEFAULT_DPI: u32 = 96;

/// Converts a Windows DPI value (e.g., 96, 120, 144, 192) into a scale factor (1.0, 1.25, 1.5, 2.0).
/// Falls back to `1.0` if `dpi == 0`.
#[must_use]
pub fn dpi_to_scale_factor(dpi: u32) -> f64 {
    if dpi == 0 {
        1.0
    } else {
        f64::from(dpi) / f64::from(WINDOWS_DEFAULT_DPI)
    }
}

/// Converts a Win32 32-bit BGRA pixel buffer (from `GetDIBits` with `BI_RGB`) into RGBA8
/// with opaque alpha (`255`), because GDI `BitBlt` commonly leaves the alpha byte as `0`.
#[must_use]
pub fn bgra_to_rgba(bgra: &[u8]) -> Vec<u8> {
    let pixel_count = bgra.len() / 4;
    let mut rgba = Vec::with_capacity(pixel_count * 4);
    for px in bgra.chunks_exact(4) {
        rgba.push(px[2]); // R
        rgba.push(px[1]); // G
        rgba.push(px[0]); // B
        rgba.push(255); // A (opaque)
    }
    rgba
}

/// Computes a deterministic hash of a window's identity and geometry for observation staleness checks.
#[must_use]
pub fn compute_window_hash(
    window_id: &str,
    app_id: &str,
    title: Option<&str>,
    bounds: Rect,
) -> String {
    let val = serde_json::json!({
        "window_id": window_id,
        "app_id": app_id,
        "title": title,
        "bounds": bounds,
    });
    canonical_args_sha256(&val)
}

/// Result of capturing, redacting, and PNG-encoding a Windows display.
#[derive(Debug, Clone)]
pub struct CapturedWindowsFrame {
    pub png_bytes: Vec<u8>,
    pub width: u32,
    pub height: u32,
    pub screen_hash: String,
    pub evidence_sha256: String,
    pub applied_redactions: Vec<Rect>,
}

/// Enumerates active Windows display monitors with per-monitor DPI scaling.
#[must_use]
pub fn enumerate_displays() -> Vec<WindowsDisplaySummary> {
    #[cfg(target_os = "windows")]
    {
        win32_capture::enumerate_displays()
    }
    #[cfg(not(target_os = "windows"))]
    {
        Vec::new()
    }
}

/// Enumerates visible top-level Windows windows and returns `(windows, focused_window_id)`.
#[must_use]
pub fn enumerate_windows() -> (Vec<WindowInfo>, Option<String>) {
    #[cfg(target_os = "windows")]
    {
        win32_capture::enumerate_windows()
    }
    #[cfg(not(target_os = "windows"))]
    {
        (Vec::new(), None)
    }
}

/// Returns `(is_elevated, executable_name)` for the current foreground window's owning process.
///
/// Fails closed: if the foreground window exists but `OpenProcess` returns access denied,
/// `is_elevated` is reported as `true` so UIPI guards refuse input safely.
#[must_use]
pub fn foreground_window_elevation_and_app() -> (bool, Option<String>) {
    #[cfg(target_os = "windows")]
    {
        win32_capture::foreground_window_elevation_and_app()
    }
    #[cfg(not(target_os = "windows"))]
    {
        (false, None)
    }
}

/// Captures a Windows display to a redacted PNG frame with deterministic SHA-256 hashes.
///
/// `redactions` must be in display-relative pixel coordinates.
///
/// # Errors
/// Returns `DESK_BACKEND_UNAVAILABLE` if capture fails or runs on a non-Windows host.
pub fn capture_display_png(
    display: &WindowsDisplaySummary,
    redactions: &[Rect],
) -> Result<CapturedWindowsFrame, DeskError> {
    #[cfg(target_os = "windows")]
    {
        let (mut rgba, width, height) = win32_capture::capture_display_rgba(display)?;
        let (png_bytes, hash, applied_redactions) =
            redact_rgba_and_encode_png(&mut rgba, width, height, redactions).map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("Windows PNG redaction/encoding failed: {e}"),
                )
            })?;
        Ok(CapturedWindowsFrame {
            png_bytes,
            width,
            height,
            screen_hash: hash.clone(),
            evidence_sha256: hash,
            applied_redactions,
        })
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = (display, redactions, redact_rgba_and_encode_png);
        Err(DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            "Windows display capture is only available on Windows hosts",
        ))
    }
}

#[cfg(target_os = "windows")]
mod win32_capture {
    use std::ffi::c_void;
    use std::mem::{size_of, zeroed};
    use std::ptr::{null, null_mut};

    use vanta_desk_core::DeskError;
    use vanta_desk_protocol::{ErrorCode, Rect, WindowInfo};
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ACCESS_DENIED, GetLastError, HANDLE, HWND, LPARAM, RECT,
    };
    use windows_sys::Win32::Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CAPTUREBLT, CreateCompatibleBitmap,
        CreateCompatibleDC, DIB_RGB_COLORS, DeleteDC, DeleteObject, EnumDisplayMonitors, GetDC,
        GetDIBits, GetDeviceCaps, GetMonitorInfoW, HDC, HMONITOR, LOGPIXELSX, MONITORINFO,
        MONITORINFOEXW, ReleaseDC, SRCCOPY, SelectObject,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    };
    use windows_sys::Win32::UI::HiDpi::{GetDpiForMonitor, MDT_EFFECTIVE_DPI};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetForegroundWindow, GetWindowRect, GetWindowTextLengthW, GetWindowTextW,
        GetWindowThreadProcessId, IsIconic, IsWindowVisible, MONITORINFOF_PRIMARY,
    };

    use super::{WINDOWS_DEFAULT_DPI, bgra_to_rgba, compute_window_hash, dpi_to_scale_factor};
    use crate::probe::WindowsDisplaySummary;
    use crate::sensitive::{is_protected_windows_app, normalize_app_basename};

    struct MonitorCollector {
        displays: Vec<WindowsDisplaySummary>,
        fallback_dpi: u32,
    }

    unsafe extern "system" fn monitor_enum_proc(
        hmonitor: HMONITOR,
        _hdc: HDC,
        _lprect: *mut RECT,
        dwdata: LPARAM,
    ) -> i32 {
        let collector = unsafe { &mut *(dwdata as *mut MonitorCollector) };
        let mut info: MONITORINFOEXW = unsafe { zeroed() };
        info.monitorInfo.cbSize = size_of::<MONITORINFOEXW>() as u32;
        let ok = unsafe { GetMonitorInfoW(hmonitor, (&mut info.monitorInfo) as *mut MONITORINFO) };
        if ok == 0 {
            return 1;
        }
        let rc = info.monitorInfo.rcMonitor;
        let width = (rc.right - rc.left).max(0);
        let height = (rc.bottom - rc.top).max(0);
        let primary = (info.monitorInfo.dwFlags & MONITORINFOF_PRIMARY) != 0;

        let name_len = info
            .szDevice
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(info.szDevice.len());
        let device_name = String::from_utf16_lossy(&info.szDevice[..name_len]);

        let mut dpi_x: u32 = collector.fallback_dpi;
        let mut dpi_y: u32 = collector.fallback_dpi;
        let hr = unsafe { GetDpiForMonitor(hmonitor, MDT_EFFECTIVE_DPI, &mut dpi_x, &mut dpi_y) };
        if hr != 0 || dpi_x == 0 {
            dpi_x = collector.fallback_dpi;
            dpi_y = collector.fallback_dpi;
        }

        let idx = collector.displays.len() + 1;
        collector.displays.push(WindowsDisplaySummary {
            display_id: format!("display-{idx}"),
            device_name,
            x: rc.left,
            y: rc.top,
            width,
            height,
            dpi_x,
            dpi_y,
            scale_factor: dpi_to_scale_factor(dpi_x),
            primary,
        });
        1
    }

    pub fn enumerate_displays() -> Vec<WindowsDisplaySummary> {
        let fallback_dpi = unsafe {
            let hdc = GetDC(null_mut());
            let dpi = if hdc.is_null() {
                WINDOWS_DEFAULT_DPI
            } else {
                let d = GetDeviceCaps(hdc, LOGPIXELSX as i32);
                let _ = ReleaseDC(null_mut(), hdc);
                if d > 0 { d as u32 } else { WINDOWS_DEFAULT_DPI }
            };
            dpi
        };

        let mut collector = MonitorCollector {
            displays: Vec::new(),
            fallback_dpi,
        };
        unsafe {
            let _ = EnumDisplayMonitors(
                null_mut(),
                null(),
                Some(monitor_enum_proc),
                (&mut collector as *mut MonitorCollector) as LPARAM,
            );
        }
        collector.displays
    }

    struct WindowCollector {
        windows: Vec<WindowInfo>,
        foreground_hwnd: HWND,
        focused_window_id: Option<String>,
    }

    unsafe extern "system" fn window_enum_proc(hwnd: HWND, lparam: LPARAM) -> i32 {
        let collector = unsafe { &mut *(lparam as *mut WindowCollector) };
        if unsafe { IsWindowVisible(hwnd) } == 0 {
            return 1;
        }
        let mut rc: RECT = unsafe { zeroed() };
        if unsafe { GetWindowRect(hwnd, &mut rc) } == 0 {
            return 1;
        }
        let width = rc.right - rc.left;
        let height = rc.bottom - rc.top;
        if width <= 0 || height <= 0 {
            return 1;
        }

        let title_len = unsafe { GetWindowTextLengthW(hwnd) };
        let title = if title_len > 0 {
            let mut buf = vec![0u16; (title_len as usize) + 1];
            let copied = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
            if copied > 0 {
                let s = String::from_utf16_lossy(&buf[..copied as usize]);
                if s.trim().is_empty() { None } else { Some(s) }
            } else {
                None
            }
        } else {
            None
        };

        let mut pid: u32 = 0;
        unsafe {
            let _ = GetWindowThreadProcessId(hwnd, &mut pid);
        }
        let app_id = query_process_exe_name(pid).unwrap_or_else(|| format!("pid:{pid}"));
        let minimized = unsafe { IsIconic(hwnd) } != 0;
        let protected = is_protected_windows_app(&app_id);

        let window_id = format!("hwnd:0x{:x}", hwnd as usize);
        let bounds = Rect {
            x: rc.left,
            y: rc.top,
            width,
            height,
        };
        let window_hash = compute_window_hash(&window_id, &app_id, title.as_deref(), bounds);

        if hwnd == collector.foreground_hwnd {
            collector.focused_window_id = Some(window_id.clone());
        }

        collector.windows.push(WindowInfo {
            window_id,
            app_id,
            title,
            bounds,
            window_hash,
            minimized: Some(minimized),
            protected: if protected { Some(true) } else { None },
        });
        1
    }

    pub fn enumerate_windows() -> (Vec<WindowInfo>, Option<String>) {
        let fg = unsafe { GetForegroundWindow() };
        let mut collector = WindowCollector {
            windows: Vec::new(),
            foreground_hwnd: fg,
            focused_window_id: None,
        };
        unsafe {
            let _ = EnumWindows(
                Some(window_enum_proc),
                (&mut collector as *mut WindowCollector) as LPARAM,
            );
        }
        (collector.windows, collector.focused_window_id)
    }

    pub fn query_process_exe_name(pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        unsafe {
            let hproc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if hproc.is_null() {
                return None;
            }
            let mut buf = vec![0u16; 512];
            let mut size = buf.len() as u32;
            let ok = QueryFullProcessImageNameW(hproc, 0, buf.as_mut_ptr(), &mut size);
            let _ = CloseHandle(hproc);
            if ok == 0 || size == 0 {
                return None;
            }
            let full = String::from_utf16_lossy(&buf[..size as usize]);
            Some(normalize_app_basename(&full))
        }
    }

    pub fn foreground_window_elevation_and_app() -> (bool, Option<String>) {
        let fg = unsafe { GetForegroundWindow() };
        if fg.is_null() {
            return (false, None);
        }
        let mut pid: u32 = 0;
        unsafe {
            let _ = GetWindowThreadProcessId(fg, &mut pid);
        }
        if pid == 0 {
            return (false, None);
        }
        let app = query_process_exe_name(pid);
        let elevated = unsafe {
            let hproc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if hproc.is_null() {
                // Access denied on foreground process indicates higher integrity / UIPI boundary.
                GetLastError() == ERROR_ACCESS_DENIED
            } else {
                let mut token: HANDLE = null_mut();
                let is_elev = if OpenProcessToken(hproc, TOKEN_QUERY, &mut token) == 0 {
                    GetLastError() == ERROR_ACCESS_DENIED
                } else {
                    let mut elev = TOKEN_ELEVATION { TokenIsElevated: 0 };
                    let mut ret_len: u32 = 0;
                    let ok = GetTokenInformation(
                        token,
                        TokenElevation,
                        (&mut elev as *mut TOKEN_ELEVATION).cast::<c_void>(),
                        size_of::<TOKEN_ELEVATION>() as u32,
                        &mut ret_len,
                    );
                    let _ = CloseHandle(token);
                    ok != 0 && elev.TokenIsElevated != 0
                };
                let _ = CloseHandle(hproc);
                is_elev
            }
        };
        (elevated, app)
    }

    pub fn capture_display_rgba(
        display: &WindowsDisplaySummary,
    ) -> Result<(Vec<u8>, u32, u32), DeskError> {
        if display.width <= 0 || display.height <= 0 {
            return Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!(
                    "invalid Windows display dimensions {}x{}",
                    display.width, display.height
                ),
            ));
        }
        let width = display.width as u32;
        let height = display.height as u32;

        unsafe {
            let screen_dc = GetDC(null_mut());
            if screen_dc.is_null() {
                return Err(DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    "GetDC(NULL) failed to acquire Windows screen device context",
                ));
            }
            let mem_dc = CreateCompatibleDC(screen_dc);
            if mem_dc.is_null() {
                let _ = ReleaseDC(null_mut(), screen_dc);
                return Err(DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    "CreateCompatibleDC failed",
                ));
            }
            let hbitmap = CreateCompatibleBitmap(screen_dc, display.width, display.height);
            if hbitmap.is_null() {
                let _ = DeleteDC(mem_dc);
                let _ = ReleaseDC(null_mut(), screen_dc);
                return Err(DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    "CreateCompatibleBitmap failed",
                ));
            }

            let old_obj = SelectObject(mem_dc, hbitmap);
            let blt_ok = BitBlt(
                mem_dc,
                0,
                0,
                display.width,
                display.height,
                screen_dc,
                display.x,
                display.y,
                SRCCOPY | CAPTUREBLT,
            );

            let result = if blt_ok == 0 {
                Err(DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    "GDI BitBlt failed to capture Windows display",
                ))
            } else {
                let mut bmi: BITMAPINFO = zeroed();
                bmi.bmiHeader = BITMAPINFOHEADER {
                    biSize: size_of::<BITMAPINFOHEADER>() as u32,
                    biWidth: display.width,
                    biHeight: -display.height, // top-down DIB
                    biPlanes: 1,
                    biBitCount: 32,
                    biCompression: BI_RGB,
                    biSizeImage: 0,
                    biXPelsPerMeter: 0,
                    biYPelsPerMeter: 0,
                    biClrUsed: 0,
                    biClrImportant: 0,
                };
                let byte_len = (width as usize) * (height as usize) * 4;
                let mut bgra = vec![0u8; byte_len];
                let scanlines = GetDIBits(
                    mem_dc,
                    hbitmap,
                    0,
                    height,
                    bgra.as_mut_ptr().cast::<c_void>(),
                    &mut bmi,
                    DIB_RGB_COLORS,
                );
                if scanlines == 0 {
                    Err(DeskError::protocol(
                        ErrorCode::DeskBackendUnavailable,
                        "GetDIBits failed to extract Windows framebuffer pixels",
                    ))
                } else {
                    Ok((bgra_to_rgba(&bgra), width, height))
                }
            };

            let _ = SelectObject(mem_dc, old_obj);
            let _ = DeleteObject(hbitmap);
            let _ = DeleteDC(mem_dc);
            let _ = ReleaseDC(null_mut(), screen_dc);
            result
        }
    }
}
