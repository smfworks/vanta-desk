//! macOS display enumeration, window list enumeration, Retina coordinate helpers,
//! and ScreenCaptureKit-backed screen capture via /usr/sbin/screencapture.

use serde::{Deserialize, Serialize};
use vanta_desk_core::DeskError;
use vanta_desk_protocol::{DisplayInfo, ErrorCode, Rect, WindowInfo, sha256_hex};

/// Geometry and Retina scale metadata for an active macOS display.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MacosDisplayGeometry {
    pub display_id: u32,
    pub index_1based: usize,
    pub x: i32,
    pub y: i32,
    pub logical_width: i32,
    pub logical_height: i32,
    pub pixel_width: i32,
    pub pixel_height: i32,
    pub scale_factor: f64,
    pub primary: bool,
}

impl MacosDisplayGeometry {
    /// Converts this macOS display geometry into a protocol DisplayInfo in logical points.
    #[must_use]
    pub fn to_protocol_display(&self) -> DisplayInfo {
        DisplayInfo {
            display_id: format!("display_{}", self.display_id),
            x: self.x,
            y: self.y,
            width: self.logical_width,
            height: self.logical_height,
            primary: Some(self.primary),
        }
    }
}

/// Computes the Retina backing scale factor from logical point width and physical pixel width.
#[must_use]
pub fn compute_scale_factor(logical_width: i32, pixel_width: i32) -> f64 {
    if logical_width > 0 && pixel_width > 0 {
        let ratio = f64::from(pixel_width) / f64::from(logical_width);
        if ratio.is_finite() && ratio > 0.0 {
            return (ratio * 100.0).round() / 100.0;
        }
    }
    1.0
}

/// Converts a logical-point coordinate into physical pixels using the display scale factor.
#[must_use]
pub fn logical_to_physical_point(x: f64, y: f64, scale_factor: f64) -> (f64, f64) {
    let scale = if scale_factor.is_finite() && scale_factor > 0.0 {
        scale_factor
    } else {
        1.0
    };
    (x * scale, y * scale)
}

/// Converts a physical-pixel coordinate into logical points for CGEvent/AXUIElement APIs.
#[must_use]
pub fn physical_to_logical_point(x: f64, y: f64, scale_factor: f64) -> (f64, f64) {
    let scale = if scale_factor.is_finite() && scale_factor > 0.0 {
        scale_factor
    } else {
        1.0
    };
    (x / scale, y / scale)
}

/// Builds a deterministic window hash from macOS window metadata.
#[must_use]
pub fn compute_window_hash(
    window_id: &str,
    app_id: &str,
    title: Option<&str>,
    bounds: Rect,
) -> String {
    let payload = format!(
        "{window_id}|{app_id}|{}|{},{},{}x{}",
        title.unwrap_or(""),
        bounds.x,
        bounds.y,
        bounds.width,
        bounds.height
    );
    sha256_hex(payload.as_bytes())
}

/// Enumerates all active displays using CoreGraphics.
pub fn enumerate_displays() -> Result<Vec<MacosDisplayGeometry>, DeskError> {
    #[cfg(target_os = "macos")]
    {
        use crate::cf::{
            CGDisplayBounds, CGDisplayCopyDisplayMode, CGDisplayModeGetHeight,
            CGDisplayModeGetPixelHeight, CGDisplayModeGetPixelWidth, CGDisplayModeGetWidth,
            CGDisplayModeRelease, CGGetActiveDisplayList, CGMainDisplayID,
        };

        const MAX_DISPLAYS: u32 = 16;
        let mut ids = [0u32; MAX_DISPLAYS as usize];
        let mut count: u32 = 0;
        let err = unsafe { CGGetActiveDisplayList(MAX_DISPLAYS, ids.as_mut_ptr(), &raw mut count) };
        if err != 0 {
            return Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("CGGetActiveDisplayList failed with CGError {err}"),
            ));
        }

        let main_id = unsafe { CGMainDisplayID() };
        let mut out = Vec::with_capacity(count as usize);
        for (idx, &id) in ids.iter().take(count as usize).enumerate() {
            let bounds = unsafe { CGDisplayBounds(id) };
            let mut logical_w = bounds.size.width.round() as i32;
            let mut logical_h = bounds.size.height.round() as i32;
            let mut pixel_w = logical_w;
            let mut pixel_h = logical_h;

            let mode = unsafe { CGDisplayCopyDisplayMode(id) };
            if !mode.is_null() {
                let mw = unsafe { CGDisplayModeGetWidth(mode) };
                let mh = unsafe { CGDisplayModeGetHeight(mode) };
                let pw = unsafe { CGDisplayModeGetPixelWidth(mode) };
                let ph = unsafe { CGDisplayModeGetPixelHeight(mode) };
                unsafe { CGDisplayModeRelease(mode) };
                if mw > 0 && mh > 0 {
                    logical_w = i32::try_from(mw).unwrap_or(logical_w);
                    logical_h = i32::try_from(mh).unwrap_or(logical_h);
                }
                if pw > 0 && ph > 0 {
                    pixel_w = i32::try_from(pw).unwrap_or(pixel_w);
                    pixel_h = i32::try_from(ph).unwrap_or(pixel_h);
                }
            }

            let scale_factor = compute_scale_factor(logical_w, pixel_w);
            out.push(MacosDisplayGeometry {
                display_id: id,
                index_1based: idx + 1,
                x: bounds.origin.x.round() as i32,
                y: bounds.origin.y.round() as i32,
                logical_width: logical_w,
                logical_height: logical_h,
                pixel_width: pixel_w,
                pixel_height: pixel_h,
                scale_factor,
                primary: id == main_id,
            });
        }

        Ok(out)
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            "CoreGraphics display enumeration is only available on macOS",
        ))
    }
}

/// Enumerates on-screen normal windows via CGWindowListCopyWindowInfo, returning
/// (windows, focused_window_id) in front-to-back z-order.
pub fn enumerate_windows() -> Result<(Vec<WindowInfo>, Option<String>), DeskError> {
    #[cfg(target_os = "macos")]
    {
        use crate::cf::{
            CFArrayGetCount, CFArrayGetValueAtIndex, CGWindowListCopyWindowInfo, CfOwned,
            K_CG_NULL_WINDOW_ID, K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS,
            K_CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY, cf_dict_i64, cf_dict_rect, cf_dict_string,
        };
        use crate::sensitive::is_protected_macos_app;

        let raw_list = unsafe {
            CGWindowListCopyWindowInfo(
                K_CG_WINDOW_LIST_OPTION_ON_SCREEN_ONLY | K_CG_WINDOW_LIST_EXCLUDE_DESKTOP_ELEMENTS,
                K_CG_NULL_WINDOW_ID,
            )
        };
        let Some(list) = CfOwned::from_ptr(raw_list) else {
            return Ok((Vec::new(), None));
        };

        let count = unsafe { CFArrayGetCount(list.as_ptr()) };
        let mut windows = Vec::new();
        let mut focused_window_id = None;

        for idx in 0..count {
            let dict = unsafe { CFArrayGetValueAtIndex(list.as_ptr(), idx) };
            if dict.is_null() {
                continue;
            }
            // Only normal application windows (layer == 0).
            let layer = cf_dict_i64(dict, "kCGWindowLayer").unwrap_or(-1);
            if layer != 0 {
                continue;
            }

            let Some(win_num) = cf_dict_i64(dict, "kCGWindowNumber") else {
                continue;
            };
            let Some(cg_rect) = cf_dict_rect(dict, "kCGWindowBounds") else {
                continue;
            };
            let width = cg_rect.size.width.round() as i32;
            let height = cg_rect.size.height.round() as i32;
            if width <= 0 || height <= 0 {
                continue;
            }

            let owner =
                cf_dict_string(dict, "kCGWindowOwnerName").unwrap_or_else(|| "unknown".to_string());
            let title = cf_dict_string(dict, "kCGWindowName").filter(|s| !s.is_empty());
            let bounds = Rect {
                x: cg_rect.origin.x.round() as i32,
                y: cg_rect.origin.y.round() as i32,
                width,
                height,
            };
            let window_id = format!("cg_{win_num}");
            let protected = is_protected_macos_app(&owner);
            let window_hash = compute_window_hash(&window_id, &owner, title.as_deref(), bounds);

            if focused_window_id.is_none() {
                focused_window_id = Some(window_id.clone());
            }

            windows.push(WindowInfo {
                window_id,
                app_id: owner,
                title,
                bounds,
                window_hash,
                minimized: Some(false),
                protected: Some(protected),
            });
        }

        Ok((windows, focused_window_id))
    }
    #[cfg(not(target_os = "macos"))]
    {
        Err(DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            "CoreGraphics window enumeration is only available on macOS",
        ))
    }
}

/// Captures a single display as raw PNG bytes using /usr/sbin/screencapture -x -t png -D <index>.
///
/// Using Apple's native screencapture binary routes through ScreenCaptureKit/WindowServer
/// cleanly across macOS 12.3 through macOS 15+ without relying on deprecated CGDisplayCreateImage.
pub fn capture_display_png(display_index_1based: usize) -> Result<Vec<u8>, DeskError> {
    #[cfg(target_os = "macos")]
    {
        use std::process::Command;

        let tmp = tempfile::Builder::new()
            .prefix("vanta-desk-cap-")
            .suffix(".png")
            .tempfile()
            .map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("failed to create temp file for screencapture: {e}"),
                )
            })?;
        let path = tmp.path().to_path_buf();

        let status = Command::new("/usr/sbin/screencapture")
            .arg("-x")
            .arg("-t")
            .arg("png")
            .arg("-D")
            .arg(display_index_1based.max(1).to_string())
            .arg(&path)
            .output()
            .map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("failed to execute /usr/sbin/screencapture: {e}"),
                )
            })?;

        if !status.status.success() {
            let stderr = String::from_utf8_lossy(&status.stderr);
            return Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!(
                    "screencapture failed (exit {:?}): {}",
                    status.status.code(),
                    stderr.trim()
                ),
            ));
        }

        let bytes = std::fs::read(&path).map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("failed to read captured PNG from screencapture: {e}"),
            )
        })?;
        if bytes.is_empty() {
            return Err(DeskError::protocol(
                ErrorCode::DeskPermissionMissing,
                "screencapture produced an empty PNG; verify Screen Recording TCC permission",
            ));
        }
        Ok(bytes)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = display_index_1based;
        Err(DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            "macOS screencapture is only available on macOS",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retina_scale_and_point_conversions() {
        assert!((compute_scale_factor(1512, 3024) - 2.0).abs() < f64::EPSILON);
        assert!((compute_scale_factor(1920, 1920) - 1.0).abs() < f64::EPSILON);
        assert!((compute_scale_factor(0, 1920) - 1.0).abs() < f64::EPSILON);

        let (px, py) = logical_to_physical_point(100.0, 250.0, 2.0);
        assert!((px - 200.0).abs() < f64::EPSILON);
        assert!((py - 500.0).abs() < f64::EPSILON);

        let (lx, ly) = physical_to_logical_point(px, py, 2.0);
        assert!((lx - 100.0).abs() < f64::EPSILON);
        assert!((ly - 250.0).abs() < f64::EPSILON);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn live_macos_display_and_window_enumeration_succeeds() {
        let displays = enumerate_displays().expect("CGGetActiveDisplayList should succeed");
        // Headless CI runners typically report at least 1 virtual display, though 0 is possible
        // on strictly headless runners; verify invariants on any returned display.
        for d in &displays {
            assert!(d.scale_factor > 0.0);
            assert!(d.index_1based >= 1);
        }
        let (_windows, _focused) =
            enumerate_windows().expect("CGWindowListCopyWindowInfo should succeed");
    }
}
