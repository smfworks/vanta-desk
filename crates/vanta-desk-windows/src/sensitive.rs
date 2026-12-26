//! Windows sensitive-surface classification, RGBA redaction, PNG encoding, and SHA-256 hashing.

use std::io::Cursor;

use vanta_desk_protocol::{AxNode, Rect, SensitiveState, WindowInfo, sha256_hex};

/// Protected Windows applications (password managers, UAC / Secure Desktop, credential brokers,
/// security policy and system auth dialogs) that trigger automatic sensitive-surface handling.
pub const PROTECTED_WINDOWS_APPS: &[&str] = &[
    "1password",
    "1password.exe",
    "bitwarden",
    "bitwarden.exe",
    "keepass",
    "keepass.exe",
    "keepassxc",
    "keepassxc.exe",
    "dashlane",
    "dashlane.exe",
    "enpass",
    "enpass.exe",
    "roboform",
    "roboform.exe",
    "lastpass",
    "protonpass",
    "protonpass.exe",
    "credentialuibroker",
    "credentialuibroker.exe",
    "consent",
    "consent.exe",
    "logonui",
    "logonui.exe",
    "secpol",
    "secedit",
    "windowssecurity",
    "sechealthui",
    "sechealthui.exe",
    "winlogon",
    "winlogon.exe",
    "lsass",
    "lsass.exe",
];

/// Windows system processes representing the Secure Desktop or UAC prompt where input
/// must always be refused regardless of elevation state.
pub const SECURE_DESKTOP_APPS: &[&str] = &[
    "consent",
    "consent.exe",
    "logonui",
    "logonui.exe",
    "credentialuibroker",
    "credentialuibroker.exe",
    "winlogon",
    "winlogon.exe",
];

/// Window title substrings indicating private/incognito browsing sessions.
const PRIVATE_WINDOW_TITLE_MARKERS: &[&str] = &[
    "inprivate",
    "incognito",
    "private browsing",
    "private window",
];

/// Returns true if `app_id` (executable name or full path) matches a known Windows Secure Desktop
/// or UAC elevation prompt process.
#[must_use]
pub fn is_secure_desktop_app(app_id: &str) -> bool {
    let base = normalize_app_basename(app_id);
    if base.is_empty() {
        return false;
    }
    SECURE_DESKTOP_APPS.iter().any(|p| base == *p)
}

/// Returns true if `app_id` (executable name or full path) matches a known protected Windows
/// application (password manager, credential broker, UAC, or security settings).
#[must_use]
pub fn is_protected_windows_app(app_id: &str) -> bool {
    let base = normalize_app_basename(app_id);
    if base.is_empty() {
        return false;
    }
    PROTECTED_WINDOWS_APPS
        .iter()
        .any(|p| base == *p || base.contains(p))
}

/// Returns true if a window title indicates a private/incognito browser window.
#[must_use]
pub fn is_private_window_title(title: Option<&str>) -> bool {
    let Some(t) = title else {
        return false;
    };
    let lower = t.to_ascii_lowercase();
    PRIVATE_WINDOW_TITLE_MARKERS
        .iter()
        .any(|m| lower.contains(m))
}

/// Normalizes a Windows executable path or name to a lowercase filename without directory components.
#[must_use]
pub fn normalize_app_basename(app_id: &str) -> String {
    let trimmed = app_id.trim();
    let base = trimmed.rsplit(['\\', '/']).next().unwrap_or(trimmed);
    base.to_ascii_lowercase()
}

/// Recursively checks whether any node in an accessibility tree represents a focused password field
/// (or a password control).
#[must_use]
pub fn tree_has_focused_password_field(node: &AxNode) -> bool {
    let is_pwd = node.is_password.unwrap_or(false)
        || node.role.eq_ignore_ascii_case("password")
        || node.role.eq_ignore_ascii_case("password_text");
    let is_focused = node
        .states
        .as_ref()
        .is_some_and(|s| s.iter().any(|st| st.eq_ignore_ascii_case("focused")));
    if is_pwd && is_focused {
        return true;
    }
    if let Some(children) = &node.children {
        for child in children {
            if tree_has_focused_password_field(child) {
                return true;
            }
        }
    }
    false
}

/// Collects bounding rectangles of all password controls in an accessibility tree for screenshot redaction.
pub fn collect_password_rects(node: &AxNode, out: &mut Vec<Rect>) {
    let is_pwd = node.is_password.unwrap_or(false)
        || node.role.eq_ignore_ascii_case("password")
        || node.role.eq_ignore_ascii_case("password_text");
    if is_pwd {
        if let Some(b) = node.bounds {
            if b.width > 0 && b.height > 0 {
                out.push(b);
            }
        }
    }
    if let Some(children) = &node.children {
        for child in children {
            collect_password_rects(child, out);
        }
    }
}

/// Classifies the overall `SensitiveState` for a Windows observation from focused window metadata,
/// Secure Desktop detection, and the UI Automation tree.
#[must_use]
pub fn classify_sensitive_state(
    focused_window: Option<&WindowInfo>,
    ax_tree: Option<&AxNode>,
    secure_desktop_active: bool,
) -> SensitiveState {
    if secure_desktop_active {
        return SensitiveState::SecureDesktop;
    }
    if let Some(win) = focused_window {
        if is_secure_desktop_app(&win.app_id) {
            return SensitiveState::SecureDesktop;
        }
        if win.protected.unwrap_or(false) || is_protected_windows_app(&win.app_id) {
            return SensitiveState::ProtectedAppFocused;
        }
        if is_private_window_title(win.title.as_deref()) {
            return SensitiveState::PrivateWindowFocused;
        }
    }
    if ax_tree.is_some_and(tree_has_focused_password_field) {
        return SensitiveState::PasswordFieldFocused;
    }
    if ax_tree.is_none() {
        return SensitiveState::Unknown;
    }
    SensitiveState::Clear
}

#[test]
fn missing_accessibility_is_unknown() {
    assert_eq!(
        classify_sensitive_state(None, None, false),
        SensitiveState::Unknown
    );
}

/// Redacts specified rectangles (in capture-relative pixel coordinates) to solid opaque black
/// in an RGBA8 buffer, encodes deterministic PNG bytes, and returns `(png_bytes, sha256_hex, applied_rects)`.
///
/// # Errors
/// Returns an error string if the buffer dimensions do not match `width * height * 4` or PNG encoding fails.
pub fn redact_rgba_and_encode_png(
    rgba: &mut [u8],
    width: u32,
    height: u32,
    redactions: &[Rect],
) -> Result<(Vec<u8>, String, Vec<Rect>), String> {
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| "image dimensions overflow usize".to_string())?;
    if rgba.len() != expected {
        return Err(format!(
            "RGBA buffer length {} does not match {}x{}x4 ({})",
            rgba.len(),
            width,
            height,
            expected
        ));
    }

    let mut applied = Vec::new();
    for rect in redactions {
        if rect.width <= 0 || rect.height <= 0 {
            continue;
        }
        let x0 = rect.x.max(0).min(width as i32) as u32;
        let y0 = rect.y.max(0).min(height as i32) as u32;
        let x1 = rect.x.saturating_add(rect.width).max(0).min(width as i32) as u32;
        let y1 = rect.y.saturating_add(rect.height).max(0).min(height as i32) as u32;
        if x1 <= x0 || y1 <= y0 {
            continue;
        }
        for y in y0..y1 {
            let row_start = (y as usize) * (width as usize) * 4;
            for x in x0..x1 {
                let idx = row_start + (x as usize) * 4;
                rgba[idx] = 0;
                rgba[idx + 1] = 0;
                rgba[idx + 2] = 0;
                rgba[idx + 3] = 255;
            }
        }
        applied.push(Rect {
            x: x0 as i32,
            y: y0 as i32,
            width: (x1 - x0) as i32,
            height: (y1 - y0) as i32,
        });
    }

    let mut png_bytes = Vec::new();
    {
        let mut encoder = png::Encoder::new(Cursor::new(&mut png_bytes), width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Fast);
        let mut writer = encoder
            .write_header()
            .map_err(|e| format!("PNG header write failed: {e}"))?;
        writer
            .write_image_data(rgba)
            .map_err(|e| format!("PNG image write failed: {e}"))?;
    }

    let hash = sha256_hex(&png_bytes);
    Ok((png_bytes, hash, applied))
}

/// Decodes PNG bytes into `(rgba_bytes, width, height)` for verification and testing.
///
/// # Errors
/// Returns an error string if the PNG is invalid or cannot be decoded to RGBA8.
pub fn decode_png_to_rgba(png_bytes: &[u8]) -> Result<(Vec<u8>, u32, u32), String> {
    let mut decoder = png::Decoder::new(Cursor::new(png_bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::ALPHA);
    let mut reader = decoder
        .read_info()
        .map_err(|e| format!("PNG decode header failed: {e}"))?;
    let mut buf = vec![0u8; reader.output_buffer_size()];
    let info = reader
        .next_frame(&mut buf)
        .map_err(|e| format!("PNG decode frame failed: {e}"))?;
    buf.truncate(info.buffer_size());

    let rgba = match info.color_type {
        png::ColorType::Rgba => buf,
        png::ColorType::Rgb => {
            let mut out = Vec::with_capacity((info.width as usize) * (info.height as usize) * 4);
            for chunk in buf.chunks_exact(3) {
                out.extend_from_slice(&[chunk[0], chunk[1], chunk[2], 255]);
            }
            out
        }
        other => {
            return Err(format!("unexpected decoded PNG color type: {other:?}"));
        }
    };
    Ok((rgba, info.width, info.height))
}
