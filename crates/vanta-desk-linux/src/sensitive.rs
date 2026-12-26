//! Sensitive-surface detection, password-field classification, and redacted PNG hashing.

use std::io::Cursor;

use vanta_desk_core::DeskError;
use vanta_desk_protocol::{AxNode, ErrorCode, Rect, SensitiveState, WindowInfo, sha256_hex};

/// Protected application class/ID patterns that trigger automatic pause/redaction.
const PROTECTED_APP_PATTERNS: &[&str] = &[
    "1password",
    "bitwarden",
    "keepassxc",
    "keepass",
    "polkit",
    "gpg-agent",
    "pinentry",
    "ssh-askpass",
    "gnome-keyring",
    "kwallet",
    "seahorse",
    "enpass",
    "dashlane",
    "lastpass",
    "proton-pass",
];

/// Window title substrings indicating a private/incognito browsing session.
const PRIVATE_WINDOW_PATTERNS: &[&str] = &[
    "private browsing",
    "incognito",
    "inprivate",
    "private window",
];

/// Returns true if `app_id` (WM_CLASS or Wayland app_id) belongs to a protected credential manager
/// or authentication prompt.
#[must_use]
pub fn is_protected_app_id(app_id: &str) -> bool {
    let lower = app_id.to_ascii_lowercase();
    PROTECTED_APP_PATTERNS.iter().any(|pat| lower.contains(pat))
}

/// Returns true if a window title indicates a private/incognito window.
#[must_use]
pub fn is_private_window_title(title: &str) -> bool {
    let lower = title.to_ascii_lowercase();
    PRIVATE_WINDOW_PATTERNS
        .iter()
        .any(|pat| lower.contains(pat))
}

/// Returns true if an AT-SPI2 role name represents a password/secret input field.
#[must_use]
pub fn is_password_role(role: &str) -> bool {
    let norm = role.trim().to_ascii_lowercase().replace(['-', '_'], " ");
    norm == "password text" || norm == "password" || norm == "passwordtext"
}

/// Classifies the current observation's sensitive state and collects all screen rectangles
/// that must be redacted (blacked out) prior to hashing or returning a screenshot.
#[must_use]
pub fn classify_sensitive_state(
    windows: &[WindowInfo],
    focused_window_id: Option<&str>,
    ax_tree: Option<&AxNode>,
) -> (SensitiveState, Vec<Rect>) {
    let mut redactions = Vec::new();
    let mut state = SensitiveState::Clear;

    // 1. Collect redaction bounds for all protected or private windows; check if focused.
    for win in windows {
        let is_focused = focused_window_id == Some(win.window_id.as_str());
        let is_protected = win.protected.unwrap_or(false) || is_protected_app_id(&win.app_id);
        let is_private = win.title.as_deref().is_some_and(is_private_window_title);

        if is_protected {
            redactions.push(win.bounds);
            if is_focused {
                state = SensitiveState::ProtectedAppFocused;
            }
        } else if is_private {
            redactions.push(win.bounds);
            if is_focused && state == SensitiveState::Clear {
                state = SensitiveState::PrivateWindowFocused;
            }
        }
    }

    // 2. Walk the accessibility tree for password fields (focused or visible).
    if let Some(root) = ax_tree {
        let mut focused_password = false;
        collect_password_rects(root, &mut redactions, &mut focused_password);
        if focused_password {
            state = SensitiveState::PasswordFieldFocused;
        }
    }

    if ax_tree.is_none() && state == SensitiveState::Clear {
        state = SensitiveState::Unknown;
    }
    (state, redactions)
}

fn collect_password_rects(node: &AxNode, redactions: &mut Vec<Rect>, focused_password: &mut bool) {
    let is_pwd = node.is_password.unwrap_or(false) || is_password_role(&node.role);
    if is_pwd {
        if let Some(bounds) = &node.bounds {
            if bounds.width > 0 && bounds.height > 0 {
                redactions.push(*bounds);
            }
        }
        let is_focused = node
            .states
            .as_ref()
            .is_some_and(|st| st.iter().any(|s| s.eq_ignore_ascii_case("focused")));
        if is_focused {
            *focused_password = true;
        }
    }
    if let Some(children) = &node.children {
        for child in children {
            collect_password_rects(child, redactions, focused_password);
        }
    }
}

#[test]
fn missing_accessibility_is_unknown() {
    assert_eq!(
        classify_sensitive_state(&[], None, None).0,
        SensitiveState::Unknown
    );
}

/// Applies solid black redaction rectangles in-place to an RGBA8 frame buffer, encodes it
/// as a deterministic PNG, and returns `(png_bytes, sha256_hex)`.
///
/// The returned SHA-256 hash is computed over the **redacted** PNG bytes so sensitive pixels
/// are never hashed in the clear or persisted to audit evidence.
pub fn redact_rgba_and_encode_png(
    width: u32,
    height: u32,
    rgba: &mut [u8],
    redactions: &[Rect],
) -> Result<(Vec<u8>, String), DeskError> {
    let expected_len = (width as usize)
        .checked_mul(height as usize)
        .and_then(|n| n.checked_mul(4))
        .ok_or_else(|| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "frame dimensions overflow RGBA buffer size",
            )
        })?;
    if rgba.len() != expected_len {
        return Err(DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            format!(
                "RGBA buffer length mismatch: expected {expected_len}, got {}",
                rgba.len()
            ),
        ));
    }

    for rect in redactions {
        if rect.width <= 0 || rect.height <= 0 {
            continue;
        }
        let x0 = rect.x.max(0) as u32;
        let y0 = rect.y.max(0) as u32;
        let x1 = rect.x.saturating_add(rect.width).max(0) as u32;
        let y1 = rect.y.saturating_add(rect.height).max(0) as u32;
        let x0 = x0.min(width);
        let y0 = y0.min(height);
        let x1 = x1.min(width);
        let y1 = y1.min(height);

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
    }

    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(Cursor::new(&mut out), width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("PNG header encode failed: {e}"),
            )
        })?;
        writer.write_image_data(rgba).map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("PNG data encode failed: {e}"),
            )
        })?;
    }

    let hash = sha256_hex(&out);
    Ok((out, hash))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_protected_apps_and_password_roles() {
        assert!(is_protected_app_id("1Password"));
        assert!(is_protected_app_id("org.keepassxc.KeePassXC"));
        assert!(is_protected_app_id("polkit-gnome-authentication-agent-1"));
        assert!(!is_protected_app_id("org.gnome.TextEditor"));

        assert!(is_password_role("password text"));
        assert!(is_password_role("PasswordText"));
        assert!(!is_password_role("push button"));
    }

    #[test]
    fn redaction_blacks_out_region_and_changes_sha256() {
        let mut clean = vec![255u8; 4 * 4 * 4];
        let (_, hash_clean) = redact_rgba_and_encode_png(4, 4, &mut clean, &[]).unwrap();

        let mut redacted = vec![255u8; 4 * 4 * 4];
        let (png_bytes, hash_redacted) = redact_rgba_and_encode_png(
            4,
            4,
            &mut redacted,
            &[Rect {
                x: 1,
                y: 1,
                width: 2,
                height: 2,
            }],
        )
        .unwrap();

        assert_ne!(hash_clean, hash_redacted);
        assert_eq!(&png_bytes[..8], b"\x89PNG\r\n\x1a\n");
        // Pixel (1,1) must be black (0,0,0,255); pixel (0,0) remains white (255,255,255,255)
        let p00 = &redacted[0..4];
        let p11 = &redacted[(4 + 1) * 4..(4 + 1) * 4 + 4];
        assert_eq!(p00, &[255, 255, 255, 255]);
        assert_eq!(p11, &[0, 0, 0, 255]);
    }
}
