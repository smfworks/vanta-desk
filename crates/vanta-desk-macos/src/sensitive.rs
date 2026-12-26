//! macOS sensitive-surface detection, AXSecureTextField classification,
//! Retina-aware redaction scaling, and deterministic PNG encoding/hashing.

use std::io::Cursor;

use vanta_desk_core::DeskError;
use vanta_desk_protocol::{AxNode, ErrorCode, Rect, SensitiveState, WindowInfo, sha256_hex};

/// Protected macOS application names and bundle IDs that trigger automatic pause/redaction.
const PROTECTED_APP_PATTERNS: &[&str] = &[
    "1password",
    "bitwarden",
    "keepassxc",
    "keepass",
    "keychain access",
    "com.apple.keychainaccess",
    "securityagent",
    "com.apple.securityagent",
    "coreservicesuiagent",
    "com.apple.coreservicesuiagent",
    "localauthentication",
    "com.apple.localauthentication",
    "passwords",
    "com.apple.passwords",
    "enpass",
    "dashlane",
    "lastpass",
    "proton pass",
    "proton-pass",
];

/// Window title substrings indicating a private/incognito browsing session.
const PRIVATE_WINDOW_PATTERNS: &[&str] = &[
    "private browsing",
    "incognito",
    "inprivate",
    "private window",
    "— private",
    "- private",
];

/// Returns true if a macOS app owner name or bundle ID belongs to a protected
/// credential manager, Keychain, or authentication prompt.
#[must_use]
pub fn is_protected_macos_app(app_id: &str) -> bool {
    let lower = app_id.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return false;
    }
    PROTECTED_APP_PATTERNS.iter().any(|pat| {
        if *pat == "passwords" {
            lower == "passwords" || lower.ends_with(".passwords")
        } else {
            lower.contains(pat)
        }
    })
}

/// Returns true if a window title indicates a private/incognito browser window.
#[must_use]
pub fn is_private_window_title(title: &str) -> bool {
    let lower = title.to_ascii_lowercase();
    PRIVATE_WINDOW_PATTERNS
        .iter()
        .any(|pat| lower.contains(pat))
}

/// Returns true if a macOS Accessibility role or subrole represents a password/secure field.
#[must_use]
pub fn is_secure_text_field(role: &str, subrole: Option<&str>) -> bool {
    let norm_role = role.trim().to_ascii_lowercase();
    if norm_role == "axsecuretextfield"
        || norm_role == "secure text field"
        || norm_role == "password"
        || norm_role == "password text"
    {
        return true;
    }
    if let Some(sub) = subrole {
        let norm_sub = sub.trim().to_ascii_lowercase();
        if norm_sub == "axsecuretextfield" || norm_sub.contains("password") {
            return true;
        }
    }
    false
}

/// Classifies the current observation's sensitive state and collects all screen rectangles
/// (in logical points) that must be redacted prior to hashing or returning a screenshot.
#[must_use]
pub fn classify_sensitive_state(
    windows: &[WindowInfo],
    focused_window_id: Option<&str>,
    ax_tree: Option<&AxNode>,
) -> (SensitiveState, Vec<Rect>) {
    let mut redactions = Vec::new();
    let mut state = SensitiveState::Clear;

    for win in windows {
        let is_focused = focused_window_id == Some(win.window_id.as_str());
        let is_protected = win.protected.unwrap_or(false) || is_protected_macos_app(&win.app_id);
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
    let is_pwd = node.is_password.unwrap_or(false) || is_secure_text_field(&node.role, None);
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

/// Scales a logical-point rectangle relative to a display origin (display_x, display_y)
/// into physical pixel coordinates for redacting a Retina-captured PNG frame.
#[must_use]
pub fn scale_rect_to_display_pixels(
    rect: Rect,
    display_origin_x: i32,
    display_origin_y: i32,
    scale_factor: f64,
) -> Rect {
    let scale = if scale_factor.is_finite() && scale_factor > 0.0 {
        scale_factor
    } else {
        1.0
    };
    let rel_x = f64::from(rect.x - display_origin_x);
    let rel_y = f64::from(rect.y - display_origin_y);
    let x = (rel_x * scale).floor() as i32;
    let y = (rel_y * scale).floor() as i32;
    let width = (f64::from(rect.width.max(0)) * scale).ceil() as i32;
    let height = (f64::from(rect.height.max(0)) * scale).ceil() as i32;
    Rect {
        x,
        y,
        width,
        height,
    }
}

/// Decodes a PNG byte slice into tightly packed RGBA8 pixels (width, height, rgba).
pub fn decode_png_to_rgba(png_bytes: &[u8]) -> Result<(u32, u32, Vec<u8>), DeskError> {
    let mut decoder = png::Decoder::new(Cursor::new(png_bytes));
    decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
    let mut reader = decoder.read_info().map_err(|e| {
        DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            format!("failed to decode macOS capture PNG header: {e}"),
        )
    })?;

    let mut buf = vec![0u8; reader.output_buffer_size()];
    let info = reader.next_frame(&mut buf).map_err(|e| {
        DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            format!("failed to decode macOS capture PNG frame: {e}"),
        )
    })?;
    let raw = &buf[..info.buffer_size()];

    let rgba = match info.color_type {
        png::ColorType::Rgba => raw.to_vec(),
        png::ColorType::Rgb => {
            let mut out = Vec::with_capacity((info.width as usize) * (info.height as usize) * 4);
            for chunk in raw.chunks_exact(3) {
                out.extend_from_slice(&[chunk[0], chunk[1], chunk[2], 255]);
            }
            out
        }
        png::ColorType::Grayscale => {
            let mut out = Vec::with_capacity((info.width as usize) * (info.height as usize) * 4);
            for &g in raw {
                out.extend_from_slice(&[g, g, g, 255]);
            }
            out
        }
        png::ColorType::GrayscaleAlpha => {
            let mut out = Vec::with_capacity((info.width as usize) * (info.height as usize) * 4);
            for chunk in raw.chunks_exact(2) {
                out.extend_from_slice(&[chunk[0], chunk[0], chunk[0], chunk[1]]);
            }
            out
        }
        other => {
            return Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("unsupported PNG color type {other:?}"),
            ));
        }
    };

    Ok((info.width, info.height, rgba))
}

/// Applies solid black redaction rectangles in-place to an RGBA8 frame buffer, encodes it
/// as a deterministic PNG, and returns (png_bytes, sha256_hex).
///
/// The returned SHA-256 hash is computed over the redacted PNG bytes so sensitive pixels
/// are never hashed in the clear or persisted to audit evidence.
pub fn redact_rgba_and_encode_png(
    width: u32,
    height: u32,
    rgba: &mut [u8],
    redactions: &[Rect],
) -> Result<(Vec<u8>, String), DeskError> {
    let expected = (width as usize)
        .checked_mul(height as usize)
        .and_then(|px| px.checked_mul(4))
        .ok_or_else(|| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "frame dimensions overflow",
            )
        })?;
    if rgba.len() != expected {
        return Err(DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            format!(
                "RGBA buffer size mismatch: got {}, expected {expected}",
                rgba.len()
            ),
        ));
    }

    let w_i32 = i32::try_from(width).unwrap_or(i32::MAX);
    let h_i32 = i32::try_from(height).unwrap_or(i32::MAX);

    for rect in redactions {
        if rect.width <= 0 || rect.height <= 0 {
            continue;
        }
        let x0 = rect.x.clamp(0, w_i32) as usize;
        let y0 = rect.y.clamp(0, h_i32) as usize;
        let x1 = rect.x.saturating_add(rect.width).clamp(0, w_i32) as usize;
        let y1 = rect.y.saturating_add(rect.height).clamp(0, h_i32) as usize;
        if x0 >= x1 || y0 >= y1 {
            continue;
        }
        for y in y0..y1 {
            let row_start = (y * width as usize + x0) * 4;
            let row_end = (y * width as usize + x1) * 4;
            for px in rgba[row_start..row_end].chunks_exact_mut(4) {
                px[0] = 0;
                px[1] = 0;
                px[2] = 0;
                px[3] = 255;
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
                format!("PNG frame encode failed: {e}"),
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
    fn protected_macos_apps_and_secure_fields_detected() {
        assert!(is_protected_macos_app("1Password"));
        assert!(is_protected_macos_app("Keychain Access"));
        assert!(is_protected_macos_app("com.apple.SecurityAgent"));
        assert!(is_protected_macos_app("CoreServicesUIAgent"));
        assert!(is_protected_macos_app("LocalAuthentication"));
        assert!(is_protected_macos_app("Bitwarden"));
        assert!(is_protected_macos_app("KeePassXC"));
        assert!(is_protected_macos_app("Passwords"));
        assert!(!is_protected_macos_app("Safari"));
        assert!(!is_protected_macos_app("Terminal"));

        assert!(is_secure_text_field("AXSecureTextField", None));
        assert!(is_secure_text_field(
            "AXTextField",
            Some("AXSecureTextField")
        ));
        assert!(!is_secure_text_field("AXTextField", Some("AXSearchField")));
    }

    #[test]
    fn retina_redaction_scaling_and_png_roundtrip() {
        let scaled = scale_rect_to_display_pixels(
            Rect {
                x: 110,
                y: 60,
                width: 20,
                height: 10,
            },
            100,
            50,
            2.0,
        );
        assert_eq!(
            scaled,
            Rect {
                x: 20,
                y: 20,
                width: 40,
                height: 20,
            }
        );

        let mut rgba = vec![200u8; 4 * 4 * 4];
        let (png, hash1) = redact_rgba_and_encode_png(
            4,
            4,
            &mut rgba,
            &[Rect {
                x: 0,
                y: 0,
                width: 2,
                height: 2,
            }],
        )
        .expect("encode redacted png");

        let (w, h, decoded) = decode_png_to_rgba(&png).expect("decode png");
        assert_eq!((w, h), (4, 4));
        assert_eq!(&decoded[0..4], &[0, 0, 0, 255]);
        assert_eq!(&decoded[8..12], &[200, 200, 200, 200]);

        let mut raw = vec![200u8; 4 * 4 * 4];
        let (_, hash_unredacted) =
            redact_rgba_and_encode_png(4, 4, &mut raw, &[]).expect("encode unredacted");
        assert_ne!(hash1, hash_unredacted);
    }
}
