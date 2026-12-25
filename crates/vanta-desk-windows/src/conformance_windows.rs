//! Deterministic Windows Computer-plane conformance checks (runnable on all OSes)
//! plus live Windows display/capture integration tests gated to Windows runners.

use std::time::Instant;

use vanta_desk_core::conformance::ConformanceCaseResult;
use vanta_desk_protocol::{ErrorCode, Rect, SensitiveState, WindowInfo};

use crate::capture::{bgra_to_rgba, compute_window_hash, dpi_to_scale_factor};
use crate::input::{
    VK_CONTROL, VK_ESCAPE, VK_F5, VK_LEFT, VK_LWIN, VK_RETURN, VK_SHIFT, key_name_to_vk,
    normalize_virtual_desktop_point, plan_hotkey_sequence,
};
use crate::probe::{
    WindowsDisplaySummary, WindowsElevationStatus, WindowsReadiness, WindowsSessionProbe,
    check_uipi_boundary,
};
use crate::sensitive::{
    classify_sensitive_state, decode_png_to_rgba, is_protected_windows_app, is_secure_desktop_app,
    redact_rgba_and_encode_png,
};
use crate::uia::{
    ES_PASSWORD, UIA_BUTTON_CONTROL_TYPE_ID, UIA_EDIT_CONTROL_TYPE_ID, UiaElementSnapshot,
    build_ax_node, is_win32_password_edit_style,
};

fn run_case<F>(name: &str, f: F) -> ConformanceCaseResult
where
    F: FnOnce() -> Result<String, String>,
{
    let start = Instant::now();
    match f() {
        Ok(detail) => ConformanceCaseResult {
            name: name.to_string(),
            passed: true,
            detail,
            duration_ms: start.elapsed().as_millis(),
        },
        Err(detail) => ConformanceCaseResult {
            name: name.to_string(),
            passed: false,
            detail,
            duration_ms: start.elapsed().as_millis(),
        },
    }
}

/// Runs all deterministic Slice 4 Windows Computer-plane conformance checks.
#[must_use]
pub fn run_windows_conformance_checks() -> Vec<ConformanceCaseResult> {
    vec![
        run_case("windows_uipi_and_secure_desktop_fail_closed", || {
            let uipi_err = check_uipi_boundary(false, true, Some("regedit.exe"))
                .err()
                .ok_or("expected UIPI error for elevated target")?;
            if uipi_err.code() != ErrorCode::DeskPermissionMissing {
                return Err(format!(
                    "expected DESK_PERMISSION_MISSING, got {}",
                    uipi_err.code()
                ));
            }
            let uac_err =
                check_uipi_boundary(true, true, Some("C:\\Windows\\System32\\consent.exe"))
                    .err()
                    .ok_or("expected Secure Desktop error for consent.exe")?;
            if uac_err.code() != ErrorCode::DeskPermissionMissing {
                return Err(format!(
                    "expected DESK_PERMISSION_MISSING for consent.exe, got {}",
                    uac_err.code()
                ));
            }
            check_uipi_boundary(false, false, Some("notepad.exe"))
                .map_err(|e| format!("unexpected error for same-privilege notepad.exe: {e}"))?;

            let probe = WindowsSessionProbe::from_parts(
                true,
                true,
                true,
                vec![WindowsDisplaySummary {
                    display_id: "display-1".to_string(),
                    device_name: "\\\\.\\DISPLAY1".to_string(),
                    x: 0,
                    y: 0,
                    width: 1920,
                    height: 1080,
                    dpi_x: 144,
                    dpi_y: 144,
                    scale_factor: dpi_to_scale_factor(144),
                    primary: true,
                }],
                WindowsElevationStatus {
                    is_elevated: false,
                    token_queried: true,
                },
                true,
                true,
            );
            if probe.readiness != WindowsReadiness::Ready {
                return Err(format!("expected Ready, got {:?}", probe.readiness));
            }
            let blocked = probe
                .validate_input_ready(true, Some("mmc.exe"))
                .err()
                .ok_or("expected probe.validate_input_ready to block elevated target")?;
            if blocked.code() != ErrorCode::DeskPermissionMissing {
                return Err(format!(
                    "expected DESK_PERMISSION_MISSING, got {}",
                    blocked.code()
                ));
            }
            Ok(
                "UIPI privilege boundaries and Secure Desktop (consent.exe) fail closed with DESK_PERMISSION_MISSING"
                    .to_string(),
            )
        }),
        run_case("windows_virtual_desktop_multimonitor_normalization", || {
            // Two 1920x1080 monitors: left monitor at (-1920, 0), primary at (0, 0).
            // Virtual screen: x=-1920, y=0, w=3840, h=1080.
            let (lx, ly) = normalize_virtual_desktop_point(-1920.0, 0.0, -1920, 0, 3840, 1080);
            if (lx, ly) != (0, 0) {
                return Err(format!("expected top-left (0, 0), got ({lx}, {ly})"));
            }
            let (rx, ry) = normalize_virtual_desktop_point(1919.0, 1079.0, -1920, 0, 3840, 1080);
            if (rx, ry) != (65535, 65535) {
                return Err(format!(
                    "expected bottom-right (65535, 65535), got ({rx}, {ry})"
                ));
            }
            let (mx, my) = normalize_virtual_desktop_point(0.0, 540.0, -1920, 0, 3840, 1080);
            if !(32700..=32850).contains(&mx) || !(32700..=32850).contains(&my) {
                return Err(format!("expected midpoint near ~32768, got ({mx}, {my})"));
            }
            // Out-of-bounds clamping.
            let (cx, cy) = normalize_virtual_desktop_point(-5000.0, 99999.0, -1920, 0, 3840, 1080);
            if (cx, cy) != (0, 65535) {
                return Err(format!("expected clamped (0, 65535), got ({cx}, {cy})"));
            }
            if (dpi_to_scale_factor(96) - 1.0).abs() > f64::EPSILON
                || (dpi_to_scale_factor(144) - 1.5).abs() > f64::EPSILON
                || (dpi_to_scale_factor(192) - 2.0).abs() > f64::EPSILON
            {
                return Err("DPI to scale factor math mismatch".to_string());
            }
            Ok(
                "multi-monitor negative-origin virtual desktop normalizes cleanly to 0..=65535 with DPI scaling"
                    .to_string(),
            )
        }),
        run_case("windows_vk_table_and_hotkey_planning", || {
            if key_name_to_vk("Ctrl") != Some(VK_CONTROL)
                || key_name_to_vk("Shift") != Some(VK_SHIFT)
                || key_name_to_vk("Win") != Some(VK_LWIN)
                || key_name_to_vk("Return") != Some(VK_RETURN)
                || key_name_to_vk("Escape") != Some(VK_ESCAPE)
                || key_name_to_vk("Left") != Some(VK_LEFT)
                || key_name_to_vk("F5") != Some(VK_F5)
                || key_name_to_vk("c") != Some(u16::from(b'C'))
            {
                return Err("VK_* keycode lookup mismatch".to_string());
            }
            let seq =
                plan_hotkey_sequence(&["Ctrl".to_string(), "Shift".to_string(), "c".to_string()])
                    .map_err(|e| format!("hotkey plan failed: {e}"))?;
            let expected = vec![
                (VK_CONTROL, true),
                (VK_SHIFT, true),
                (u16::from(b'C'), true),
                (u16::from(b'C'), false),
                (VK_SHIFT, false),
                (VK_CONTROL, false),
            ];
            if seq != expected {
                return Err(format!("expected {expected:?}, got {seq:?}"));
            }
            Ok(
                "VK_* virtual keycode table and reverse-release hotkey chord planning verified"
                    .to_string(),
            )
        }),
        run_case("windows_uia_password_and_protected_app_guardrails", || {
            if !is_protected_windows_app("1Password.exe")
                || !is_protected_windows_app("C:\\Program Files\\KeePassXC\\KeePassXC.exe")
                || !is_protected_windows_app("CredentialUIBroker.exe")
                || !is_secure_desktop_app("consent.exe")
                || !is_secure_desktop_app("LogonUI.exe")
                || is_protected_windows_app("notepad.exe")
            {
                return Err("Windows protected/secure-desktop app classifier mismatch".to_string());
            }
            if !is_win32_password_edit_style(ES_PASSWORD) || is_win32_password_edit_style(0) {
                return Err("ES_PASSWORD style detector mismatch".to_string());
            }

            let pwd_node = build_ax_node(
                UiaElementSnapshot {
                    element_ref: "uia:2".to_string(),
                    control_type_id: UIA_EDIT_CONTROL_TYPE_ID,
                    name: Some("Password".to_string()),
                    automation_id: Some("pwdInput".to_string()),
                    value: Some("super-secret-should-be-stripped".to_string()),
                    bounds: Some(Rect {
                        x: 40,
                        y: 80,
                        width: 200,
                        height: 28,
                    }),
                    is_enabled: true,
                    has_keyboard_focus: true,
                    is_offscreen: false,
                    is_password: true,
                },
                Vec::new(),
            );
            if pwd_node.value.is_some()
                || pwd_node.is_password != Some(true)
                || pwd_node.role != "password"
            {
                return Err(format!(
                    "password node failed to strip value or tag role: {pwd_node:?}"
                ));
            }

            let btn_node = build_ax_node(
                UiaElementSnapshot {
                    element_ref: "uia:3".to_string(),
                    control_type_id: UIA_BUTTON_CONTROL_TYPE_ID,
                    name: Some("Sign In".to_string()),
                    automation_id: Some("signInBtn".to_string()),
                    value: None,
                    bounds: Some(Rect {
                        x: 40,
                        y: 120,
                        width: 100,
                        height: 32,
                    }),
                    is_enabled: true,
                    has_keyboard_focus: false,
                    is_offscreen: false,
                    is_password: false,
                },
                Vec::new(),
            );
            if btn_node.role != "button" {
                return Err(format!("expected button role, got {}", btn_node.role));
            }

            let notepad = WindowInfo {
                window_id: "hwnd:0x100".to_string(),
                app_id: "notepad.exe".to_string(),
                title: Some("Login".to_string()),
                bounds: Rect {
                    x: 0,
                    y: 0,
                    width: 800,
                    height: 600,
                },
                window_hash: compute_window_hash(
                    "hwnd:0x100",
                    "notepad.exe",
                    Some("Login"),
                    Rect {
                        x: 0,
                        y: 0,
                        width: 800,
                        height: 600,
                    },
                ),
                minimized: Some(false),
                protected: None,
            };
            if classify_sensitive_state(Some(&notepad), Some(&pwd_node), false)
                != SensitiveState::PasswordFieldFocused
            {
                return Err(
                    "expected PasswordFieldFocused for focused IsPassword UIA node".to_string(),
                );
            }

            let uac_win = WindowInfo {
                app_id: "consent.exe".to_string(),
                protected: Some(true),
                ..notepad.clone()
            };
            if classify_sensitive_state(Some(&uac_win), None, false)
                != SensitiveState::SecureDesktop
            {
                return Err("expected SecureDesktop for consent.exe".to_string());
            }
            Ok(
                "UIA IsPassword value stripping, ES_PASSWORD detection, and consent.exe/CredentialUIBroker guardrails verified"
                    .to_string(),
            )
        }),
        run_case("windows_bgra_rgba_redaction_and_sha256", || {
            // 4x4 BGRA buffer with blue=10, green=20, red=30, alpha=0 (typical GDI BitBlt output).
            let mut bgra = Vec::with_capacity(4 * 4 * 4);
            for _ in 0..16 {
                bgra.extend_from_slice(&[10, 20, 30, 0]);
            }
            let mut rgba = bgra_to_rgba(&bgra);
            if rgba[0..4] != [30, 20, 10, 255] {
                return Err(format!(
                    "expected BGRA->RGBA [30, 20, 10, 255], got {:?}",
                    &rgba[0..4]
                ));
            }
            let redaction = Rect {
                x: 1,
                y: 1,
                width: 2,
                height: 2,
            };
            let (png_bytes, hash, applied) =
                redact_rgba_and_encode_png(&mut rgba, 4, 4, &[redaction])?;
            if hash.len() != 64 || applied.len() != 1 {
                return Err("expected 64-char SHA-256 hash and 1 applied redaction".to_string());
            }
            let (decoded, w, h) = decode_png_to_rgba(&png_bytes)?;
            if (w, h) != (4, 4) {
                return Err(format!("expected 4x4 decoded PNG, got {w}x{h}"));
            }
            // Pixel (1,1) must be solid opaque black.
            let p11 = (4 + 1) * 4;
            if decoded[p11..p11 + 4] != [0, 0, 0, 255] {
                return Err(format!(
                    "expected redacted pixel [0,0,0,255], got {:?}",
                    &decoded[p11..p11 + 4]
                ));
            }
            // Pixel (0,0) must retain original RGB with opaque alpha.
            if decoded[0..4] != [30, 20, 10, 255] {
                return Err(format!(
                    "expected unredacted pixel [30,20,10,255], got {:?}",
                    &decoded[0..4]
                ));
            }
            Ok(
                "BGRA->RGBA conversion, solid-black sensitive redaction, PNG roundtrip, and SHA-256 verified"
                    .to_string(),
            )
        }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_windows_conformance_checks_pass() {
        let results = run_windows_conformance_checks();
        assert_eq!(results.len(), 5);
        for r in results {
            assert!(r.passed, "check '{}' failed: {}", r.name, r.detail);
        }
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn live_windows_probe_and_display_enumeration() {
        let probe = WindowsSessionProbe::detect();
        assert!(probe.is_windows, "expected is_windows = true on Windows");
        assert!(
            probe.desktop_window_present,
            "expected GetDesktopWindow() to succeed on Windows runner"
        );
        assert!(
            !probe.displays.is_empty(),
            "expected at least one display enumerated on Windows runner"
        );
        assert_eq!(probe.readiness, WindowsReadiness::Ready);
        let primary = &probe.displays[0];
        assert!(primary.width > 0 && primary.height > 0);
        assert!(primary.scale_factor > 0.0);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn live_windows_capture_produces_valid_png() {
        use crate::{WindowsAdapterConfig, WindowsComputerAdapter};

        let mut cfg = WindowsAdapterConfig::with_defaults();
        cfg.embed_frame_base64 = false;
        let adapter = WindowsComputerAdapter::connect(cfg).expect("connect Windows adapter");
        let (obs, png_bytes) = adapter
            .observe_with_png("ci_windows_live")
            .expect("live Windows capture");
        assert_eq!(obs.screen_hash.len(), 64);
        assert!(!obs.displays.is_empty());
        assert!(
            png_bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
            "valid PNG signature"
        );
        let (_rgba, w, h) = decode_png_to_rgba(&png_bytes).expect("decode captured PNG");
        assert!(w > 0 && h > 0, "non-zero captured dimensions");
    }
}
