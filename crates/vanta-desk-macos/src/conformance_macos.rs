//! Deterministic macOS Computer-plane conformance checks runnable on all OSes.

use std::time::Instant;

use vanta_desk_core::conformance::ConformanceCaseResult;
use vanta_desk_protocol::{ErrorCode, Rect, SensitiveState, WindowInfo};

use crate::ax::{build_ax_node, find_node_by_ref, hit_test_point, rect_center};
use crate::capture::{
    compute_scale_factor, compute_window_hash, logical_to_physical_point, physical_to_logical_point,
};
use crate::input::{
    FLAG_COMMAND, FLAG_SHIFT, KVK_ANSI_C, KVK_COMMAND, KVK_ESCAPE, KVK_RETURN, KVK_SHIFT,
    key_name_to_vk, plan_hotkey_sequence,
};
use crate::probe::{MacosDisplaySummary, MacosPermissionStatus, MacosReadiness, MacosSessionProbe};
use crate::sensitive::{
    classify_sensitive_state, decode_png_to_rgba, is_protected_macos_app,
    redact_rgba_and_encode_png, scale_rect_to_display_pixels,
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

/// Runs all deterministic Slice 3 macOS Computer-plane conformance checks.
#[must_use]
pub fn run_macos_conformance_checks() -> Vec<ConformanceCaseResult> {
    vec![
        run_case("macos_probe_tcc_fail_closed_guidance", || {
            let probe = MacosSessionProbe::from_parts(
                true,
                MacosPermissionStatus {
                    screen_recording: false,
                    accessibility: false,
                },
                vec![MacosDisplaySummary {
                    display_id: 1,
                    x: 0,
                    y: 0,
                    logical_width: 1512,
                    logical_height: 982,
                    pixel_width: 3024,
                    pixel_height: 1964,
                    scale_factor: 2.0,
                    primary: true,
                }],
                true,
            );
            if probe.readiness != MacosReadiness::PermissionsMissing {
                return Err(format!(
                    "expected PermissionsMissing, got {:?}",
                    probe.readiness
                ));
            }
            let cap_err = probe
                .validate_capture_permission()
                .err()
                .ok_or("expected capture permission error")?;
            if cap_err.code() != ErrorCode::DeskPermissionMissing {
                return Err(format!(
                    "expected DESK_PERMISSION_MISSING, got {}",
                    cap_err.code()
                ));
            }
            let inp_err = probe
                .validate_input_permission()
                .err()
                .ok_or("expected input permission error")?;
            if inp_err.code() != ErrorCode::DeskPermissionMissing {
                return Err(format!(
                    "expected DESK_PERMISSION_MISSING, got {}",
                    inp_err.code()
                ));
            }
            Ok(
                "missing Screen Recording and Accessibility TCC permissions fail closed with System Settings guidance"
                    .to_string(),
            )
        }),
        run_case("macos_retina_logical_physical_scaling", || {
            let scale = compute_scale_factor(1512, 3024);
            if (scale - 2.0).abs() > f64::EPSILON {
                return Err(format!("expected 2.0 scale factor, got {scale}"));
            }
            let (px, py) = logical_to_physical_point(250.0, 125.0, scale);
            let (lx, ly) = physical_to_logical_point(px, py, scale);
            if (lx - 250.0).abs() > f64::EPSILON || (ly - 125.0).abs() > f64::EPSILON {
                return Err(format!("roundtrip mismatch: ({lx}, {ly})"));
            }
            let rect = scale_rect_to_display_pixels(
                Rect {
                    x: 110,
                    y: 220,
                    width: 50,
                    height: 30,
                },
                100,
                200,
                scale,
            );
            if rect
                != (Rect {
                    x: 20,
                    y: 40,
                    width: 100,
                    height: 60,
                })
            {
                return Err(format!("unexpected scaled rect: {rect:?}"));
            }
            Ok(
                "Retina 2x logical<->physical coordinate and redaction rect scaling verified"
                    .to_string(),
            )
        }),
        run_case("macos_virtual_keycode_and_hotkey_planning", || {
            if key_name_to_vk("Return") != Some(KVK_RETURN)
                || key_name_to_vk("Escape") != Some(KVK_ESCAPE)
                || key_name_to_vk("Command") != Some(KVK_COMMAND)
            {
                return Err("core kVK_* mappings failed".to_string());
            }
            let plan = plan_hotkey_sequence(&[
                "Command".to_string(),
                "Shift".to_string(),
                "c".to_string(),
            ])
            .map_err(|e| e.to_string())?;
            if plan.flags != (FLAG_COMMAND | FLAG_SHIFT) {
                return Err(format!("unexpected flags: {:#x}", plan.flags));
            }
            let expected = vec![
                (KVK_COMMAND, true),
                (KVK_SHIFT, true),
                (KVK_ANSI_C, true),
                (KVK_ANSI_C, false),
                (KVK_SHIFT, false),
                (KVK_COMMAND, false),
            ];
            let actual: Vec<(u16, bool)> = plan.steps.iter().map(|s| (s.vk, s.key_down)).collect();
            if actual != expected {
                return Err(format!("unexpected hotkey steps: {actual:?}"));
            }
            Ok("kVK_* table and Command+Shift+C press/reverse-release plan verified".to_string())
        }),
        run_case("macos_ax_secure_field_and_protected_app_guardrails", || {
            if !is_protected_macos_app("Keychain Access")
                || !is_protected_macos_app("com.apple.SecurityAgent")
                || !is_protected_macos_app("1Password")
                || !is_protected_macos_app("Passwords")
            {
                return Err("protected macOS app classification missed expected app".to_string());
            }

            let pwd_node = build_ax_node(
                "AXSecureTextField".to_string(),
                None,
                Some("Master Password".to_string()),
                Some("must-never-leak".to_string()),
                vec!["focused".to_string()],
                Some(Rect {
                    x: 40,
                    y: 50,
                    width: 200,
                    height: 28,
                }),
                vec![],
                vec![],
            );
            if pwd_node.value.is_some() || pwd_node.is_password != Some(true) {
                return Err("AXSecureTextField leaked value or missed is_password flag".to_string());
            }

            let win = WindowInfo {
                window_id: "cg_42".to_string(),
                app_id: "Keychain Access".to_string(),
                title: Some("login".to_string()),
                bounds: Rect {
                    x: 0,
                    y: 0,
                    width: 600,
                    height: 400,
                },
                window_hash: compute_window_hash(
                    "cg_42",
                    "Keychain Access",
                    Some("login"),
                    Rect {
                        x: 0,
                        y: 0,
                        width: 600,
                        height: 400,
                    },
                ),
                minimized: Some(false),
                protected: Some(true),
            };

            let (state, rects) = classify_sensitive_state(&[win], Some("cg_42"), Some(&pwd_node));
            if state != SensitiveState::PasswordFieldFocused {
                return Err(format!("expected PasswordFieldFocused, got {state:?}"));
            }
            if rects.len() != 2 {
                return Err(format!("expected 2 redaction rects, got {}", rects.len()));
            }
            Ok("AXSecureTextField value stripped and protected macOS app + password rects collected".to_string())
        }),
        run_case("macos_rgba_redaction_and_hash_integrity", || {
            let mut rgba = vec![180u8; 8 * 8 * 4];
            let (png, hash_redacted) = redact_rgba_and_encode_png(
                8,
                8,
                &mut rgba,
                &[Rect {
                    x: 2,
                    y: 2,
                    width: 4,
                    height: 4,
                }],
            )
            .map_err(|e| e.to_string())?;
            let (w, h, decoded) = decode_png_to_rgba(&png).map_err(|e| e.to_string())?;
            if (w, h) != (8, 8) {
                return Err(format!("unexpected decoded dimensions: {w}x{h}"));
            }
            let center_idx = (3 * 8 + 3) * 4;
            if decoded[center_idx..center_idx + 4] != [0, 0, 0, 255] {
                return Err("redacted pixel was not solid black".to_string());
            }
            let mut clean = vec![180u8; 8 * 8 * 4];
            let (_, hash_clean) =
                redact_rgba_and_encode_png(8, 8, &mut clean, &[]).map_err(|e| e.to_string())?;
            if hash_redacted == hash_clean {
                return Err("redacted PNG hash unexpectedly matched unredacted PNG".to_string());
            }
            Ok("RGBA black-box redaction and redacted PNG SHA-256 hashing verified".to_string())
        }),
        run_case("macos_ax_tree_ref_and_hit_test_determinism", || {
            let btn = build_ax_node(
                "AXButton".to_string(),
                None,
                Some("Allow".to_string()),
                None,
                vec!["enabled".to_string()],
                Some(Rect {
                    x: 100,
                    y: 80,
                    width: 90,
                    height: 30,
                }),
                vec!["AXPress".to_string()],
                vec![],
            );
            let btn_ref = btn.element_ref.clone();
            let root = build_ax_node(
                "AXWindow".to_string(),
                None,
                Some("Dialog".to_string()),
                None,
                vec![],
                Some(Rect {
                    x: 0,
                    y: 0,
                    width: 300,
                    height: 200,
                }),
                vec![],
                vec![btn],
            );
            if find_node_by_ref(&root, &btn_ref).is_none() {
                return Err("find_node_by_ref failed".to_string());
            }
            let hit = hit_test_point(&root, 120.0, 95.0).ok_or("hit_test_point missed button")?;
            if hit.element_ref != btn_ref {
                return Err(format!("expected {btn_ref}, got {}", hit.element_ref));
            }
            let center = rect_center(hit.bounds.ok_or("missing bounds")?);
            if center != (145.0, 95.0) {
                return Err(format!("unexpected center: {center:?}"));
            }
            Ok(
                "deterministic ax_<12-hex> element refs and logical hit-testing verified"
                    .to_string(),
            )
        }),
    ]
}
