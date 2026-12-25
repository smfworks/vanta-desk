//! Linux-specific conformance checks runnable on all hosts (no live display required).

use std::time::Instant;

use vanta_desk_core::conformance::ConformanceCaseResult;
use vanta_desk_protocol::{
    ActionTarget, AxNode, CoordinateSpace, ErrorCode, Rect, SensitiveState, WindowInfo,
};

use crate::atspi::{find_node_by_ref, hit_test_point, rect_center, stable_element_ref};
use crate::probe::{
    AtSpiStatus, HelperTools, LinuxCompositor, LinuxSessionProbe, PortalCapabilities,
    RecommendedBackend, SessionEnvSnapshot,
};
use crate::sensitive::{classify_sensitive_state, redact_rgba_and_encode_png};
use crate::wayland::{UinputFallbackConfig, WaylandPortalConfig, validate_wayland_input_readiness};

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

/// Runs all deterministic Slice 2 Linux Computer-plane conformance checks.
#[must_use]
pub fn run_linux_conformance_checks() -> Vec<ConformanceCaseResult> {
    vec![
        run_case("linux_probe_wayland_first_selection", || {
            let probe = LinuxSessionProbe::from_parts(
                SessionEnvSnapshot {
                    wayland_display: Some("wayland-0".to_string()),
                    display: Some(":0".to_string()),
                    xdg_session_type: Some("wayland".to_string()),
                    xdg_current_desktop: Some("GNOME".to_string()),
                    ..Default::default()
                },
                PortalCapabilities {
                    dbus_session_bus: true,
                    portal_desktop_present: true,
                    screen_cast_version: Some(4),
                    remote_desktop_version: Some(2),
                    remote_desktop_eis_supported: true,
                    ..Default::default()
                },
                AtSpiStatus {
                    a11y_bus_present: true,
                    is_enabled: Some(true),
                    ..Default::default()
                },
                HelperTools::default(),
            );
            if probe.recommended_backend != RecommendedBackend::WaylandPortal {
                return Err(format!(
                    "expected WaylandPortal, got {:?}",
                    probe.recommended_backend
                ));
            }
            if probe.compositor != LinuxCompositor::GnomeMutter {
                return Err(format!("expected GnomeMutter, got {:?}", probe.compositor));
            }
            Ok(
                "Wayland portal preferred over X11 on GNOME with ScreenCast v4 + RemoteDesktop v2"
                    .to_string(),
            )
        }),
        run_case("linux_probe_x11_fallback_selection", || {
            let probe = LinuxSessionProbe::from_parts(
                SessionEnvSnapshot {
                    display: Some(":99".to_string()),
                    xdg_session_type: Some("x11".to_string()),
                    ..Default::default()
                },
                PortalCapabilities::default(),
                AtSpiStatus::default(),
                HelperTools::default(),
            );
            if probe.recommended_backend != RecommendedBackend::X11 {
                return Err(format!("expected X11, got {:?}", probe.recommended_backend));
            }
            Ok("X11 selected when only DISPLAY is present".to_string())
        }),
        run_case("linux_hyprland_honest_remote_desktop_guard", || {
            let caps = PortalCapabilities {
                dbus_session_bus: true,
                portal_desktop_present: true,
                screen_cast_version: Some(4),
                remote_desktop_version: None,
                ..Default::default()
            };
            let err = validate_wayland_input_readiness(
                LinuxCompositor::Hyprland,
                &caps,
                &WaylandPortalConfig::default(),
                true,
            )
            .expect_err("must reject when RemoteDesktop absent and uinput not opted in");
            if err.code() != ErrorCode::DeskBackendUnavailable {
                return Err(format!(
                    "expected DESK_BACKEND_UNAVAILABLE, got {}",
                    err.code()
                ));
            }
            let opt_in = WaylandPortalConfig {
                uinput_fallback: UinputFallbackConfig {
                    enabled: true,
                    device_path: None,
                },
                ..Default::default()
            };
            let mode =
                validate_wayland_input_readiness(LinuxCompositor::Hyprland, &caps, &opt_in, true)
                    .map_err(|e| format!("opt-in uinput should succeed when accessible: {e}"))?;
            Ok(format!(
                "Hyprland without RemoteDesktop cleanly blocks silent uinput and allows explicit {mode}"
            ))
        }),
        run_case("linux_sensitive_password_role_redacts_and_pauses", || {
            let ax = AxNode {
                element_ref: stable_element_ref(
                    "Auth",
                    "password text",
                    Some("Master Password"),
                    "0.0",
                ),
                role: "password text".to_string(),
                name: Some("Master Password".to_string()),
                value: None,
                states: Some(vec!["focused".to_string(), "editable".to_string()]),
                bounds: Some(Rect {
                    x: 40,
                    y: 80,
                    width: 200,
                    height: 32,
                }),
                actions: None,
                is_password: Some(true),
                children: None,
            };
            let (state, redactions) = classify_sensitive_state(&[], None, Some(&ax));
            if state != SensitiveState::PasswordFieldFocused {
                return Err(format!("expected PasswordFieldFocused, got {state:?}"));
            }
            if redactions.len() != 1 {
                return Err(format!(
                    "expected 1 redaction rect, got {}",
                    redactions.len()
                ));
            }
            Ok(
                "AT-SPI2 password-text role triggers PasswordFieldFocused + redaction rect"
                    .to_string(),
            )
        }),
        run_case("linux_sensitive_protected_app_pauses", || {
            let win = WindowInfo {
                window_id: "x11:0x42".to_string(),
                app_id: "1Password".to_string(),
                title: Some("1Password Vault".to_string()),
                bounds: Rect {
                    x: 0,
                    y: 0,
                    width: 800,
                    height: 600,
                },
                window_hash: "h".to_string(),
                minimized: Some(false),
                protected: Some(true),
            };
            let (state, redactions) = classify_sensitive_state(&[win], Some("x11:0x42"), None);
            if state != SensitiveState::ProtectedAppFocused {
                return Err(format!("expected ProtectedAppFocused, got {state:?}"));
            }
            if redactions.is_empty() {
                return Err("expected protected window bounds to be redacted".to_string());
            }
            Ok("Protected credential manager app triggers ProtectedAppFocused + full window redaction".to_string())
        }),
        run_case("linux_redacted_png_evidence_hash", || {
            let mut raw_clean = vec![200u8; 8 * 8 * 4];
            let (_, clean_hash) = redact_rgba_and_encode_png(8, 8, &mut raw_clean, &[])
                .map_err(|e| format!("clean png failed: {e}"))?;
            let mut raw_redacted = vec![200u8; 8 * 8 * 4];
            let (png_bytes, red_hash) = redact_rgba_and_encode_png(
                8,
                8,
                &mut raw_redacted,
                &[Rect {
                    x: 2,
                    y: 2,
                    width: 4,
                    height: 4,
                }],
            )
            .map_err(|e| format!("redacted png failed: {e}"))?;
            if clean_hash == red_hash {
                return Err("redacted hash must differ from unredacted hash".to_string());
            }
            if !png_bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
                return Err("output is not a valid PNG".to_string());
            }
            Ok(format!(
                "Redacted PNG encoded ({} bytes) with deterministic SHA-256 {}",
                png_bytes.len(),
                &red_hash[..12]
            ))
        }),
        run_case("linux_hybrid_element_target_resolution", || {
            let btn_ref = stable_element_ref("App", "push button", Some("Apply"), "0.1");
            let tree = AxNode {
                element_ref: "ax_root".to_string(),
                role: "desktop frame".to_string(),
                name: Some("desktop".to_string()),
                value: None,
                states: None,
                bounds: Some(Rect {
                    x: 0,
                    y: 0,
                    width: 1280,
                    height: 720,
                }),
                actions: None,
                is_password: None,
                children: Some(vec![AxNode {
                    element_ref: btn_ref.clone(),
                    role: "push button".to_string(),
                    name: Some("Apply".to_string()),
                    value: None,
                    states: Some(vec!["enabled".to_string()]),
                    bounds: Some(Rect {
                        x: 500,
                        y: 300,
                        width: 100,
                        height: 40,
                    }),
                    actions: Some(vec!["click".to_string()]),
                    is_password: None,
                    children: None,
                }]),
            };
            let target = ActionTarget::Element {
                element_ref: btn_ref.clone(),
            };
            let (pt, hit) = crate::resolve_hybrid_target(
                Some(&target),
                Some(&tree),
                CoordinateSpace::PhysicalPx,
            )
            .map_err(|e| format!("element resolution failed: {e}"))?;
            if pt != Some((550.0, 320.0)) {
                return Err(format!("expected center (550, 320), got {pt:?}"));
            }
            let found = find_node_by_ref(&tree, &btn_ref).ok_or("node missing")?;
            let center = rect_center(found.bounds.as_ref().unwrap());
            let hit_pt =
                hit_test_point(&tree, center.0 as i32, center.1 as i32).ok_or("hit test missed")?;
            if hit_pt.element_ref != btn_ref || hit.is_none() {
                return Err("hybrid hit element mismatch".to_string());
            }
            Ok("Hybrid target resolves semantic element_ref to center point and reports hit element".to_string())
        }),
    ]
}
