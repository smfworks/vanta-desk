#![cfg(target_os = "linux")]

use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

use vanta_desk_core::ComputerAdapter;
use vanta_desk_linux::x11::live::X11Backend;
use vanta_desk_linux::{LinuxAdapterConfig, LinuxBackendPreference, LinuxComputerAdapter};
use vanta_desk_protocol::{ActionRequest, ActionTarget, ActionType, CoordinateSpace, Plane};

#[test]
fn x11_live_capture_and_xtest_pointer_on_xvfb() {
    // Auto-detect Xvfb so CI runners without Xvfb skip cleanly while Linux hosts with Xvfb run live.
    if Command::new("Xvfb")
        .arg("-help")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_err()
    {
        eprintln!("skipping live Xvfb test: Xvfb not installed on this runner");
        return;
    }

    let display = ":98";
    let mut xvfb = Command::new("Xvfb")
        .args([display, "-screen", "0", "800x600x24", "-nolisten", "tcp"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn Xvfb");

    // Wait briefly for Xvfb socket to become ready
    let mut connected = None;
    for _ in 0..30 {
        if let Ok(b) = X11Backend::connect(Some(display)) {
            connected = Some(b);
            break;
        }
        thread::sleep(Duration::from_millis(100));
    }

    let result = std::panic::catch_unwind(|| {
        let x11 = connected.expect("connect to Xvfb :98");
        let displays = x11.enumerate_displays();
        assert!(!displays.is_empty());
        assert_eq!(displays[0].width, 800);
        assert_eq!(displays[0].height, 600);

        // Capture full observation + PNG through LinuxComputerAdapter
        let mut cfg = LinuxAdapterConfig::with_defaults();
        cfg.preference = LinuxBackendPreference::X11Only;
        cfg.x11_display = Some(display.to_string());
        cfg.enable_atspi = false;
        let adapter = LinuxComputerAdapter::connect(cfg).expect("connect LinuxComputerAdapter");

        let (obs, png_bytes) = adapter
            .observe_with_png("ses_xvfb_test")
            .expect("observe_with_png on Xvfb");
        assert_eq!(obs.displays[0].width, 800);
        assert_eq!(obs.displays[0].height, 600);
        assert_eq!(&png_bytes[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(obs.screen_hash.len(), 64);

        // Synthesize XTest pointer move and verify real cursor position moved to (321, 234)
        let move_req = ActionRequest {
            action_id: "act_xvfb_move".to_string(),
            plane: Plane::Computer,
            action_type: ActionType::PointerMove,
            observation_id: Some(obs.observation_id.clone()),
            target: Some(ActionTarget::Point {
                x: 321.0,
                y: 234.0,
                coordinate_space: CoordinateSpace::PhysicalPx,
                display_id: None,
            }),
            args: serde_json::json!({}),
            approval_token: None,
            reason: Some("live Xvfb XTest pointer move".to_string()),
            timeout_ms: None,
        };
        adapter
            .execute_computer_action(&move_req)
            .expect("execute pointer.move via XTest");
        let (px, py) = x11.query_pointer().expect("query_pointer");
        assert_eq!((px, py), (321, 234));

        // Verify release_all succeeds cleanly
        adapter.release_all().expect("release_all");
    });

    let _ = xvfb.kill();
    let _ = xvfb.wait();

    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}
