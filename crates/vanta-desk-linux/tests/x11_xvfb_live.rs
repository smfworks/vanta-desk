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
        cfg.embed_frame_base64 = true;
        let adapter = LinuxComputerAdapter::connect(cfg).expect("connect LinuxComputerAdapter");

        // Map a visible window so the approved frame contains non-black pixels.
        use x11rb::connection::Connection;
        use x11rb::protocol::xproto::{ConnectionExt, CreateWindowAux, WindowClass};
        let (conn, screen) = x11rb::connect(Some(display)).unwrap();
        let window = conn.generate_id().unwrap();
        conn.create_window(
            x11rb::COPY_DEPTH_FROM_PARENT,
            window,
            conn.setup().roots[screen].root,
            0,
            0,
            10,
            10,
            0,
            WindowClass::INPUT_OUTPUT,
            x11rb::COPY_FROM_PARENT,
            &CreateWindowAux::default().background_pixel(conn.setup().roots[screen].white_pixel),
        )
        .unwrap()
        .check()
        .unwrap();
        conn.map_window(window).unwrap().check().unwrap();
        assert!(matches!(
            adapter.observe_with_png("ses_xvfb_test"),
            Err(vanta_desk_core::DeskError::Protocol {
                code: vanta_desk_protocol::ErrorCode::DeskSensitiveSurface,
                ..
            })
        ));

        use base64::Engine;
        use serde_json::json;
        use vanta_desk_core::{ApprovalAuthority, DeskRuntime, FreshnessPolicy, Session};
        use vanta_desk_gateway::{GatewayState, rpc::dispatch_with_operator_token};
        use vanta_desk_protocol::{CapabilityScope, Observation, ScopeState};
        let mut runtime = DeskRuntime::new(
            adapter,
            vanta_desk_journal::ActionJournal::open_in_memory().unwrap(),
            ApprovalAuthority::new([1; 32]),
            FreshnessPolicy::default(),
        );
        let mut session = Session::new("ses_xvfb_test", "test", chrono::Duration::minutes(2));
        session.set_scope(CapabilityScope::DeskScreenObserve, ScopeState::Allow);
        runtime.register_session(session).unwrap();
        let mut state = GatewayState::new(runtime, "linux");
        let operator = vanta_desk_gateway::generate_gateway_token().unwrap();
        state.configure_operator("gateway", operator.clone());
        let request = json!({
            "jsonrpc":"2.0","id":1,"method":"desk.observe",
            "params":{"session_id":"ses_xvfb_test"}
        })
        .to_string();
        let pending = dispatch_with_operator_token(&mut state, request.as_bytes(), None);
        assert!(pending["result"].get("frame").is_none());
        let aid = pending["result"]["approval_card"]["approval_id"]
            .as_str()
            .unwrap();
        let resolve = json!({
            "jsonrpc":"2.0","id":2,"method":"desk.approvals.resolve",
            "params":{"approval_id":aid,"decision":"approve","execute":true,"approver":"operator"}
        })
        .to_string();
        assert!(
            dispatch_with_operator_token(&mut state, resolve.as_bytes(), None)
                .get("error")
                .is_some()
        );
        let result = dispatch_with_operator_token(&mut state, resolve.as_bytes(), Some(&operator));
        assert!(
            dispatch_with_operator_token(&mut state, resolve.as_bytes(), Some(&operator))
                .get("error")
                .is_some()
        );
        let obs: Observation =
            serde_json::from_value(result["result"]["observation"].clone()).unwrap();
        let png_bytes = base64::engine::general_purpose::STANDARD
            .decode(obs.frame.as_ref().unwrap().data_base64.as_ref().unwrap())
            .unwrap();
        assert!(state.runtime.observe("ses_xvfb_test").is_err());
        assert_eq!(
            obs.sensitive_state,
            vanta_desk_protocol::SensitiveState::Unknown
        );
        assert_eq!(obs.displays[0].width, 800);
        assert_eq!(obs.displays[0].height, 600);
        assert_eq!(&png_bytes[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(obs.screen_hash.len(), 64);
        let mut reader = png::Decoder::new(png_bytes.as_slice()).read_info().unwrap();
        let mut pixels = vec![0; reader.output_buffer_size()];
        reader.next_frame(&mut pixels).unwrap();
        assert_eq!(&pixels[..3], &[255, 255, 255]);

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
        // The adapter dispatches the move, then attempts a separate post-action capture.
        // The first approval cannot authorize that second frame.
        assert_eq!(
            state
                .runtime
                .adapter()
                .execute_computer_action(&move_req)
                .unwrap_err()
                .code(),
            vanta_desk_protocol::ErrorCode::DeskSensitiveSurface
        );
        let (px, py) = x11.query_pointer().expect("query_pointer");
        assert_eq!((px, py), (321, 234));

        // Verify release_all succeeds cleanly
        state.runtime.adapter().release_all().expect("release_all");
    });

    let _ = xvfb.kill();
    let _ = xvfb.wait();

    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}

#[test]
fn wayland_missing_evidence_blocks_before_portal_access() {
    let probe = vanta_desk_linux::probe::LinuxSessionProbe::from_parts(
        Default::default(),
        Default::default(),
        Default::default(),
        Default::default(),
    );
    let mut backend = vanta_desk_linux::wayland::WaylandBackend::new(probe, Default::default());
    assert_eq!(
        backend
            .observe_with_png("session", None, true)
            .unwrap_err()
            .code(),
        vanta_desk_protocol::ErrorCode::DeskSensitiveSurface
    );
}
