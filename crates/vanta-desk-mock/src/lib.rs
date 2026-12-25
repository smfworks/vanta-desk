//! Deterministic in-memory mock adapter simulating displays, windows, accessibility elements,
//! focus changes, pixel mutations, sensitive surfaces, and crash-in-flight faults.

use std::sync::Mutex;

use chrono::{Duration, Utc};
use vanta_desk_core::conformance::ConformanceAdapter;
use vanta_desk_core::{ActionExecution, ComputerAdapter, DeskError};
use vanta_desk_protocol::{
    ActionRequest, ActionTarget, AxNode, BackendKind, CoordinateSpace, DisplayInfo, FrameInfo,
    FrameMediaType, Observation, Plane, Rect, SensitiveState, WindowInfo, sha256_hex,
};

#[derive(Debug, Clone)]
struct MockState {
    obs_seq: u64,
    frame_version: u64,
    focused_window_id: String,
    sensitive_state: SensitiveState,
    crash_next_action: bool,
    released_count: u64,
}

impl Default for MockState {
    fn default() -> Self {
        Self {
            obs_seq: 0,
            frame_version: 1,
            focused_window_id: "win_editor".to_string(),
            sensitive_state: SensitiveState::Clear,
            crash_next_action: false,
            released_count: 0,
        }
    }
}

/// Deterministic in-memory computer-plane adapter for testing and conformance runs.
#[derive(Debug, Default)]
pub struct MockComputerAdapter {
    state: Mutex<MockState>,
}

impl MockComputerAdapter {
    /// Creates a fresh mock adapter at its deterministic baseline state.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns how many times `release_all` was called (e.g., on revoke or stop).
    #[must_use]
    pub fn released_count(&self) -> u64 {
        self.state.lock().expect("mock state lock").released_count
    }

    fn build_observation(state: &mut MockState, session_id: &str) -> Observation {
        state.obs_seq += 1;
        let now = Utc::now();
        let screen_hash = sha256_hex(
            format!(
                "mock-frame:v{}:focus={}:sens={:?}",
                state.frame_version, state.focused_window_id, state.sensitive_state
            )
            .as_bytes(),
        );
        let editor_hash = sha256_hex(format!("win_editor:v{}", state.frame_version).as_bytes());
        let notes_hash = sha256_hex(format!("win_notes:v{}", state.frame_version).as_bytes());

        Observation {
            observation_id: format!("obs_mock_{:04}", state.obs_seq),
            session_id: session_id.to_string(),
            plane: Plane::Computer,
            captured_at: now,
            expires_at: Some(now + Duration::seconds(30)),
            coordinate_space: CoordinateSpace::LogicalPx,
            scale_factor: Some(2.0),
            displays: vec![DisplayInfo {
                display_id: "disp_mock_0".to_string(),
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
                primary: Some(true),
            }],
            focused_window_id: Some(state.focused_window_id.clone()),
            screen_hash,
            frame: Some(FrameInfo {
                media_type: Some(FrameMediaType::ImagePng),
                width: Some(1920),
                height: Some(1080),
                data_base64: None,
                artifact_ref: Some(format!("mock://frame/{}", state.frame_version)),
                redactions: Some(vec![]),
            }),
            windows: vec![
                WindowInfo {
                    window_id: "win_editor".to_string(),
                    app_id: "org.example.Editor".to_string(),
                    title: Some("Document.md".to_string()),
                    bounds: Rect {
                        x: 80,
                        y: 60,
                        width: 1000,
                        height: 700,
                    },
                    window_hash: editor_hash,
                    minimized: Some(false),
                    protected: Some(false),
                },
                WindowInfo {
                    window_id: "win_notes".to_string(),
                    app_id: "org.example.Notes".to_string(),
                    title: Some("Scratchpad".to_string()),
                    bounds: Rect {
                        x: 1120,
                        y: 60,
                        width: 720,
                        height: 700,
                    },
                    window_hash: notes_hash,
                    minimized: Some(false),
                    protected: Some(false),
                },
            ],
            accessibility_tree: Some(AxNode {
                element_ref: "el_root".to_string(),
                role: "window".to_string(),
                name: Some("Editor".to_string()),
                value: None,
                states: Some(vec!["focused".to_string()]),
                bounds: Some(Rect {
                    x: 80,
                    y: 60,
                    width: 1000,
                    height: 700,
                }),
                actions: None,
                is_password: Some(false),
                children: Some(vec![
                    AxNode {
                        element_ref: "el_btn_save".to_string(),
                        role: "button".to_string(),
                        name: Some("Save".to_string()),
                        value: None,
                        states: Some(vec!["enabled".to_string()]),
                        bounds: Some(Rect {
                            x: 120,
                            y: 120,
                            width: 96,
                            height: 36,
                        }),
                        actions: Some(vec!["press".to_string()]),
                        is_password: Some(false),
                        children: None,
                    },
                    AxNode {
                        element_ref: "el_input_password".to_string(),
                        role: "password_text".to_string(),
                        name: Some("Passphrase".to_string()),
                        value: None,
                        states: Some(vec!["enabled".to_string(), "editable".to_string()]),
                        bounds: Some(Rect {
                            x: 120,
                            y: 180,
                            width: 240,
                            height: 32,
                        }),
                        actions: Some(vec!["set_value".to_string()]),
                        is_password: Some(true),
                        children: None,
                    },
                ]),
            }),
            browser: None,
            sensitive_state: state.sensitive_state,
            backend: Some(BackendKind::Mock),
        }
    }
}

impl ComputerAdapter for MockComputerAdapter {
    fn backend_kind(&self) -> BackendKind {
        BackendKind::Mock
    }

    fn observe(&self, session_id: &str) -> Result<Observation, DeskError> {
        let mut state = self.state.lock().expect("mock state lock");
        Ok(Self::build_observation(&mut state, session_id))
    }

    fn execute_computer_action(&self, req: &ActionRequest) -> Result<ActionExecution, DeskError> {
        let mut state = self.state.lock().expect("mock state lock");
        if state.crash_next_action {
            state.crash_next_action = false;
            return Err(DeskError::SimulatedCrashInFlight);
        }

        state.frame_version += 1;
        let hit_element = match &req.target {
            Some(ActionTarget::Element { element_ref }) => {
                Some(serde_json::json!({ "element_ref": element_ref }))
            }
            Some(ActionTarget::Point { x, y, .. }) => {
                Some(serde_json::json!({ "point": { "x": x, "y": y } }))
            }
            _ => None,
        };
        let post_observation = Self::build_observation(&mut state, "ses_post");
        Ok(ActionExecution {
            hit_element,
            post_observation: Some(post_observation),
        })
    }

    fn release_all(&self) -> Result<(), DeskError> {
        let mut state = self.state.lock().expect("mock state lock");
        state.released_count += 1;
        Ok(())
    }
}

impl ConformanceAdapter for MockComputerAdapter {
    fn reset(&self) {
        let mut state = self.state.lock().expect("mock state lock");
        *state = MockState::default();
    }

    fn simulate_focus_change(&self) {
        let mut state = self.state.lock().expect("mock state lock");
        state.focused_window_id = "win_notes".to_string();
    }

    fn simulate_screen_mutation(&self) {
        let mut state = self.state.lock().expect("mock state lock");
        state.frame_version += 100;
    }

    fn set_sensitive_state(&self, sensitive_state: SensitiveState) {
        let mut state = self.state.lock().expect("mock state lock");
        state.sensitive_state = sensitive_state;
    }

    fn arm_crash_in_flight(&self) {
        let mut state = self.state.lock().expect("mock state lock");
        state.crash_next_action = true;
    }

    fn primary_button_ref(&self) -> String {
        "el_btn_save".to_string()
    }

    fn password_field_ref(&self) -> String {
        "el_input_password".to_string()
    }
}

#[cfg(test)]
mod tests {
    use vanta_desk_core::conformance::run_conformance_suite;

    use super::*;

    #[test]
    fn mock_adapter_passes_full_conformance_suite() {
        let report = run_conformance_suite(MockComputerAdapter::new);
        assert!(
            report.all_passed(),
            "conformance failures: {:?}",
            report
                .cases
                .iter()
                .filter(|c| !c.passed)
                .collect::<Vec<_>>()
        );
        assert_eq!(report.passed_count(), report.cases.len());
    }
}
