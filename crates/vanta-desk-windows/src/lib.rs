//! Windows Computer plane adapter for Vanta Desk (`x86_64` and `aarch64`).
//!
//! Provides native Win32 display/DPI probing, GDI `BitBlt`/`GetDIBits` screen capture with
//! sensitive-surface redaction, COM UI Automation (`IUIAutomation`) accessibility traversal with
//! password-field guardrails, Win32 `SendInput` dispatch with multi-monitor virtual-desktop
//! normalization, and UIPI / Secure Desktop fail-closed enforcement.

pub mod capture;
pub mod conformance_windows;
pub mod input;
pub mod probe;
pub mod sensitive;
pub mod uia;

use std::sync::Mutex;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use chrono::{Duration, Utc};
use uuid::Uuid;
use vanta_desk_core::{ActionExecution, ComputerAdapter, DeskError};
use vanta_desk_protocol::{
    ActionRequest, ActionTarget, ActionType, BackendKind, CoordinateSpace, DisplayInfo, ErrorCode,
    FrameInfo, FrameMediaType, Observation, Plane, Rect, SensitiveState,
};

use crate::capture::{capture_display_png, enumerate_windows, foreground_window_elevation_and_app};
use crate::input::WindowsInputController;
use crate::probe::{WindowsDisplaySummary, WindowsSessionProbe};
use crate::sensitive::{classify_sensitive_state, collect_password_rects};
use crate::uia::{capture_foreground_uia_tree, find_node_by_ref, hit_test_point, rect_center};

/// Configuration for `WindowsComputerAdapter`.
#[derive(Debug, Clone)]
pub struct WindowsAdapterConfig {
    /// Optional 1-based display index (defaults to the primary display).
    pub display_index: Option<usize>,
    /// Whether to include base64-encoded PNG bytes inline in `Observation.frame`.
    pub embed_frame_base64: bool,
    /// Whether to capture the UI Automation accessibility tree on each observation.
    pub enable_uia: bool,
    /// Maximum depth for UI Automation tree traversal.
    pub uia_max_depth: usize,
    /// Maximum node count for UI Automation tree traversal.
    pub uia_max_nodes: usize,
    /// Default observation TTL in milliseconds.
    pub observation_ttl_ms: i64,
}

impl WindowsAdapterConfig {
    /// Creates a default configuration (primary display, UIA enabled, 15s TTL).
    #[must_use]
    pub fn with_defaults() -> Self {
        Self {
            display_index: None,
            embed_frame_base64: false,
            enable_uia: true,
            uia_max_depth: 5,
            uia_max_nodes: 250,
            observation_ttl_ms: 15_000,
        }
    }
}

impl Default for WindowsAdapterConfig {
    fn default() -> Self {
        Self::with_defaults()
    }
}

/// Native Windows Computer plane adapter implementing `ComputerAdapter`.
pub struct WindowsComputerAdapter {
    config: WindowsAdapterConfig,
    probe: WindowsSessionProbe,
    input: WindowsInputController,
    last_observation: Mutex<Option<Observation>>,
}

impl WindowsComputerAdapter {
    /// Probes the current Windows session and connects the adapter.
    ///
    /// # Errors
    /// Returns `DESK_BACKEND_UNAVAILABLE` on non-Windows hosts or when no display is detected.
    pub fn connect(config: WindowsAdapterConfig) -> Result<Self, DeskError> {
        let probe = WindowsSessionProbe::detect();
        probe.validate_capture_ready()?;
        Ok(Self {
            config,
            probe,
            input: WindowsInputController::new(),
            last_observation: Mutex::new(None),
        })
    }

    /// Returns the cached session probe snapshot.
    #[must_use]
    pub fn probe(&self) -> &WindowsSessionProbe {
        &self.probe
    }

    fn select_display(&self) -> Result<&WindowsDisplaySummary, DeskError> {
        if let Some(idx) = self.config.display_index {
            if idx == 0 || idx > self.probe.displays.len() {
                return Err(DeskError::protocol(
                    ErrorCode::DeskTargetNotFound,
                    format!(
                        "Windows display index {idx} out of range (1..={})",
                        self.probe.displays.len()
                    ),
                ));
            }
            return Ok(&self.probe.displays[idx - 1]);
        }
        self.probe
            .displays
            .iter()
            .find(|d| d.primary)
            .or_else(|| self.probe.displays.first())
            .ok_or_else(|| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    "no active Windows display available",
                )
            })
    }

    /// Captures a fresh Windows observation and returns `(Observation, redacted_png_bytes)`.
    ///
    /// # Errors
    /// Returns an error if display selection or capture fails.
    pub fn observe_with_png(&self, session_id: &str) -> Result<(Observation, Vec<u8>), DeskError> {
        self.probe.validate_capture_ready()?;
        let display = self.select_display()?.clone();

        let (windows, focused_window_id) = enumerate_windows();
        let focused_window = focused_window_id
            .as_deref()
            .and_then(|fid| windows.iter().find(|w| w.window_id == fid));

        let ax_tree = if self.config.enable_uia && self.probe.uia_available {
            capture_foreground_uia_tree(self.config.uia_max_depth, self.config.uia_max_nodes)
        } else {
            None
        };

        let secure_desktop =
            !self.probe.input_desktop_accessible && focused_window.is_none() && windows.is_empty();
        let sensitive_state =
            classify_sensitive_state(focused_window, ax_tree.as_ref(), secure_desktop);
        if sensitive_state == vanta_desk_protocol::SensitiveState::Unknown {
            return Err(DeskError::protocol(
                ErrorCode::DeskSensitiveSurface,
                "accessibility evidence unavailable",
            ));
        }

        // Compute display-relative redaction rectangles for protected windows & password controls.
        let mut redactions = Vec::new();
        if matches!(
            sensitive_state,
            SensitiveState::ProtectedAppFocused | SensitiveState::SecureDesktop
        ) {
            if let Some(win) = focused_window {
                redactions.push(Rect {
                    x: win.bounds.x - display.x,
                    y: win.bounds.y - display.y,
                    width: win.bounds.width,
                    height: win.bounds.height,
                });
            } else {
                redactions.push(Rect {
                    x: 0,
                    y: 0,
                    width: display.width,
                    height: display.height,
                });
            }
        }
        for win in &windows {
            if win.protected.unwrap_or(false) {
                redactions.push(Rect {
                    x: win.bounds.x - display.x,
                    y: win.bounds.y - display.y,
                    width: win.bounds.width,
                    height: win.bounds.height,
                });
            }
        }
        if let Some(tree) = &ax_tree {
            let mut pwd_rects = Vec::new();
            collect_password_rects(tree, &mut pwd_rects);
            for r in pwd_rects {
                redactions.push(Rect {
                    x: r.x - display.x,
                    y: r.y - display.y,
                    width: r.width,
                    height: r.height,
                });
            }
        }

        let captured = capture_display_png(&display, &redactions)?;
        let now = Utc::now();
        let expires_at = now + Duration::milliseconds(self.config.observation_ttl_ms);

        let displays: Vec<DisplayInfo> = self
            .probe
            .displays
            .iter()
            .map(|d| DisplayInfo {
                display_id: d.display_id.clone(),
                x: d.x,
                y: d.y,
                width: d.width,
                height: d.height,
                primary: Some(d.primary),
            })
            .collect();

        let data_base64 = if self.config.embed_frame_base64 {
            Some(BASE64_STANDARD.encode(&captured.png_bytes))
        } else {
            None
        };

        let obs = Observation {
            observation_id: format!("obs_{}", Uuid::new_v4().simple()),
            session_id: session_id.to_string(),
            plane: Plane::Computer,
            captured_at: now,
            expires_at: Some(expires_at),
            coordinate_space: CoordinateSpace::PhysicalPx,
            scale_factor: Some(display.scale_factor),
            displays,
            focused_window_id,
            screen_hash: captured.screen_hash,
            frame: Some(FrameInfo {
                media_type: Some(FrameMediaType::ImagePng),
                width: Some(captured.width as i32),
                height: Some(captured.height as i32),
                data_base64,
                artifact_ref: Some(format!("sha256:{}", captured.evidence_sha256)),
                redactions: if captured.applied_redactions.is_empty() {
                    None
                } else {
                    Some(captured.applied_redactions)
                },
            }),
            windows,
            accessibility_tree: ax_tree,
            browser: None,
            sensitive_state,
            backend: Some(BackendKind::Wgc),
        };

        if let Ok(mut guard) = self.last_observation.lock() {
            *guard = Some(obs.clone());
        }

        Ok((obs, captured.png_bytes))
    }

    fn resolve_target_point(
        &self,
        target: Option<&ActionTarget>,
    ) -> Result<((f64, f64), Option<serde_json::Value>), DeskError> {
        let target = target.ok_or_else(|| {
            DeskError::protocol(
                ErrorCode::DeskTargetNotFound,
                "computer action requires a target (point or element_ref)",
            )
        })?;

        let last = self.last_observation.lock().ok().and_then(|g| g.clone());
        let scale = last.as_ref().and_then(|o| o.scale_factor).unwrap_or(1.0);

        match target {
            ActionTarget::Point {
                x,
                y,
                coordinate_space,
                ..
            } => {
                let (px, py) = match coordinate_space {
                    CoordinateSpace::PhysicalPx => (*x, *y),
                    CoordinateSpace::LogicalPx => (*x * scale, *y * scale),
                };
                let hit = last
                    .as_ref()
                    .and_then(|o| o.accessibility_tree.as_ref())
                    .and_then(|root| hit_test_point(root, px, py))
                    .and_then(|n| serde_json::to_value(n).ok());
                Ok(((px, py), hit))
            }
            ActionTarget::Element { element_ref } => {
                let root = last
                    .as_ref()
                    .and_then(|o| o.accessibility_tree.as_ref())
                    .ok_or_else(|| {
                        DeskError::protocol(
                            ErrorCode::DeskTargetNotFound,
                            format!(
                                "cannot resolve element_ref '{element_ref}': no UI Automation tree in last observation"
                            ),
                        )
                    })?;
                let node = find_node_by_ref(root, element_ref).ok_or_else(|| {
                    DeskError::protocol(
                        ErrorCode::DeskTargetNotFound,
                        format!(
                            "UI Automation element '{element_ref}' not found in last observation"
                        ),
                    )
                })?;
                if node.is_password.unwrap_or(false) {
                    return Err(DeskError::protocol(
                        ErrorCode::DeskSensitiveSurface,
                        format!("refusing automated input on password element '{element_ref}'"),
                    ));
                }
                let bounds = node.bounds.ok_or_else(|| {
                    DeskError::protocol(
                        ErrorCode::DeskTargetNotFound,
                        format!("UI Automation element '{element_ref}' has no bounding rectangle"),
                    )
                })?;
                let pt = rect_center(bounds);
                let hit = serde_json::to_value(node).ok();
                Ok((pt, hit))
            }
            _ => Err(DeskError::protocol(
                ErrorCode::DeskTargetNotFound,
                "Windows computer action target must be a Point or Element",
            )),
        }
    }
}

impl ComputerAdapter for WindowsComputerAdapter {
    fn backend_kind(&self) -> BackendKind {
        BackendKind::Wgc
    }

    fn observe(&self, session_id: &str) -> Result<Observation, DeskError> {
        self.observe_with_png(session_id).map(|(obs, _)| obs)
    }

    fn execute_computer_action(&self, req: &ActionRequest) -> Result<ActionExecution, DeskError> {
        let (fg_elevated, fg_app) = foreground_window_elevation_and_app();
        self.probe
            .validate_input_ready(fg_elevated, fg_app.as_deref())?;

        let mut hit_element = None;
        match req.action_type {
            ActionType::PointerMove => {
                let ((x, y), hit) = self.resolve_target_point(req.target.as_ref())?;
                hit_element = hit;
                self.input.move_pointer(x, y)?;
            }
            ActionType::PointerClick | ActionType::ElementInvoke => {
                let ((x, y), hit) = self.resolve_target_point(req.target.as_ref())?;
                hit_element = hit;
                self.input.click(x, y)?;
            }
            ActionType::PointerDoubleClick => {
                let ((x, y), hit) = self.resolve_target_point(req.target.as_ref())?;
                hit_element = hit;
                self.input.double_click(x, y)?;
            }
            ActionType::PointerRightClick => {
                let ((x, y), hit) = self.resolve_target_point(req.target.as_ref())?;
                hit_element = hit;
                self.input.right_click(x, y)?;
            }
            ActionType::PointerDrag => {
                let ((from_x, from_y), hit) = self.resolve_target_point(req.target.as_ref())?;
                hit_element = hit;
                let to_x = req
                    .args
                    .get("to_x")
                    .and_then(serde_json::Value::as_f64)
                    .ok_or_else(|| {
                        DeskError::protocol(
                            ErrorCode::DeskTargetNotFound,
                            "pointer.drag requires numeric args.to_x",
                        )
                    })?;
                let to_y = req
                    .args
                    .get("to_y")
                    .and_then(serde_json::Value::as_f64)
                    .ok_or_else(|| {
                        DeskError::protocol(
                            ErrorCode::DeskTargetNotFound,
                            "pointer.drag requires numeric args.to_y",
                        )
                    })?;
                self.input.drag(from_x, from_y, to_x, to_y)?;
            }
            ActionType::PointerScroll => {
                let delta_y = req
                    .args
                    .get("delta_y")
                    .and_then(serde_json::Value::as_i64)
                    .unwrap_or(-3) as i32;
                self.input.scroll(delta_y)?;
            }
            ActionType::KeyPress => {
                let key = req
                    .args
                    .get("key")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        DeskError::protocol(
                            ErrorCode::DeskTargetNotFound,
                            "key.press requires string args.key",
                        )
                    })?;
                self.input.key_press(key)?;
            }
            ActionType::KeyHotkey => {
                let keys: Vec<String> = req
                    .args
                    .get("keys")
                    .and_then(serde_json::Value::as_array)
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|v| v.as_str().map(ToString::to_string))
                            .collect()
                    })
                    .unwrap_or_default();
                self.input.key_hotkey(&keys)?;
            }
            ActionType::TextType => {
                let text = req
                    .args
                    .get("text")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        DeskError::protocol(
                            ErrorCode::DeskTargetNotFound,
                            "text.type requires string args.text",
                        )
                    })?;
                self.input.type_text(text)?;
            }
            ActionType::ElementSetValue => {
                let ((x, y), hit) = self.resolve_target_point(req.target.as_ref())?;
                hit_element = hit;
                let value = req
                    .args
                    .get("value")
                    .and_then(serde_json::Value::as_str)
                    .ok_or_else(|| {
                        DeskError::protocol(
                            ErrorCode::DeskTargetNotFound,
                            "element.set_value requires string args.value",
                        )
                    })?;
                self.input.click(x, y)?;
                self.input.type_text(value)?;
            }
            other => {
                return Err(DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!(
                        "action '{}' is not supported by the Windows Computer plane adapter",
                        other.as_str()
                    ),
                ));
            }
        }

        Ok(ActionExecution {
            hit_element,
            post_observation: None,
        })
    }

    fn release_all(&self) -> Result<(), DeskError> {
        self.input.release_all()
    }
}
