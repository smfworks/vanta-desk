//! macOS Computer plane adapter for Vanta Desk.
//!
//! Provides cross-platform deterministic types, virtual keycode tables, Retina coordinate
//! helpers, sensitive-surface guardrails, and conformance checks on all OSes, while gating
//! direct CoreFoundation / CoreGraphics / ApplicationServices C-ABI FFI behind
//! target_os = "macos".

pub mod ax;
pub mod capture;
#[cfg(target_os = "macos")]
mod cf;
pub mod conformance_macos;
pub mod input;
pub mod probe;
pub mod sensitive;

use std::sync::Mutex;

use base64::Engine;
use chrono::{Duration, Utc};
use uuid::Uuid;
use vanta_desk_core::{ActionExecution, ComputerAdapter, DeskError};
use vanta_desk_protocol::{
    ActionRequest, ActionTarget, ActionType, BackendKind, CoordinateSpace, ErrorCode, FrameInfo,
    FrameMediaType, Observation, Plane,
};

use crate::ax::{
    AxWalkConfig, collect_focused_ax_tree, find_node_by_ref, hit_test_point, rect_center,
};
use crate::capture::{
    capture_display_png, enumerate_displays, enumerate_windows, physical_to_logical_point,
};
use crate::input::MacosInputDispatcher;
use crate::probe::MacosSessionProbe;
use crate::sensitive::{
    classify_sensitive_state, decode_png_to_rgba, redact_rgba_and_encode_png,
    scale_rect_to_display_pixels,
};

/// Configuration for the macOS Computer plane adapter.
#[derive(Debug, Clone)]
pub struct MacosAdapterConfig {
    /// Optional 1-based display index to capture (defaults to primary display).
    pub display_index: Option<usize>,
    /// Whether to embed redacted PNG bytes as base64 in Observation.frame.
    pub embed_frame_base64: bool,
    /// Whether to collect a bounded AXUIElement tree when Accessibility is granted.
    pub enable_ax: bool,
    /// Observation TTL in milliseconds.
    pub observation_ttl_ms: i64,
    /// Bounded traversal settings for AXUIElement collection.
    pub ax_walk: AxWalkConfig,
}

impl MacosAdapterConfig {
    /// Returns conservative production defaults.
    #[must_use]
    pub fn with_defaults() -> Self {
        Self {
            display_index: None,
            embed_frame_base64: false,
            enable_ax: true,
            observation_ttl_ms: 5_000,
            ax_walk: AxWalkConfig::default(),
        }
    }
}

impl Default for MacosAdapterConfig {
    fn default() -> Self {
        Self::with_defaults()
    }
}

/// Native macOS Computer plane adapter (CoreGraphics + screencapture + AXUIElement + CGEvent).
pub struct MacosComputerAdapter {
    cfg: MacosAdapterConfig,
    input: MacosInputDispatcher,
    last_observation: Mutex<Option<Observation>>,
}

impl MacosComputerAdapter {
    /// Creates a new macOS Computer plane adapter.
    pub fn connect(cfg: MacosAdapterConfig) -> Result<Self, DeskError> {
        if !cfg!(target_os = "macos") {
            return Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "MacosComputerAdapter requires a macOS host",
            ));
        }
        Ok(Self {
            cfg,
            input: MacosInputDispatcher::new(),
            last_observation: Mutex::new(None),
        })
    }

    /// Captures a fresh observation and returns both the protocol Observation and
    /// the redacted PNG bytes.
    pub fn observe_with_png(&self, session_id: &str) -> Result<(Observation, Vec<u8>), DeskError> {
        let probe = MacosSessionProbe::detect();
        probe.validate_capture_permission()?;

        let displays = enumerate_displays()?;
        if displays.is_empty() {
            return Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "no active macOS displays found",
            ));
        }

        let selected = if let Some(idx) = self.cfg.display_index {
            displays
                .iter()
                .find(|d| d.index_1based == idx)
                .ok_or_else(|| {
                    DeskError::protocol(
                        ErrorCode::DeskTargetNotFound,
                        format!("macOS display index {idx} not found"),
                    )
                })?
        } else {
            displays.iter().find(|d| d.primary).unwrap_or(&displays[0])
        };

        let (windows, focused_window_id) = enumerate_windows()?;
        let ax_tree = if self.cfg.enable_ax {
            collect_focused_ax_tree(&self.cfg.ax_walk)?
        } else {
            None
        };

        let (sensitive_state, logical_redactions) =
            classify_sensitive_state(&windows, focused_window_id.as_deref(), ax_tree.as_ref());
        if sensitive_state == vanta_desk_protocol::SensitiveState::Unknown {
            return Err(DeskError::protocol(
                ErrorCode::DeskSensitiveSurface,
                "accessibility evidence unavailable",
            ));
        }

        let raw_png = capture_display_png(selected.index_1based)?;
        let (px_w, px_h, mut rgba) = decode_png_to_rgba(&raw_png)?;

        let pixel_redactions: Vec<_> = logical_redactions
            .iter()
            .map(|&r| {
                scale_rect_to_display_pixels(r, selected.x, selected.y, selected.scale_factor)
            })
            .collect();

        let (redacted_png, screen_hash) =
            redact_rgba_and_encode_png(px_w, px_h, &mut rgba, &pixel_redactions)?;

        let now = Utc::now();
        let data_base64 = if self.cfg.embed_frame_base64 {
            Some(base64::engine::general_purpose::STANDARD.encode(&redacted_png))
        } else {
            None
        };

        let obs = Observation {
            observation_id: format!("obs_{}", Uuid::new_v4().simple()),
            session_id: session_id.to_string(),
            plane: Plane::Computer,
            captured_at: now,
            expires_at: Some(now + Duration::milliseconds(self.cfg.observation_ttl_ms)),
            coordinate_space: CoordinateSpace::LogicalPx,
            scale_factor: Some(selected.scale_factor),
            displays: displays.iter().map(|d| d.to_protocol_display()).collect(),
            focused_window_id,
            screen_hash,
            frame: Some(FrameInfo {
                media_type: Some(FrameMediaType::ImagePng),
                width: i32::try_from(px_w).ok(),
                height: i32::try_from(px_h).ok(),
                data_base64,
                artifact_ref: None,
                redactions: if logical_redactions.is_empty() {
                    None
                } else {
                    Some(logical_redactions)
                },
            }),
            windows,
            accessibility_tree: ax_tree,
            browser: None,
            sensitive_state,
            backend: Some(BackendKind::ScreenCaptureKit),
        };

        if let Ok(mut guard) = self.last_observation.lock() {
            *guard = Some(obs.clone());
        }

        Ok((obs, redacted_png))
    }

    fn resolve_target_point(
        &self,
        target: Option<&ActionTarget>,
    ) -> Result<((f64, f64), Option<serde_json::Value>), DeskError> {
        let Some(target) = target else {
            return Err(DeskError::protocol(
                ErrorCode::DeskTargetNotFound,
                "action requires a target point or element_ref",
            ));
        };

        let last = self.last_observation.lock().ok().and_then(|g| g.clone());
        let scale = last.as_ref().and_then(|o| o.scale_factor).unwrap_or(1.0);

        match target {
            ActionTarget::Point {
                x,
                y,
                coordinate_space,
                ..
            } => {
                let (lx, ly) = match coordinate_space {
                    CoordinateSpace::LogicalPx => (*x, *y),
                    CoordinateSpace::PhysicalPx => physical_to_logical_point(*x, *y, scale),
                };
                let hit = last
                    .as_ref()
                    .and_then(|o| o.accessibility_tree.as_ref())
                    .and_then(|root| hit_test_point(root, lx, ly))
                    .and_then(|n| serde_json::to_value(n).ok());
                Ok(((lx, ly), hit))
            }
            ActionTarget::Element { element_ref } => {
                let root = last
                    .as_ref()
                    .and_then(|o| o.accessibility_tree.as_ref())
                    .ok_or_else(|| {
                        DeskError::protocol(
                            ErrorCode::DeskTargetNotFound,
                            format!(
                                "cannot resolve element_ref '{element_ref}': no accessibility tree in last observation"
                            ),
                        )
                    })?;
                let node = find_node_by_ref(root, element_ref).ok_or_else(|| {
                    DeskError::protocol(
                        ErrorCode::DeskTargetNotFound,
                        format!("element_ref '{element_ref}' not found in accessibility tree"),
                    )
                })?;
                let bounds = node.bounds.ok_or_else(|| {
                    DeskError::protocol(
                        ErrorCode::DeskTargetNotFound,
                        format!("element_ref '{element_ref}' has no screen bounds"),
                    )
                })?;
                let center = rect_center(bounds);
                let hit = serde_json::to_value(node).ok();
                Ok((center, hit))
            }
            ActionTarget::BrowserRef { .. } => Err(DeskError::protocol(
                ErrorCode::DeskTargetNotFound,
                "browser_ref targets are not supported on the Computer plane",
            )),
        }
    }
}

impl ComputerAdapter for MacosComputerAdapter {
    fn backend_kind(&self) -> BackendKind {
        BackendKind::ScreenCaptureKit
    }

    fn observe(&self, session_id: &str) -> Result<Observation, DeskError> {
        let (obs, _png) = self.observe_with_png(session_id)?;
        Ok(obs)
    }

    fn execute_computer_action(&self, req: &ActionRequest) -> Result<ActionExecution, DeskError> {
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
                let ((x, y), hit) = self.resolve_target_point(req.target.as_ref())?;
                hit_element = hit;
                let dx = req
                    .args
                    .get("delta_x")
                    .and_then(serde_json::Value::as_i64)
                    .and_then(|v| i32::try_from(v).ok())
                    .unwrap_or(0);
                let dy = req
                    .args
                    .get("delta_y")
                    .and_then(serde_json::Value::as_i64)
                    .and_then(|v| i32::try_from(v).ok())
                    .unwrap_or(0);
                self.input.scroll(x, y, dx, dy)?;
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
                        "action '{}' is not supported by the macOS Computer plane adapter",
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
