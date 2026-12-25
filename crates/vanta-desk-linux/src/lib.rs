//! Linux Computer-plane adapter for Vanta Desk: Wayland portals (`zbus`), X11 (`x11rb`),
//! and AT-SPI2 accessibility trees.
//!
//! Pure-Rust dependencies only so all 6 CI targets compile cleanly without native C dev headers.

pub mod atspi;
pub mod conformance_linux;
pub mod probe;
pub mod sensitive;
pub mod wayland;
pub mod x11;

use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use vanta_desk_core::{ActionExecution, ComputerAdapter, DeskError};
use vanta_desk_protocol::{
    ActionRequest, ActionTarget, AxNode, BackendKind, CoordinateSpace, ErrorCode, Observation,
};

use crate::atspi::{find_node_by_ref, hit_test_point, rect_center};
use crate::probe::{LinuxSessionProbe, RecommendedBackend};
use crate::wayland::WaylandPortalConfig;

/// Backend selection preference for `LinuxComputerAdapter`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LinuxBackendPreference {
    /// Wayland-first with X11 fallback based on `LinuxSessionProbe`.
    #[default]
    Auto,
    /// Force Wayland portal backend only.
    WaylandOnly,
    /// Force X11 backend only.
    X11Only,
}

/// Configuration for `LinuxComputerAdapter`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LinuxAdapterConfig {
    pub preference: LinuxBackendPreference,
    /// Optional explicit X11 display override (e.g. `":99"`).
    pub x11_display: Option<String>,
    /// Wayland portal and opt-in uinput settings.
    pub wayland: WaylandPortalConfig,
    /// Include base64-encoded PNG inside `Observation.frame.data_base64`.
    pub embed_frame_base64: bool,
    /// Walk AT-SPI2 accessibility tree during observations (default `true`).
    pub enable_atspi: bool,
}

impl LinuxAdapterConfig {
    /// Creates a default config with AT-SPI2 enabled and auto Wayland-first / X11 fallback.
    #[must_use]
    pub fn with_defaults() -> Self {
        Self {
            preference: LinuxBackendPreference::Auto,
            x11_display: None,
            wayland: WaylandPortalConfig::default(),
            embed_frame_base64: false,
            enable_atspi: true,
        }
    }
}

/// Resolved hybrid target: optional screen point plus optional hit-element JSON.
pub type HybridTarget = (Option<(f64, f64)>, Option<serde_json::Value>);

/// Resolves an `ActionTarget` (semantic `Element` or `Point`) against an optional accessibility tree,
/// returning `(resolved_point, hit_element_json)`.
pub fn resolve_hybrid_target(
    target: Option<&ActionTarget>,
    ax_tree: Option<&AxNode>,
    expected_space: CoordinateSpace,
) -> Result<HybridTarget, DeskError> {
    match target {
        None => Ok((None, None)),
        Some(ActionTarget::Element { element_ref }) => {
            let root = ax_tree.ok_or_else(|| {
                DeskError::protocol(
                    ErrorCode::DeskTargetNotFound,
                    format!(
                        "cannot resolve element_ref '{element_ref}': no accessibility tree captured"
                    ),
                )
            })?;
            let node = find_node_by_ref(root, element_ref).ok_or_else(|| {
                DeskError::protocol(
                    ErrorCode::DeskTargetNotFound,
                    format!("element_ref '{element_ref}' not found in latest observation"),
                )
            })?;
            if node.is_password.unwrap_or(false) {
                return Err(DeskError::protocol(
                    ErrorCode::DeskSensitiveSurface,
                    "refusing to target password-text accessibility element",
                ));
            }
            let bounds = node.bounds.as_ref().ok_or_else(|| {
                DeskError::protocol(
                    ErrorCode::DeskTargetNotFound,
                    format!("element_ref '{element_ref}' has no screen bounds"),
                )
            })?;
            let center = rect_center(bounds);
            let hit = serde_json::json!({
                "element_ref": node.element_ref,
                "role": node.role,
                "name": node.name,
            });
            Ok((Some(center), Some(hit)))
        }
        Some(ActionTarget::Point {
            x,
            y,
            coordinate_space,
            ..
        }) => {
            if *coordinate_space != expected_space {
                return Err(DeskError::protocol(
                    ErrorCode::DeskCoordinateSpaceMismatch,
                    format!(
                        "target coordinate_space {:?} does not match backend {:?}",
                        coordinate_space, expected_space
                    ),
                ));
            }
            let hit = ax_tree
                .and_then(|root| hit_test_point(root, x.round() as i32, y.round() as i32))
                .map(|node| {
                    serde_json::json!({
                        "element_ref": node.element_ref,
                        "role": node.role,
                        "name": node.name,
                    })
                });
            Ok((Some((*x, *y)), hit))
        }
        Some(ActionTarget::BrowserRef { browser_ref }) => Err(DeskError::protocol(
            ErrorCode::DeskTargetNotFound,
            format!("computer plane cannot target browser_ref '{browser_ref}'"),
        )),
    }
}

/// Linux Computer-plane adapter implementing `vanta_desk_core::ComputerAdapter`.
pub struct LinuxComputerAdapter {
    config: LinuxAdapterConfig,
    probe: LinuxSessionProbe,
    selected: BackendKind,
    last_observation: Mutex<Option<Observation>>,
}

impl std::fmt::Debug for LinuxComputerAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LinuxComputerAdapter")
            .field("selected", &self.selected)
            .field("compositor", &self.probe.compositor)
            .finish()
    }
}

impl LinuxComputerAdapter {
    /// Detects the active Linux display session and constructs the appropriate adapter.
    pub fn connect(config: LinuxAdapterConfig) -> Result<Self, DeskError> {
        let probe = LinuxSessionProbe::detect();
        let selected = match config.preference {
            LinuxBackendPreference::X11Only => BackendKind::X11,
            LinuxBackendPreference::WaylandOnly => BackendKind::WaylandPortal,
            LinuxBackendPreference::Auto => {
                if config.x11_display.is_some() {
                    BackendKind::X11
                } else {
                    match probe.recommended_backend {
                        RecommendedBackend::WaylandPortal => BackendKind::WaylandPortal,
                        RecommendedBackend::X11 => BackendKind::X11,
                        RecommendedBackend::None => {
                            return Err(DeskError::protocol(
                                ErrorCode::DeskBackendUnavailable,
                                probe.recommendation_reason,
                            ));
                        }
                    }
                }
            }
        };

        Ok(Self {
            config,
            probe,
            selected,
            last_observation: Mutex::new(None),
        })
    }

    /// Returns the session probe captured when this adapter was initialized.
    #[must_use]
    pub fn probe(&self) -> &LinuxSessionProbe {
        &self.probe
    }

    /// Captures a live observation and returns `(Observation, redacted_png_bytes)`.
    pub fn observe_with_png(&self, session_id: &str) -> Result<(Observation, Vec<u8>), DeskError> {
        #[cfg(target_os = "linux")]
        {
            let ax_tree = if self.config.enable_atspi {
                crate::atspi::capture_accessibility_tree(crate::atspi::AtSpiWalkBudget::default())
            } else {
                None
            };

            match self.selected {
                BackendKind::X11 => {
                    let x11 =
                        crate::x11::live::X11Backend::connect(self.config.x11_display.as_deref())?;
                    let (obs, png_bytes) =
                        x11.observe_with_png(session_id, ax_tree, self.config.embed_frame_base64)?;
                    *self.last_observation.lock().expect("obs lock") = Some(obs.clone());
                    Ok((obs, png_bytes))
                }
                BackendKind::WaylandPortal => {
                    if self.probe.portal.screen_cast_version.is_none() {
                        return Err(DeskError::protocol(
                            ErrorCode::DeskBackendUnavailable,
                            "Wayland ScreenCast portal is not reachable over D-Bus",
                        ));
                    }
                    // Verify portal session creation is reachable; PipeWire stream frame pump
                    // requires an interactive portal consent/restore token on a live desktop.
                    let client = crate::wayland::PortalClient::connect()?;
                    let tok = format!("vanta_{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
                    let _req = client.screen_cast_create_session(&tok, &format!("ses_{tok}"))?;
                    Err(DeskError::protocol(
                        ErrorCode::DeskPermissionMissing,
                        "Wayland ScreenCast portal reached; interactive PipeWire stream consent or saved restore_token is required on a live Wayland desktop (see docs/LINUX-COMPAT.md)",
                    ))
                }
                other => Err(DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("unsupported Linux backend kind: {other:?}"),
                )),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = session_id;
            Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "LinuxComputerAdapter is only available on Linux hosts",
            ))
        }
    }
}

impl ComputerAdapter for LinuxComputerAdapter {
    fn backend_kind(&self) -> BackendKind {
        self.selected
    }

    fn observe(&self, session_id: &str) -> Result<Observation, DeskError> {
        let (obs, _png) = self.observe_with_png(session_id)?;
        Ok(obs)
    }

    fn execute_computer_action(&self, req: &ActionRequest) -> Result<ActionExecution, DeskError> {
        #[cfg(target_os = "linux")]
        {
            let cached_ax = self
                .last_observation
                .lock()
                .expect("obs lock")
                .as_ref()
                .and_then(|o| o.accessibility_tree.clone());

            let expected_space = match self.selected {
                BackendKind::X11 => CoordinateSpace::PhysicalPx,
                _ => CoordinateSpace::LogicalPx,
            };
            let (resolved_point, hit_element) =
                resolve_hybrid_target(req.target.as_ref(), cached_ax.as_ref(), expected_space)?;

            match self.selected {
                BackendKind::X11 => {
                    let x11 =
                        crate::x11::live::X11Backend::connect(self.config.x11_display.as_deref())?;
                    x11.dispatch_action(req, resolved_point)?;
                    let (post_obs, _) = x11.observe_with_png(
                        "post",
                        if self.config.enable_atspi {
                            crate::atspi::capture_accessibility_tree(
                                crate::atspi::AtSpiWalkBudget::default(),
                            )
                        } else {
                            None
                        },
                        self.config.embed_frame_base64,
                    )?;
                    *self.last_observation.lock().expect("obs lock") = Some(post_obs.clone());
                    Ok(ActionExecution {
                        hit_element,
                        post_observation: Some(post_obs),
                    })
                }
                BackendKind::WaylandPortal => {
                    let mode = crate::wayland::validate_wayland_input_readiness(
                        self.probe.compositor,
                        &self.probe.portal,
                        &self.config.wayland,
                        self.probe.helpers.uinput_accessible,
                    )?;
                    Err(DeskError::protocol(
                        ErrorCode::DeskPermissionMissing,
                        format!(
                            "Wayland input mode '{mode}' requires an active consented RemoteDesktop portal session"
                        ),
                    ))
                }
                other => Err(DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("unsupported Linux backend kind: {other:?}"),
                )),
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = req;
            Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "LinuxComputerAdapter is only available on Linux hosts",
            ))
        }
    }

    fn release_all(&self) -> Result<(), DeskError> {
        #[cfg(target_os = "linux")]
        {
            if self.selected == BackendKind::X11 {
                let x11 =
                    crate::x11::live::X11Backend::connect(self.config.x11_display.as_deref())?;
                return x11.release_all();
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            Ok(())
        }
    }
}
