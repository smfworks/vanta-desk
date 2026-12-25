//! `vanta.desk/v1` protocol types, capability scopes, error codes, and canonical JSON hashing.

use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Normative protocol identifier for Vanta Desk v1.
pub const PROTOCOL_VERSION: &str = "vanta.desk/v1";

/// Execution plane for observations and actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Plane {
    Computer,
    Browser,
    Terminal,
}

/// Plane field used in audit events (adds `control` for session/policy events).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditPlane {
    Computer,
    Browser,
    Terminal,
    Control,
}

impl From<Plane> for AuditPlane {
    fn from(value: Plane) -> Self {
        match value {
            Plane::Computer => Self::Computer,
            Plane::Browser => Self::Browser,
            Plane::Terminal => Self::Terminal,
        }
    }
}

/// Coordinate space used by observations and point targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoordinateSpace {
    PhysicalPx,
    LogicalPx,
}

/// Rectangle in the observation's coordinate space.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Rect {
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
}

impl Rect {
    /// Returns true if the point `(px, py)` lies inside this rectangle.
    #[must_use]
    pub fn contains(&self, px: f64, py: f64) -> bool {
        px >= f64::from(self.x)
            && py >= f64::from(self.y)
            && px < f64::from(self.x + self.width)
            && py < f64::from(self.y + self.height)
    }
}

/// Geometry and identity of a connected display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DisplayInfo {
    pub display_id: String,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary: Option<bool>,
}

/// Image media type for captured frames.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FrameMediaType {
    #[serde(rename = "image/png")]
    ImagePng,
    #[serde(rename = "image/jpeg")]
    ImageJpeg,
}

/// Captured frame metadata and optional inline or referenced bytes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub media_type: Option<FrameMediaType>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub width: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub height: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_base64: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub redactions: Option<Vec<Rect>>,
}

/// Window metadata captured in an observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WindowInfo {
    pub window_id: String,
    pub app_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    pub bounds: Rect,
    pub window_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimized: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub protected: Option<bool>,
}

/// Accessibility tree node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AxNode {
    pub element_ref: String,
    pub role: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub states: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bounds: Option<Rect>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actions: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_password: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub children: Option<Vec<AxNode>>,
}

impl AxNode {
    /// Recursively finds an accessibility node by `element_ref`.
    #[must_use]
    pub fn find_by_ref(&self, element_ref: &str) -> Option<&AxNode> {
        if self.element_ref == element_ref {
            return Some(self);
        }
        if let Some(children) = &self.children {
            for child in children {
                if let Some(found) = child.find_by_ref(element_ref) {
                    return Some(found);
                }
            }
        }
        None
    }

    /// Finds the deepest accessibility node whose bounds contain `(px, py)`.
    #[must_use]
    pub fn find_at_point(&self, px: f64, py: f64) -> Option<&AxNode> {
        if let Some(children) = &self.children {
            for child in children {
                if let Some(found) = child.find_at_point(px, py) {
                    return Some(found);
                }
            }
        }
        if self.bounds.is_some_and(|b| b.contains(px, py)) {
            return Some(self);
        }
        None
    }

    /// Computes a deterministic hash of this node's targeting identity (role, name, bounds, password flag).
    #[must_use]
    pub fn identity_hash(&self) -> String {
        let val = serde_json::json!({
            "element_ref": self.element_ref,
            "role": self.role,
            "name": self.name,
            "bounds": self.bounds,
            "is_password": self.is_password.unwrap_or(false),
        });
        canonical_args_sha256(&val)
    }
}

/// Browser-specific observation state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserObservation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browser_session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page_state_hash: Option<String>,
}

/// Sensitive-surface detection state reported with every observation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SensitiveState {
    Clear,
    PasswordFieldFocused,
    ProtectedAppFocused,
    PrivateWindowFocused,
    SecureDesktop,
    Unknown,
}

/// Capture/control backend identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BackendKind {
    #[serde(rename = "wayland-portal")]
    WaylandPortal,
    #[serde(rename = "x11")]
    X11,
    #[serde(rename = "screencapturekit")]
    ScreenCaptureKit,
    #[serde(rename = "wgc")]
    Wgc,
    #[serde(rename = "cdp")]
    Cdp,
    #[serde(rename = "mock")]
    Mock,
}

/// Normative observation snapshot for computer and browser planes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Observation {
    pub observation_id: String,
    pub session_id: String,
    pub plane: Plane,
    pub captured_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    pub coordinate_space: CoordinateSpace,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scale_factor: Option<f64>,
    pub displays: Vec<DisplayInfo>,
    pub focused_window_id: Option<String>,
    pub screen_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub frame: Option<FrameInfo>,
    pub windows: Vec<WindowInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub accessibility_tree: Option<AxNode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub browser: Option<BrowserObservation>,
    pub sensitive_state: SensitiveState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backend: Option<BackendKind>,
}

/// Supported action types across all three planes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ActionType {
    #[serde(rename = "pointer.move")]
    PointerMove,
    #[serde(rename = "pointer.click")]
    PointerClick,
    #[serde(rename = "pointer.double_click")]
    PointerDoubleClick,
    #[serde(rename = "pointer.right_click")]
    PointerRightClick,
    #[serde(rename = "pointer.drag")]
    PointerDrag,
    #[serde(rename = "pointer.scroll")]
    PointerScroll,
    #[serde(rename = "key.press")]
    KeyPress,
    #[serde(rename = "key.hotkey")]
    KeyHotkey,
    #[serde(rename = "text.type")]
    TextType,
    #[serde(rename = "element.invoke")]
    ElementInvoke,
    #[serde(rename = "element.set_value")]
    ElementSetValue,
    #[serde(rename = "window.focus")]
    WindowFocus,
    #[serde(rename = "clipboard.read")]
    ClipboardRead,
    #[serde(rename = "clipboard.write")]
    ClipboardWrite,
    #[serde(rename = "browser.navigate")]
    BrowserNavigate,
    #[serde(rename = "browser.click")]
    BrowserClick,
    #[serde(rename = "browser.type")]
    BrowserType,
    #[serde(rename = "browser.select")]
    BrowserSelect,
    #[serde(rename = "browser.scroll")]
    BrowserScroll,
    #[serde(rename = "browser.upload")]
    BrowserUpload,
    #[serde(rename = "terminal.exec")]
    TerminalExec,
    #[serde(rename = "terminal.input")]
    TerminalInput,
}

impl ActionType {
    /// Returns the wire-format name of this action type.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PointerMove => "pointer.move",
            Self::PointerClick => "pointer.click",
            Self::PointerDoubleClick => "pointer.double_click",
            Self::PointerRightClick => "pointer.right_click",
            Self::PointerDrag => "pointer.drag",
            Self::PointerScroll => "pointer.scroll",
            Self::KeyPress => "key.press",
            Self::KeyHotkey => "key.hotkey",
            Self::TextType => "text.type",
            Self::ElementInvoke => "element.invoke",
            Self::ElementSetValue => "element.set_value",
            Self::WindowFocus => "window.focus",
            Self::ClipboardRead => "clipboard.read",
            Self::ClipboardWrite => "clipboard.write",
            Self::BrowserNavigate => "browser.navigate",
            Self::BrowserClick => "browser.click",
            Self::BrowserType => "browser.type",
            Self::BrowserSelect => "browser.select",
            Self::BrowserScroll => "browser.scroll",
            Self::BrowserUpload => "browser.upload",
            Self::TerminalExec => "terminal.exec",
            Self::TerminalInput => "terminal.input",
        }
    }

    /// Maps an action type to the primary capability scope required to run it.
    #[must_use]
    pub fn required_scope(self) -> CapabilityScope {
        match self {
            Self::PointerMove
            | Self::PointerClick
            | Self::PointerDoubleClick
            | Self::PointerRightClick
            | Self::PointerDrag
            | Self::PointerScroll
            | Self::ElementInvoke => CapabilityScope::DeskInputPointer,
            Self::KeyPress | Self::KeyHotkey | Self::TextType | Self::ElementSetValue => {
                CapabilityScope::DeskInputKeyboard
            }
            Self::WindowFocus => CapabilityScope::DeskWindowManage,
            Self::ClipboardRead => CapabilityScope::DeskClipboardRead,
            Self::ClipboardWrite => CapabilityScope::DeskClipboardWrite,
            Self::BrowserNavigate => CapabilityScope::DeskBrowserNavigate,
            Self::BrowserClick
            | Self::BrowserType
            | Self::BrowserSelect
            | Self::BrowserScroll
            | Self::BrowserUpload => CapabilityScope::DeskBrowserControl,
            Self::TerminalExec | Self::TerminalInput => CapabilityScope::DeskTerminalExec,
        }
    }

    /// Returns true if this action requires a fresh `observation_id` citation.
    #[must_use]
    pub fn requires_observation(self) -> bool {
        !matches!(
            self,
            Self::ClipboardRead | Self::ClipboardWrite | Self::TerminalExec | Self::TerminalInput
        )
    }
}

/// Target selector for GUI and browser actions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ActionTarget {
    Element {
        element_ref: String,
    },
    BrowserRef {
        browser_ref: String,
    },
    Point {
        x: f64,
        y: f64,
        coordinate_space: CoordinateSpace,
        #[serde(skip_serializing_if = "Option::is_none")]
        display_id: Option<String>,
    },
}

/// Caller request to execute a single action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionRequest {
    pub action_id: String,
    pub plane: Plane,
    pub action_type: ActionType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<ActionTarget>,
    pub args: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

/// Lifecycle state of an action result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionState {
    Succeeded,
    Failed,
    Denied,
    AwaitingApproval,
    RejectedStale,
    Uncertain,
    Reconciled,
    Stopped,
}

/// Policy decision for an action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyDecision {
    Allow,
    Deny,
    RequireApproval,
}

/// Structured output for terminal actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TerminalOutput {
    pub exit_code: Option<i32>,
    pub signal: Option<String>,
    pub duration_ms: u64,
    pub timed_out: bool,
    pub truncated: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Outcome determined when reconciling an uncertain action after a crash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciliationEffect {
    Applied,
    NotApplied,
    Unknown,
}

/// Reconciliation metadata for an action that was interrupted in flight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReconciliationInfo {
    pub effect: ReconciliationEffect,
    pub evidence_observation_ids: Vec<String>,
}

/// Structured error payload returned inside `ActionResult`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionError {
    pub code: ErrorCode,
    pub message: String,
}

/// Result returned by the runtime for every `ActionRequest`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ActionResult {
    pub action_id: String,
    pub state: ActionState,
    pub decision: PolicyDecision,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub args_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hit_element: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pre_observation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post_observation: Option<Observation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terminal: Option<TerminalOutput>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reconciliation: Option<ReconciliationInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<ActionError>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_entry_hash: Option<String>,
}

/// Audit event categories recorded in the hash-chained audit log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum AuditEventType {
    #[serde(rename = "session.created")]
    SessionCreated,
    #[serde(rename = "session.revoked")]
    SessionRevoked,
    #[serde(rename = "observe")]
    Observe,
    #[serde(rename = "action.decided")]
    ActionDecided,
    #[serde(rename = "action.dispatched")]
    ActionDispatched,
    #[serde(rename = "action.finished")]
    ActionFinished,
    #[serde(rename = "action.reconciled")]
    ActionReconciled,
    #[serde(rename = "approval.requested")]
    ApprovalRequested,
    #[serde(rename = "approval.granted")]
    ApprovalGranted,
    #[serde(rename = "approval.denied")]
    ApprovalDenied,
    #[serde(rename = "approval.expired")]
    ApprovalExpired,
    #[serde(rename = "guard.paused")]
    GuardPaused,
    #[serde(rename = "stop.triggered")]
    StopTriggered,
    #[serde(rename = "audit.lockdown")]
    AuditLockdown,
    #[serde(rename = "node.registered")]
    NodeRegistered,
}

/// Outcome recorded on an audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditOutcome {
    Allow,
    Block,
    RequireApproval,
    Modify,
}

/// Hash-chained audit event record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: i64,
    pub timestamp: DateTime<Utc>,
    pub session_id: String,
    pub caller: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bot_id: Option<String>,
    pub event_type: AuditEventType,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plane: Option<AuditPlane>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    pub outcome: AuditOutcome,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub args_sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_sha256: Option<String>,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Tri-state permission setting matching Vanta Prime semantics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScopeState {
    Off,
    Ask,
    Allow,
}

/// Risk tier for a capability scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
}

/// All 14 deny-by-default capability scopes in Vanta Desk v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CapabilityScope {
    #[serde(rename = "desk.screen.observe")]
    DeskScreenObserve,
    #[serde(rename = "desk.accessibility.read")]
    DeskAccessibilityRead,
    #[serde(rename = "desk.input.pointer")]
    DeskInputPointer,
    #[serde(rename = "desk.input.keyboard")]
    DeskInputKeyboard,
    #[serde(rename = "desk.clipboard.read")]
    DeskClipboardRead,
    #[serde(rename = "desk.clipboard.write")]
    DeskClipboardWrite,
    #[serde(rename = "desk.window.manage")]
    DeskWindowManage,
    #[serde(rename = "desk.browser.control")]
    DeskBrowserControl,
    #[serde(rename = "desk.browser.navigate")]
    DeskBrowserNavigate,
    #[serde(rename = "desk.terminal.exec")]
    DeskTerminalExec,
    #[serde(rename = "desk.files.read")]
    DeskFilesRead,
    #[serde(rename = "desk.files.write")]
    DeskFilesWrite,
    #[serde(rename = "desk.files.delete")]
    DeskFilesDelete,
    #[serde(rename = "desk.sandbox.container")]
    DeskSandboxContainer,
}

impl CapabilityScope {
    /// Returns all 14 capability scopes.
    #[must_use]
    pub const fn all() -> [Self; 14] {
        [
            Self::DeskScreenObserve,
            Self::DeskAccessibilityRead,
            Self::DeskInputPointer,
            Self::DeskInputKeyboard,
            Self::DeskClipboardRead,
            Self::DeskClipboardWrite,
            Self::DeskWindowManage,
            Self::DeskBrowserControl,
            Self::DeskBrowserNavigate,
            Self::DeskTerminalExec,
            Self::DeskFilesRead,
            Self::DeskFilesWrite,
            Self::DeskFilesDelete,
            Self::DeskSandboxContainer,
        ]
    }

    /// Returns the wire name of the scope.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeskScreenObserve => "desk.screen.observe",
            Self::DeskAccessibilityRead => "desk.accessibility.read",
            Self::DeskInputPointer => "desk.input.pointer",
            Self::DeskInputKeyboard => "desk.input.keyboard",
            Self::DeskClipboardRead => "desk.clipboard.read",
            Self::DeskClipboardWrite => "desk.clipboard.write",
            Self::DeskWindowManage => "desk.window.manage",
            Self::DeskBrowserControl => "desk.browser.control",
            Self::DeskBrowserNavigate => "desk.browser.navigate",
            Self::DeskTerminalExec => "desk.terminal.exec",
            Self::DeskFilesRead => "desk.files.read",
            Self::DeskFilesWrite => "desk.files.write",
            Self::DeskFilesDelete => "desk.files.delete",
            Self::DeskSandboxContainer => "desk.sandbox.container",
        }
    }

    /// All scopes start `Off` (deny-by-default).
    #[must_use]
    pub const fn initial_state(self) -> ScopeState {
        ScopeState::Off
    }

    /// Risk classification of this scope.
    #[must_use]
    pub const fn risk_level(self) -> RiskLevel {
        match self {
            Self::DeskFilesRead => RiskLevel::Low,
            Self::DeskScreenObserve
            | Self::DeskAccessibilityRead
            | Self::DeskClipboardWrite
            | Self::DeskWindowManage
            | Self::DeskBrowserNavigate
            | Self::DeskFilesWrite => RiskLevel::Medium,
            Self::DeskInputPointer
            | Self::DeskInputKeyboard
            | Self::DeskClipboardRead
            | Self::DeskBrowserControl
            | Self::DeskTerminalExec
            | Self::DeskFilesDelete
            | Self::DeskSandboxContainer => RiskLevel::High,
        }
    }
}

/// Normative machine-readable error codes for `vanta.desk/v1`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ErrorCode {
    #[serde(rename = "DESK_UNAUTHENTICATED")]
    DeskUnauthenticated,
    #[serde(rename = "DESK_SESSION_REVOKED")]
    DeskSessionRevoked,
    #[serde(rename = "DESK_SESSION_EXPIRED")]
    DeskSessionExpired,
    #[serde(rename = "DESK_SCOPE_DENIED")]
    DeskScopeDenied,
    #[serde(rename = "DESK_OUT_OF_SESSION_SCOPE")]
    DeskOutOfSessionScope,
    #[serde(rename = "DESK_OBSERVATION_REQUIRED")]
    DeskObservationRequired,
    #[serde(rename = "DESK_OBSERVATION_EXPIRED")]
    DeskObservationExpired,
    #[serde(rename = "DESK_OBSERVATION_STALE")]
    DeskObservationStale,
    #[serde(rename = "DESK_TARGET_CHANGED")]
    DeskTargetChanged,
    #[serde(rename = "DESK_TARGET_NOT_FOUND")]
    DeskTargetNotFound,
    #[serde(rename = "DESK_COORDINATE_SPACE_MISMATCH")]
    DeskCoordinateSpaceMismatch,
    #[serde(rename = "DESK_APPROVAL_REQUIRED")]
    DeskApprovalRequired,
    #[serde(rename = "DESK_APPROVAL_INVALID")]
    DeskApprovalInvalid,
    #[serde(rename = "DESK_APPROVAL_EXPIRED")]
    DeskApprovalExpired,
    #[serde(rename = "DESK_SENSITIVE_SURFACE")]
    DeskSensitiveSurface,
    #[serde(rename = "DESK_ACTION_UNCERTAIN")]
    DeskActionUncertain,
    #[serde(rename = "DESK_IDEMPOTENCY_CONFLICT")]
    DeskIdempotencyConflict,
    #[serde(rename = "DESK_STOPPED")]
    DeskStopped,
    #[serde(rename = "DESK_AUDIT_LOCKDOWN")]
    DeskAuditLockdown,
    #[serde(rename = "DESK_PERMISSION_MISSING")]
    DeskPermissionMissing,
    #[serde(rename = "DESK_BACKEND_UNAVAILABLE")]
    DeskBackendUnavailable,
    #[serde(rename = "DESK_PATH_OUTSIDE_ROOT")]
    DeskPathOutsideRoot,
    #[serde(rename = "DESK_DOMAIN_NOT_ALLOWED")]
    DeskDomainNotAllowed,
}

impl ErrorCode {
    /// Returns the wire-format error code string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DeskUnauthenticated => "DESK_UNAUTHENTICATED",
            Self::DeskSessionRevoked => "DESK_SESSION_REVOKED",
            Self::DeskSessionExpired => "DESK_SESSION_EXPIRED",
            Self::DeskScopeDenied => "DESK_SCOPE_DENIED",
            Self::DeskOutOfSessionScope => "DESK_OUT_OF_SESSION_SCOPE",
            Self::DeskObservationRequired => "DESK_OBSERVATION_REQUIRED",
            Self::DeskObservationExpired => "DESK_OBSERVATION_EXPIRED",
            Self::DeskObservationStale => "DESK_OBSERVATION_STALE",
            Self::DeskTargetChanged => "DESK_TARGET_CHANGED",
            Self::DeskTargetNotFound => "DESK_TARGET_NOT_FOUND",
            Self::DeskCoordinateSpaceMismatch => "DESK_COORDINATE_SPACE_MISMATCH",
            Self::DeskApprovalRequired => "DESK_APPROVAL_REQUIRED",
            Self::DeskApprovalInvalid => "DESK_APPROVAL_INVALID",
            Self::DeskApprovalExpired => "DESK_APPROVAL_EXPIRED",
            Self::DeskSensitiveSurface => "DESK_SENSITIVE_SURFACE",
            Self::DeskActionUncertain => "DESK_ACTION_UNCERTAIN",
            Self::DeskIdempotencyConflict => "DESK_IDEMPOTENCY_CONFLICT",
            Self::DeskStopped => "DESK_STOPPED",
            Self::DeskAuditLockdown => "DESK_AUDIT_LOCKDOWN",
            Self::DeskPermissionMissing => "DESK_PERMISSION_MISSING",
            Self::DeskBackendUnavailable => "DESK_BACKEND_UNAVAILABLE",
            Self::DeskPathOutsideRoot => "DESK_PATH_OUTSIDE_ROOT",
            Self::DeskDomainNotAllowed => "DESK_DOMAIN_NOT_ALLOWED",
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Serializes any JSON value into a deterministic canonical string with lexicographically sorted object keys.
#[must_use]
pub fn canonical_json(value: &serde_json::Value) -> String {
    let mut out = String::new();
    write_canonical(value, &mut out);
    out
}

fn write_canonical(value: &serde_json::Value, out: &mut String) {
    match value {
        serde_json::Value::Null => out.push_str("null"),
        serde_json::Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        serde_json::Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if f == 0.0 {
                    // Normalize -0.0 to 0 per RFC 8785.
                    out.push('0');
                } else {
                    out.push_str(&n.to_string());
                }
            } else {
                out.push_str(&n.to_string());
            }
        }
        serde_json::Value::String(s) => {
            // serde_json::to_string produces valid JSON string escaping.
            out.push_str(&serde_json::to_string(s).expect("string serialization cannot fail"));
        }
        serde_json::Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(item, out);
            }
            out.push(']');
        }
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            out.push('{');
            for (i, k) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).expect("key serialization cannot fail"));
                out.push(':');
                write_canonical(&map[*k], out);
            }
            out.push('}');
        }
    }
}

/// Computes lowercase hex SHA-256 of arbitrary bytes.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

/// Computes lowercase hex SHA-256 of the canonical JSON representation of `value`.
#[must_use]
pub fn canonical_args_sha256(value: &serde_json::Value) -> String {
    sha256_hex(canonical_json(value).as_bytes())
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use chrono::{Duration, Utc};
    use jsonschema::{Resource, Validator};

    use super::*;

    fn workspace_schemas_dir() -> PathBuf {
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("schemas")
            .join("v1")
    }

    fn load_schema_json(filename: &str) -> serde_json::Value {
        let path = workspace_schemas_dir().join(filename);
        let raw = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
        serde_json::from_str(&raw)
            .unwrap_or_else(|e| panic!("invalid JSON in {}: {e}", path.display()))
    }

    fn build_validator(filename: &str) -> Validator {
        let obs_schema = load_schema_json("observation.schema.json");
        let schema = load_schema_json(filename);
        jsonschema::draft202012::options()
            .with_resource(
                "https://github.com/smfworks/vanta-desk/schemas/v1/observation.schema.json",
                Resource::from_contents(obs_schema).expect("valid observation schema resource"),
            )
            .build(&schema)
            .unwrap_or_else(|e| panic!("failed to compile schema {filename}: {e}"))
    }

    fn sample_observation() -> Observation {
        let now = Utc::now();
        Observation {
            observation_id: "obs_0001".to_string(),
            session_id: "ses_0001".to_string(),
            plane: Plane::Computer,
            captured_at: now,
            expires_at: Some(now + Duration::seconds(30)),
            coordinate_space: CoordinateSpace::LogicalPx,
            scale_factor: Some(2.0),
            displays: vec![DisplayInfo {
                display_id: "disp_1".to_string(),
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
                primary: Some(true),
            }],
            focused_window_id: Some("win_1".to_string()),
            screen_hash: sha256_hex(b"mock-screen-frame-v1"),
            frame: Some(FrameInfo {
                media_type: Some(FrameMediaType::ImagePng),
                width: Some(1920),
                height: Some(1080),
                data_base64: None,
                artifact_ref: Some("artifact://obs_0001.png".to_string()),
                redactions: Some(vec![]),
            }),
            windows: vec![WindowInfo {
                window_id: "win_1".to_string(),
                app_id: "org.example.Editor".to_string(),
                title: Some("Untitled".to_string()),
                bounds: Rect {
                    x: 100,
                    y: 100,
                    width: 800,
                    height: 600,
                },
                window_hash: sha256_hex(b"win_1-v1"),
                minimized: Some(false),
                protected: Some(false),
            }],
            accessibility_tree: Some(AxNode {
                element_ref: "el_root".to_string(),
                role: "window".to_string(),
                name: Some("Editor".to_string()),
                value: None,
                states: Some(vec!["focused".to_string()]),
                bounds: Some(Rect {
                    x: 100,
                    y: 100,
                    width: 800,
                    height: 600,
                }),
                actions: None,
                is_password: Some(false),
                children: Some(vec![AxNode {
                    element_ref: "el_btn_save".to_string(),
                    role: "button".to_string(),
                    name: Some("Save".to_string()),
                    value: None,
                    states: Some(vec!["enabled".to_string()]),
                    bounds: Some(Rect {
                        x: 120,
                        y: 130,
                        width: 80,
                        height: 32,
                    }),
                    actions: Some(vec!["press".to_string()]),
                    is_password: Some(false),
                    children: None,
                }]),
            }),
            browser: None,
            sensitive_state: SensitiveState::Clear,
            backend: Some(BackendKind::Mock),
        }
    }

    #[test]
    fn canonical_json_is_key_order_independent_and_unicode_stable() {
        let a = serde_json::json!({
            "z": 1,
            "a": { "beta": "café", "alpha": [true, null, -0.0] }
        });
        let b = serde_json::json!({
            "a": { "alpha": [true, null, 0], "beta": "café" },
            "z": 1
        });
        assert_eq!(canonical_json(&a), canonical_json(&b));
        assert_eq!(canonical_args_sha256(&a), canonical_args_sha256(&b));
    }

    #[test]
    fn observation_fixture_matches_json_schema() {
        let validator = build_validator("observation.schema.json");
        let obs = sample_observation();
        let value = serde_json::to_value(&obs).expect("serialize observation");
        let errors: Vec<String> = validator
            .iter_errors(&value)
            .map(|e| e.to_string())
            .collect();
        assert!(errors.is_empty(), "schema errors: {errors:?}");
    }

    #[test]
    fn action_request_fixture_matches_json_schema() {
        let validator = build_validator("action-request.schema.json");
        let req = ActionRequest {
            action_id: "act_0001".to_string(),
            plane: Plane::Computer,
            action_type: ActionType::PointerClick,
            observation_id: Some("obs_0001".to_string()),
            target: Some(ActionTarget::Element {
                element_ref: "el_btn_save".to_string(),
            }),
            args: serde_json::json!({ "button": "left" }),
            approval_token: None,
            reason: Some("Click Save button".to_string()),
            timeout_ms: Some(5000),
        };
        let value = serde_json::to_value(&req).expect("serialize action request");
        let errors: Vec<String> = validator
            .iter_errors(&value)
            .map(|e| e.to_string())
            .collect();
        assert!(errors.is_empty(), "schema errors: {errors:?}");
    }

    #[test]
    fn action_result_fixture_matches_json_schema() {
        let validator = build_validator("action-result.schema.json");
        let res = ActionResult {
            action_id: "act_0001".to_string(),
            state: ActionState::Succeeded,
            decision: PolicyDecision::Allow,
            scope: Some(CapabilityScope::DeskInputPointer.as_str().to_string()),
            approval_id: None,
            args_sha256: Some(canonical_args_sha256(
                &serde_json::json!({"button": "left"}),
            )),
            hit_element: Some(serde_json::json!({"element_ref": "el_btn_save", "role": "button"})),
            pre_observation_id: Some("obs_0001".to_string()),
            post_observation: Some(sample_observation()),
            terminal: None,
            reconciliation: None,
            error: None,
            audit_entry_hash: Some(sha256_hex(b"audit-entry-1")),
        };
        let value = serde_json::to_value(&res).expect("serialize action result");
        let errors: Vec<String> = validator
            .iter_errors(&value)
            .map(|e| e.to_string())
            .collect();
        assert!(errors.is_empty(), "schema errors: {errors:?}");
    }

    #[test]
    fn audit_event_fixture_matches_json_schema() {
        let validator = build_validator("audit-event.schema.json");
        let event = AuditEvent {
            id: 1,
            timestamp: Utc::now(),
            session_id: "ses_0001".to_string(),
            caller: "conformance-runner".to_string(),
            bot_id: None,
            event_type: AuditEventType::ActionFinished,
            plane: Some(AuditPlane::Computer),
            action_type: Some(ActionType::PointerClick.as_str().to_string()),
            scope: Some(CapabilityScope::DeskInputPointer.as_str().to_string()),
            outcome: AuditOutcome::Allow,
            code: None,
            reason: Some("Click Save button".to_string()),
            action_id: Some("act_0001".to_string()),
            observation_id: Some("obs_0001".to_string()),
            args_sha256: Some(canonical_args_sha256(
                &serde_json::json!({"button": "left"}),
            )),
            evidence_sha256: Some(sha256_hex(b"mock-screen-frame-v1")),
            prev_hash: "0".repeat(64),
            entry_hash: sha256_hex(b"entry-1"),
        };
        let value = serde_json::to_value(&event).expect("serialize audit event");
        let errors: Vec<String> = validator
            .iter_errors(&value)
            .map(|e| e.to_string())
            .collect();
        assert!(errors.is_empty(), "schema errors: {errors:?}");
    }

    #[test]
    fn all_14_scopes_start_off() {
        assert_eq!(CapabilityScope::all().len(), 14);
        for scope in CapabilityScope::all() {
            assert_eq!(scope.initial_state(), ScopeState::Off);
        }
    }
}
