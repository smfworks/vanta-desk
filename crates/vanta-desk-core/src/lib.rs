//! Core runtime traits, observation freshness guard, exact-argument approval validator,
//! session policy enforcement, and the cross-platform conformance suite.

pub mod conformance;

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use thiserror::Error;
use uuid::Uuid;
use vanta_desk_journal::{
    ActionIntent, ActionJournal, ChainVerification, JournalError, JournalStatus, NewAuditEvent,
    SessionRecord,
};
use vanta_desk_protocol::{
    ActionError, ActionRequest, ActionResult, ActionState, ActionTarget, ActionType,
    AuditEventType, AuditOutcome, AuditPlane, BackendKind, CapabilityScope, ErrorCode, Observation,
    Plane, PolicyDecision, ReconciliationEffect, ScopeState, SensitiveState, TerminalOutput,
    canonical_args_sha256, sha256_hex,
};

type HmacSha256 = Hmac<Sha256>;

/// Core runtime error type.
#[derive(Debug, Error)]
pub enum DeskError {
    #[error("{code}: {message}")]
    Protocol { code: ErrorCode, message: String },
    #[error("journal error: {0}")]
    Journal(#[from] JournalError),
    #[error("adapter simulated crash in flight")]
    SimulatedCrashInFlight,
}

impl DeskError {
    /// Creates a protocol error with a normative `ErrorCode`.
    #[must_use]
    pub fn protocol(code: ErrorCode, message: impl Into<String>) -> Self {
        Self::Protocol {
            code,
            message: message.into(),
        }
    }

    /// Returns the normative protocol error code for this error.
    #[must_use]
    pub fn code(&self) -> ErrorCode {
        match self {
            Self::Protocol { code, .. } => *code,
            Self::Journal(_) => ErrorCode::DeskBackendUnavailable,
            Self::SimulatedCrashInFlight => ErrorCode::DeskActionUncertain,
        }
    }
}

/// Single-use capability passed only to the adapter during operator-approved capture.
pub struct CapturePermit(());

/// Authenticated, audited grant consumed by exactly one call to the runtime.
pub struct CaptureGrant {
    issuer: Arc<()>,
    session_id: String,
    approval_id: String,
    expires: DateTime<Utc>,
    backend: BackendKind,
}

pub const MISSING_ACCESSIBILITY: &str = "accessibility evidence unavailable";

/// Output returned by an adapter after executing a computer or browser action.
#[derive(Debug, Clone)]
pub struct ActionExecution {
    pub hit_element: Option<serde_json::Value>,
    pub post_observation: Option<Observation>,
}

/// Platform adapter for the Computer plane (screen capture, windows, accessibility, input).
pub trait ComputerAdapter: Send + Sync {
    /// Identifies the underlying capture/input backend.
    fn backend_kind(&self) -> BackendKind;

    /// Captures a fresh observation snapshot for `session_id`.
    fn observe(&self, session_id: &str) -> Result<Observation, DeskError>;

    /// Only Linux adapters opt in to handling missing accessibility evidence.
    fn observe_approved(
        &self,
        session_id: &str,
        _permit: CapturePermit,
    ) -> Result<Observation, DeskError> {
        self.observe(session_id)
    }

    /// Executes a computer-plane action after all policy and freshness checks have passed.
    fn execute_computer_action(&self, req: &ActionRequest) -> Result<ActionExecution, DeskError>;

    /// Releases all held keys and pointer buttons (emergency stop / revocation cleanup).
    fn release_all(&self) -> Result<(), DeskError>;
}

/// Lock-free cancellation handle bound to a session for instant stream/process termination.
#[derive(Debug, Clone, Default)]
pub struct SessionCancelHandle {
    cancelled: Arc<AtomicBool>,
}

impl SessionCancelHandle {
    /// Creates a new active (non-cancelled) handle.
    #[must_use]
    pub fn new() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Signals immediate cancellation to any running streams or child processes.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    /// Returns true once cancellation has been signaled.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }
}

/// Platform adapter for the Terminal plane (PTY / ConPTY).
pub trait TerminalAdapter: Send + Sync {
    /// Executes a terminal command or sends input to a terminal session.
    fn exec(&self, req: &ActionRequest) -> Result<TerminalOutput, DeskError>;

    /// Executes a terminal command with a live session cancellation handle.
    /// Implementations should poll `cancel` at least every 250 ms and kill the child on cancel.
    fn exec_with_cancel(
        &self,
        req: &ActionRequest,
        cancel: &SessionCancelHandle,
    ) -> Result<TerminalOutput, DeskError> {
        if cancel.is_cancelled() {
            return Err(DeskError::protocol(
                ErrorCode::DeskSessionRevoked,
                "session revoked before terminal execution",
            ));
        }
        self.exec(req)
    }
}

/// Platform adapter for the Browser plane (direct CDP).
pub trait BrowserAdapter: Send + Sync {
    /// Captures a browser-plane observation (DOM + AX + screenshot).
    fn observe_browser(&self, session_id: &str) -> Result<Observation, DeskError>;

    /// Executes a browser-plane action.
    fn execute_browser_action(&self, req: &ActionRequest) -> Result<ActionExecution, DeskError>;
}

/// Freshness policy for observation-bound GUI actions.
#[derive(Debug, Clone, Copy)]
pub struct FreshnessPolicy {
    /// Maximum allowed age of the cited observation in milliseconds (default 30_000 ms).
    pub max_age_ms: i64,
    /// Require the full `screen_hash` to match if no narrower target is specified.
    pub require_screen_hash_match: bool,
}

impl Default for FreshnessPolicy {
    fn default() -> Self {
        Self {
            max_age_ms: 30_000,
            require_screen_hash_match: true,
        }
    }
}

/// Verifies that a cited observation is still fresh, safe, and matches the current desktop state.
///
/// Rejects:
/// - Expired observations (TTL exceeded or past `expires_at`)
/// - Sensitive surfaces (password field, protected app, private window, secure desktop)
/// - Changed focused window, display layout, or scale factor
/// - Changed or missing target accessibility element
/// - Changed target window hash or screen hash
/// - Coordinate space mismatch on point targets
pub fn verify_observation_freshness(
    cited: &Observation,
    current: &Observation,
    target: Option<&ActionTarget>,
    now: DateTime<Utc>,
    policy: &FreshnessPolicy,
) -> Result<(), ErrorCode> {
    if let Some(expires_at) = cited.expires_at {
        if now > expires_at {
            return Err(ErrorCode::DeskObservationExpired);
        }
    }
    let age_ms = (now - cited.captured_at).num_milliseconds();
    if age_ms > policy.max_age_ms {
        return Err(ErrorCode::DeskObservationExpired);
    }

    if current.sensitive_state != SensitiveState::Clear {
        return Err(ErrorCode::DeskSensitiveSurface);
    }

    if cited.focused_window_id != current.focused_window_id {
        return Err(ErrorCode::DeskObservationStale);
    }

    if cited.displays != current.displays || cited.scale_factor != current.scale_factor {
        return Err(ErrorCode::DeskObservationStale);
    }

    // Check focused window geometry and window_hash stability
    if let Some(focused_id) = &cited.focused_window_id {
        let cited_win = cited.windows.iter().find(|w| &w.window_id == focused_id);
        let current_win = current.windows.iter().find(|w| &w.window_id == focused_id);
        match (cited_win, current_win) {
            (Some(cw), Some(nw)) => {
                if nw.protected.unwrap_or(false) {
                    return Err(ErrorCode::DeskSensitiveSurface);
                }
                if cw.bounds != nw.bounds || cw.window_hash != nw.window_hash {
                    return Err(ErrorCode::DeskObservationStale);
                }
            }
            _ => return Err(ErrorCode::DeskObservationStale),
        }
    }

    match target {
        Some(ActionTarget::Element { element_ref }) => {
            let cited_node = cited
                .accessibility_tree
                .as_ref()
                .and_then(|root| root.find_by_ref(element_ref));
            let current_node = current
                .accessibility_tree
                .as_ref()
                .and_then(|root| root.find_by_ref(element_ref));

            let Some(cn) = cited_node else {
                return Err(ErrorCode::DeskTargetNotFound);
            };
            let Some(nn) = current_node else {
                return Err(ErrorCode::DeskTargetNotFound);
            };
            if nn.is_password.unwrap_or(false) {
                return Err(ErrorCode::DeskSensitiveSurface);
            }
            if cn.identity_hash() != nn.identity_hash() {
                return Err(ErrorCode::DeskTargetChanged);
            }
        }
        Some(ActionTarget::Point {
            x,
            y,
            coordinate_space,
            ..
        }) => {
            if *coordinate_space != current.coordinate_space {
                return Err(ErrorCode::DeskCoordinateSpaceMismatch);
            }
            if let Some(root) = &current.accessibility_tree {
                if let Some(hit) = root.find_at_point(*x, *y) {
                    if hit.is_password.unwrap_or(false) {
                        return Err(ErrorCode::DeskSensitiveSurface);
                    }
                }
            }
            if policy.require_screen_hash_match && cited.screen_hash != current.screen_hash {
                return Err(ErrorCode::DeskObservationStale);
            }
        }
        Some(ActionTarget::BrowserRef { .. }) | None => {
            if policy.require_screen_hash_match && cited.screen_hash != current.screen_hash {
                return Err(ErrorCode::DeskObservationStale);
            }
        }
    }

    Ok(())
}

/// Exact-argument HMAC-SHA-256 approval token minting and single-use validation.
pub struct ApprovalAuthority {
    secret: [u8; 32],
    used_nonces: Mutex<HashSet<String>>,
}

/// Binding context for an approval token.
#[derive(Debug, Clone)]
pub struct ApprovalBinding<'a> {
    pub action_type: ActionType,
    pub args_sha256: &'a str,
    pub observation_id: Option<&'a str>,
    pub session_id: &'a str,
}

impl ApprovalAuthority {
    /// Creates an `ApprovalAuthority` keyed with a 32-byte daemon secret.
    #[must_use]
    pub fn new(secret: [u8; 32]) -> Self {
        Self {
            secret,
            used_nonces: Mutex::new(HashSet::new()),
        }
    }

    /// Mints a single-use approval token bound to the exact action, canonical args, observation, and session.
    #[must_use]
    pub fn mint(&self, binding: &ApprovalBinding<'_>, ttl: Duration) -> String {
        let expires_at = (Utc::now() + ttl).timestamp();
        let nonce = Uuid::new_v4().simple().to_string();
        let mac_hex = self.compute_mac(binding, expires_at, &nonce);
        format!("apr1.{expires_at}.{nonce}.{mac_hex}")
    }

    /// Verifies and consumes a single-use approval token.
    ///
    /// Rejects malformed tokens, expired tokens, reused tokens, or any change in action,
    /// arguments, observation, or session.
    pub fn verify_and_consume(
        &self,
        token: &str,
        binding: &ApprovalBinding<'_>,
        now: DateTime<Utc>,
    ) -> Result<(), ErrorCode> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 4 || parts[0] != "apr1" {
            return Err(ErrorCode::DeskApprovalInvalid);
        }
        let expires_at: i64 = parts[1]
            .parse()
            .map_err(|_| ErrorCode::DeskApprovalInvalid)?;
        let nonce = parts[2];
        let provided_mac = hex::decode(parts[3]).map_err(|_| ErrorCode::DeskApprovalInvalid)?;

        if now.timestamp() > expires_at {
            return Err(ErrorCode::DeskApprovalExpired);
        }

        let mut mac =
            HmacSha256::new_from_slice(&self.secret).expect("HMAC accepts any key length");
        mac.update(Self::signing_input(binding, expires_at, nonce).as_bytes());
        if mac.verify_slice(&provided_mac).is_err() {
            return Err(ErrorCode::DeskApprovalInvalid);
        }

        let mut used = self
            .used_nonces
            .lock()
            .expect("approval nonce lock poisoned");
        if !used.insert(nonce.to_string()) {
            return Err(ErrorCode::DeskApprovalInvalid);
        }

        Ok(())
    }

    fn compute_mac(&self, binding: &ApprovalBinding<'_>, expires_at: i64, nonce: &str) -> String {
        let mut mac =
            HmacSha256::new_from_slice(&self.secret).expect("HMAC accepts any key length");
        mac.update(Self::signing_input(binding, expires_at, nonce).as_bytes());
        hex::encode(mac.finalize().into_bytes())
    }

    fn signing_input(binding: &ApprovalBinding<'_>, expires_at: i64, nonce: &str) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            binding.action_type.as_str(),
            binding.args_sha256,
            binding.observation_id.unwrap_or(""),
            binding.session_id,
            expires_at,
            nonce
        )
    }
}

/// Capability-scoped, revocable runtime session.
#[derive(Debug, Clone)]
pub struct Session {
    pub session_id: String,
    pub caller: String,
    pub scopes: HashMap<CapabilityScope, ScopeState>,
    pub revoked: bool,
    pub expires_at: DateTime<Utc>,
}

impl Session {
    /// Creates a new session with all 14 scopes `Off` by default.
    #[must_use]
    pub fn new(session_id: impl Into<String>, caller: impl Into<String>, ttl: Duration) -> Self {
        let mut scopes = HashMap::new();
        for scope in CapabilityScope::all() {
            scopes.insert(scope, scope.initial_state());
        }
        Self {
            session_id: session_id.into(),
            caller: caller.into(),
            scopes,
            revoked: false,
            expires_at: Utc::now() + ttl,
        }
    }

    fn filter_observation(&self, obs: &mut Observation, approved: bool) -> Result<(), DeskError> {
        if !approved && obs.sensitive_state == SensitiveState::Unknown {
            return Err(DeskError::protocol(
                ErrorCode::DeskSensitiveSurface,
                "sensitive state unavailable",
            ));
        }
        if self.scope_state(CapabilityScope::DeskAccessibilityRead) != ScopeState::Allow {
            obs.accessibility_tree = None;
        }
        Ok(())
    }

    /// Sets a capability scope state on this session.
    pub fn set_scope(&mut self, scope: CapabilityScope, state: ScopeState) {
        self.scopes.insert(scope, state);
    }

    /// Returns the configured state for `scope` (defaults to `Off`).
    #[must_use]
    pub fn scope_state(&self, scope: CapabilityScope) -> ScopeState {
        self.scopes.get(&scope).copied().unwrap_or(ScopeState::Off)
    }
}

/// One-time credential returned when issuing a revocable bearer-token session.
/// Only the SHA-256 hash of `token` is stored in SQLite.
#[derive(Debug, Clone)]
pub struct IssuedSession {
    pub session_id: String,
    pub token: String,
    pub expires_at: DateTime<Utc>,
}

/// Generates a cryptographically random bearer token with the `vdesk_` prefix.
pub fn generate_session_token() -> Result<String, DeskError> {
    let mut bytes = [0u8; 32];
    getrandom::getrandom(&mut bytes).map_err(|e| {
        DeskError::protocol(
            ErrorCode::DeskBackendUnavailable,
            format!("OS CSPRNG unavailable: {e}"),
        )
    })?;
    Ok(format!("vdesk_{}", hex::encode(bytes)))
}
/// Public, token-free summary of a currently active session.
#[derive(Debug, Clone)]
pub struct ActiveSession {
    pub session_id: String,
    pub caller: String,
    pub scopes: HashMap<CapabilityScope, ScopeState>,
    pub expires_at: DateTime<Utc>,
}

/// Shared independently of the runtime lock so a busy adapter can be interrupted.
#[derive(Clone, Default)]
pub struct SessionCancellations(Arc<Mutex<HashMap<String, SessionCancelHandle>>>);

impl SessionCancellations {
    fn is_cancelled(&self, id: &str) -> bool {
        self.0
            .lock()
            .unwrap()
            .get(id)
            .is_some_and(SessionCancelHandle::is_cancelled)
    }

    pub fn cancel(&self, id: &str) {
        if let Some(handle) = self.0.lock().unwrap().get(id) {
            handle.cancel();
        }
    }
}

/// Core runtime coordinating sessions, policy, freshness guard, approvals, journal, and adapters.
pub struct DeskRuntime<A: ComputerAdapter> {
    adapter: A,
    terminal: Option<Box<dyn TerminalAdapter>>,
    browser: Option<Box<dyn BrowserAdapter>>,
    journal: ActionJournal,
    approvals: ApprovalAuthority,
    freshness_policy: FreshnessPolicy,
    sessions: HashMap<String, Session>,
    session_cancels: SessionCancellations,
    observations: HashMap<String, Observation>,
    capture_operator_tag: Option<[u8; 32]>,
    capture_issuer: Arc<()>,
    stopped: bool,
    audit_locked: bool,
}

impl<A: ComputerAdapter> DeskRuntime<A> {
    /// Creates a new runtime wrapping `adapter`, `journal`, and `approvals`.
    #[must_use]
    pub fn new(
        adapter: A,
        journal: ActionJournal,
        approvals: ApprovalAuthority,
        freshness_policy: FreshnessPolicy,
    ) -> Self {
        Self {
            adapter,
            terminal: None,
            browser: None,
            journal,
            approvals,
            freshness_policy,
            sessions: HashMap::new(),
            session_cancels: SessionCancellations::default(),
            observations: HashMap::new(),
            capture_operator_tag: None,
            capture_issuer: Arc::new(()),
            stopped: false,
            audit_locked: false,
        }
    }

    /// Attaches a Terminal plane adapter (PTY / ConPTY) to the runtime.
    #[must_use]
    pub fn with_terminal_adapter(mut self, adapter: impl TerminalAdapter + 'static) -> Self {
        self.terminal = Some(Box::new(adapter));
        self
    }

    /// Replaces or sets the Terminal plane adapter on an existing runtime.
    pub fn set_terminal_adapter(&mut self, adapter: impl TerminalAdapter + 'static) {
        self.terminal = Some(Box::new(adapter));
    }

    /// Attaches a Browser plane adapter (direct CDP) to the runtime.
    #[must_use]
    pub fn with_browser_adapter(mut self, adapter: impl BrowserAdapter + 'static) -> Self {
        self.browser = Some(Box::new(adapter));
        self
    }

    /// Replaces or sets the Browser plane adapter on an existing runtime.
    pub fn set_browser_adapter(&mut self, adapter: impl BrowserAdapter + 'static) {
        self.browser = Some(Box::new(adapter));
    }

    /// Issues a new capability-scoped session with a random bearer token.
    /// Only the SHA-256 hash of the token is stored in SQLite.
    pub fn issue_session(
        &mut self,
        caller: impl Into<String>,
        label: Option<String>,
        scopes: HashMap<CapabilityScope, ScopeState>,
        ttl: Duration,
    ) -> Result<IssuedSession, DeskError> {
        self.verify_audit_integrity()?;
        let session_id = format!("ses_{}", Uuid::new_v4().simple());
        let token = generate_session_token()?;
        let token_hash = sha256_hex(token.as_bytes());
        let now = Utc::now();
        let expires_at = now + ttl;
        let caller_str = caller.into();

        let mut session = Session::new(session_id.clone(), caller_str.clone(), ttl);
        session.expires_at = expires_at;
        for (scope, state) in &scopes {
            session.set_scope(*scope, *state);
        }

        let scopes_json =
            serde_json::to_string(&session.scopes).unwrap_or_else(|_| "{}".to_string());
        self.journal.insert_session(&SessionRecord {
            session_id: session_id.clone(),
            token_hash,
            caller: caller_str.clone(),
            label,
            scopes_json,
            issued_at: now.to_rfc3339(),
            expires_at: expires_at.to_rfc3339(),
            revoked_at: None,
        })?;

        self.journal.append_audit_event(&NewAuditEvent {
            session_id: session_id.clone(),
            caller: caller_str,
            bot_id: None,
            event_type: AuditEventType::SessionCreated,
            plane: Some(AuditPlane::Control),
            action_type: None,
            scope: None,
            outcome: AuditOutcome::Allow,
            code: None,
            reason: Some("session issued with hashed bearer token".to_string()),
            action_id: None,
            observation_id: None,
            args_sha256: None,
            evidence_sha256: None,
        })?;

        self.sessions.insert(session_id.clone(), session);
        self.session_cancels
            .0
            .lock()
            .unwrap()
            .insert(session_id.clone(), SessionCancelHandle::new());

        Ok(IssuedSession {
            session_id,
            token,
            expires_at,
        })
    }

    /// Authenticates a plaintext bearer token by hashing it with SHA-256 and checking SQLite.
    pub fn authenticate_token(&self, bearer_token: &str) -> Result<Session, DeskError> {
        let token_hash = sha256_hex(bearer_token.as_bytes());
        let Some(rec) = self.journal.get_session_by_token_hash(&token_hash)? else {
            return Err(DeskError::protocol(
                ErrorCode::DeskUnauthenticated,
                "unknown bearer token",
            ));
        };
        if rec.revoked_at.is_some() || self.session_cancels.is_cancelled(&rec.session_id) {
            return Err(DeskError::protocol(
                ErrorCode::DeskSessionRevoked,
                "session has been revoked",
            ));
        }
        let expires_at = DateTime::parse_from_rfc3339(&rec.expires_at)
            .map(|dt| dt.with_timezone(&Utc))
            .map_err(|_| {
                DeskError::protocol(
                    ErrorCode::DeskUnauthenticated,
                    "corrupt session expiry timestamp",
                )
            })?;
        if Utc::now() > expires_at {
            return Err(DeskError::protocol(
                ErrorCode::DeskSessionExpired,
                "session has expired",
            ));
        }
        let scopes: HashMap<CapabilityScope, ScopeState> =
            serde_json::from_str(&rec.scopes_json).unwrap_or_default();
        Ok(Session {
            session_id: rec.session_id,
            caller: rec.caller,
            scopes,
            expires_at,
            revoked: false,
        })
    }

    pub fn cancellations(&self) -> SessionCancellations {
        self.session_cancels.clone()
    }

    /// Returns the cancellation handle for `session_id`, if registered.
    #[must_use]
    pub fn session_cancel_handle(&self, session_id: &str) -> Option<SessionCancelHandle> {
        self.session_cancels
            .0
            .lock()
            .unwrap()
            .get(session_id)
            .cloned()
    }

    /// Verifies the hash-chained audit log and enters lockdown if tampering is detected.
    pub fn verify_audit_integrity(&mut self) -> Result<ChainVerification, DeskError> {
        if self.audit_locked {
            return Err(DeskError::protocol(
                ErrorCode::DeskAuditLockdown,
                "audit log is in integrity lockdown",
            ));
        }
        match self.journal.verify_audit_chain() {
            Ok(v) => Ok(v),
            Err(JournalError::AuditChainTampered { row_id, reason }) => {
                self.audit_locked = true;
                Err(DeskError::protocol(
                    ErrorCode::DeskAuditLockdown,
                    format!("audit chain integrity failure at row {row_id}: {reason}"),
                ))
            }
            Err(other) => Err(DeskError::Journal(other)),
        }
    }

    /// Authenticates `bearer_token` and executes `req` under its session.
    pub fn act_with_token(
        &mut self,
        bearer_token: &str,
        req: &ActionRequest,
    ) -> Result<ActionResult, DeskError> {
        let args_sha = canonical_args_sha256(&req.args);
        let scope_name = req.action_type.required_scope().as_str().to_string();
        match self.authenticate_token(bearer_token) {
            Ok(session) => self.act(&session.session_id, req),
            Err(DeskError::Protocol { code, message }) => {
                if !self.audit_locked {
                    let _ = self.journal.append_audit_event(&NewAuditEvent {
                        session_id: "unauthenticated".to_string(),
                        caller: "unknown".to_string(),
                        bot_id: None,
                        event_type: AuditEventType::ActionDecided,
                        plane: Some(req.plane.into()),
                        action_type: Some(req.action_type.as_str().to_string()),
                        scope: Some(scope_name.clone()),
                        outcome: AuditOutcome::Block,
                        code: Some(code.as_str().to_string()),
                        reason: Some(message.clone()),
                        action_id: Some(req.action_id.clone()),
                        observation_id: req.observation_id.clone(),
                        args_sha256: Some(args_sha.clone()),
                        evidence_sha256: None,
                    });
                }
                Ok(self.denied_result(
                    req,
                    &scope_name,
                    &args_sha,
                    ActionState::Denied,
                    code,
                    &message,
                    None,
                ))
            }
            Err(other) => Err(other),
        }
    }

    /// Registers a session and records a `session.created` audit event.
    pub fn register_session(&mut self, session: Session) -> Result<(), DeskError> {
        self.journal.append_audit_event(&NewAuditEvent {
            session_id: session.session_id.clone(),
            caller: session.caller.clone(),
            bot_id: None,
            event_type: AuditEventType::SessionCreated,
            plane: Some(AuditPlane::Control),
            action_type: None,
            scope: None,
            outcome: AuditOutcome::Allow,
            code: None,
            reason: Some("session registered".to_string()),
            action_id: None,
            observation_id: None,
            args_sha256: None,
            evidence_sha256: None,
        })?;
        let sid = session.session_id.clone();
        self.sessions.insert(sid.clone(), session);
        self.session_cancels
            .0
            .lock()
            .unwrap()
            .entry(sid)
            .or_default();
        Ok(())
    }

    /// Immediately revokes a session and releases any held inputs.
    pub fn revoke_session(&mut self, session_id: &str) -> Result<(), DeskError> {
        self.session_cancels.cancel(session_id);
        let _ = self.journal.revoke_session(session_id, Utc::now())?;
        if let Some(session) = self.sessions.get_mut(session_id) {
            session.revoked = true;
            let caller = session.caller.clone();
            self.adapter.release_all()?;
            self.journal.append_audit_event(&NewAuditEvent {
                session_id: session_id.to_string(),
                caller,
                bot_id: None,
                event_type: AuditEventType::SessionRevoked,
                plane: Some(AuditPlane::Control),
                action_type: None,
                scope: None,
                outcome: AuditOutcome::Block,
                code: Some(ErrorCode::DeskSessionRevoked.as_str().to_string()),
                reason: Some("session revoked".to_string()),
                action_id: None,
                observation_id: None,
                args_sha256: None,
                evidence_sha256: None,
            })?;
        }
        Ok(())
    }

    /// Triggers emergency stop, refusing all subsequent actions and releasing held inputs.
    pub fn trigger_emergency_stop(&mut self) -> Result<(), DeskError> {
        self.stopped = true;
        for handle in self.session_cancels.0.lock().unwrap().values() {
            handle.cancel();
        }
        self.adapter.release_all()?;
        self.journal.append_audit_event(&NewAuditEvent {
            session_id: "control".to_string(),
            caller: "operator".to_string(),
            bot_id: None,
            event_type: AuditEventType::StopTriggered,
            plane: Some(AuditPlane::Control),
            action_type: None,
            scope: None,
            outcome: AuditOutcome::Block,
            code: Some(ErrorCode::DeskStopped.as_str().to_string()),
            reason: Some("emergency stop triggered".to_string()),
            action_id: None,
            observation_id: None,
            args_sha256: None,
            evidence_sha256: None,
        })?;
        Ok(())
    }

    /// Exposes the underlying adapter (useful for fault injection in conformance tests).
    #[must_use]
    pub fn adapter(&self) -> &A {
        &self.adapter
    }

    /// Exposes the underlying action journal.
    #[must_use]
    pub fn journal(&self) -> &ActionJournal {
        &self.journal
    }

    /// Returns the sessions that are currently usable, ordered by session_id.
    ///
    /// A session is active only when it was issued by this runtime instance, has
    /// not been revoked (in memory, via its cancel handle, or in the journal),
    /// and has not expired. Sessions persisted by an earlier process are not
    /// usable after a restart, so they are never reported as active.
    #[must_use]
    pub fn active_sessions(&self) -> Vec<ActiveSession> {
        let now = Utc::now();
        let mut active: Vec<ActiveSession> = self
            .sessions
            .values()
            .filter(|session| {
                if session.revoked || now > session.expires_at {
                    return false;
                }
                if self.session_cancels.is_cancelled(&session.session_id) {
                    return false;
                }
                !self
                    .journal
                    .is_session_revoked(&session.session_id)
                    .unwrap_or(true)
            })
            .map(|session| ActiveSession {
                session_id: session.session_id.clone(),
                caller: session.caller.clone(),
                scopes: session.scopes.clone(),
                expires_at: session.expires_at,
            })
            .collect();
        active.sort_by(|a, b| a.session_id.cmp(&b.session_id));
        active
    }

    /// Exposes the approval authority.
    #[must_use]
    pub fn approvals(&self) -> &ApprovalAuthority {
        &self.approvals
    }

    /// Inserts an observation directly into the cache (used in conformance tests for TTL checks).
    pub fn cache_observation(&mut self, obs: Observation) {
        self.observations.insert(obs.observation_id.clone(), obs);
    }

    /// Captures and caches a fresh observation for `session_id`.
    pub fn observe(&mut self, session_id: &str) -> Result<Observation, DeskError> {
        self.capture(session_id, None)
    }

    fn operator_mac(&self, secret: &str) -> HmacSha256 {
        let mut mac = HmacSha256::new_from_slice(&self.approvals.secret).expect("fixed length key");
        mac.update(b"capture-operator\0");
        mac.update(secret.as_bytes());
        mac
    }

    /// Configure at daemon startup. Store only a keyed verifier.
    pub fn set_capture_operator(&mut self, secret: Option<&str>) {
        self.capture_issuer = Arc::new(());
        self.capture_operator_tag = secret
            .filter(|s| s.len() >= 32 && s.trim() == *s)
            .map(|s| self.operator_mac(s).finalize().into_bytes().into());
    }

    pub fn capture_operator_configured(&self) -> bool {
        self.capture_operator_tag.is_some()
    }

    pub fn authenticate_capture_operator(&self, secret: Option<&str>) -> bool {
        secret
            .zip(self.capture_operator_tag)
            .is_some_and(|(s, tag)| self.operator_mac(s).verify_slice(&tag).is_ok())
    }

    /// Bind a full-screen request to this backend and session.
    pub fn capture_digest(&self, session_id: &str, approval_id: &str) -> String {
        canonical_args_sha256(&serde_json::json!({
            "capture":approval_id,"session":session_id,"backend":self.adapter.backend_kind(),
            "scope":CapabilityScope::DeskScreenObserve.as_str()
        }))
    }

    /// Authenticate and record the decision before issuing a non-serializable grant.
    pub fn approve_capture(
        &mut self,
        secret: Option<&str>,
        session_id: &str,
        approval_id: &str,
        expires: DateTime<Utc>,
        digest: &str,
    ) -> Result<CaptureGrant, DeskError> {
        let backend = self.adapter.backend_kind();
        if !self.authenticate_capture_operator(secret)
            || !matches!(backend, BackendKind::X11 | BackendKind::WaylandPortal)
            || self.capture_digest(session_id, approval_id) != digest
            || expires <= Utc::now()
        {
            return Err(DeskError::protocol(
                ErrorCode::DeskApprovalInvalid,
                "invalid capture approval",
            ));
        }
        self.check_capture(session_id)?;
        self.verify_audit_integrity()?;
        self.journal.append_audit_event(&NewAuditEvent {
            session_id: session_id.into(),
            caller: "capture-operator".into(),
            bot_id: None,
            event_type: AuditEventType::ApprovalGranted,
            plane: Some(AuditPlane::Computer),
            action_type: Some("desk.observe".into()),
            scope: Some(CapabilityScope::DeskScreenObserve.as_str().into()),
            outcome: AuditOutcome::Allow,
            code: None,
            reason: Some("one screen capture without accessibility evidence".into()),
            action_id: Some(approval_id.into()),
            observation_id: None,
            args_sha256: Some(digest.into()),
            evidence_sha256: None,
        })?;
        Ok(CaptureGrant {
            issuer: self.capture_issuer.clone(),
            session_id: session_id.into(),
            approval_id: approval_id.into(),
            expires,
            backend,
        })
    }

    pub fn capture_after_approval(
        &mut self,
        grant: CaptureGrant,
    ) -> Result<Observation, DeskError> {
        if !Arc::ptr_eq(&grant.issuer, &self.capture_issuer)
            || grant.backend != self.adapter.backend_kind()
        {
            return Err(DeskError::protocol(
                ErrorCode::DeskApprovalInvalid,
                "capture authorization changed",
            ));
        }
        self.capture(&grant.session_id, Some((&grant.approval_id, grant.expires)))
    }

    fn check_capture(&self, session_id: &str) -> Result<(), DeskError> {
        if self.audit_locked {
            return Err(DeskError::protocol(
                ErrorCode::DeskAuditLockdown,
                "audit lockdown",
            ));
        }
        if self.stopped {
            return Err(DeskError::protocol(
                ErrorCode::DeskStopped,
                "emergency stop active",
            ));
        }
        let session = self.validate_session(session_id)?;
        if session.scope_state(CapabilityScope::DeskScreenObserve) != ScopeState::Allow {
            return Err(DeskError::protocol(
                ErrorCode::DeskScopeDenied,
                "desk.screen.observe requires Allow",
            ));
        }

        Ok(())
    }

    fn capture(
        &mut self,
        session_id: &str,
        approval: Option<(&str, chrono::DateTime<Utc>)>,
    ) -> Result<Observation, DeskError> {
        let check = || {
            self.check_capture(session_id)?;
            if approval.is_some_and(|(_, deadline)| Utc::now() >= deadline) {
                return Err(DeskError::protocol(
                    ErrorCode::DeskApprovalExpired,
                    "capture approval expired",
                ));
            }
            Ok::<_, DeskError>(())
        };
        check()?;
        let session = self.validate_session(session_id)?;
        let caller = session.caller.clone();
        let mut obs = if approval.is_some() {
            self.adapter
                .observe_approved(session_id, CapturePermit(()))?
        } else {
            self.adapter.observe(session_id)?
        };
        check()?;
        session.filter_observation(&mut obs, approval.is_some())?;
        self.journal.append_audit_event(&NewAuditEvent {
            session_id: session_id.to_string(),
            caller,
            bot_id: None,
            event_type: AuditEventType::Observe,
            plane: Some(AuditPlane::Computer),
            action_type: None,
            scope: Some(CapabilityScope::DeskScreenObserve.as_str().to_string()),
            outcome: AuditOutcome::Allow,
            code: None,
            reason: Some("desktop observation captured".to_string()),
            action_id: approval.map(|(id, _)| id.to_owned()),
            observation_id: Some(obs.observation_id.clone()),
            args_sha256: None,
            evidence_sha256: Some(obs.screen_hash.clone()),
        })?;
        check()?;
        if approval.is_none() {
            self.observations
                .insert(obs.observation_id.clone(), obs.clone());
        }
        Ok(obs)
    }

    /// Captures and caches a fresh Browser-plane observation for `session_id`.
    pub fn observe_browser(&mut self, session_id: &str) -> Result<Observation, DeskError> {
        let session = self.validate_session(session_id)?;
        let caller = session.caller.clone();
        let Some(scope) = [
            CapabilityScope::DeskBrowserControl,
            CapabilityScope::DeskBrowserNavigate,
        ]
        .into_iter()
        .find(|scope| session.scope_state(*scope) == ScopeState::Allow) else {
            return Err(DeskError::protocol(
                ErrorCode::DeskScopeDenied,
                "browser observation requires Allow",
            ));
        };
        let Some(browser) = self.browser.as_deref() else {
            return Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "browser adapter not configured",
            ));
        };
        let mut obs = browser.observe_browser(session_id)?;
        session.filter_observation(&mut obs, false)?;
        self.journal.append_audit_event(&NewAuditEvent {
            session_id: session_id.to_string(),
            caller,
            bot_id: None,
            event_type: AuditEventType::Observe,
            plane: Some(AuditPlane::Browser),
            action_type: None,
            scope: Some(scope.as_str().to_string()),
            outcome: AuditOutcome::Allow,
            code: None,
            reason: Some("browser observation captured".to_string()),
            action_id: None,
            observation_id: Some(obs.observation_id.clone()),
            args_sha256: None,
            evidence_sha256: Some(obs.screen_hash.clone()),
        })?;
        self.observations
            .insert(obs.observation_id.clone(), obs.clone());
        Ok(obs)
    }

    /// Returns a previously recorded observation by id, if present.
    #[must_use]
    pub fn get_observation(&self, observation_id: &str) -> Option<&Observation> {
        self.observations.get(observation_id)
    }

    /// Evaluates policy, freshness, and approvals, journals intent before dispatch, and executes `req`.
    pub fn act(
        &mut self,
        session_id: &str,
        req: &ActionRequest,
    ) -> Result<ActionResult, DeskError> {
        let args_sha = canonical_args_sha256(&req.args);
        let required_scope = req.action_type.required_scope();
        let scope_name = required_scope.as_str().to_string();

        if let Err(DeskError::Protocol { code, message }) = self.verify_audit_integrity() {
            return Ok(self.denied_result(
                req,
                &scope_name,
                &args_sha,
                ActionState::Denied,
                code,
                &message,
                None,
            ));
        }

        if self.stopped {
            return Ok(self.denied_result(
                req,
                &scope_name,
                &args_sha,
                ActionState::Stopped,
                ErrorCode::DeskStopped,
                "daemon is in emergency stop",
                None,
            ));
        }

        let session = match self.validate_session(session_id) {
            Ok(s) => s.clone(),
            Err(DeskError::Protocol { code, message }) => {
                let audit = self.journal.append_audit_event(&NewAuditEvent {
                    session_id: session_id.to_string(),
                    caller: "unknown".to_string(),
                    bot_id: None,
                    event_type: AuditEventType::ActionDecided,
                    plane: Some(req.plane.into()),
                    action_type: Some(req.action_type.as_str().to_string()),
                    scope: Some(scope_name.clone()),
                    outcome: AuditOutcome::Block,
                    code: Some(code.as_str().to_string()),
                    reason: Some(message.clone()),
                    action_id: Some(req.action_id.clone()),
                    observation_id: req.observation_id.clone(),
                    args_sha256: Some(args_sha.clone()),
                    evidence_sha256: None,
                })?;
                return Ok(self.denied_result(
                    req,
                    &scope_name,
                    &args_sha,
                    ActionState::Denied,
                    code,
                    &message,
                    Some(audit.entry_hash),
                ));
            }
            Err(other) => return Err(other),
        };

        let scope_state = session.scope_state(required_scope);
        if scope_state == ScopeState::Off {
            let audit = self.journal.append_audit_event(&NewAuditEvent {
                session_id: session_id.to_string(),
                caller: session.caller.clone(),
                bot_id: None,
                event_type: AuditEventType::ActionDecided,
                plane: Some(req.plane.into()),
                action_type: Some(req.action_type.as_str().to_string()),
                scope: Some(scope_name.clone()),
                outcome: AuditOutcome::Block,
                code: Some(ErrorCode::DeskScopeDenied.as_str().to_string()),
                reason: Some(format!("scope {scope_name} is Off")),
                action_id: Some(req.action_id.clone()),
                observation_id: req.observation_id.clone(),
                args_sha256: Some(args_sha.clone()),
                evidence_sha256: None,
            })?;
            return Ok(self.denied_result(
                req,
                &scope_name,
                &args_sha,
                ActionState::Denied,
                ErrorCode::DeskScopeDenied,
                &format!("scope {scope_name} is Off"),
                Some(audit.entry_hash),
            ));
        }

        // Observation citation and freshness check for GUI/browser actions
        if req.action_type.requires_observation() {
            let Some(obs_id) = req.observation_id.as_deref() else {
                let audit = self.journal.append_audit_event(&NewAuditEvent {
                    session_id: session_id.to_string(),
                    caller: session.caller.clone(),
                    bot_id: None,
                    event_type: AuditEventType::ActionDecided,
                    plane: Some(req.plane.into()),
                    action_type: Some(req.action_type.as_str().to_string()),
                    scope: Some(scope_name.clone()),
                    outcome: AuditOutcome::Block,
                    code: Some(ErrorCode::DeskObservationRequired.as_str().to_string()),
                    reason: Some("GUI action requires observation_id".to_string()),
                    action_id: Some(req.action_id.clone()),
                    observation_id: None,
                    args_sha256: Some(args_sha.clone()),
                    evidence_sha256: None,
                })?;
                return Ok(self.denied_result(
                    req,
                    &scope_name,
                    &args_sha,
                    ActionState::RejectedStale,
                    ErrorCode::DeskObservationRequired,
                    "GUI action requires observation_id",
                    Some(audit.entry_hash),
                ));
            };

            let Some(cited) = self
                .observations
                .get(obs_id)
                .filter(|obs| obs.session_id == session_id && obs.plane == req.plane)
                .cloned()
            else {
                return Ok(self.denied_result(
                    req,
                    &scope_name,
                    &args_sha,
                    ActionState::RejectedStale,
                    ErrorCode::DeskObservationStale,
                    "cited observation_id not found",
                    None,
                ));
            };

            let current = if req.plane == Plane::Browser {
                let Some(browser) = self.browser.as_deref() else {
                    return Ok(self.denied_result(
                        req,
                        &scope_name,
                        &args_sha,
                        ActionState::Failed,
                        ErrorCode::DeskBackendUnavailable,
                        "browser adapter not configured",
                        None,
                    ));
                };
                browser.observe_browser(session_id)?
            } else {
                self.adapter.observe(session_id)?
            };
            if let Err(code) = verify_observation_freshness(
                &cited,
                &current,
                req.target.as_ref(),
                Utc::now(),
                &self.freshness_policy,
            ) {
                let state = if code == ErrorCode::DeskSensitiveSurface {
                    ActionState::Denied
                } else {
                    ActionState::RejectedStale
                };
                let event_type = if code == ErrorCode::DeskSensitiveSurface {
                    AuditEventType::GuardPaused
                } else {
                    AuditEventType::ActionDecided
                };
                let audit = self.journal.append_audit_event(&NewAuditEvent {
                    session_id: session_id.to_string(),
                    caller: session.caller.clone(),
                    bot_id: None,
                    event_type,
                    plane: Some(req.plane.into()),
                    action_type: Some(req.action_type.as_str().to_string()),
                    scope: Some(scope_name.clone()),
                    outcome: AuditOutcome::Block,
                    code: Some(code.as_str().to_string()),
                    reason: Some(format!("freshness/guard check failed: {code}")),
                    action_id: Some(req.action_id.clone()),
                    observation_id: Some(obs_id.to_string()),
                    args_sha256: Some(args_sha.clone()),
                    evidence_sha256: Some(current.screen_hash),
                })?;
                return Ok(self.denied_result(
                    req,
                    &scope_name,
                    &args_sha,
                    state,
                    code,
                    &format!("pre-dispatch guard failed: {code}"),
                    Some(audit.entry_hash),
                ));
            }
        }

        // Exact-argument approval check when scope is Ask
        if scope_state == ScopeState::Ask {
            let binding = ApprovalBinding {
                action_type: req.action_type,
                args_sha256: &args_sha,
                observation_id: req.observation_id.as_deref(),
                session_id,
            };
            match req.approval_token.as_deref() {
                None => {
                    let approval_id = format!("apr_{}", Uuid::new_v4().simple());
                    let audit = self.journal.append_audit_event(&NewAuditEvent {
                        session_id: session_id.to_string(),
                        caller: session.caller.clone(),
                        bot_id: None,
                        event_type: AuditEventType::ApprovalRequested,
                        plane: Some(req.plane.into()),
                        action_type: Some(req.action_type.as_str().to_string()),
                        scope: Some(scope_name.clone()),
                        outcome: AuditOutcome::RequireApproval,
                        code: Some(ErrorCode::DeskApprovalRequired.as_str().to_string()),
                        reason: req.reason.clone(),
                        action_id: Some(req.action_id.clone()),
                        observation_id: req.observation_id.clone(),
                        args_sha256: Some(args_sha.clone()),
                        evidence_sha256: None,
                    })?;
                    return Ok(ActionResult {
                        action_id: req.action_id.clone(),
                        state: ActionState::AwaitingApproval,
                        decision: PolicyDecision::RequireApproval,
                        scope: Some(scope_name),
                        approval_id: Some(approval_id),
                        args_sha256: Some(args_sha),
                        hit_element: None,
                        pre_observation_id: req.observation_id.clone(),
                        post_observation: None,
                        terminal: None,
                        reconciliation: None,
                        error: Some(ActionError {
                            code: ErrorCode::DeskApprovalRequired,
                            message: "exact-argument operator approval required".to_string(),
                        }),
                        audit_entry_hash: Some(audit.entry_hash),
                    });
                }
                Some(token) => {
                    if let Err(code) =
                        self.approvals
                            .verify_and_consume(token, &binding, Utc::now())
                    {
                        let audit = self.journal.append_audit_event(&NewAuditEvent {
                            session_id: session_id.to_string(),
                            caller: session.caller.clone(),
                            bot_id: None,
                            event_type: AuditEventType::ApprovalDenied,
                            plane: Some(req.plane.into()),
                            action_type: Some(req.action_type.as_str().to_string()),
                            scope: Some(scope_name.clone()),
                            outcome: AuditOutcome::Block,
                            code: Some(code.as_str().to_string()),
                            reason: Some("approval token validation failed".to_string()),
                            action_id: Some(req.action_id.clone()),
                            observation_id: req.observation_id.clone(),
                            args_sha256: Some(args_sha.clone()),
                            evidence_sha256: None,
                        })?;
                        return Ok(self.denied_result(
                            req,
                            &scope_name,
                            &args_sha,
                            ActionState::Denied,
                            code,
                            "approval token invalid, expired, or args mismatch",
                            Some(audit.entry_hash),
                        ));
                    }
                    self.journal.append_audit_event(&NewAuditEvent {
                        session_id: session_id.to_string(),
                        caller: session.caller.clone(),
                        bot_id: None,
                        event_type: AuditEventType::ApprovalGranted,
                        plane: Some(req.plane.into()),
                        action_type: Some(req.action_type.as_str().to_string()),
                        scope: Some(scope_name.clone()),
                        outcome: AuditOutcome::Allow,
                        code: None,
                        reason: Some("exact-argument approval token verified".to_string()),
                        action_id: Some(req.action_id.clone()),
                        observation_id: req.observation_id.clone(),
                        args_sha256: Some(args_sha.clone()),
                        evidence_sha256: None,
                    })?;
                }
            }
        }

        // Write-ahead journal intent BEFORE dispatch
        self.journal.record_intent(&ActionIntent {
            action_id: req.action_id.clone(),
            session_id: session_id.to_string(),
            plane: req.plane,
            action_type: req.action_type.as_str().to_string(),
            observation_id: req.observation_id.clone(),
            args_sha256: args_sha.clone(),
            reason: req.reason.clone(),
        })?;

        // Dispatch to Terminal plane adapter when Plane::Terminal
        if req.plane == Plane::Terminal {
            let Some(terminal) = self.terminal.as_deref() else {
                self.journal
                    .record_result(&req.action_id, JournalStatus::Failed, None)?;
                return Ok(self.denied_result(
                    req,
                    &scope_name,
                    &args_sha,
                    ActionState::Failed,
                    ErrorCode::DeskBackendUnavailable,
                    "terminal adapter not configured",
                    None,
                ));
            };
            let cancel_handle = self.session_cancel_handle(session_id).unwrap_or_default();
            match terminal.exec_with_cancel(req, &cancel_handle) {
                Ok(term_out) => {
                    let evidence_hash = sha256_hex(term_out.stdout.as_bytes());
                    let audit = self.journal.append_audit_event(&NewAuditEvent {
                        session_id: session_id.to_string(),
                        caller: session.caller.clone(),
                        bot_id: None,
                        event_type: AuditEventType::ActionFinished,
                        plane: Some(AuditPlane::Terminal),
                        action_type: Some(req.action_type.as_str().to_string()),
                        scope: Some(scope_name.clone()),
                        outcome: AuditOutcome::Allow,
                        code: None,
                        reason: req.reason.clone(),
                        action_id: Some(req.action_id.clone()),
                        observation_id: None,
                        args_sha256: Some(args_sha.clone()),
                        evidence_sha256: Some(evidence_hash),
                    })?;
                    let result = ActionResult {
                        action_id: req.action_id.clone(),
                        state: ActionState::Succeeded,
                        decision: PolicyDecision::Allow,
                        scope: Some(scope_name),
                        approval_id: None,
                        args_sha256: Some(args_sha),
                        hit_element: None,
                        pre_observation_id: None,
                        post_observation: None,
                        terminal: Some(term_out),
                        reconciliation: None,
                        error: None,
                        audit_entry_hash: Some(audit.entry_hash),
                    };
                    let serialized =
                        serde_json::to_string(&result).unwrap_or_else(|_| "{}".to_string());
                    self.journal.record_result(
                        &req.action_id,
                        JournalStatus::Succeeded,
                        Some(&serialized),
                    )?;
                    return Ok(result);
                }
                Err(DeskError::Protocol { code, message }) => {
                    let audit = self.journal.append_audit_event(&NewAuditEvent {
                        session_id: session_id.to_string(),
                        caller: session.caller.clone(),
                        bot_id: None,
                        event_type: AuditEventType::ActionFinished,
                        plane: Some(AuditPlane::Terminal),
                        action_type: Some(req.action_type.as_str().to_string()),
                        scope: Some(scope_name.clone()),
                        outcome: AuditOutcome::Block,
                        code: Some(code.as_str().to_string()),
                        reason: Some(message.clone()),
                        action_id: Some(req.action_id.clone()),
                        observation_id: None,
                        args_sha256: Some(args_sha.clone()),
                        evidence_sha256: None,
                    })?;
                    let state = ActionState::Denied;
                    let result = self.denied_result(
                        req,
                        &scope_name,
                        &args_sha,
                        state,
                        code,
                        &message,
                        Some(audit.entry_hash),
                    );
                    let serialized =
                        serde_json::to_string(&result).unwrap_or_else(|_| "{}".to_string());
                    self.journal.record_result(
                        &req.action_id,
                        JournalStatus::Failed,
                        Some(&serialized),
                    )?;
                    return Ok(result);
                }
                Err(err) => {
                    self.journal
                        .record_result(&req.action_id, JournalStatus::Failed, None)?;
                    return Err(err);
                }
            }
        }

        // Dispatch to Browser plane adapter when Plane::Browser
        if req.plane == Plane::Browser {
            let Some(browser) = self.browser.as_deref() else {
                self.journal
                    .record_result(&req.action_id, JournalStatus::Failed, None)?;
                return Ok(self.denied_result(
                    req,
                    &scope_name,
                    &args_sha,
                    ActionState::Failed,
                    ErrorCode::DeskBackendUnavailable,
                    "browser adapter not configured",
                    None,
                ));
            };
            return match browser.execute_browser_action(req) {
                Ok(exec) => {
                    let evidence_hash = exec
                        .post_observation
                        .as_ref()
                        .map(|o| o.screen_hash.clone());
                    if let Some(post) = &exec.post_observation {
                        self.observations
                            .insert(post.observation_id.clone(), post.clone());
                    }
                    let audit = self.journal.append_audit_event(&NewAuditEvent {
                        session_id: session_id.to_string(),
                        caller: session.caller.clone(),
                        bot_id: None,
                        event_type: AuditEventType::ActionFinished,
                        plane: Some(AuditPlane::Browser),
                        action_type: Some(req.action_type.as_str().to_string()),
                        scope: Some(scope_name.clone()),
                        outcome: AuditOutcome::Allow,
                        code: None,
                        reason: req.reason.clone(),
                        action_id: Some(req.action_id.clone()),
                        observation_id: req.observation_id.clone(),
                        args_sha256: Some(args_sha.clone()),
                        evidence_sha256: evidence_hash,
                    })?;
                    let result = ActionResult {
                        action_id: req.action_id.clone(),
                        state: ActionState::Succeeded,
                        decision: PolicyDecision::Allow,
                        scope: Some(scope_name),
                        approval_id: None,
                        args_sha256: Some(args_sha),
                        hit_element: exec.hit_element,
                        pre_observation_id: req.observation_id.clone(),
                        post_observation: exec.post_observation,
                        terminal: None,
                        reconciliation: None,
                        error: None,
                        audit_entry_hash: Some(audit.entry_hash),
                    };
                    let serialized =
                        serde_json::to_string(&result).unwrap_or_else(|_| "{}".to_string());
                    self.journal.record_result(
                        &req.action_id,
                        JournalStatus::Succeeded,
                        Some(&serialized),
                    )?;
                    Ok(result)
                }
                Err(DeskError::Protocol { code, message }) => {
                    let audit = self.journal.append_audit_event(&NewAuditEvent {
                        session_id: session_id.to_string(),
                        caller: session.caller.clone(),
                        bot_id: None,
                        event_type: AuditEventType::ActionFinished,
                        plane: Some(AuditPlane::Browser),
                        action_type: Some(req.action_type.as_str().to_string()),
                        scope: Some(scope_name.clone()),
                        outcome: AuditOutcome::Block,
                        code: Some(code.as_str().to_string()),
                        reason: Some(message.clone()),
                        action_id: Some(req.action_id.clone()),
                        observation_id: req.observation_id.clone(),
                        args_sha256: Some(args_sha.clone()),
                        evidence_sha256: None,
                    })?;
                    let result = self.denied_result(
                        req,
                        &scope_name,
                        &args_sha,
                        ActionState::Denied,
                        code,
                        &message,
                        Some(audit.entry_hash),
                    );
                    let serialized =
                        serde_json::to_string(&result).unwrap_or_else(|_| "{}".to_string());
                    self.journal.record_result(
                        &req.action_id,
                        JournalStatus::Failed,
                        Some(&serialized),
                    )?;
                    Ok(result)
                }
                Err(err) => {
                    self.journal
                        .record_result(&req.action_id, JournalStatus::Failed, None)?;
                    Err(err)
                }
            };
        }

        // Dispatch to platform adapter
        match self.adapter.execute_computer_action(req) {
            Ok(exec) => {
                let evidence_hash = exec
                    .post_observation
                    .as_ref()
                    .map(|o| o.screen_hash.clone());
                if let Some(post) = &exec.post_observation {
                    self.observations
                        .insert(post.observation_id.clone(), post.clone());
                }
                let audit = self.journal.append_audit_event(&NewAuditEvent {
                    session_id: session_id.to_string(),
                    caller: session.caller.clone(),
                    bot_id: None,
                    event_type: AuditEventType::ActionFinished,
                    plane: Some(req.plane.into()),
                    action_type: Some(req.action_type.as_str().to_string()),
                    scope: Some(scope_name.clone()),
                    outcome: AuditOutcome::Allow,
                    code: None,
                    reason: req.reason.clone(),
                    action_id: Some(req.action_id.clone()),
                    observation_id: req.observation_id.clone(),
                    args_sha256: Some(args_sha.clone()),
                    evidence_sha256: evidence_hash,
                })?;

                let result = ActionResult {
                    action_id: req.action_id.clone(),
                    state: ActionState::Succeeded,
                    decision: PolicyDecision::Allow,
                    scope: Some(scope_name),
                    approval_id: None,
                    args_sha256: Some(args_sha),
                    hit_element: exec.hit_element,
                    pre_observation_id: req.observation_id.clone(),
                    post_observation: exec.post_observation,
                    terminal: None,
                    reconciliation: None,
                    error: None,
                    audit_entry_hash: Some(audit.entry_hash),
                };

                let serialized =
                    serde_json::to_string(&result).unwrap_or_else(|_| "{}".to_string());
                self.journal.record_result(
                    &req.action_id,
                    JournalStatus::Succeeded,
                    Some(&serialized),
                )?;

                Ok(result)
            }
            Err(DeskError::SimulatedCrashInFlight) => {
                // Leave journal row in `in_flight` so startup recovery transitions it to `uncertain`.
                Err(DeskError::SimulatedCrashInFlight)
            }
            Err(err) => {
                self.journal
                    .record_result(&req.action_id, JournalStatus::Failed, None)?;
                Err(err)
            }
        }
    }

    /// Runs startup recovery, marking any `in_flight` journal entries as `uncertain`.
    pub fn recover_in_flight(&mut self) -> Result<Vec<String>, DeskError> {
        Ok(self.journal.mark_uncertain_on_recovery()?)
    }

    /// Reconciles an `uncertain` action using fresh observation evidence.
    pub fn reconcile_action(
        &mut self,
        session_id: &str,
        action_id: &str,
        effect: ReconciliationEffect,
        evidence_obs_ids: &[String],
    ) -> Result<(), DeskError> {
        let caller = self
            .sessions
            .get(session_id)
            .map_or_else(|| "recovery".to_string(), |s| s.caller.clone());
        self.journal
            .reconcile_uncertain(action_id, effect, evidence_obs_ids)?;
        self.journal.append_audit_event(&NewAuditEvent {
            session_id: session_id.to_string(),
            caller,
            bot_id: None,
            event_type: AuditEventType::ActionReconciled,
            plane: Some(AuditPlane::Control),
            action_type: None,
            scope: None,
            outcome: AuditOutcome::Modify,
            code: None,
            reason: Some(format!("reconciled uncertain action as {effect:?}")),
            action_id: Some(action_id.to_string()),
            observation_id: evidence_obs_ids.first().cloned(),
            args_sha256: None,
            evidence_sha256: None,
        })?;
        Ok(())
    }

    fn validate_session(&self, session_id: &str) -> Result<&Session, DeskError> {
        let Some(session) = self.sessions.get(session_id) else {
            return Err(DeskError::protocol(
                ErrorCode::DeskUnauthenticated,
                "unknown session_id",
            ));
        };
        if session.revoked
            || self.session_cancels.is_cancelled(session_id)
            || self.journal.is_session_revoked(session_id)?
        {
            return Err(DeskError::protocol(
                ErrorCode::DeskSessionRevoked,
                "session has been revoked",
            ));
        }
        if Utc::now() > session.expires_at {
            return Err(DeskError::protocol(
                ErrorCode::DeskSessionExpired,
                "session has expired",
            ));
        }
        Ok(session)
    }

    #[allow(clippy::too_many_arguments)]
    fn denied_result(
        &self,
        req: &ActionRequest,
        scope_name: &str,
        args_sha: &str,
        state: ActionState,
        code: ErrorCode,
        message: &str,
        audit_entry_hash: Option<String>,
    ) -> ActionResult {
        ActionResult {
            action_id: req.action_id.clone(),
            state,
            decision: PolicyDecision::Deny,
            scope: Some(scope_name.to_string()),
            approval_id: None,
            args_sha256: Some(args_sha.to_string()),
            hit_element: None,
            pre_observation_id: req.observation_id.clone(),
            post_observation: None,
            terminal: None,
            reconciliation: None,
            error: Some(ActionError {
                code,
                message: message.to_string(),
            }),
            audit_entry_hash,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approval_authority_enforces_exact_args_and_single_use() {
        let auth = ApprovalAuthority::new([7u8; 32]);
        let args_a = canonical_args_sha256(&serde_json::json!({"x": 10, "y": 20}));
        let args_b = canonical_args_sha256(&serde_json::json!({"x": 10, "y": 21}));

        let binding_a = ApprovalBinding {
            action_type: ActionType::PointerClick,
            args_sha256: &args_a,
            observation_id: Some("obs_1"),
            session_id: "ses_1",
        };
        let binding_b = ApprovalBinding {
            action_type: ActionType::PointerClick,
            args_sha256: &args_b,
            observation_id: Some("obs_1"),
            session_id: "ses_1",
        };

        let token = auth.mint(&binding_a, Duration::seconds(60));

        // Mutated args must fail
        assert_eq!(
            auth.verify_and_consume(&token, &binding_b, Utc::now()),
            Err(ErrorCode::DeskApprovalInvalid)
        );

        // Exact args succeed once
        assert_eq!(
            auth.verify_and_consume(&token, &binding_a, Utc::now()),
            Ok(())
        );

        // Replay must fail
        assert_eq!(
            auth.verify_and_consume(&token, &binding_a, Utc::now()),
            Err(ErrorCode::DeskApprovalInvalid)
        );
    }

    #[test]
    fn approval_authority_rejects_expired_token() {
        let auth = ApprovalAuthority::new([9u8; 32]);
        let args = canonical_args_sha256(&serde_json::json!({"cmd": "ls"}));
        let binding = ApprovalBinding {
            action_type: ActionType::TerminalExec,
            args_sha256: &args,
            observation_id: None,
            session_id: "ses_1",
        };
        let token = auth.mint(&binding, Duration::seconds(10));
        let future = Utc::now() + Duration::seconds(30);
        assert_eq!(
            auth.verify_and_consume(&token, &binding, future),
            Err(ErrorCode::DeskApprovalExpired)
        );
    }
}
