//! Shared cross-platform conformance suite runnable against any `ConformanceAdapter`.

use std::time::Instant;

use chrono::Duration;
use vanta_desk_journal::{ActionJournal, JournalStatus};
use vanta_desk_protocol::{
    ActionRequest, ActionState, ActionTarget, ActionType, CapabilityScope, CoordinateSpace,
    ErrorCode, Plane, ReconciliationEffect, ScopeState, SensitiveState, canonical_args_sha256,
};

use crate::{
    ApprovalAuthority, ApprovalBinding, ComputerAdapter, DeskError, DeskRuntime, FreshnessPolicy,
    Session,
};

/// Fault-injection hooks implemented by test/mock adapters to exercise all conformance scenarios.
pub trait ConformanceAdapter: ComputerAdapter {
    /// Resets the adapter to its clean baseline state before each test case.
    fn reset(&self);
    /// Simulates a focus change to a different window.
    fn simulate_focus_change(&self);
    /// Simulates a pixel/frame mutation without changing window focus.
    fn simulate_screen_mutation(&self);
    /// Simulates a sensitive surface (e.g., password field or protected app).
    fn set_sensitive_state(&self, state: SensitiveState);
    /// Instructs the adapter to simulate a crash mid-flight on the next action.
    fn arm_crash_in_flight(&self);
    /// Returns the baseline clickable element ref in this adapter.
    fn primary_button_ref(&self) -> String;
    /// Returns the baseline password input element ref in this adapter.
    fn password_field_ref(&self) -> String;
}

/// Outcome of a single conformance test case.
#[derive(Debug, Clone)]
pub struct ConformanceCaseResult {
    pub name: String,
    pub passed: bool,
    pub detail: String,
    pub duration_ms: u128,
}

/// Aggregate result of running the conformance suite.
#[derive(Debug, Clone)]
pub struct ConformanceReport {
    pub backend: String,
    pub cases: Vec<ConformanceCaseResult>,
}

impl ConformanceReport {
    /// Returns true if every conformance case passed.
    #[must_use]
    pub fn all_passed(&self) -> bool {
        self.cases.iter().all(|c| c.passed)
    }

    /// Number of passed cases.
    #[must_use]
    pub fn passed_count(&self) -> usize {
        self.cases.iter().filter(|c| c.passed).count()
    }
}

fn new_runtime<A: ConformanceAdapter>(adapter: A) -> DeskRuntime<A> {
    let journal = ActionJournal::open_in_memory().expect("in-memory sqlite journal");
    let approvals = ApprovalAuthority::new([0x42; 32]);
    let mut rt = DeskRuntime::new(adapter, journal, approvals, FreshnessPolicy::default());

    let mut session = Session::new("ses_conf", "conformance-runner", Duration::hours(1));
    session.set_scope(CapabilityScope::DeskScreenObserve, ScopeState::Allow);
    session.set_scope(CapabilityScope::DeskAccessibilityRead, ScopeState::Allow);
    session.set_scope(CapabilityScope::DeskInputPointer, ScopeState::Allow);
    session.set_scope(CapabilityScope::DeskInputKeyboard, ScopeState::Ask);
    rt.register_session(session).expect("register session");
    rt
}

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

/// Runs the full Slice 0 conformance suite against `factory()`.
pub fn run_conformance_suite<A, F>(factory: F) -> ConformanceReport
where
    A: ConformanceAdapter,
    F: Fn() -> A,
{
    let probe = factory();
    let backend = format!("{:?}", probe.backend_kind());
    let mut cases = Vec::new();

    // 1. Observe returns valid snapshot
    cases.push(run_case("observe_returns_valid_snapshot", || {
        let mut rt = new_runtime(factory());
        let obs = rt.observe("ses_conf").map_err(|e| e.to_string())?;
        if obs.displays.is_empty() || obs.windows.is_empty() || obs.accessibility_tree.is_none() {
            return Err("observation missing displays, windows, or accessibility_tree".to_string());
        }
        Ok(format!(
            "captured {} ({} displays, {} windows)",
            obs.observation_id,
            obs.displays.len(),
            obs.windows.len()
        ))
    }));

    // 2. Element click succeeds
    cases.push(run_case("element_click_succeeds", || {
        let mut rt = new_runtime(factory());
        let obs = rt.observe("ses_conf").map_err(|e| e.to_string())?;
        let btn = rt.adapter().primary_button_ref();
        let res = rt
            .act(
                "ses_conf",
                &ActionRequest {
                    action_id: "act_click_1".to_string(),
                    plane: Plane::Computer,
                    action_type: ActionType::PointerClick,
                    observation_id: Some(obs.observation_id),
                    target: Some(ActionTarget::Element { element_ref: btn }),
                    args: serde_json::json!({"button": "left"}),
                    approval_token: None,
                    reason: Some("click primary button".to_string()),
                    timeout_ms: Some(5000),
                },
            )
            .map_err(|e| e.to_string())?;
        if res.state != ActionState::Succeeded {
            return Err(format!("expected Succeeded, got {:?}", res.state));
        }
        Ok("element click executed and journaled".to_string())
    }));

    // 3. Point click coordinate space validation
    cases.push(run_case("point_click_coordinate_space_validated", || {
        let mut rt = new_runtime(factory());
        let obs = rt.observe("ses_conf").map_err(|e| e.to_string())?;
        let wrong_space = match obs.coordinate_space {
            CoordinateSpace::LogicalPx => CoordinateSpace::PhysicalPx,
            CoordinateSpace::PhysicalPx => CoordinateSpace::LogicalPx,
        };
        let res = rt
            .act(
                "ses_conf",
                &ActionRequest {
                    action_id: "act_coord_mismatch".to_string(),
                    plane: Plane::Computer,
                    action_type: ActionType::PointerClick,
                    observation_id: Some(obs.observation_id),
                    target: Some(ActionTarget::Point {
                        x: 150.0,
                        y: 140.0,
                        coordinate_space: wrong_space,
                        display_id: None,
                    }),
                    args: serde_json::json!({"button": "left"}),
                    approval_token: None,
                    reason: None,
                    timeout_ms: None,
                },
            )
            .map_err(|e| e.to_string())?;
        let code = res.error.as_ref().map(|e| e.code);
        if code != Some(ErrorCode::DeskCoordinateSpaceMismatch) {
            return Err(format!(
                "expected DESK_COORDINATE_SPACE_MISMATCH, got {code:?}"
            ));
        }
        Ok("coordinate space mismatch rejected".to_string())
    }));

    // 4. Stale focus rejected
    cases.push(run_case("stale_focus_rejected", || {
        let mut rt = new_runtime(factory());
        let obs = rt.observe("ses_conf").map_err(|e| e.to_string())?;
        rt.adapter().simulate_focus_change();
        let btn = rt.adapter().primary_button_ref();
        let res = rt
            .act(
                "ses_conf",
                &ActionRequest {
                    action_id: "act_stale_focus".to_string(),
                    plane: Plane::Computer,
                    action_type: ActionType::PointerClick,
                    observation_id: Some(obs.observation_id),
                    target: Some(ActionTarget::Element { element_ref: btn }),
                    args: serde_json::json!({"button": "left"}),
                    approval_token: None,
                    reason: None,
                    timeout_ms: None,
                },
            )
            .map_err(|e| e.to_string())?;
        let code = res.error.as_ref().map(|e| e.code);
        if res.state != ActionState::RejectedStale || code != Some(ErrorCode::DeskObservationStale)
        {
            return Err(format!(
                "expected RejectedStale/DESK_OBSERVATION_STALE, got {:?}/{code:?}",
                res.state
            ));
        }
        Ok("stale focused window rejected before dispatch".to_string())
    }));

    // 5. Stale screen hash rejected on point target
    cases.push(run_case("stale_screen_hash_rejected", || {
        let mut rt = new_runtime(factory());
        let obs = rt.observe("ses_conf").map_err(|e| e.to_string())?;
        rt.adapter().simulate_screen_mutation();
        let res = rt
            .act(
                "ses_conf",
                &ActionRequest {
                    action_id: "act_stale_pixels".to_string(),
                    plane: Plane::Computer,
                    action_type: ActionType::PointerClick,
                    observation_id: Some(obs.observation_id),
                    target: Some(ActionTarget::Point {
                        x: 150.0,
                        y: 140.0,
                        coordinate_space: obs.coordinate_space,
                        display_id: None,
                    }),
                    args: serde_json::json!({"button": "left"}),
                    approval_token: None,
                    reason: None,
                    timeout_ms: None,
                },
            )
            .map_err(|e| e.to_string())?;
        let code = res.error.as_ref().map(|e| e.code);
        if code != Some(ErrorCode::DeskObservationStale) {
            return Err(format!("expected DESK_OBSERVATION_STALE, got {code:?}"));
        }
        Ok("mutated screen_hash rejected".to_string())
    }));

    // 6. Expired observation rejected
    cases.push(run_case("expired_observation_rejected", || {
        let mut rt = new_runtime(factory());
        let mut obs = rt.observe("ses_conf").map_err(|e| e.to_string())?;
        obs.captured_at -= Duration::seconds(120);
        obs.expires_at = Some(obs.captured_at + Duration::seconds(30));
        obs.observation_id = "obs_expired".to_string();
        rt.cache_observation(obs);
        let btn = rt.adapter().primary_button_ref();
        let res = rt
            .act(
                "ses_conf",
                &ActionRequest {
                    action_id: "act_expired".to_string(),
                    plane: Plane::Computer,
                    action_type: ActionType::PointerClick,
                    observation_id: Some("obs_expired".to_string()),
                    target: Some(ActionTarget::Element { element_ref: btn }),
                    args: serde_json::json!({"button": "left"}),
                    approval_token: None,
                    reason: None,
                    timeout_ms: None,
                },
            )
            .map_err(|e| e.to_string())?;
        let code = res.error.as_ref().map(|e| e.code);
        if code != Some(ErrorCode::DeskObservationExpired) {
            return Err(format!("expected DESK_OBSERVATION_EXPIRED, got {code:?}"));
        }
        Ok("expired observation rejected".to_string())
    }));

    // 7. Missing observation citation rejected
    cases.push(run_case("missing_observation_rejected", || {
        let mut rt = new_runtime(factory());
        let res = rt
            .act(
                "ses_conf",
                &ActionRequest {
                    action_id: "act_no_obs".to_string(),
                    plane: Plane::Computer,
                    action_type: ActionType::PointerClick,
                    observation_id: None,
                    target: None,
                    args: serde_json::json!({"button": "left"}),
                    approval_token: None,
                    reason: None,
                    timeout_ms: None,
                },
            )
            .map_err(|e| e.to_string())?;
        let code = res.error.as_ref().map(|e| e.code);
        if code != Some(ErrorCode::DeskObservationRequired) {
            return Err(format!("expected DESK_OBSERVATION_REQUIRED, got {code:?}"));
        }
        Ok("missing observation_id rejected".to_string())
    }));

    // 8. Password field guarded
    cases.push(run_case("password_field_guarded", || {
        let mut rt = new_runtime(factory());
        let obs = rt.observe("ses_conf").map_err(|e| e.to_string())?;
        let pw_ref = rt.adapter().password_field_ref();
        let res = rt
            .act(
                "ses_conf",
                &ActionRequest {
                    action_id: "act_pw".to_string(),
                    plane: Plane::Computer,
                    action_type: ActionType::PointerClick,
                    observation_id: Some(obs.observation_id),
                    target: Some(ActionTarget::Element {
                        element_ref: pw_ref,
                    }),
                    args: serde_json::json!({"button": "left"}),
                    approval_token: None,
                    reason: None,
                    timeout_ms: None,
                },
            )
            .map_err(|e| e.to_string())?;
        let code = res.error.as_ref().map(|e| e.code);
        if code != Some(ErrorCode::DeskSensitiveSurface) {
            return Err(format!("expected DESK_SENSITIVE_SURFACE, got {code:?}"));
        }
        Ok("password element blocked by sensitive-surface guard".to_string())
    }));

    // 9. Protected app guarded
    cases.push(run_case("protected_app_guarded", || {
        let mut rt = new_runtime(factory());
        let obs = rt.observe("ses_conf").map_err(|e| e.to_string())?;
        rt.adapter()
            .set_sensitive_state(SensitiveState::ProtectedAppFocused);
        let btn = rt.adapter().primary_button_ref();
        let res = rt
            .act(
                "ses_conf",
                &ActionRequest {
                    action_id: "act_protected".to_string(),
                    plane: Plane::Computer,
                    action_type: ActionType::PointerClick,
                    observation_id: Some(obs.observation_id),
                    target: Some(ActionTarget::Element { element_ref: btn }),
                    args: serde_json::json!({"button": "left"}),
                    approval_token: None,
                    reason: None,
                    timeout_ms: None,
                },
            )
            .map_err(|e| e.to_string())?;
        let code = res.error.as_ref().map(|e| e.code);
        if code != Some(ErrorCode::DeskSensitiveSurface) {
            return Err(format!("expected DESK_SENSITIVE_SURFACE, got {code:?}"));
        }
        Ok("protected app blocked by sensitive-surface guard".to_string())
    }));

    // 10. Exact-argument approval enforced
    cases.push(run_case("exact_arg_approval_enforced", || {
        let mut rt = new_runtime(factory());
        let obs = rt.observe("ses_conf").map_err(|e| e.to_string())?;
        let args = serde_json::json!({"text": "hello world"});
        let req_no_token = ActionRequest {
            action_id: "act_type_1".to_string(),
            plane: Plane::Computer,
            action_type: ActionType::TextType,
            observation_id: Some(obs.observation_id.clone()),
            target: None,
            args: args.clone(),
            approval_token: None,
            reason: Some("type greeting".to_string()),
            timeout_ms: None,
        };
        let awaiting = rt
            .act("ses_conf", &req_no_token)
            .map_err(|e| e.to_string())?;
        if awaiting.state != ActionState::AwaitingApproval {
            return Err(format!(
                "expected AwaitingApproval, got {:?}",
                awaiting.state
            ));
        }

        let binding = ApprovalBinding {
            action_type: ActionType::TextType,
            args_sha256: &canonical_args_sha256(&args),
            observation_id: Some(&obs.observation_id),
            session_id: "ses_conf",
        };
        let token = rt.approvals().mint(&binding, Duration::seconds(120));

        // Mutated args with valid token must fail
        let mut mutated = req_no_token.clone();
        mutated.action_id = "act_type_mutated".to_string();
        mutated.args = serde_json::json!({"text": "rm -rf /"});
        mutated.approval_token = Some(token.clone());
        let rejected = rt.act("ses_conf", &mutated).map_err(|e| e.to_string())?;
        if rejected.error.as_ref().map(|e| e.code) != Some(ErrorCode::DeskApprovalInvalid) {
            return Err("mutated args with approval token were not rejected".to_string());
        }

        // Exact args with token succeed
        let mut approved = req_no_token;
        approved.approval_token = Some(token);
        let ok = rt.act("ses_conf", &approved).map_err(|e| e.to_string())?;
        if ok.state != ActionState::Succeeded {
            return Err(format!("approved action did not succeed: {:?}", ok.state));
        }
        Ok("exact-arg approval required, mutated args rejected, exact match succeeded".to_string())
    }));

    // 11. Revoked session refused immediately
    cases.push(run_case("revoked_session_refused", || {
        let mut rt = new_runtime(factory());
        let obs = rt.observe("ses_conf").map_err(|e| e.to_string())?;
        rt.revoke_session("ses_conf").map_err(|e| e.to_string())?;
        let res = rt
            .act(
                "ses_conf",
                &ActionRequest {
                    action_id: "act_after_revoke".to_string(),
                    plane: Plane::Computer,
                    action_type: ActionType::PointerClick,
                    observation_id: Some(obs.observation_id),
                    target: None,
                    args: serde_json::json!({"button": "left"}),
                    approval_token: None,
                    reason: None,
                    timeout_ms: None,
                },
            )
            .map_err(|e| e.to_string())?;
        let code = res.error.as_ref().map(|e| e.code);
        if code != Some(ErrorCode::DeskSessionRevoked) {
            return Err(format!("expected DESK_SESSION_REVOKED, got {code:?}"));
        }
        Ok("revoked session refused immediately".to_string())
    }));

    // 12. Crash in flight becomes uncertain and reconciles without replay
    cases.push(run_case(
        "crash_in_flight_becomes_uncertain_and_reconciles",
        || {
            let mut rt = new_runtime(factory());
            let obs = rt.observe("ses_conf").map_err(|e| e.to_string())?;
            let btn = rt.adapter().primary_button_ref();
            rt.adapter().arm_crash_in_flight();

            let err = rt.act(
                "ses_conf",
                &ActionRequest {
                    action_id: "act_crash_1".to_string(),
                    plane: Plane::Computer,
                    action_type: ActionType::PointerClick,
                    observation_id: Some(obs.observation_id),
                    target: Some(ActionTarget::Element { element_ref: btn }),
                    args: serde_json::json!({"button": "left"}),
                    approval_token: None,
                    reason: Some("crash test".to_string()),
                    timeout_ms: None,
                },
            );
            if !matches!(err, Err(DeskError::SimulatedCrashInFlight)) {
                return Err("expected SimulatedCrashInFlight".to_string());
            }

            let recovered = rt.recover_in_flight().map_err(|e| e.to_string())?;
            if recovered != vec!["act_crash_1".to_string()] {
                return Err(format!(
                    "expected act_crash_1 in recovery list, got {recovered:?}"
                ));
            }
            let entry = rt
                .journal()
                .get_entry("act_crash_1")
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "missing journal entry".to_string())?;
            if entry.status != JournalStatus::Uncertain {
                return Err(format!("expected Uncertain, got {:?}", entry.status));
            }

            let fresh = rt.observe("ses_conf").map_err(|e| e.to_string())?;
            rt.reconcile_action(
                "ses_conf",
                "act_crash_1",
                ReconciliationEffect::Applied,
                &[fresh.observation_id],
            )
            .map_err(|e| e.to_string())?;

            let reconciled = rt
                .journal()
                .get_entry("act_crash_1")
                .map_err(|e| e.to_string())?
                .ok_or_else(|| "missing reconciled entry".to_string())?;
            if reconciled.status != JournalStatus::Reconciled {
                return Err(format!("expected Reconciled, got {:?}", reconciled.status));
            }
            Ok("in_flight -> uncertain -> reconciled via fresh observation".to_string())
        },
    ));

    // 13. Audit chain verifies end-to-end
    cases.push(run_case("audit_chain_verifies_end_to_end", || {
        let mut rt = new_runtime(factory());
        let obs = rt.observe("ses_conf").map_err(|e| e.to_string())?;
        let btn = rt.adapter().primary_button_ref();
        let _ = rt
            .act(
                "ses_conf",
                &ActionRequest {
                    action_id: "act_audit_1".to_string(),
                    plane: Plane::Computer,
                    action_type: ActionType::PointerClick,
                    observation_id: Some(obs.observation_id),
                    target: Some(ActionTarget::Element { element_ref: btn }),
                    args: serde_json::json!({"button": "left"}),
                    approval_token: None,
                    reason: Some("audit chain check".to_string()),
                    timeout_ms: None,
                },
            )
            .map_err(|e| e.to_string())?;
        let verify = rt
            .journal()
            .verify_audit_chain()
            .map_err(|e| e.to_string())?;
        if verify.verified_count < 3 {
            return Err(format!(
                "expected at least 3 audit events, got {}",
                verify.verified_count
            ));
        }
        Ok(format!(
            "verified {} hash-chained audit events (head {}..)",
            verify.verified_count,
            &verify.head_hash[..12]
        ))
    }));

    ConformanceReport { backend, cases }
}
