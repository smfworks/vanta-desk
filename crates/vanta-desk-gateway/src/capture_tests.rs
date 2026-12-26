use super::*;
use crate::rpc::dispatch_with_operator_token;
use std::sync::atomic::AtomicUsize;
use vanta_desk_core::{
    ActionExecution, ApprovalAuthority, CapturePermit, DeskError, FreshnessPolicy, Session,
};
use vanta_desk_journal::ActionJournal;
use vanta_desk_mock::MockComputerAdapter;
use vanta_desk_protocol::{BackendKind, CapabilityScope, ErrorCode, ScopeState, SensitiveState};

#[derive(Default)]
struct MissingEvidence {
    captures: AtomicUsize,
    cancel: Mutex<Option<vanta_desk_core::SessionCancelHandle>>,
}
impl ComputerAdapter for MissingEvidence {
    fn backend_kind(&self) -> BackendKind {
        BackendKind::WaylandPortal
    }
    fn observe(&self, _: &str) -> Result<Observation, DeskError> {
        Err(DeskError::protocol(
            ErrorCode::DeskSensitiveSurface,
            vanta_desk_core::MISSING_ACCESSIBILITY,
        ))
    }
    fn observe_approved(&self, id: &str, _: CapturePermit) -> Result<Observation, DeskError> {
        if let Some(handle) = self.cancel.lock().unwrap().take() {
            handle.cancel();
        }
        self.captures.fetch_add(1, Ordering::SeqCst);
        let mut obs = MockComputerAdapter::new().observe(id)?;
        obs.sensitive_state = SensitiveState::Unknown;
        Ok(obs)
    }
    fn execute_computer_action(&self, _: &ActionRequest) -> Result<ActionExecution, DeskError> {
        unreachable!()
    }
    fn release_all(&self) -> Result<(), DeskError> {
        Ok(())
    }
}

type State = GatewayState<MissingEvidence>;
fn setup(journal: ActionJournal) -> (State, String) {
    let mut runtime = DeskRuntime::new(
        MissingEvidence::default(),
        journal,
        ApprovalAuthority::new([2; 32]),
        FreshnessPolicy::default(),
    );
    let mut session = Session::new("test", "agent", chrono::Duration::minutes(2));
    session.set_scope(CapabilityScope::DeskScreenObserve, ScopeState::Allow);
    runtime.register_session(session).unwrap();
    let mut state = GatewayState::new(runtime, "linux");
    let operator = generate_gateway_token().unwrap();
    state.configure_operator("gateway", operator.clone());
    (state, operator)
}

fn request(state: &mut State) -> Value {
    dispatch_rpc(state,br#"{"jsonrpc":"2.0","method":"desk.observe","params":{"session_id":"test","approved":true}}"#)
}
fn pending(state: &mut State) -> String {
    let result = request(state);
    assert!(result["result"].get("frame").is_none());
    result["result"]["approval_card"]["approval_id"]
        .as_str()
        .unwrap()
        .to_owned()
}
fn resolve(state: &mut State, id: &str, decision: &str, secret: Option<&str>) -> Value {
    let body = json!({"jsonrpc":"2.0","method":"desk.approvals.resolve","params":{
        "approval_id":id,"decision":decision,"execute":true,"approver":"capture-operator","session_id":"other"
    }});
    dispatch_with_operator_token(state, body.to_string().as_bytes(), secret)
}

#[test]
fn only_operator_can_capture_once_for_original_session() {
    let (mut state, secret) = setup(ActionJournal::open_in_memory().unwrap());
    let id = pending(&mut state);
    for credential in [None, Some("gateway"), Some("wrong")] {
        assert!(resolve(&mut state, &id, "approve", credential)["error"].is_object());
    }
    assert_eq!(state.runtime.adapter().captures.load(Ordering::SeqCst), 0);
    let result = resolve(&mut state, &id, "approve", Some(&secret));
    let obs = &result["result"]["observation"];
    assert_eq!(obs["session_id"], "test");
    assert!(obs.get("accessibility_tree").is_none());
    assert!(
        state
            .runtime
            .get_observation(obs["observation_id"].as_str().unwrap())
            .is_none()
    );
    assert!(state.last_observation.is_none());
    assert!(resolve(&mut state, &id, "approve", Some(&secret))["error"].is_object());
    assert_ne!(pending(&mut state), id);
    assert_eq!(state.runtime.adapter().captures.load(Ordering::SeqCst), 1);
    assert_eq!(
        state
            .runtime
            .journal()
            .verify_audit_chain()
            .unwrap()
            .verified_count,
        5
    );
}

#[test]
fn denied_expired_revoked_stopped_or_disabled_cannot_capture() {
    for case in [
        "deny",
        "expire",
        "revoke",
        "stop",
        "disabled",
        "same credential",
    ] {
        let (mut state, secret) = setup(ActionJournal::open_in_memory().unwrap());
        let id = pending(&mut state);
        match case {
            "deny" => {
                assert!(resolve(&mut state, &id, "deny", Some(&secret))["result"].is_object())
            }
            "expire" => {
                state.approvals.get_mut(&id).unwrap().expires_at =
                    Utc::now() - chrono::Duration::seconds(1)
            }
            "revoke" => state.runtime.revoke_session("test").unwrap(),
            "stop" => state.runtime.trigger_emergency_stop().unwrap(),
            "disabled" => state.configure_operator("gateway", String::new()),
            _ => state.configure_operator(&secret, secret.clone()),
        }
        assert!(
            resolve(&mut state, &id, "approve", Some(&secret))["error"].is_object(),
            "{case}"
        );
        assert_eq!(state.runtime.adapter().captures.load(Ordering::SeqCst), 0);
        if !matches!(case, "deny" | "expire") {
            assert!(request(&mut state)["error"].is_object());
        }
    }
}

#[test]
fn failed_grant_audit_blocks_capture() {
    let file = tempfile::NamedTempFile::new().unwrap();
    let (mut state, secret) = setup(ActionJournal::open(file.path()).unwrap());
    let id = pending(&mut state);
    rusqlite::Connection::open(file.path()).unwrap().execute_batch(
        "CREATE TRIGGER fail_write BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'audit unavailable'); END;"
    ).unwrap();
    assert!(resolve(&mut state, &id, "approve", Some(&secret))["error"].is_object());
    assert_eq!(state.runtime.adapter().captures.load(Ordering::SeqCst), 0);
}

#[test]
fn revocation_during_capture_discards_frame() {
    let (mut state, secret) = setup(ActionJournal::open_in_memory().unwrap());
    let id = pending(&mut state);
    *state.runtime.adapter().cancel.lock().unwrap() =
        Some(state.runtime.session_cancel_handle("test").unwrap());
    let result = resolve(&mut state, &id, "approve", Some(&secret));
    assert!(result["error"].is_object());
    assert!(result.get("result").is_none());
    assert!(state.last_observation.is_none());
    assert!(resolve(&mut state, &id, "approve", Some(&secret))["error"].is_object());
}

#[test]
fn changed_binding_cannot_capture() {
    let (mut state, secret) = setup(ActionJournal::open_in_memory().unwrap());
    let id = pending(&mut state);
    state.approvals.get_mut(&id).unwrap().args_sha256.clear();
    assert!(resolve(&mut state, &id, "approve", Some(&secret))["error"].is_object());
    assert_eq!(state.runtime.adapter().captures.load(Ordering::SeqCst), 0);
}
