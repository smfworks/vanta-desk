//! `vanta.desk/v1` JSON-RPC 2.0 request dispatcher for the loopback gateway daemon.

use std::collections::HashMap;
use std::env;

use chrono::{Duration as ChronoDuration, Utc};
use serde_json::{Value, json};
use uuid::Uuid;
use vanta_desk_core::{ApprovalBinding, ComputerAdapter};
use vanta_desk_journal::NewAuditEvent;
use vanta_desk_protocol::{
    ActionRequest, ActionState, ActionType, AuditEventType, AuditOutcome, AuditPlane,
    CapabilityScope, PROTOCOL_VERSION, Plane, ScopeState, canonical_args_sha256,
};

use crate::{ApprovalCard, ApprovalStatus, GatewayState};

const ERR_PARSE: i64 = -32700;
const ERR_INVALID_REQUEST: i64 = -32600;
const ERR_METHOD_NOT_FOUND: i64 = -32601;
const ERR_INVALID_PARAMS: i64 = -32602;
const ERR_INTERNAL: i64 = -32603;

fn rpc_ok(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn rpc_err(id: Value, code: i64, message: impl Into<String>, data: Option<Value>) -> Value {
    let mut err = json!({
        "code": code,
        "message": message.into(),
    });
    if let Some(d) = data {
        err["data"] = d;
    }
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": err,
    })
}

/// Dispatches a raw JSON-RPC 2.0 request body against `GatewayState`.
pub fn dispatch_rpc<A: ComputerAdapter>(state: &mut GatewayState<A>, body: &[u8]) -> Value {
    dispatch_with_operator_token(state, body, None)
}
/// Dispatch after gateway authentication, verifying the separate operator credential.
pub fn dispatch_with_operator_token<A: ComputerAdapter>(
    state: &mut GatewayState<A>,
    body: &[u8],
    secret: Option<&str>,
) -> Value {
    let payload: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(e) => return rpc_err(Value::Null, ERR_PARSE, format!("invalid JSON: {e}"), None),
    };

    let id = payload.get("id").cloned().unwrap_or(Value::Null);
    if payload.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return rpc_err(id, ERR_INVALID_REQUEST, "jsonrpc must be '2.0'", None);
    }
    let Some(method) = payload.get("method").and_then(Value::as_str) else {
        return rpc_err(id, ERR_INVALID_REQUEST, "missing method", None);
    };
    let params = payload.get("params").cloned().unwrap_or_else(|| json!({}));

    match method {
        "desk.doctor" => handle_doctor(state, id),
        "desk.session.create" => handle_session_create(state, id, &params),
        "desk.session.list" => handle_session_list(state, id),
        "desk.session.revoke" => handle_session_revoke(state, id, &params),
        "desk.observe" => handle_observe(state, id, &params),
        "desk.act" => handle_act(state, id, &params),
        "desk.approvals.list" => handle_approvals_list(state, id, &params),
        "desk.approvals.resolve" => handle_approvals_resolve(state, id, &params, secret),
        "desk.audit.verify" => handle_audit_verify(state, id),
        other => rpc_err(
            id,
            ERR_METHOD_NOT_FOUND,
            format!("unknown method '{other}'"),
            None,
        ),
    }
}

fn handle_doctor<A: ComputerAdapter>(state: &GatewayState<A>, id: Value) -> Value {
    let pending_approvals = state
        .approvals
        .values()
        .filter(|c| c.status == ApprovalStatus::Pending)
        .count();
    let sessions_active = state.runtime.active_sessions().len();

    rpc_ok(
        id,
        json!({
            "protocol": PROTOCOL_VERSION,
            "version": env!("CARGO_PKG_VERSION"),
            "os": env::consts::OS,
            "arch": env::consts::ARCH,
            "adapter": state.adapter_label,
            "readiness": "ready",
            "sessions_active": sessions_active,
            "pending_approvals": pending_approvals,
        }),
    )
}

fn parse_scope(name: &str) -> Option<CapabilityScope> {
    CapabilityScope::all()
        .into_iter()
        .find(|s| s.as_str() == name)
}

fn parse_scope_state(name: &str) -> Option<ScopeState> {
    match name {
        "off" => Some(ScopeState::Off),
        "ask" => Some(ScopeState::Ask),
        "allow" => Some(ScopeState::Allow),
        _ => None,
    }
}

fn handle_session_create<A: ComputerAdapter>(
    state: &mut GatewayState<A>,
    id: Value,
    params: &Value,
) -> Value {
    let caller = params
        .get("caller")
        .and_then(Value::as_str)
        .unwrap_or("vanta-prime-gateway");
    let label = params.get("label").and_then(Value::as_str);
    let ttl_seconds = params
        .get("ttl_seconds")
        .and_then(Value::as_i64)
        .unwrap_or(1800)
        .clamp(30, 86_400);

    let mut scopes: HashMap<CapabilityScope, ScopeState> = HashMap::new();
    if let Some(obj) = params.get("scopes").and_then(Value::as_object) {
        for (k, v) in obj {
            let Some(scope) = parse_scope(k) else {
                return rpc_err(
                    id,
                    ERR_INVALID_PARAMS,
                    format!("unknown capability scope '{k}'"),
                    None,
                );
            };
            let Some(st_str) = v.as_str() else {
                return rpc_err(
                    id,
                    ERR_INVALID_PARAMS,
                    format!("scope '{k}' state must be 'off', 'ask', or 'allow'"),
                    None,
                );
            };
            let Some(st) = parse_scope_state(st_str) else {
                return rpc_err(
                    id,
                    ERR_INVALID_PARAMS,
                    format!("invalid scope state '{st_str}' for '{k}'"),
                    None,
                );
            };
            scopes.insert(scope, st);
        }
    }

    let scopes_json: HashMap<&'static str, ScopeState> =
        scopes.iter().map(|(k, v)| (k.as_str(), *v)).collect();
    match state.runtime.issue_session(
        caller,
        label.map(ToString::to_string),
        scopes,
        ChronoDuration::seconds(ttl_seconds),
    ) {
        Ok(issued) => {
            state.publish_event(
                "audit_event",
                json!({
                    "event": "session.created",
                    "session_id": issued.session_id,
                    "caller": caller,
                }),
            );
            rpc_ok(
                id,
                json!({
                    "session_id": issued.session_id,
                    "token": issued.token,
                    "caller": caller,
                    "scopes": scopes_json,
                    "expires_at": issued.expires_at,
                }),
            )
        }
        Err(e) => rpc_err(
            id,
            ERR_INTERNAL,
            e.to_string(),
            Some(json!({ "desk_code": e.code().as_str() })),
        ),
    }
}

/// Lists currently active sessions without exposing bearer tokens or token hashes.
fn handle_session_list<A: ComputerAdapter>(state: &GatewayState<A>, id: Value) -> Value {
    let active = state.runtime.active_sessions();
    let sessions: Vec<Value> = active
        .iter()
        .map(|session| {
            let scopes: std::collections::BTreeMap<&'static str, vanta_desk_protocol::ScopeState> =
                session
                    .scopes
                    .iter()
                    .map(|(scope, scope_state)| (scope.as_str(), *scope_state))
                    .collect();
            json!({
                "session_id": session.session_id,
                "caller": session.caller,
                "scopes": scopes,
                "expires_at": session.expires_at,
            })
        })
        .collect();
    rpc_ok(
        id,
        json!({
            "sessions": sessions,
            "sessions_active": active.len(),
        }),
    )
}

fn handle_session_revoke<A: ComputerAdapter>(
    state: &mut GatewayState<A>,
    id: Value,
    params: &Value,
) -> Value {
    let Some(session_id) = params.get("session_id").and_then(Value::as_str) else {
        return rpc_err(id, ERR_INVALID_PARAMS, "missing session_id", None);
    };

    match state.runtime.revoke_session(session_id) {
        Ok(()) => {
            let mut cancelled = 0usize;
            for card in state.approvals.values_mut() {
                if card.session_id == session_id && card.status == ApprovalStatus::Pending {
                    card.status = ApprovalStatus::Denied;
                    card.resolved_at = Some(Utc::now());
                    card.resolution_reason = Some("session revoked".to_string());
                    cancelled += 1;
                }
            }
            state.publish_event(
                "audit_event",
                json!({
                    "event": "session.revoked",
                    "session_id": session_id,
                    "cancelled_approvals": cancelled,
                }),
            );
            rpc_ok(
                id,
                json!({
                    "session_id": session_id,
                    "revoked": true,
                    "cancelled_approvals": cancelled,
                }),
            )
        }
        Err(e) => rpc_err(
            id,
            ERR_INTERNAL,
            e.to_string(),
            Some(json!({ "desk_code": e.code().as_str() })),
        ),
    }
}

fn resolve_session_id<A: ComputerAdapter>(
    state: &GatewayState<A>,
    params: &Value,
) -> Result<String, (i64, String)> {
    if let Some(sid) = params.get("session_id").and_then(Value::as_str) {
        return Ok(sid.to_string());
    }
    if let Some(tok) = params.get("session_token").and_then(Value::as_str) {
        return state
            .runtime
            .authenticate_token(tok)
            .map(|s| s.session_id)
            .map_err(|e| (ERR_INVALID_PARAMS, e.to_string()));
    }
    Err((
        ERR_INVALID_PARAMS,
        "missing session_id or session_token".to_string(),
    ))
}

fn request_capture<A: ComputerAdapter>(
    state: &mut GatewayState<A>,
    id: Value,
    session_id: String,
) -> Value {
    let now = Utc::now();
    let aid = format!("capture_{}", Uuid::new_v4().simple());
    let backend = state.runtime.adapter().backend_kind();
    let scope = CapabilityScope::DeskScreenObserve.as_str().to_owned();
    let digest = state.runtime.capture_digest(&session_id, &aid);
    let card = ApprovalCard {
        approval_id: aid.clone(),
        session_id: session_id.clone(),
        action_id: aid.clone(),
        action_type: "desk.observe".into(),
        plane: Plane::Computer,
        scope: scope.clone(),
        summary: format!(
            "Capture one full screen ({backend:?}) without accessibility evidence. Secrets may be visible."
        ),
        args_sha256: digest.clone(),
        observation_id: None,
        observation_hash: None,
        request: None,
        created_at: now,
        expires_at: now + ChronoDuration::seconds(60),
        status: ApprovalStatus::Pending,
        resolved_at: None,
        approver: None,
        resolution_reason: None,
    };
    if let Err(e) = state.runtime.journal().append_audit_event(&NewAuditEvent {
        session_id,
        caller: "gateway".into(),
        bot_id: None,
        event_type: AuditEventType::ApprovalRequested,
        plane: Some(AuditPlane::Computer),
        action_type: Some(card.action_type.clone()),
        scope: Some(scope),
        outcome: AuditOutcome::RequireApproval,
        code: None,
        reason: Some(card.summary.clone()),
        action_id: Some(aid.clone()),
        observation_id: None,
        args_sha256: Some(digest),
        evidence_sha256: None,
    }) {
        return rpc_err(id, ERR_INTERNAL, e.to_string(), None);
    }
    state.approvals.insert(aid, card.clone());
    state.publish_event("approval_requested", json!(card));
    rpc_ok(id, json!({"approval_card":card}))
}

fn handle_observe<A: ComputerAdapter>(
    state: &mut GatewayState<A>,
    id: Value,
    params: &Value,
) -> Value {
    let session_id = match resolve_session_id(state, params) {
        Ok(s) => s,
        Err((code, msg)) => return rpc_err(id, code, msg, None),
    };

    match state.runtime.observe(&session_id) {
        Err(vanta_desk_core::DeskError::Protocol {
            code: vanta_desk_protocol::ErrorCode::DeskSensitiveSurface,
            message,
        }) if message == vanta_desk_core::MISSING_ACCESSIBILITY
            && state.runtime.capture_operator_configured()
            && matches!(
                state.runtime.adapter().backend_kind(),
                vanta_desk_protocol::BackendKind::X11
                    | vanta_desk_protocol::BackendKind::WaylandPortal
            ) =>
        {
            request_capture(state, id, session_id)
        }
        Ok(obs) => {
            let obs_val = serde_json::to_value(&obs).unwrap_or_else(|_| json!({}));
            state.last_observation = Some(obs.clone());
            state.publish_event(
                "observation",
                json!({
                    "session_id": session_id,
                    "observation": obs_val,
                }),
            );
            rpc_ok(id, serde_json::to_value(&obs).unwrap_or_else(|_| json!({})))
        }
        Err(e) => rpc_err(
            id,
            ERR_INTERNAL,
            e.to_string(),
            Some(json!({ "desk_code": e.code().as_str() })),
        ),
    }
}

fn parse_action_request(params: &Value) -> Result<ActionRequest, String> {
    if let Some(req_val) = params.get("request") {
        return serde_json::from_value::<ActionRequest>(req_val.clone())
            .map_err(|e| format!("invalid request object: {e}"));
    }

    let plane: Plane = serde_json::from_value(
        params
            .get("plane")
            .cloned()
            .unwrap_or_else(|| json!("computer")),
    )
    .map_err(|e| format!("invalid plane: {e}"))?;
    let action_type: ActionType = serde_json::from_value(
        params
            .get("action_type")
            .cloned()
            .ok_or_else(|| "missing action_type".to_string())?,
    )
    .map_err(|e| format!("invalid action_type: {e}"))?;
    let action_id = params.get("action_id").and_then(Value::as_str).map_or_else(
        || format!("act_{}", Uuid::new_v4().simple()),
        ToString::to_string,
    );
    let observation_id = params
        .get("observation_id")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let target = match params.get("target") {
        Some(v) if !v.is_null() => {
            Some(serde_json::from_value(v.clone()).map_err(|e| format!("invalid target: {e}"))?)
        }
        _ => None,
    };
    let args = params.get("args").cloned().unwrap_or_else(|| json!({}));
    let timeout_ms = params.get("timeout_ms").and_then(Value::as_u64);
    let approval_token = params
        .get("approval_token")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let reason = params
        .get("reason")
        .and_then(Value::as_str)
        .map(ToString::to_string);

    Ok(ActionRequest {
        action_id,
        plane,
        action_type,
        observation_id,
        target,
        args,
        timeout_ms,
        approval_token,
        reason,
    })
}

fn handle_act<A: ComputerAdapter>(state: &mut GatewayState<A>, id: Value, params: &Value) -> Value {
    let session_id = match resolve_session_id(state, params) {
        Ok(s) => s,
        Err((code, msg)) => return rpc_err(id, code, msg, None),
    };
    let req = match parse_action_request(params) {
        Ok(r) => r,
        Err(msg) => return rpc_err(id, ERR_INVALID_PARAMS, msg, None),
    };

    let result = match state.runtime.act(&session_id, &req) {
        Ok(r) => r,
        Err(e) => {
            return rpc_err(
                id,
                ERR_INTERNAL,
                e.to_string(),
                Some(json!({ "desk_code": e.code().as_str() })),
            );
        }
    };

    if result.state == ActionState::AwaitingApproval {
        let approval_id = result
            .approval_id
            .clone()
            .unwrap_or_else(|| format!("apr_{}", Uuid::new_v4().simple()));
        let scope = result
            .scope
            .clone()
            .unwrap_or_else(|| req.action_type.required_scope().as_str().to_string());
        let args_sha256 = result
            .args_sha256
            .clone()
            .unwrap_or_else(|| canonical_args_sha256(&req.args));
        let observation_hash = req
            .observation_id
            .as_deref()
            .and_then(|oid| state.runtime.get_observation(oid))
            .map(|o| o.screen_hash.clone());
        let summary = format!(
            "{} on {:?} (scope {})",
            req.action_type.as_str(),
            req.plane,
            scope
        );
        let now = Utc::now();
        let card = ApprovalCard {
            approval_id: approval_id.clone(),
            session_id: session_id.clone(),
            action_id: req.action_id.clone(),
            action_type: req.action_type.as_str().to_string(),
            plane: req.plane,
            scope,
            summary,
            args_sha256,
            observation_id: req.observation_id.clone(),
            observation_hash,
            request: Some(req),
            created_at: now,
            expires_at: now + ChronoDuration::minutes(5),
            status: ApprovalStatus::Pending,
            resolved_at: None,
            approver: None,
            resolution_reason: None,
        };
        state.approvals.insert(approval_id, card.clone());
        state.publish_event(
            "approval_requested",
            serde_json::to_value(&card).unwrap_or_else(|_| json!({})),
        );

        return rpc_ok(
            id,
            json!({
                "result": result,
                "approval_card": card,
            }),
        );
    }

    state.publish_event(
        "audit_event",
        json!({
            "event": "action.completed",
            "session_id": session_id,
            "action_id": result.action_id,
            "state": result.state,
            "audit_entry_hash": result.audit_entry_hash,
        }),
    );

    rpc_ok(id, json!({ "result": result }))
}

fn expire_stale_approvals<A: ComputerAdapter>(
    state: &mut GatewayState<A>,
) -> Result<(), vanta_desk_journal::JournalError> {
    let now = Utc::now();
    let expired_ids: Vec<String> = state
        .approvals
        .values()
        .filter(|c| c.status == ApprovalStatus::Pending && now >= c.expires_at)
        .map(|c| c.approval_id.clone())
        .collect();

    for aid in expired_ids {
        if let Some(card) = state.approvals.get_mut(&aid) {
            state.runtime.journal().append_audit_event(&NewAuditEvent {
                session_id: card.session_id.clone(),
                caller: "vanta-desk-gateway".to_string(),
                bot_id: None,
                event_type: AuditEventType::ApprovalExpired,
                plane: Some(AuditPlane::from(card.plane)),
                action_type: Some(card.action_type.clone()),
                scope: Some(card.scope.clone()),
                outcome: AuditOutcome::Block,
                code: Some("DESK_APPROVAL_EXPIRED".to_string()),
                reason: Some(format!("approval card {} expired", card.approval_id)),
                action_id: Some(card.action_id.clone()),
                observation_id: card.observation_id.clone(),
                args_sha256: Some(card.args_sha256.clone()),
                evidence_sha256: None,
            })?;
            card.status = ApprovalStatus::Expired;
            card.resolved_at = Some(now);
            card.resolution_reason = Some("approval card expired".to_string());
        }
    }
    Ok(())
}

fn handle_approvals_list<A: ComputerAdapter>(
    state: &mut GatewayState<A>,
    id: Value,
    params: &Value,
) -> Value {
    if let Err(e) = expire_stale_approvals(state) {
        return rpc_err(id, ERR_INTERNAL, e.to_string(), None);
    }
    let session_filter = params.get("session_id").and_then(Value::as_str);
    let include_resolved = params
        .get("include_resolved")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut approvals: Vec<&ApprovalCard> = state
        .approvals
        .values()
        .filter(|c| session_filter.is_none_or(|sid| c.session_id == sid))
        .filter(|c| include_resolved || c.status == ApprovalStatus::Pending)
        .collect();
    approvals.sort_by_key(|c| c.created_at);

    rpc_ok(id, json!({ "approvals": approvals }))
}

fn handle_approvals_resolve<A: ComputerAdapter>(
    state: &mut GatewayState<A>,
    id: Value,
    params: &Value,
    secret: Option<&str>,
) -> Value {
    if let Err(e) = expire_stale_approvals(state) {
        return rpc_err(id, ERR_INTERNAL, e.to_string(), None);
    }

    let Some(approval_id) = params.get("approval_id").and_then(Value::as_str) else {
        return rpc_err(id, ERR_INVALID_PARAMS, "missing approval_id", None);
    };
    let Some(decision) = params.get("decision").and_then(Value::as_str) else {
        return rpc_err(
            id,
            ERR_INVALID_PARAMS,
            "missing decision ('approve' or 'deny')",
            None,
        );
    };
    let approver = params
        .get("approver")
        .and_then(Value::as_str)
        .unwrap_or("operator")
        .to_string();
    let reason = params
        .get("reason")
        .and_then(Value::as_str)
        .map(ToString::to_string);
    let execute = params
        .get("execute")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let Some(existing) = state.approvals.get(approval_id).cloned() else {
        return rpc_err(
            id,
            ERR_INVALID_PARAMS,
            format!("approval card '{approval_id}' not found"),
            None,
        );
    };
    if existing.status != ApprovalStatus::Pending {
        return rpc_err(
            id,
            ERR_INVALID_PARAMS,
            format!(
                "approval card '{approval_id}' is already {:?}",
                existing.status
            ),
            None,
        );
    }

    let approver = if existing.request.is_none() {
        if !state.runtime.authenticate_capture_operator(secret) {
            return rpc_err(
                id,
                ERR_INVALID_PARAMS,
                "capture operator authentication required",
                None,
            );
        }
        if decision == "approve" && !execute {
            return rpc_err(
                id,
                ERR_INVALID_PARAMS,
                "capture requires execute=true",
                None,
            );
        }
        "capture-operator".to_owned()
    } else {
        approver
    };
    match decision {
        "approve" => {
            let grant = if existing.request.is_none() {
                match state.runtime.approve_capture(
                    secret,
                    &existing.session_id,
                    approval_id,
                    existing.expires_at,
                    &existing.args_sha256,
                ) {
                    Ok(grant) => Some(grant),
                    Err(e) => return rpc_err(id, ERR_INTERNAL, e.to_string(), None),
                }
            } else {
                if let Err(e) = state.runtime.journal().append_audit_event(&NewAuditEvent {
                    session_id: existing.session_id.clone(),
                    caller: approver.clone(),
                    bot_id: None,
                    event_type: AuditEventType::ApprovalGranted,
                    plane: Some(AuditPlane::from(existing.plane)),
                    action_type: Some(existing.action_type.clone()),
                    scope: Some(existing.scope.clone()),
                    outcome: AuditOutcome::Allow,
                    code: None,
                    reason: reason
                        .clone()
                        .or_else(|| Some(format!("approved via gateway card {approval_id}"))),
                    action_id: Some(existing.action_id.clone()),
                    observation_id: existing.observation_id.clone(),
                    args_sha256: Some(existing.args_sha256.clone()),
                    evidence_sha256: None,
                }) {
                    return rpc_err(id, ERR_INTERNAL, e.to_string(), None);
                }

                None
            };
            let mut updated = existing.clone();
            updated.status = ApprovalStatus::Approved;
            updated.resolved_at = Some(Utc::now());
            updated.approver = Some(approver);
            updated.resolution_reason = reason;
            state
                .approvals
                .insert(approval_id.to_string(), updated.clone());

            state.publish_event(
                "approval_resolved",
                json!({
                    "approval_id": approval_id,
                    "decision": "approve",
                    "session_id": updated.session_id,
                    "action_id": updated.action_id,
                }),
            );

            if let Some(grant) = grant {
                return match state.runtime.capture_after_approval(grant) {
                    Ok(obs) => rpc_ok(id, json!({"approval_card":updated,"observation":obs})),
                    Err(e) => rpc_err(id, ERR_INTERNAL, e.to_string(), None),
                };
            }
            let request = updated.request.as_ref().expect("action card");
            let binding = ApprovalBinding {
                session_id: &existing.session_id,
                action_type: request.action_type,
                args_sha256: &existing.args_sha256,
                observation_id: existing.observation_id.as_deref(),
            };
            let token = state
                .runtime
                .approvals()
                .mint(&binding, ChronoDuration::seconds(120));
            if execute {
                let mut exec_req = request.clone();
                exec_req.action_id = format!("act_{}", Uuid::new_v4().simple());
                exec_req.approval_token = Some(token.clone());
                let exec_res = state.runtime.act(&updated.session_id, &exec_req);
                match exec_res {
                    Ok(result) => rpc_ok(
                        id,
                        json!({
                            "approval_card": updated,
                            "approval_token": token,
                            "execution_result": result,
                        }),
                    ),
                    Err(e) => rpc_err(
                        id,
                        ERR_INTERNAL,
                        e.to_string(),
                        Some(json!({ "desk_code": e.code().as_str() })),
                    ),
                }
            } else {
                rpc_ok(
                    id,
                    json!({
                        "approval_card": updated,
                        "approval_token": token,
                    }),
                )
            }
        }
        "deny" => {
            if let Err(e) = state.runtime.journal().append_audit_event(&NewAuditEvent {
                session_id: existing.session_id.clone(),
                caller: approver.clone(),
                bot_id: None,
                event_type: AuditEventType::ApprovalDenied,
                plane: Some(AuditPlane::from(existing.plane)),
                action_type: Some(existing.action_type.clone()),
                scope: Some(existing.scope.clone()),
                outcome: AuditOutcome::Block,
                code: Some("DESK_APPROVAL_DENIED".to_string()),
                reason: reason
                    .clone()
                    .or_else(|| Some(format!("denied via gateway card {approval_id}"))),
                action_id: Some(existing.action_id.clone()),
                observation_id: existing.observation_id.clone(),
                args_sha256: Some(existing.args_sha256.clone()),
                evidence_sha256: None,
            }) {
                // A failed audit write must never leave a refused capture redeemable.
                if existing.request.is_none() {
                    state.approvals.remove(approval_id);
                }
                return rpc_err(id, ERR_INTERNAL, e.to_string(), None);
            }

            let mut updated = existing;
            updated.status = ApprovalStatus::Denied;
            updated.resolved_at = Some(Utc::now());
            updated.approver = Some(approver);
            updated.resolution_reason = reason;
            state
                .approvals
                .insert(approval_id.to_string(), updated.clone());

            state.publish_event(
                "approval_resolved",
                json!({
                    "approval_id": approval_id,
                    "decision": "deny",
                    "session_id": updated.session_id,
                    "action_id": updated.action_id,
                }),
            );

            rpc_ok(id, json!({ "approval_card": updated }))
        }
        other => rpc_err(
            id,
            ERR_INVALID_PARAMS,
            format!("invalid decision '{other}' (expected 'approve' or 'deny')"),
            None,
        ),
    }
}

fn handle_audit_verify<A: ComputerAdapter>(state: &mut GatewayState<A>, id: Value) -> Value {
    match state.runtime.verify_audit_integrity() {
        Ok(ver) => rpc_ok(
            id,
            json!({
                "valid": true,
                "verified_count": ver.verified_count,
                "head_hash": ver.head_hash,
            }),
        ),
        Err(e) => rpc_err(
            id,
            ERR_INTERNAL,
            e.to_string(),
            Some(json!({ "desk_code": e.code().as_str() })),
        ),
    }
}
