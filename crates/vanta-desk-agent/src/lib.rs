//! Evidence-gated **Observe -> Plan -> Policy Gate -> Approve -> Act -> Verify** agent loop.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use chrono::Duration as ChronoDuration;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use uuid::Uuid;
use vanta_desk_core::{
    ApprovalAuthority, ApprovalBinding, ComputerAdapter, DeskError, DeskRuntime,
};
use vanta_desk_journal::{ChainVerification, NewAuditEvent};
use vanta_desk_protocol::{
    ActionRequest, ActionState, ActionTarget, ActionType, AuditEventType, AuditOutcome, AuditPlane,
    ErrorCode, Observation, Plane, ScopeState, canonical_args_sha256,
};
use vanta_desk_router::{
    ChatMessage, ChatRequest, ChatRole, ModelProvider, ModelRouter, RouterError, ToolDefinition,
};
use vanta_desk_secrets::{SecretValue, redact_secrets};

/// Normative error code returned when a planned mutating action cites stale or mismatched evidence.
pub const DESK_STALE_OBSERVATION: &str = "DESK_STALE_OBSERVATION";

/// Errors returned by the agent loop.
#[derive(Debug, Error)]
pub enum AgentError {
    #[error("agent cancelled")]
    Cancelled,

    #[error("max steps exceeded ({max_steps})")]
    MaxStepsExceeded { max_steps: u32 },

    #[error("wall-clock timeout exceeded ({max_wall_clock_ms} ms)")]
    WallClockTimeout { max_wall_clock_ms: u64 },

    #[error("repeated-action loop detected after {repeats} identical actions")]
    LoopDetected { repeats: u32 },

    #[error("stale observation rejected ({code}): {message}")]
    StaleObservation { code: String, message: String },

    #[error("action denied by policy ({code}): {message}")]
    PolicyDenied { code: String, message: String },

    #[error("human approval denied: {reason}")]
    ApprovalDenied { reason: String },

    #[error("assessor rejected completion: {reason}")]
    AssessorRejected { reason: String },

    #[error("model router error: {0}")]
    Router(#[from] RouterError),

    #[error("runtime error: {0}")]
    Runtime(#[from] DeskError),

    #[error("journal error: {0}")]
    Journal(#[from] vanta_desk_journal::JournalError),
}

/// Request presented to a human-in-the-loop `ApprovalHandler` when a scope is set to `Ask`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub session_id: String,
    pub action_id: String,
    pub action_type: ActionType,
    pub scope: String,
    pub observation_id: Option<String>,
    pub args_sha256: String,
    pub redacted_args: Value,
    pub reason: Option<String>,
}

/// Decision returned by an `ApprovalHandler`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalDecision {
    Approve,
    Deny { reason: String },
}

/// Injectable HITL approval seam for `ScopeState::Ask` decisions.
pub trait ApprovalHandler: Send + Sync {
    fn request_approval(&self, req: &ApprovalRequest) -> ApprovalDecision;
}

/// Fail-closed default approval handler for non-interactive runs.
#[derive(Debug, Default, Clone, Copy)]
pub struct DenyAllApprovalHandler;

impl ApprovalHandler for DenyAllApprovalHandler {
    fn request_approval(&self, _req: &ApprovalRequest) -> ApprovalDecision {
        ApprovalDecision::Deny {
            reason: "non-interactive run denies Ask actions by default".to_string(),
        }
    }
}

/// Test/interactive approval handler that approves all requests.
#[derive(Debug, Default, Clone, Copy)]
pub struct AllowAllApprovalHandler;

impl ApprovalHandler for AllowAllApprovalHandler {
    fn request_approval(&self, _req: &ApprovalRequest) -> ApprovalDecision {
        ApprovalDecision::Approve
    }
}

/// Configuration and guardrails for `AgentLoop`.
#[derive(Debug, Clone)]
pub struct AgentConfig {
    pub model: String,
    pub max_steps: u32,
    pub max_repeated_actions: u32,
    pub max_wall_clock_ms: u64,
    pub max_stale_retries: u32,
    pub plane: Plane,
}

impl Default for AgentConfig {
    fn default() -> Self {
        Self {
            model: "local-default".to_string(),
            max_steps: 12,
            max_repeated_actions: 3,
            max_wall_clock_ms: 60_000,
            max_stale_retries: 2,
            plane: Plane::Computer,
        }
    }
}

/// Record of one completed agent step.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentStepRecord {
    pub step: u32,
    pub observation_id: String,
    pub tool_name: String,
    pub outcome: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<String>,
}

/// Final outcome of an `AgentLoop::run` execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRunResult {
    pub completed: bool,
    pub summary: String,
    pub cited_observation_id: Option<String>,
    pub steps: Vec<AgentStepRecord>,
    pub stale_rejections: u32,
    pub audit_verified: bool,
    pub audit_events_checked: usize,
}

/// Evidence-gated agent loop driving a `DeskRuntime` via a `ModelRouter`.
pub struct AgentLoop<P: ModelProvider> {
    config: AgentConfig,
    router: ModelRouter<P>,
    approval_handler: Arc<dyn ApprovalHandler>,
    approval_authority: ApprovalAuthority,
    cancel_flag: Arc<AtomicBool>,
    redaction_secrets: Vec<SecretValue>,
}

impl<P: ModelProvider> AgentLoop<P> {
    /// Creates a new `AgentLoop` with the default fail-closed `DenyAllApprovalHandler`.
    #[must_use]
    pub fn new(
        config: AgentConfig,
        router: ModelRouter<P>,
        approval_authority: ApprovalAuthority,
    ) -> Self {
        Self {
            config,
            router,
            approval_handler: Arc::new(DenyAllApprovalHandler),
            approval_authority,
            cancel_flag: Arc::new(AtomicBool::new(false)),
            redaction_secrets: Vec::new(),
        }
    }

    /// Installs a custom `ApprovalHandler` for `ScopeState::Ask` decisions.
    #[must_use]
    pub fn with_approval_handler(mut self, handler: Arc<dyn ApprovalHandler>) -> Self {
        self.approval_handler = handler;
        self
    }

    /// Attaches an external cancellation flag for instant stop.
    #[must_use]
    pub fn with_cancel_flag(mut self, flag: Arc<AtomicBool>) -> Self {
        self.cancel_flag = flag;
        self
    }

    /// Registers secret values that must always be redacted before writing to logs or audit trails.
    #[must_use]
    pub fn with_redaction_secrets(mut self, secrets: Vec<SecretValue>) -> Self {
        self.redaction_secrets = secrets;
        self
    }

    /// Runs the Observe -> Plan -> Policy Gate -> Approve -> Act -> Verify loop to completion or failure.
    pub fn run<A: ComputerAdapter>(
        &self,
        runtime: &mut DeskRuntime<A>,
        session_id: &str,
        goal: &str,
    ) -> Result<AgentRunResult, AgentError> {
        let started = Instant::now();
        let mut messages = vec![
            ChatMessage {
                role: ChatRole::System,
                content: "You are Vanta Desk's evidence-gated agent. Cite the latest observation_id and screen_hash on every mutating action, and cite an existing observation_id in finish_task.".to_string(),
                tool_call_id: None,
            },
            ChatMessage {
                role: ChatRole::User,
                content: goal.to_string(),
                tool_call_id: None,
            },
        ];

        let tools = agent_tool_definitions();
        let mut recorded_obs_ids: HashSet<String> = HashSet::new();
        let mut steps: Vec<AgentStepRecord> = Vec::new();
        let mut action_counts: HashMap<String, u32> = HashMap::new();
        let mut stale_rejections: u32 = 0;

        // 1. Initial observation
        let mut latest_obs = self.capture_observation(runtime, session_id)?;
        recorded_obs_ids.insert(latest_obs.observation_id.clone());

        for step_num in 1..=self.config.max_steps {
            if self.cancel_flag.load(Ordering::Relaxed) {
                return Err(AgentError::Cancelled);
            }
            if started.elapsed().as_millis() as u64 > self.config.max_wall_clock_ms {
                return Err(AgentError::WallClockTimeout {
                    max_wall_clock_ms: self.config.max_wall_clock_ms,
                });
            }

            // Provide current observation summary to the planner
            let obs_summary = observation_prompt_summary(&latest_obs);
            messages.push(ChatMessage {
                role: ChatRole::User,
                content: obs_summary,
                tool_call_id: None,
            });

            // 2. Plan via ModelRouter
            let response = self.router.chat(&ChatRequest {
                model: self.config.model.clone(),
                messages: messages.clone(),
                tools: tools.clone(),
                max_tokens: Some(512),
                temperature: Some(0.0),
            })?;

            let Some(call) = response.tool_calls.first() else {
                // Model responded without a tool call — assessor refuses ungrounded completion
                return Err(AgentError::AssessorRejected {
                    reason: "model attempted to finish without calling finish_task with cited observation_id".to_string(),
                });
            };

            let redacted_args = self.redact_json(&call.arguments);

            // Handle explicit re-observe
            if call.name == "observe" {
                latest_obs = self.capture_observation(runtime, session_id)?;
                recorded_obs_ids.insert(latest_obs.observation_id.clone());
                steps.push(AgentStepRecord {
                    step: step_num,
                    observation_id: latest_obs.observation_id.clone(),
                    tool_name: "observe".to_string(),
                    outcome: "observed".to_string(),
                    error_code: None,
                });
                continue;
            }

            // Handle task completion with Assessor evidence verification
            if call.name == "finish_task" {
                let cited = call
                    .arguments
                    .get("observation_id")
                    .and_then(Value::as_str)
                    .map(String::from);
                let summary = call
                    .arguments
                    .get("summary")
                    .and_then(Value::as_str)
                    .unwrap_or("completed")
                    .to_string();

                let Some(cited_id) = cited else {
                    return Err(AgentError::AssessorRejected {
                        reason: "finish_task missing required observation_id citation".to_string(),
                    });
                };
                if !recorded_obs_ids.contains(&cited_id) {
                    return Err(AgentError::AssessorRejected {
                        reason: format!(
                            "finish_task cited unknown observation_id '{cited_id}' not captured in this run"
                        ),
                    });
                }

                runtime.journal().append_audit_event(&NewAuditEvent {
                    session_id: session_id.to_string(),
                    caller: "agent-loop".to_string(),
                    bot_id: None,
                    event_type: AuditEventType::ActionFinished,
                    plane: Some(AuditPlane::Control),
                    action_type: Some("agent.verify_complete".to_string()),
                    scope: None,
                    outcome: AuditOutcome::Allow,
                    code: None,
                    reason: Some(summary.clone()),
                    action_id: None,
                    observation_id: Some(cited_id.clone()),
                    args_sha256: Some(canonical_args_sha256(&redacted_args)),
                    evidence_sha256: Some(latest_obs.screen_hash.clone()),
                })?;

                let verified: ChainVerification = runtime.journal().verify_audit_chain()?;
                steps.push(AgentStepRecord {
                    step: step_num,
                    observation_id: cited_id.clone(),
                    tool_name: "finish_task".to_string(),
                    outcome: "verified_complete".to_string(),
                    error_code: None,
                });

                return Ok(AgentRunResult {
                    completed: true,
                    summary,
                    cited_observation_id: Some(cited_id),
                    steps,
                    stale_rejections,
                    audit_verified: true,
                    audit_events_checked: verified.verified_count,
                });
            }

            // 3. Evidence freshness gate for mutating actions
            if call.name == "act" {
                let cited_obs_id = call.arguments.get("observation_id").and_then(Value::as_str);
                let cited_screen_hash = call.arguments.get("screen_hash").and_then(Value::as_str);
                let cited_window_hash = call.arguments.get("window_hash").and_then(Value::as_str);
                let cited_dom_hash = call.arguments.get("dom_hash").and_then(Value::as_str);

                let expected_window_hash = latest_obs
                    .focused_window_id
                    .as_deref()
                    .and_then(|wid| latest_obs.windows.iter().find(|w| w.window_id == wid))
                    .map(|w| w.window_hash.as_str());
                let expected_dom_hash = latest_obs
                    .browser
                    .as_ref()
                    .and_then(|b| b.page_state_hash.as_deref());

                let evidence_ok = cited_obs_id == Some(latest_obs.observation_id.as_str())
                    && cited_screen_hash == Some(latest_obs.screen_hash.as_str())
                    && cited_window_hash.is_none_or(|h| Some(h) == expected_window_hash)
                    && cited_dom_hash.is_none_or(|h| Some(h) == expected_dom_hash);

                if !evidence_ok {
                    stale_rejections += 1;
                    let _ = runtime.journal().append_audit_event(&NewAuditEvent {
                        session_id: session_id.to_string(),
                        caller: "agent-loop".to_string(),
                        bot_id: None,
                        event_type: AuditEventType::ActionDecided,
                        plane: Some(self.config.plane.into()),
                        action_type: call
                            .arguments
                            .get("action_type")
                            .and_then(Value::as_str)
                            .map(String::from),
                        scope: None,
                        outcome: AuditOutcome::Block,
                        code: Some(DESK_STALE_OBSERVATION.to_string()),
                        reason: Some(
                            "planned action cited stale or missing observation evidence"
                                .to_string(),
                        ),
                        action_id: None,
                        observation_id: cited_obs_id.map(String::from),
                        args_sha256: Some(canonical_args_sha256(&redacted_args)),
                        evidence_sha256: Some(latest_obs.screen_hash.clone()),
                    });
                    steps.push(AgentStepRecord {
                        step: step_num,
                        observation_id: latest_obs.observation_id.clone(),
                        tool_name: "act".to_string(),
                        outcome: "rejected_stale".to_string(),
                        error_code: Some(DESK_STALE_OBSERVATION.to_string()),
                    });

                    // Force a fresh observation before re-planning
                    latest_obs = self.capture_observation(runtime, session_id)?;
                    recorded_obs_ids.insert(latest_obs.observation_id.clone());
                    messages.push(ChatMessage {
                        role: ChatRole::Tool,
                        content: format!(
                            "{DESK_STALE_OBSERVATION}: stale evidence rejected; re-observed {}",
                            latest_obs.observation_id
                        ),
                        tool_call_id: Some(call.id.clone()),
                    });

                    if stale_rejections > self.config.max_stale_retries {
                        return Err(AgentError::StaleObservation {
                            code: DESK_STALE_OBSERVATION.to_string(),
                            message: "exceeded max stale observation retries".to_string(),
                        });
                    }
                    continue;
                }

                // Loop detector on canonicalized action signature
                let sig = canonical_args_sha256(&json!({
                    "action_type": call.arguments.get("action_type"),
                    "target": call.arguments.get("target"),
                    "args": call.arguments.get("args"),
                }));
                let count = action_counts.entry(sig).or_insert(0);
                *count += 1;
                if *count >= self.config.max_repeated_actions {
                    return Err(AgentError::LoopDetected { repeats: *count });
                }

                // Parse planned action
                let action_type: ActionType = serde_json::from_value(
                    call.arguments
                        .get("action_type")
                        .cloned()
                        .unwrap_or(Value::Null),
                )
                .map_err(|e| AgentError::PolicyDenied {
                    code: ErrorCode::DeskScopeDenied.as_str().to_string(),
                    message: format!("invalid action_type: {e}"),
                })?;

                let target: Option<ActionTarget> = call
                    .arguments
                    .get("target")
                    .cloned()
                    .filter(|v| !v.is_null())
                    .map(serde_json::from_value)
                    .transpose()
                    .map_err(|e| AgentError::PolicyDenied {
                        code: ErrorCode::DeskTargetNotFound.as_str().to_string(),
                        message: format!("invalid target: {e}"),
                    })?;

                let action_args = call
                    .arguments
                    .get("args")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let reason = call
                    .arguments
                    .get("reason")
                    .and_then(Value::as_str)
                    .map(String::from);

                let action_id = format!("act_agent_{}", Uuid::new_v4().simple());
                let mut req = ActionRequest {
                    action_id: action_id.clone(),
                    plane: self.config.plane,
                    action_type,
                    observation_id: Some(latest_obs.observation_id.clone()),
                    target,
                    args: action_args,
                    timeout_ms: Some(10_000),
                    approval_token: None,
                    reason: reason.clone(),
                };

                // 4. Policy Gate + HITL Approval Seam
                let required_scope = req.action_type.required_scope();
                let args_sha = canonical_args_sha256(&req.args);

                // First attempt (or pre-check via DeskRuntime): if Ask, invoke ApprovalHandler
                let initial_res = runtime.act(session_id, &req)?;
                let final_res = if initial_res.state == ActionState::AwaitingApproval {
                    let decision = self.approval_handler.request_approval(&ApprovalRequest {
                        session_id: session_id.to_string(),
                        action_id: action_id.clone(),
                        action_type: req.action_type,
                        scope: required_scope.as_str().to_string(),
                        observation_id: req.observation_id.clone(),
                        args_sha256: args_sha.clone(),
                        redacted_args: self.redact_json(&req.args),
                        reason: reason.clone(),
                    });
                    match decision {
                        ApprovalDecision::Approve => {
                            let token = self.approval_authority.mint(
                                &ApprovalBinding {
                                    action_type: req.action_type,
                                    args_sha256: &args_sha,
                                    observation_id: req.observation_id.as_deref(),
                                    session_id,
                                },
                                ChronoDuration::seconds(60),
                            );
                            req.action_id = format!("act_agent_{}", Uuid::new_v4().simple());
                            req.approval_token = Some(token);
                            runtime.act(session_id, &req)?
                        }
                        ApprovalDecision::Deny { reason } => {
                            let _ = runtime.journal().append_audit_event(&NewAuditEvent {
                                session_id: session_id.to_string(),
                                caller: "agent-loop".to_string(),
                                bot_id: None,
                                event_type: AuditEventType::ApprovalDenied,
                                plane: Some(AuditPlane::Control),
                                action_type: Some(req.action_type.as_str().to_string()),
                                scope: Some(required_scope.as_str().to_string()),
                                outcome: AuditOutcome::Block,
                                code: Some(ErrorCode::DeskApprovalRequired.as_str().to_string()),
                                reason: Some(reason.clone()),
                                action_id: Some(action_id),
                                observation_id: req.observation_id.clone(),
                                args_sha256: Some(args_sha),
                                evidence_sha256: None,
                            });
                            return Err(AgentError::ApprovalDenied { reason });
                        }
                    }
                } else {
                    initial_res
                };

                // 5. Verify action result
                match final_res.state {
                    ActionState::Succeeded => {
                        if let Some(post) = final_res.post_observation {
                            recorded_obs_ids.insert(post.observation_id.clone());
                            latest_obs = post;
                        } else {
                            latest_obs = self.capture_observation(runtime, session_id)?;
                            recorded_obs_ids.insert(latest_obs.observation_id.clone());
                        }
                        steps.push(AgentStepRecord {
                            step: step_num,
                            observation_id: latest_obs.observation_id.clone(),
                            tool_name: "act".to_string(),
                            outcome: "succeeded".to_string(),
                            error_code: None,
                        });
                        messages.push(ChatMessage {
                            role: ChatRole::Tool,
                            content: format!(
                                "action succeeded; post_observation_id={}, screen_hash={}",
                                latest_obs.observation_id, latest_obs.screen_hash
                            ),
                            tool_call_id: Some(call.id.clone()),
                        });
                    }
                    ActionState::Denied => {
                        let code = final_res
                            .error
                            .as_ref()
                            .map_or("DESK_SCOPE_DENIED", |e| e.code.as_str())
                            .to_string();
                        let msg = final_res
                            .error
                            .as_ref()
                            .map_or("action denied", |e| e.message.as_str())
                            .to_string();
                        return Err(AgentError::PolicyDenied { code, message: msg });
                    }
                    ActionState::RejectedStale => {
                        stale_rejections += 1;
                        latest_obs = self.capture_observation(runtime, session_id)?;
                        recorded_obs_ids.insert(latest_obs.observation_id.clone());
                        steps.push(AgentStepRecord {
                            step: step_num,
                            observation_id: latest_obs.observation_id.clone(),
                            tool_name: "act".to_string(),
                            outcome: "rejected_stale".to_string(),
                            error_code: Some(DESK_STALE_OBSERVATION.to_string()),
                        });
                        if stale_rejections > self.config.max_stale_retries {
                            return Err(AgentError::StaleObservation {
                                code: DESK_STALE_OBSERVATION.to_string(),
                                message: "runtime rejected action as stale".to_string(),
                            });
                        }
                    }
                    other => {
                        return Err(AgentError::PolicyDenied {
                            code: ErrorCode::DeskActionUncertain.as_str().to_string(),
                            message: format!("unexpected action state: {other:?}"),
                        });
                    }
                }
            }
        }

        Err(AgentError::MaxStepsExceeded {
            max_steps: self.config.max_steps,
        })
    }

    fn capture_observation<A: ComputerAdapter>(
        &self,
        runtime: &mut DeskRuntime<A>,
        session_id: &str,
    ) -> Result<Observation, DeskError> {
        if self.config.plane == Plane::Browser {
            runtime.observe_browser(session_id)
        } else {
            runtime.observe(session_id)
        }
    }

    fn redact_json(&self, val: &Value) -> Value {
        if self.redaction_secrets.is_empty() {
            return val.clone();
        }
        let refs: Vec<&SecretValue> = self.redaction_secrets.iter().collect();
        let raw = val.to_string();
        let redacted = redact_secrets(&raw, &refs);
        serde_json::from_str(&redacted).unwrap_or(Value::String(redacted))
    }
}

fn observation_prompt_summary(obs: &Observation) -> String {
    let window_hash = obs
        .focused_window_id
        .as_deref()
        .and_then(|wid| obs.windows.iter().find(|w| w.window_id == wid))
        .map(|w| w.window_hash.as_str())
        .unwrap_or("");
    let dom_hash = obs
        .browser
        .as_ref()
        .and_then(|b| b.page_state_hash.as_deref())
        .unwrap_or("");
    format!(
        "OBSERVATION observation_id={} screen_hash={} window_hash={} dom_hash={} sensitive_state={:?}",
        obs.observation_id, obs.screen_hash, window_hash, dom_hash, obs.sensitive_state
    )
}

fn agent_tool_definitions() -> Vec<ToolDefinition> {
    vec![
        ToolDefinition {
            name: "observe".to_string(),
            description: "Capture a fresh observation snapshot.".to_string(),
            parameters: json!({ "type": "object", "properties": {} }),
        },
        ToolDefinition {
            name: "act".to_string(),
            description: "Execute an observation-bound action citing the latest observation_id and screen_hash.".to_string(),
            parameters: json!({
                "type": "object",
                "required": ["observation_id", "screen_hash", "action_type"],
                "properties": {
                    "observation_id": { "type": "string" },
                    "screen_hash": { "type": "string" },
                    "window_hash": { "type": "string" },
                    "dom_hash": { "type": "string" },
                    "action_type": { "type": "string" },
                    "target": { "type": "object" },
                    "args": { "type": "object" },
                    "reason": { "type": "string" }
                }
            }),
        },
        ToolDefinition {
            name: "finish_task".to_string(),
            description: "Complete the task citing an existing observation_id as verification evidence.".to_string(),
            parameters: json!({
                "type": "object",
                "required": ["observation_id", "summary"],
                "properties": {
                    "observation_id": { "type": "string" },
                    "summary": { "type": "string" }
                }
            }),
        },
    ]
}

/// Helper to build a preconfigured `ScopeState` map for testing or CLI dry-runs.
#[must_use]
pub fn scope_map(
    entries: &[(vanta_desk_protocol::CapabilityScope, ScopeState)],
) -> HashMap<vanta_desk_protocol::CapabilityScope, ScopeState> {
    entries.iter().copied().collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use chrono::Duration as ChronoDuration;
    use vanta_desk_core::{ApprovalAuthority, DeskRuntime, FreshnessPolicy, Session};
    use vanta_desk_journal::ActionJournal;
    use vanta_desk_mock::MockComputerAdapter;
    use vanta_desk_protocol::{CapabilityScope, ScopeState};
    use vanta_desk_router::{
        BudgetConfig, ChatResponse, MockModelProvider, ModelProvider, ModelRouter, RouterError,
        TokenUsage, ToolCall,
    };

    use super::*;

    /// Dynamic mock model that reads the latest observation_id & screen_hash from the prompt.
    struct EchoEvidenceModel {
        script: Vec<&'static str>,
        step: std::sync::Mutex<usize>,
    }

    impl EchoEvidenceModel {
        fn new(script: Vec<&'static str>) -> Self {
            Self {
                script,
                step: std::sync::Mutex::new(0),
            }
        }
    }

    impl ModelProvider for EchoEvidenceModel {
        fn chat(&self, req: &ChatRequest) -> Result<ChatResponse, RouterError> {
            let mut idx = self.step.lock().unwrap();
            let op = *self.script.get(*idx).unwrap_or(&"finish");
            *idx += 1;

            let last_obs = req
                .messages
                .iter()
                .rev()
                .find(|m| m.content.starts_with("OBSERVATION "))
                .map(|m| m.content.as_str())
                .unwrap_or("");
            let obs_id = extract_kv(last_obs, "observation_id");
            let screen_hash = extract_kv(last_obs, "screen_hash");

            let call = match op {
                "click" => ToolCall {
                    id: format!("call_{}", *idx),
                    name: "act".to_string(),
                    arguments: json!({
                        "observation_id": obs_id,
                        "screen_hash": screen_hash,
                        "action_type": "pointer.click",
                        "target": { "kind": "element", "element_ref": "el_btn_save" },
                        "args": {},
                        "reason": "click primary button"
                    }),
                },
                "stale_click" => ToolCall {
                    id: format!("call_{}", *idx),
                    name: "act".to_string(),
                    arguments: json!({
                        "observation_id": "obs_stale_999",
                        "screen_hash": "deadbeef",
                        "action_type": "pointer.click",
                        "target": { "kind": "element", "element_ref": "el_btn_save" },
                        "args": {},
                        "reason": "stale attempt"
                    }),
                },
                "finish_fake_obs" => ToolCall {
                    id: format!("call_{}", *idx),
                    name: "finish_task".to_string(),
                    arguments: json!({
                        "observation_id": "obs_nonexistent",
                        "summary": "claimed done without evidence"
                    }),
                },
                _ => ToolCall {
                    id: format!("call_{}", *idx),
                    name: "finish_task".to_string(),
                    arguments: json!({
                        "observation_id": obs_id,
                        "summary": "task verified complete"
                    }),
                },
            };

            Ok(ChatResponse {
                model: "echo-mock".to_string(),
                content: None,
                tool_calls: vec![call],
                usage: TokenUsage {
                    prompt_tokens: 10,
                    completion_tokens: 10,
                    total_tokens: 20,
                },
                latency_ms: 1,
            })
        }
    }

    fn extract_kv(line: &str, key: &str) -> String {
        let prefix = format!("{key}=");
        line.split_whitespace()
            .find_map(|tok| tok.strip_prefix(&prefix))
            .unwrap_or("")
            .to_string()
    }

    fn build_runtime(
        pointer_state: ScopeState,
    ) -> (DeskRuntime<MockComputerAdapter>, String, ApprovalAuthority) {
        let secret = [0x42u8; 32];
        let journal = ActionJournal::open_in_memory().unwrap();
        let adapter = MockComputerAdapter::new();
        let mut rt = DeskRuntime::new(
            adapter,
            journal,
            ApprovalAuthority::new(secret),
            FreshnessPolicy::default(),
        );
        let mut ses = Session::new("ses_agent", "agent-test", ChronoDuration::minutes(5));
        ses.set_scope(CapabilityScope::DeskScreenObserve, ScopeState::Allow);
        ses.set_scope(CapabilityScope::DeskAccessibilityRead, ScopeState::Allow);
        ses.set_scope(CapabilityScope::DeskInputPointer, pointer_state);
        rt.register_session(ses).unwrap();
        (rt, "ses_agent".to_string(), ApprovalAuthority::new(secret))
    }

    #[test]
    fn happy_path_multi_step_completion_and_audit_verify() {
        let (mut rt, ses_id, auth) = build_runtime(ScopeState::Allow);
        let model = EchoEvidenceModel::new(vec!["click", "finish"]);
        let router = ModelRouter::new(model, BudgetConfig::default());
        let agent = AgentLoop::new(AgentConfig::default(), router, auth);

        let res = agent.run(&mut rt, &ses_id, "Click primary button").unwrap();
        assert!(res.completed);
        assert!(res.audit_verified);
        assert!(res.audit_events_checked >= 4);
        assert_eq!(res.stale_rejections, 0);
        assert!(res.cited_observation_id.is_some());
    }

    #[test]
    fn stale_evidence_rejected_and_forces_reobserve() {
        let (mut rt, ses_id, auth) = build_runtime(ScopeState::Allow);
        let model = EchoEvidenceModel::new(vec!["stale_click", "click", "finish"]);
        let router = ModelRouter::new(model, BudgetConfig::default());
        let agent = AgentLoop::new(AgentConfig::default(), router, auth);

        let res = agent
            .run(&mut rt, &ses_id, "Recover from stale obs")
            .unwrap();
        assert!(res.completed);
        assert_eq!(res.stale_rejections, 1);
        assert!(res.audit_verified);
    }

    #[test]
    fn policy_off_denies_mutating_action() {
        let (mut rt, ses_id, auth) = build_runtime(ScopeState::Off);
        let model = EchoEvidenceModel::new(vec!["click"]);
        let router = ModelRouter::new(model, BudgetConfig::default());
        let agent = AgentLoop::new(AgentConfig::default(), router, auth);

        let err = agent
            .run(&mut rt, &ses_id, "Try blocked click")
            .unwrap_err();
        assert!(matches!(err, AgentError::PolicyDenied { .. }));
        assert!(rt.journal().verify_audit_chain().is_ok());
    }

    #[test]
    fn hitl_ask_denies_by_default_and_succeeds_when_approved() {
        // Default DenyAllApprovalHandler fails closed
        let (mut rt1, ses1, auth1) = build_runtime(ScopeState::Ask);
        let agent1 = AgentLoop::new(
            AgentConfig::default(),
            ModelRouter::new(
                EchoEvidenceModel::new(vec!["click"]),
                BudgetConfig::default(),
            ),
            auth1,
        );
        let err = agent1.run(&mut rt1, &ses1, "Ask action").unwrap_err();
        assert!(matches!(err, AgentError::ApprovalDenied { .. }));

        // Injectable AllowAllApprovalHandler mints HMAC token and succeeds
        let (mut rt2, ses2, auth2) = build_runtime(ScopeState::Ask);
        let agent2 = AgentLoop::new(
            AgentConfig::default(),
            ModelRouter::new(
                EchoEvidenceModel::new(vec!["click", "finish"]),
                BudgetConfig::default(),
            ),
            auth2,
        )
        .with_approval_handler(Arc::new(AllowAllApprovalHandler));
        let res = agent2.run(&mut rt2, &ses2, "Approved Ask action").unwrap();
        assert!(res.completed);
        assert!(res.audit_verified);
    }

    #[test]
    fn loop_detector_terminates_repeated_identical_actions() {
        let (mut rt, ses_id, auth) = build_runtime(ScopeState::Allow);
        let model = EchoEvidenceModel::new(vec!["click", "click", "click", "click"]);
        let cfg = AgentConfig {
            max_repeated_actions: 3,
            ..Default::default()
        };
        let agent = AgentLoop::new(cfg, ModelRouter::new(model, BudgetConfig::default()), auth);

        let err = agent.run(&mut rt, &ses_id, "Looping task").unwrap_err();
        assert!(matches!(err, AgentError::LoopDetected { repeats: 3 }));
    }

    #[test]
    fn assessor_refuses_completion_without_existing_evidence() {
        let (mut rt, ses_id, auth) = build_runtime(ScopeState::Allow);
        let model = EchoEvidenceModel::new(vec!["finish_fake_obs"]);
        let agent = AgentLoop::new(
            AgentConfig::default(),
            ModelRouter::new(model, BudgetConfig::default()),
            auth,
        );
        let err = agent.run(&mut rt, &ses_id, "Fake finish").unwrap_err();
        assert!(matches!(err, AgentError::AssessorRejected { .. }));

        // Also test plain text finish without calling finish_task
        let (mut rt2, ses2, auth2) = build_runtime(ScopeState::Allow);
        let plain_mock = MockModelProvider::new(vec![ChatResponse {
            model: "mock".to_string(),
            content: Some("All done!".to_string()),
            tool_calls: vec![],
            usage: TokenUsage::default(),
            latency_ms: 1,
        }]);
        let agent2 = AgentLoop::new(
            AgentConfig::default(),
            ModelRouter::new(plain_mock, BudgetConfig::default()),
            auth2,
        );
        let err2 = agent2.run(&mut rt2, &ses2, "Plain finish").unwrap_err();
        assert!(matches!(err2, AgentError::AssessorRejected { .. }));
    }
}
