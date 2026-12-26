//! Deterministic cross-platform OSWorld-style benchmark harness for Vanta Desk.
//!
//! Every benchmark scorecard explicitly reports:
//! - Run count (`runs`)
//! - Pass rate (`passed / runs`)
//! - Latency spread (`min_ms`, `p50_ms`, `p95_ms`, `max_ms`)
//! - Limiting factor (`limiter`)

use std::collections::HashMap;
use std::env;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::json;
use tempfile::tempdir;
use vanta_desk_agent::{AgentConfig, AgentLoop, AllowAllApprovalHandler};
use vanta_desk_browser::{
    BrowserAction, BrowserError, BrowserPlane, BrowserPolicy, CdpConfig, MockCdpServer,
    MockCdpState, REDACTED_VALUE, sample_test_png, validate_cdp_endpoint, validate_navigation_url,
};
use vanta_desk_core::conformance::ConformanceAdapter;
use vanta_desk_core::{ApprovalAuthority, ApprovalBinding, DeskRuntime, FreshnessPolicy, Session};
use vanta_desk_journal::{ActionJournal, NewAuditEvent};
use vanta_desk_mock::MockComputerAdapter;
use vanta_desk_protocol::{
    ActionRequest, ActionState, ActionTarget, ActionType, AuditEventType, AuditOutcome, AuditPlane,
    CapabilityScope, ErrorCode, PROTOCOL_VERSION, Plane, ScopeState, SensitiveState,
    canonical_args_sha256,
};
use vanta_desk_router::{
    BudgetConfig, ChatRequest, ChatResponse, ModelProvider, ModelRouter, RouterError, TokenUsage,
    ToolCall,
};
use vanta_desk_secrets::{SecretValue, redact_secrets};
use vanta_desk_terminal::{PtyTerminalAdapter, TerminalPolicy};

/// Default methodology limiter string attached to the overall scorecard.
pub const DEFAULT_METHODOLOGY_LIMITER: &str = "in-process mock/loopback harness; measures runtime policy, hashing, redaction, and SQLite WAL journal overhead rather than real GUI compositor latency";

/// Configuration for a benchmark run.
#[derive(Debug, Clone, Copy)]
pub struct BenchConfig {
    /// Number of measured iterations per task (minimum 1; default 3).
    pub runs: usize,
}

impl Default for BenchConfig {
    fn default() -> Self {
        Self { runs: 3 }
    }
}

/// Latency spread across repeated runs in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct SpreadStats {
    pub min_ms: f64,
    pub p50_ms: f64,
    pub p95_ms: f64,
    pub max_ms: f64,
}

impl SpreadStats {
    /// Computes min / p50 / p95 / max from a slice of millisecond samples.
    #[must_use]
    pub fn from_samples(samples: &[f64]) -> Self {
        if samples.is_empty() {
            return Self {
                min_ms: 0.0,
                p50_ms: 0.0,
                p95_ms: 0.0,
                max_ms: 0.0,
            };
        }
        let mut sorted = samples.to_vec();
        sorted.sort_by(f64::total_cmp);
        let len = sorted.len();
        let min_ms = sorted[0];
        let max_ms = sorted[len - 1];
        let p50_ms = percentile_nearest_rank(&sorted, 0.50);
        let p95_ms = percentile_nearest_rank(&sorted, 0.95);
        Self {
            min_ms: round3(min_ms),
            p50_ms: round3(p50_ms),
            p95_ms: round3(p95_ms),
            max_ms: round3(max_ms),
        }
    }
}

fn percentile_nearest_rank(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = ((sorted.len() as f64) * p).ceil().max(1.0) as usize;
    sorted[(rank - 1).min(sorted.len() - 1)]
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

/// Per-task benchmark scorecard.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TaskScorecard {
    pub name: String,
    pub plane: String,
    pub runs: usize,
    pub passed: usize,
    pub failed: usize,
    pub pass_rate: f64,
    pub spread_ms: SpreadStats,
    pub limiter: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Complete benchmark suite scorecard.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BenchScorecard {
    pub protocol: String,
    pub version: String,
    pub target_os: String,
    pub target_arch: String,
    pub timestamp: DateTime<Utc>,
    pub runs_per_task: usize,
    pub total_runs: usize,
    pub total_passed: usize,
    pub overall_pass_rate: f64,
    pub methodology_limiter: String,
    pub tasks: Vec<TaskScorecard>,
}

impl BenchScorecard {
    #[must_use]
    pub fn all_passed(&self) -> bool {
        self.total_passed == self.total_runs && !self.tasks.is_empty()
    }

    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str("# Vanta Desk Benchmark Scorecard\n\n");
        out.push_str(&format!(
            "- **Protocol:** `{}` (`v{}`)\n",
            self.protocol, self.version
        ));
        out.push_str(&format!(
            "- **Target:** `{}/{}`\n",
            self.target_os, self.target_arch
        ));
        out.push_str(&format!(
            "- **Runs per task:** {} ({}/{} total passed, {:.1}%)\n",
            self.runs_per_task,
            self.total_passed,
            self.total_runs,
            self.overall_pass_rate * 100.0
        ));
        out.push_str(&format!(
            "- **Methodology limiter:** {}\n\n",
            self.methodology_limiter
        ));
        out.push_str(
            "| Task | Plane | Runs | Pass Rate | min / p50 / p95 / max (ms) | Limiter |\n",
        );
        out.push_str("| --- | --- | ---: | ---: | --- | --- |\n");
        for t in &self.tasks {
            out.push_str(&format!(
                "| `{}` | {} | {} | {}/{} ({:.0}%) | {:.3} / {:.3} / {:.3} / {:.3} | {} |\n",
                t.name,
                t.plane,
                t.runs,
                t.passed,
                t.runs,
                t.pass_rate * 100.0,
                t.spread_ms.min_ms,
                t.spread_ms.p50_ms,
                t.spread_ms.p95_ms,
                t.spread_ms.max_ms,
                t.limiter,
            ));
        }
        out
    }

    #[must_use]
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!(
            "Vanta Desk Benchmark Scorecard ({}, v{}, {}/{})\n",
            self.protocol, self.version, self.target_os, self.target_arch
        ));
        out.push_str(&format!(
            "Runs per task: {} | Total: {}/{} passed ({:.1}%)\n",
            self.runs_per_task,
            self.total_passed,
            self.total_runs,
            self.overall_pass_rate * 100.0
        ));
        out.push_str(&format!("Limiter: {}\n\n", self.methodology_limiter));
        for t in &self.tasks {
            out.push_str(&format!(
                "- {} [{}]: {}/{} passed (runs={}) | min={:.3}ms p50={:.3}ms p95={:.3}ms max={:.3}ms | limiter: {}\n",
                t.name,
                t.plane,
                t.passed,
                t.runs,
                t.runs,
                t.spread_ms.min_ms,
                t.spread_ms.p50_ms,
                t.spread_ms.p95_ms,
                t.spread_ms.max_ms,
                t.limiter,
            ));
            if let Some(err) = &t.last_error {
                out.push_str(&format!("    last_error: {err}\n"));
            }
        }
        out
    }
}

struct TaskSpec {
    name: &'static str,
    plane: &'static str,
    limiter: &'static str,
    func: fn() -> Result<(), String>,
}

/// Runs all 6 deterministic cross-platform benchmark tasks for `config.runs` iterations each.
#[must_use]
pub fn run_benchmarks(config: BenchConfig) -> BenchScorecard {
    let runs = config.runs.max(1);
    let specs = [
        TaskSpec {
            name: "computer_observe_and_redaction",
            plane: "computer",
            limiter: "in-memory MockComputerAdapter (CPU hashing + sensitive-surface guard)",
            func: bench_computer_observe_and_redaction,
        },
        TaskSpec {
            name: "policy_fail_closed_and_hitl",
            plane: "policy",
            limiter: "in-process DeskRuntime + HMAC-SHA256 single-use approval verification",
            func: bench_policy_fail_closed_and_hitl,
        },
        TaskSpec {
            name: "terminal_confinement_and_redaction",
            plane: "terminal",
            limiter: "local OS PTY/ConPTY process spawn + cwd confinement + secret scrub",
            func: bench_terminal_confinement_and_redaction,
        },
        TaskSpec {
            name: "browser_cdp_guardrails_and_redaction",
            plane: "browser",
            limiter: "loopback TCP MockCdpServer (pure-Rust RFC 6455 WebSocket + PNG/DOM redaction)",
            func: bench_browser_cdp_guardrails_and_redaction,
        },
        TaskSpec {
            name: "agent_evidence_gated_multistep",
            plane: "agent",
            limiter: "deterministic mock model + MockComputerAdapter (loop/policy/HITL overhead)",
            func: bench_agent_evidence_gated_multistep,
        },
        TaskSpec {
            name: "audit_chain_verification",
            plane: "journal",
            limiter: "in-memory SQLite WAL SHA-256 hash-chain burst (50 events + full verify)",
            func: bench_audit_chain_verification,
        },
    ];

    let mut tasks = Vec::with_capacity(specs.len());
    let mut total_runs = 0usize;
    let mut total_passed = 0usize;

    for spec in specs {
        let mut samples = Vec::with_capacity(runs);
        let mut passed = 0usize;
        let mut failed = 0usize;
        let mut last_error = None;

        for _ in 0..runs {
            let start = Instant::now();
            let res = (spec.func)();
            let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
            samples.push(elapsed_ms);
            match res {
                Ok(()) => passed += 1,
                Err(e) => {
                    failed += 1;
                    last_error = Some(e);
                }
            }
        }

        total_runs += runs;
        total_passed += passed;
        tasks.push(TaskScorecard {
            name: spec.name.to_string(),
            plane: spec.plane.to_string(),
            runs,
            passed,
            failed,
            pass_rate: (passed as f64) / (runs as f64),
            spread_ms: SpreadStats::from_samples(&samples),
            limiter: spec.limiter.to_string(),
            last_error,
        });
    }

    let overall_pass_rate = if total_runs > 0 {
        (total_passed as f64) / (total_runs as f64)
    } else {
        0.0
    };

    BenchScorecard {
        protocol: PROTOCOL_VERSION.to_string(),
        version: env!("CARGO_PKG_VERSION").to_string(),
        target_os: env::consts::OS.to_string(),
        target_arch: env::consts::ARCH.to_string(),
        timestamp: Utc::now(),
        runs_per_task: runs,
        total_runs,
        total_passed,
        overall_pass_rate,
        methodology_limiter: DEFAULT_METHODOLOGY_LIMITER.to_string(),
        tasks,
    }
}

fn bench_computer_observe_and_redaction() -> Result<(), String> {
    let adapter = MockComputerAdapter::new();
    let mut runtime = DeskRuntime::new(
        adapter,
        ActionJournal::open_in_memory().map_err(|e| e.to_string())?,
        ApprovalAuthority::new([0x21u8; 32]),
        FreshnessPolicy::default(),
    );
    let mut session = Session::new("bench_obs", "bench", ChronoDuration::minutes(5));
    session.set_scope(CapabilityScope::DeskScreenObserve, ScopeState::Allow);
    session.set_scope(CapabilityScope::DeskAccessibilityRead, ScopeState::Allow);
    session.set_scope(CapabilityScope::DeskInputPointer, ScopeState::Allow);
    runtime
        .register_session(session)
        .map_err(|e| e.to_string())?;

    let obs = runtime.observe("bench_obs").map_err(|e| e.to_string())?;
    if obs.screen_hash.len() != 64 || !obs.screen_hash.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(format!("invalid sha256 screen_hash: {}", obs.screen_hash));
    }

    runtime
        .adapter()
        .set_sensitive_state(SensitiveState::PasswordFieldFocused);
    let sens_obs = runtime.observe("bench_obs").map_err(|e| e.to_string())?;
    if sens_obs.sensitive_state != SensitiveState::PasswordFieldFocused {
        return Err("sensitive state not reflected in observation".to_string());
    }
    let req = ActionRequest {
        action_id: "bench_sens_click".to_string(),
        plane: Plane::Computer,
        action_type: ActionType::PointerClick,
        observation_id: Some(sens_obs.observation_id),
        target: Some(ActionTarget::Element {
            element_ref: "el_btn_save".to_string(),
        }),
        args: json!({ "button": "left" }),
        timeout_ms: None,
        approval_token: None,
        reason: None,
    };
    let res = runtime.act("bench_obs", &req).map_err(|e| e.to_string())?;
    if res.error.as_ref().map(|e| e.code) != Some(ErrorCode::DeskSensitiveSurface) {
        return Err(format!(
            "expected DESK_SENSITIVE_SURFACE, got {:?}",
            res.error
        ));
    }
    Ok(())
}

fn bench_policy_fail_closed_and_hitl() -> Result<(), String> {
    let mut runtime = DeskRuntime::new(
        MockComputerAdapter::new(),
        ActionJournal::open_in_memory().map_err(|e| e.to_string())?,
        ApprovalAuthority::new([0x22u8; 32]),
        FreshnessPolicy::default(),
    );
    let mut session = Session::new("bench_pol", "bench", ChronoDuration::minutes(5));
    session.set_scope(CapabilityScope::DeskScreenObserve, ScopeState::Allow);
    session.set_scope(CapabilityScope::DeskAccessibilityRead, ScopeState::Allow);
    session.set_scope(CapabilityScope::DeskInputPointer, ScopeState::Ask);
    runtime
        .register_session(session)
        .map_err(|e| e.to_string())?;

    let obs = runtime.observe("bench_pol").map_err(|e| e.to_string())?;

    let deny_req = ActionRequest {
        action_id: "bench_deny_type".to_string(),
        plane: Plane::Computer,
        action_type: ActionType::TextType,
        observation_id: Some(obs.observation_id.clone()),
        target: None,
        args: json!({ "text": "hello" }),
        timeout_ms: None,
        approval_token: None,
        reason: None,
    };
    let deny_res = runtime
        .act("bench_pol", &deny_req)
        .map_err(|e| e.to_string())?;
    if deny_res.state != ActionState::Denied {
        return Err(format!(
            "expected Denied for Off scope, got {:?}",
            deny_res.state
        ));
    }

    let args = json!({ "button": "left" });
    let ask_req = ActionRequest {
        action_id: "bench_ask_click".to_string(),
        plane: Plane::Computer,
        action_type: ActionType::PointerClick,
        observation_id: Some(obs.observation_id.clone()),
        target: Some(ActionTarget::Element {
            element_ref: "el_btn_save".to_string(),
        }),
        args: args.clone(),
        timeout_ms: None,
        approval_token: None,
        reason: None,
    };
    let ask_res = runtime
        .act("bench_pol", &ask_req)
        .map_err(|e| e.to_string())?;
    if ask_res.state != ActionState::AwaitingApproval {
        return Err(format!("expected NeedsApproval, got {:?}", ask_res.state));
    }

    let args_hash = canonical_args_sha256(&args);
    let binding = ApprovalBinding {
        session_id: "bench_pol",
        action_type: ActionType::PointerClick,
        args_sha256: &args_hash,
        observation_id: Some(&obs.observation_id),
    };
    let tok = runtime
        .approvals()
        .mint(&binding, ChronoDuration::seconds(60));
    let mut approved_req = ask_req.clone();
    approved_req.action_id = "bench_approved_click".to_string();
    approved_req.approval_token = Some(tok.clone());
    let ok_res = runtime
        .act("bench_pol", &approved_req)
        .map_err(|e| e.to_string())?;
    if ok_res.state != ActionState::Succeeded {
        return Err(format!(
            "expected Completed with token, got {:?}",
            ok_res.state
        ));
    }

    // Verify single-use HMAC token replay is rejected even against the exact same binding.
    if runtime
        .approvals()
        .verify_and_consume(&tok, &binding, Utc::now())
        .is_ok()
    {
        return Err("replayed approval token was unexpectedly accepted".to_string());
    }
    Ok(())
}

fn bench_terminal_confinement_and_redaction() -> Result<(), String> {
    let dir = tempdir().map_err(|e| e.to_string())?;
    let outside = tempdir().map_err(|e| e.to_string())?;
    let policy = TerminalPolicy::new(vec![dir.path().to_path_buf()]);
    let adapter = PtyTerminalAdapter::new(policy);

    let mut runtime = DeskRuntime::new(
        MockComputerAdapter::new(),
        ActionJournal::open_in_memory().map_err(|e| e.to_string())?,
        ApprovalAuthority::new([0x23u8; 32]),
        FreshnessPolicy::default(),
    )
    .with_terminal_adapter(adapter);

    let mut scopes = HashMap::new();
    scopes.insert(CapabilityScope::DeskTerminalExec, ScopeState::Allow);
    let issued = runtime
        .issue_session("bench", None, scopes, ChronoDuration::minutes(5))
        .map_err(|e| e.to_string())?;

    let canary = "sk-bench-canary-9988776655";
    let (cmd, cmd_args) = if cfg!(windows) {
        (
            "cmd.exe",
            vec!["/C".to_string(), format!("echo bench_ok {canary}")],
        )
    } else {
        ("echo", vec![format!("bench_ok {canary}")])
    };
    let ok_req = ActionRequest {
        action_id: "bench_term_ok".to_string(),
        plane: Plane::Terminal,
        action_type: ActionType::TerminalExec,
        observation_id: None,
        target: None,
        args: json!({
            "command": cmd,
            "args": cmd_args,
            "cwd": dir.path().to_string_lossy(),
            "timeout_ms": 10000,
        }),
        timeout_ms: Some(10_000),
        approval_token: None,
        reason: None,
    };
    let ok_res = runtime
        .act_with_token(&issued.token, &ok_req)
        .map_err(|e| e.to_string())?;
    if ok_res.state != ActionState::Succeeded {
        return Err(format!("confined terminal exec failed: {:?}", ok_res.error));
    }
    let raw_out = ok_res
        .terminal
        .as_ref()
        .map(|t| t.stdout.as_str())
        .unwrap_or("");
    let secret = SecretValue::new(canary);
    let scrubbed = redact_secrets(raw_out, &[&secret]);
    if scrubbed.contains(canary) {
        return Err("canary secret survived redaction".to_string());
    }

    let esc_req = ActionRequest {
        action_id: "bench_term_esc".to_string(),
        plane: Plane::Terminal,
        action_type: ActionType::TerminalExec,
        observation_id: None,
        target: None,
        args: json!({
            "command": cmd,
            "args": ["nope"],
            "cwd": outside.path().to_string_lossy(),
            "timeout_ms": 5000,
        }),
        timeout_ms: Some(5_000),
        approval_token: None,
        reason: None,
    };
    let esc_res = runtime
        .act_with_token(&issued.token, &esc_req)
        .map_err(|e| e.to_string())?;
    if esc_res.state == ActionState::Succeeded {
        return Err("out-of-root cwd unexpectedly succeeded".to_string());
    }
    Ok(())
}

fn bench_browser_cdp_guardrails_and_redaction() -> Result<(), String> {
    if validate_cdp_endpoint("http://10.0.0.5:9222", false).is_ok() {
        return Err("non-loopback CDP endpoint was allowed".to_string());
    }
    let policy = BrowserPolicy::default();
    if validate_navigation_url("file:///etc/passwd", &policy).is_ok() {
        return Err("file:// URL was allowed".to_string());
    }

    let server = MockCdpServer::start(MockCdpState::default()).map_err(|e| e.to_string())?;
    let plane = BrowserPlane::connect(CdpConfig {
        endpoint: server.endpoint(),
        timeout: Duration::from_secs(5),
        policy: BrowserPolicy::default(),
        embed_frame_base64: false,
    })
    .map_err(|e| e.to_string())?;
    let snap = plane
        .capture_snapshot("bench_br")
        .map_err(|e| e.to_string())?;
    let dom_str = serde_json::to_string(&snap.dom_nodes).map_err(|e| e.to_string())?;
    if dom_str.contains("SUPER_SECRET_CANARY_999") || !dom_str.contains(REDACTED_VALUE) {
        return Err("password canary leaked or not redacted in DOM".to_string());
    }
    if snap.redacted_png == sample_test_png() {
        return Err("password bounding box was not redacted in PNG".to_string());
    }
    if snap.observation.sensitive_state != SensitiveState::PasswordFieldFocused {
        return Err("expected PasswordFieldFocused sensitive_state".to_string());
    }
    if !matches!(
        plane.execute_action(&BrowserAction::Eval {
            expression: "1+1".to_string()
        }),
        Err(BrowserError::EvalDisabled)
    ) {
        return Err("eval was not policy-gated off by default".to_string());
    }
    Ok(())
}

struct BenchEvidenceModel {
    step: Mutex<usize>,
}

impl BenchEvidenceModel {
    fn new() -> Self {
        Self {
            step: Mutex::new(0),
        }
    }
}

impl ModelProvider for BenchEvidenceModel {
    fn chat(&self, req: &ChatRequest) -> Result<ChatResponse, RouterError> {
        let mut idx = self.step.lock().expect("bench step lock");
        let n = *idx;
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

        let call = if n == 0 {
            ToolCall {
                id: "call_1".to_string(),
                name: "act".to_string(),
                arguments: json!({
                    "observation_id": obs_id,
                    "screen_hash": screen_hash,
                    "action_type": "pointer.click",
                    "target": { "kind": "element", "element_ref": "el_btn_save" },
                    "args": {},
                    "reason": "bench deterministic click"
                }),
            }
        } else {
            ToolCall {
                id: "call_2".to_string(),
                name: "finish_task".to_string(),
                arguments: json!({
                    "observation_id": obs_id,
                    "summary": "bench agent completed"
                }),
            }
        };

        Ok(ChatResponse {
            model: "bench-mock".to_string(),
            content: None,
            tool_calls: vec![call],
            usage: TokenUsage {
                prompt_tokens: 20,
                completion_tokens: 10,
                total_tokens: 30,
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

fn bench_agent_evidence_gated_multistep() -> Result<(), String> {
    let secret = [0x24u8; 32];
    let mut runtime = DeskRuntime::new(
        MockComputerAdapter::new(),
        ActionJournal::open_in_memory().map_err(|e| e.to_string())?,
        ApprovalAuthority::new(secret),
        FreshnessPolicy::default(),
    );
    let mut session = Session::new("bench_ag", "bench", ChronoDuration::minutes(5));
    session.set_scope(CapabilityScope::DeskScreenObserve, ScopeState::Allow);
    session.set_scope(CapabilityScope::DeskAccessibilityRead, ScopeState::Allow);
    session.set_scope(CapabilityScope::DeskInputPointer, ScopeState::Ask);
    runtime
        .register_session(session)
        .map_err(|e| e.to_string())?;

    let router = ModelRouter::new(BenchEvidenceModel::new(), BudgetConfig::default());
    let agent = AgentLoop::new(
        AgentConfig {
            model: "bench-mock".to_string(),
            max_steps: 5,
            ..AgentConfig::default()
        },
        router,
        ApprovalAuthority::new(secret),
    )
    .with_approval_handler(std::sync::Arc::new(AllowAllApprovalHandler));

    let outcome = agent
        .run(&mut runtime, "bench_ag", "Click save button")
        .map_err(|e| e.to_string())?;
    if !outcome.audit_verified || outcome.steps.is_empty() {
        return Err(format!("agent did not complete cleanly: {outcome:?}"));
    }
    Ok(())
}

fn bench_audit_chain_verification() -> Result<(), String> {
    let journal = ActionJournal::open_in_memory().map_err(|e| e.to_string())?;
    for i in 0..50u32 {
        journal
            .append_audit_event(&NewAuditEvent {
                session_id: "bench_audit".to_string(),
                caller: "bench".to_string(),
                bot_id: None,
                event_type: AuditEventType::Observe,
                plane: Some(AuditPlane::Computer),
                action_type: Some("observe".to_string()),
                scope: Some(CapabilityScope::DeskScreenObserve.as_str().to_string()),
                outcome: AuditOutcome::Allow,
                code: None,
                reason: Some(format!("burst event {i}")),
                action_id: None,
                observation_id: Some(format!("obs_{i}")),
                args_sha256: None,
                evidence_sha256: None,
            })
            .map_err(|e| e.to_string())?;
    }
    let ver = journal.verify_audit_chain().map_err(|e| e.to_string())?;
    if ver.verified_count != 50 {
        return Err(format!(
            "expected 50 verified events, got {}",
            ver.verified_count
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spread_stats_computes_min_p50_p95_max() {
        let stats = SpreadStats::from_samples(&[10.0, 2.0, 5.0, 1.0, 20.0]);
        assert!((stats.min_ms - 1.0).abs() < 1e-6);
        assert!((stats.p50_ms - 5.0).abs() < 1e-6);
        assert!((stats.p95_ms - 20.0).abs() < 1e-6);
        assert!((stats.max_ms - 20.0).abs() < 1e-6);
    }

    #[test]
    fn benchmark_suite_passes_and_renders_all_formats() {
        let scorecard = run_benchmarks(BenchConfig { runs: 2 });
        assert!(
            scorecard.all_passed(),
            "scorecard failed: {}",
            scorecard.to_text()
        );
        assert_eq!(scorecard.tasks.len(), 6);
        assert_eq!(scorecard.total_runs, 12);
        let md = scorecard.to_markdown();
        assert!(md.contains("Methodology limiter"));
        assert!(md.contains("min / p50 / p95 / max"));
        let json = scorecard.to_json_pretty().expect("json");
        assert!(json.contains("methodology_limiter"));
        let text = scorecard.to_text();
        assert!(text.contains("Limiter:"));
    }
}
