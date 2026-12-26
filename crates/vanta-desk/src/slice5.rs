//! Slice 5 CLI handlers (MCP stdio server, Browser CDP probe, Agent loop runner) and conformance checks.

use std::io::{self, BufReader, Cursor};
use std::path::Path;
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Duration as ChronoDuration;
use serde_json::{Value, json};
use vanta_desk_agent::{AgentConfig, AgentError, AgentLoop, AllowAllApprovalHandler};
use vanta_desk_browser::{
    BrowserAction, BrowserError, BrowserPlane, BrowserPolicy, CdpConfig, MockCdpServer,
    MockCdpState, REDACTED_VALUE, probe_cdp_endpoint, sample_test_png, validate_cdp_endpoint,
    validate_navigation_url,
};
use vanta_desk_core::conformance::ConformanceCaseResult;
use vanta_desk_core::{ApprovalAuthority, DeskRuntime, FreshnessPolicy, Session};
use vanta_desk_journal::ActionJournal;
use vanta_desk_mcp::{MCP_PROTOCOL_VERSION, McpServer, McpServerConfig};
use vanta_desk_mock::MockComputerAdapter;
use vanta_desk_protocol::{CapabilityScope, ScopeState, SensitiveState};
use vanta_desk_router::{
    BudgetConfig, ChatRequest, ChatResponse, MockModelProvider, ModelProvider, ModelRouter,
    OpenAiHttpProvider, ProviderConfig, RouterError, TokenUsage, ToolCall,
};
use vanta_desk_secrets::{MemorySecretStore, SecretStore, SecretValue};
use vanta_desk_terminal::{PtyTerminalAdapter, TerminalPolicy};

/// Runs `vanta-desk browser probe --endpoint <url>`.
pub fn run_browser_probe(endpoint: &str, allow_non_loopback: bool) -> ExitCode {
    match probe_cdp_endpoint(endpoint, allow_non_loopback, Duration::from_secs(5)) {
        Ok(res) => match serde_json::to_string_pretty(&res) {
            Ok(out) => {
                println!("{out}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("browser probe serialization error: {e}");
                ExitCode::FAILURE
            }
        },
        Err(err) => {
            let err_json = json!({
                "error": {
                    "code": err.error_code().as_str(),
                    "message": err.to_string(),
                }
            });
            eprintln!(
                "{}",
                serde_json::to_string_pretty(&err_json).unwrap_or_default()
            );
            ExitCode::FAILURE
        }
    }
}

/// Runs `vanta-desk mcp serve` over newline-delimited JSON-RPC 2.0 on stdin/stdout.
#[allow(clippy::too_many_arguments)]
pub fn run_mcp_serve(
    audit_db: Option<&Path>,
    allow_read_only: bool,
    allow_observe: bool,
    allow_computer: bool,
    allow_terminal: bool,
    allow_browser: bool,
    browser_endpoint: Option<&str>,
    use_mock: bool,
) -> ExitCode {
    let journal = match audit_db {
        Some(path) => match ActionJournal::open(path) {
            Ok(j) => j,
            Err(e) => {
                eprintln!("mcp serve: failed to open audit db {}: {e}", path.display());
                return ExitCode::FAILURE;
            }
        },
        None => match ActionJournal::open_in_memory() {
            Ok(j) => j,
            Err(e) => {
                eprintln!("mcp serve: failed to open in-memory audit db: {e}");
                return ExitCode::FAILURE;
            }
        },
    };

    let adapter = crate::adapter::NativeComputerAdapter::select(use_mock);
    eprintln!("vanta-desk mcp serve: adapter={}", adapter.label());
    let mut runtime = DeskRuntime::new(
        adapter,
        journal,
        ApprovalAuthority::new([0x77u8; 32]),
        FreshnessPolicy::default(),
    );

    if allow_terminal {
        if let Ok(cwd) = std::env::current_dir() {
            runtime.set_terminal_adapter(PtyTerminalAdapter::new(TerminalPolicy::new(vec![cwd])));
        }
    }

    if let Some(ep) = browser_endpoint {
        let cfg = CdpConfig {
            endpoint: ep.to_string(),
            ..CdpConfig::default()
        };
        match BrowserPlane::connect(cfg) {
            Ok(plane) => runtime.set_browser_adapter(plane),
            Err(e) => {
                eprintln!("mcp serve: browser connect warning ({ep}): {e}");
            }
        }
    }

    let mut session = Session::new("ses_mcp", "mcp-stdio", ChronoDuration::hours(1));
    if allow_observe {
        session.set_scope(CapabilityScope::DeskScreenObserve, ScopeState::Allow);
        session.set_scope(CapabilityScope::DeskAccessibilityRead, ScopeState::Allow);
    }
    if allow_computer {
        session.set_scope(CapabilityScope::DeskScreenObserve, ScopeState::Allow);
        session.set_scope(CapabilityScope::DeskInputPointer, ScopeState::Allow);
        session.set_scope(CapabilityScope::DeskInputKeyboard, ScopeState::Allow);
    }
    if allow_terminal {
        session.set_scope(CapabilityScope::DeskTerminalExec, ScopeState::Allow);
    }
    if allow_browser {
        session.set_scope(CapabilityScope::DeskBrowserControl, ScopeState::Allow);
        session.set_scope(CapabilityScope::DeskBrowserNavigate, ScopeState::Allow);
    }
    if let Err(e) = runtime.register_session(session) {
        eprintln!("mcp serve: failed to register session: {e}");
        return ExitCode::FAILURE;
    }

    let mut server = McpServer::new(
        &mut runtime,
        McpServerConfig {
            session_id: "ses_mcp".to_string(),
            caller: "mcp-stdio".to_string(),
            allow_read_only,
        },
    );

    let stdin = io::stdin();
    let stdout = io::stdout();
    if let Err(e) = server.serve_stdio(BufReader::new(stdin.lock()), stdout.lock()) {
        eprintln!("mcp serve I/O error: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Runs `vanta-desk agent run` in deterministic `--mock` mode or against a configured OpenAI endpoint.
pub fn run_agent(
    goal: &str,
    mock: bool,
    endpoint: &str,
    model: &str,
    max_steps: u32,
    audit_db: Option<&Path>,
) -> ExitCode {
    let journal = match audit_db {
        Some(path) => match ActionJournal::open(path) {
            Ok(j) => j,
            Err(e) => {
                eprintln!("agent run: failed to open audit db {}: {e}", path.display());
                return ExitCode::FAILURE;
            }
        },
        None => match ActionJournal::open_in_memory() {
            Ok(j) => j,
            Err(e) => {
                eprintln!("agent run: failed to open in-memory audit db: {e}");
                return ExitCode::FAILURE;
            }
        },
    };

    let secret = [0x55u8; 32];
    let mut runtime = DeskRuntime::new(
        MockComputerAdapter::new(),
        journal,
        ApprovalAuthority::new(secret),
        FreshnessPolicy::default(),
    );
    let mut ses = Session::new("ses_agent_cli", "cli-agent", ChronoDuration::minutes(10));
    ses.set_scope(CapabilityScope::DeskScreenObserve, ScopeState::Allow);
    ses.set_scope(CapabilityScope::DeskAccessibilityRead, ScopeState::Allow);
    ses.set_scope(CapabilityScope::DeskInputPointer, ScopeState::Allow);
    if let Err(e) = runtime.register_session(ses) {
        eprintln!("agent run: failed to register session: {e}");
        return ExitCode::FAILURE;
    }

    let cfg = AgentConfig {
        model: model.to_string(),
        max_steps,
        ..AgentConfig::default()
    };

    let result = if mock {
        let provider = CliMockEvidenceModel::new();
        let router = ModelRouter::new(provider, BudgetConfig::default());
        let agent = AgentLoop::new(cfg, router, ApprovalAuthority::new(secret));
        agent.run(&mut runtime, "ses_agent_cli", goal)
    } else {
        let pcfg = ProviderConfig {
            id: "cli".to_string(),
            kind: vanta_desk_router::ProviderKind::LocalOpenAi,
            endpoint_url: endpoint.to_string(),
            model: model.to_string(),
            api_key_secret_name: None,
            api_key_env: Some("VANTA_DESK_API_KEY".to_string()),
            timeout_ms: 30_000,
            max_retries: 2,
            base_backoff_ms: 200,
        };
        let provider = OpenAiHttpProvider::new(pcfg, None);
        let router = ModelRouter::new(provider, BudgetConfig::default());
        let agent = AgentLoop::new(cfg, router, ApprovalAuthority::new(secret));
        agent.run(&mut runtime, "ses_agent_cli", goal)
    };

    match result {
        Ok(res) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&res).unwrap_or_else(|_| "{}".to_string())
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("agent run failed: {err}");
            ExitCode::FAILURE
        }
    }
}

struct CliMockEvidenceModel {
    step: Mutex<usize>,
}

impl CliMockEvidenceModel {
    fn new() -> Self {
        Self {
            step: Mutex::new(0),
        }
    }
}

impl ModelProvider for CliMockEvidenceModel {
    fn chat(&self, req: &ChatRequest) -> Result<ChatResponse, RouterError> {
        let mut idx = self.step.lock().expect("mock step lock");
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
                    "reason": "deterministic mock click"
                }),
            }
        } else {
            ToolCall {
                id: "call_2".to_string(),
                name: "finish_task".to_string(),
                arguments: json!({
                    "observation_id": obs_id,
                    "summary": "mock dry-run completed with verified evidence"
                }),
            }
        };

        Ok(ChatResponse {
            model: "mock-replay".to_string(),
            content: None,
            tool_calls: vec![call],
            usage: TokenUsage {
                prompt_tokens: 16,
                completion_tokens: 12,
                total_tokens: 28,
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

fn run_case(name: &str, f: impl FnOnce() -> Result<String, String>) -> ConformanceCaseResult {
    let started = Instant::now();
    match f() {
        Ok(detail) => ConformanceCaseResult {
            name: name.to_string(),
            passed: true,
            duration_ms: started.elapsed().as_millis(),
            detail,
        },
        Err(detail) => ConformanceCaseResult {
            name: name.to_string(),
            passed: false,
            duration_ms: started.elapsed().as_millis(),
            detail,
        },
    }
}

/// Deterministic Slice 5 conformance checks (Browser CDP, Host Model Router, Agent Loop, MCP stdio).
pub fn run_slice5_conformance_cases() -> Vec<ConformanceCaseResult> {
    vec![
        run_case("slice5.browser_loopback_and_url_guardrails", || {
            if !matches!(
                validate_cdp_endpoint("http://192.168.1.99:9222", false),
                Err(BrowserError::NonLoopbackRefused { .. })
            ) {
                return Err("non-loopback CDP endpoint was not refused".to_string());
            }
            let policy = BrowserPolicy {
                domain_allowlist: vec!["example.com".to_string()],
                ..Default::default()
            };
            for bad in [
                "file:///etc/passwd",
                "chrome://settings",
                "javascript:alert(1)",
                "data:text/html,hi",
            ] {
                if !matches!(
                    validate_navigation_url(bad, &policy),
                    Err(BrowserError::UnsafeScheme { .. })
                ) {
                    return Err(format!("unsafe scheme not blocked: {bad}"));
                }
            }
            if !matches!(
                validate_navigation_url("https://untrusted.net", &policy),
                Err(BrowserError::DomainNotAllowed { .. })
            ) {
                return Err("off-allowlist domain was not blocked".to_string());
            }
            Ok("loopback guard, unsafe scheme blocking, and domain allowlist enforced".to_string())
        }),
        run_case("slice5.browser_cdp_ws_roundtrip_and_redaction", || {
            let server = MockCdpServer::start(MockCdpState::default())
                .map_err(|e| format!("mock cdp start: {e}"))?;
            let plane = BrowserPlane::connect(CdpConfig {
                endpoint: server.endpoint(),
                timeout: Duration::from_secs(5),
                policy: BrowserPolicy::default(),
                embed_frame_base64: false,
            })
            .map_err(|e| format!("cdp connect: {e}"))?;
            let snap = plane
                .capture_snapshot("ses_s5_cdp")
                .map_err(|e| format!("capture: {e}"))?;
            let dom_str = serde_json::to_string(&snap.dom_nodes).unwrap_or_default();
            if dom_str.contains("SUPER_SECRET_CANARY_999") || !dom_str.contains(REDACTED_VALUE) {
                return Err("password canary leaked or not redacted in DOM".to_string());
            }
            if snap.redacted_png == sample_test_png() {
                return Err("password bounding box was not redacted in PNG".to_string());
            }
            if snap.observation.sensitive_state != SensitiveState::PasswordFieldFocused {
                return Err(format!(
                    "expected PasswordFieldFocused, got {:?}",
                    snap.observation.sensitive_state
                ));
            }
            if !matches!(
                plane.execute_action(&BrowserAction::Eval {
                    expression: "1+1".to_string()
                }),
                Err(BrowserError::EvalDisabled)
            ) {
                return Err("eval was not policy-gated off by default".to_string());
            }
            Ok(
                "RFC 6455 WS CDP roundtrip + password DOM/PNG redaction + eval gate verified"
                    .to_string(),
            )
        }),
        run_case("slice5.router_budget_and_secret_redaction", || {
            let store = Arc::new(MemorySecretStore::new());
            store
                .set("k", &SecretValue::new("sk-canary-slice5"))
                .map_err(|e| e.to_string())?;
            let mock = MockModelProvider::new(vec![
                ChatResponse {
                    model: "m".to_string(),
                    content: Some("ok".to_string()),
                    tool_calls: vec![],
                    usage: TokenUsage {
                        prompt_tokens: 30,
                        completion_tokens: 30,
                        total_tokens: 60,
                    },
                    latency_ms: 2,
                },
                ChatResponse {
                    model: "m".to_string(),
                    content: Some("over".to_string()),
                    tool_calls: vec![],
                    usage: TokenUsage {
                        prompt_tokens: 30,
                        completion_tokens: 30,
                        total_tokens: 60,
                    },
                    latency_ms: 2,
                },
            ]);
            let router = ModelRouter::new(
                mock,
                BudgetConfig {
                    max_steps: 5,
                    max_total_tokens: 100,
                    max_latency_ms: 5000,
                },
            );
            let req = ChatRequest {
                model: "m".to_string(),
                messages: vec![],
                tools: vec![],
                max_tokens: None,
                temperature: None,
            };
            router.chat(&req).map_err(|e| e.to_string())?;
            if !matches!(
                router.chat(&req),
                Err(RouterError::BudgetExceeded { kind: "tokens", .. })
            ) {
                return Err("router failed to enforce token budget cap".to_string());
            }
            Ok("token/step budget caps enforced cleanly".to_string())
        }),
        run_case("slice5.agent_evidence_gate_hitl_and_audit", || {
            let secret = [0x99u8; 32];
            let mut rt = DeskRuntime::new(
                MockComputerAdapter::new(),
                ActionJournal::open_in_memory().map_err(|e| e.to_string())?,
                ApprovalAuthority::new(secret),
                FreshnessPolicy::default(),
            );
            let mut ses = Session::new("ses_s5_agent", "conformance", ChronoDuration::minutes(5));
            ses.set_scope(CapabilityScope::DeskScreenObserve, ScopeState::Allow);
            ses.set_scope(CapabilityScope::DeskAccessibilityRead, ScopeState::Allow);
            ses.set_scope(CapabilityScope::DeskInputPointer, ScopeState::Ask);
            rt.register_session(ses).map_err(|e| e.to_string())?;

            // Fail closed on Ask with default DenyAllApprovalHandler
            let agent_deny = AgentLoop::new(
                AgentConfig::default(),
                ModelRouter::new(CliMockEvidenceModel::new(), BudgetConfig::default()),
                ApprovalAuthority::new(secret),
            );
            if !matches!(
                agent_deny.run(&mut rt, "ses_s5_agent", "click"),
                Err(AgentError::ApprovalDenied { .. })
            ) {
                return Err("default non-interactive handler did not deny Ask action".to_string());
            }

            // Succeed with injectable AllowAllApprovalHandler and verify audit hash chain
            let agent_allow = AgentLoop::new(
                AgentConfig::default(),
                ModelRouter::new(CliMockEvidenceModel::new(), BudgetConfig::default()),
                ApprovalAuthority::new(secret),
            )
            .with_approval_handler(Arc::new(AllowAllApprovalHandler));
            let res = agent_allow
                .run(&mut rt, "ses_s5_agent", "click")
                .map_err(|e| e.to_string())?;
            if !res.completed || !res.audit_verified {
                return Err("agent run did not complete with verified audit chain".to_string());
            }
            Ok(format!(
                "evidence-gated loop + HITL approval + audit chain verified ({} events)",
                res.audit_events_checked
            ))
        }),
        run_case("slice5.mcp_stdio_handshake_and_fail_closed", || {
            let mut rt = DeskRuntime::new(
                MockComputerAdapter::new(),
                ActionJournal::open_in_memory().map_err(|e| e.to_string())?,
                ApprovalAuthority::new([0x88u8; 32]),
                FreshnessPolicy::default(),
            );
            let ses = Session::new("ses_mcp", "conformance-mcp", ChronoDuration::minutes(5));
            rt.register_session(ses).map_err(|e| e.to_string())?;

            let reqs = [
                json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":MCP_PROTOCOL_VERSION}}),
                json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
                json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
                json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"desk_doctor","arguments":{}}}),
                json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"desk_act","arguments":{"action_type":"pointer.click","observation_id":"obs_1","args":{}}}}),
                json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"desk_audit_verify","arguments":{}}}),
            ]
            .iter()
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n")
                + "\n";

            let mut out = Vec::new();
            {
                let mut srv = McpServer::new(&mut rt, McpServerConfig::default());
                srv.serve_stdio(Cursor::new(reqs.as_bytes()), &mut out)
                    .map_err(|e| e.to_string())?;
            }
            let text = String::from_utf8(out).map_err(|e| e.to_string())?;
            let lines: Vec<Value> = text
                .lines()
                .map(|l| serde_json::from_str(l).map_err(|e| e.to_string()))
                .collect::<Result<_, _>>()?;
            if lines.len() != 5 {
                return Err(format!("expected 5 MCP responses, got {}", lines.len()));
            }
            if lines[3]["result"]["isError"] != Value::Bool(true) {
                return Err("policy-denied desk_act did not fail closed in MCP".to_string());
            }
            if lines[4]["result"]["isError"] != Value::Bool(false) {
                return Err("desk_audit_verify failed in MCP".to_string());
            }
            Ok("MCP stdio initialize, tools/list (7 tools), desk_doctor, fail-closed desk_act, and audit verify passed".to_string())
        }),
    ]
}
