//! Standards-compliant MCP (Model Context Protocol) JSON-RPC 2.0 stdio server for Vanta Desk.
//!
//! Reads newline-delimited JSON-RPC 2.0 requests from any `BufRead` (stdin in CLI mode) and writes
//! JSON-RPC 2.0 responses to any `Write` (stdout in CLI mode). Diagnostic logs belong strictly on stderr.
//!
//! Security invariant: MCP tools NEVER approve actions. Approvals are operator-only.

use std::io::{BufRead, Write};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use uuid::Uuid;
use vanta_desk_core::{ComputerAdapter, DeskRuntime};
use vanta_desk_journal::NewAuditEvent;
use vanta_desk_protocol::{
    ActionRequest, ActionState, ActionTarget, ActionType, AuditEventType, AuditOutcome, AuditPlane,
    ErrorCode, PROTOCOL_VERSION, Plane,
};
use vanta_desk_secrets::{SecretValue, redact_secrets};

/// Supported MCP protocol version advertised during `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

/// Errors returned by the MCP server transport loop.
#[derive(Debug, Error)]
pub enum McpError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// MCP JSON-RPC 2.0 request envelope.
#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Value,
}

/// MCP tool descriptor returned by `tools/list`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpToolSpec {
    pub name: String,
    pub description: String,
    #[serde(rename = "inputSchema")]
    pub input_schema: Value,
}

/// Configuration for `McpServer`.
#[derive(Debug, Clone)]
pub struct McpServerConfig {
    pub session_id: String,
    pub caller: String,
    pub allow_read_only: bool,
}

impl Default for McpServerConfig {
    fn default() -> Self {
        Self {
            session_id: "ses_mcp".to_string(),
            caller: "mcp-client".to_string(),
            allow_read_only: true,
        }
    }
}

/// Returns the complete catalog of 7 Vanta Desk MCP tools with JSON Schema input definitions.
#[must_use]
pub fn mcp_tool_catalog() -> Vec<McpToolSpec> {
    vec![
        McpToolSpec {
            name: "desk_doctor".to_string(),
            description: "Inspect host OS, architecture, protocol version, and Vanta Desk readiness (read-only).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        McpToolSpec {
            name: "desk_observe".to_string(),
            description: "Capture a redacted Computer-plane observation snapshot (displays, focused window, accessibility tree, screen_hash).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        McpToolSpec {
            name: "desk_act".to_string(),
            description: "Execute a policy-gated, observation-bound Computer-plane action (fail-closed by default).".to_string(),
            input_schema: json!({
                "type": "object",
                "required": ["action_type", "observation_id"],
                "properties": {
                    "action_type": { "type": "string" },
                    "observation_id": { "type": "string" },
                    "target": { "type": "object" },
                    "args": { "type": "object" },
                    "reason": { "type": "string" }
                }
            }),
        },
        McpToolSpec {
            name: "desk_terminal_exec".to_string(),
            description: "Execute a policy-gated Terminal-plane command inside confined working roots (fail-closed by default).".to_string(),
            input_schema: json!({
                "type": "object",
                "required": ["command"],
                "properties": {
                    "command": { "type": "string" },
                    "args": { "type": "array", "items": { "type": "string" } },
                    "cwd": { "type": "string" },
                    "timeout_ms": { "type": "integer", "minimum": 100 }
                }
            }),
        },
        McpToolSpec {
            name: "desk_browser_observe".to_string(),
            description: "Capture a redacted Browser-plane CDP observation snapshot (DOM, AX tree, redacted screenshot hash).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
        McpToolSpec {
            name: "desk_browser_act".to_string(),
            description: "Execute a policy-gated, observation-bound Browser-plane CDP action (fail-closed by default).".to_string(),
            input_schema: json!({
                "type": "object",
                "required": ["action_type", "observation_id"],
                "properties": {
                    "action_type": { "type": "string" },
                    "observation_id": { "type": "string" },
                    "args": { "type": "object" },
                    "reason": { "type": "string" }
                }
            }),
        },
        McpToolSpec {
            name: "desk_audit_verify".to_string(),
            description: "Verify the SQLite WAL SHA-256 hash-chained audit log integrity (read-only).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }),
        },
    ]
}

/// Stateful MCP JSON-RPC 2.0 server backed by a `DeskRuntime`.
pub struct McpServer<'a, A: ComputerAdapter> {
    runtime: &'a mut DeskRuntime<A>,
    config: McpServerConfig,
    redaction_secrets: Vec<SecretValue>,
}

impl<'a, A: ComputerAdapter> McpServer<'a, A> {
    /// Creates a new MCP server bound to `runtime`.
    pub fn new(runtime: &'a mut DeskRuntime<A>, config: McpServerConfig) -> Self {
        Self {
            runtime,
            config,
            redaction_secrets: Vec::new(),
        }
    }

    /// Registers secret values that must always be redacted from tool responses.
    #[must_use]
    pub fn with_redaction_secrets(mut self, secrets: Vec<SecretValue>) -> Self {
        self.redaction_secrets = secrets;
        self
    }

    /// Serves newline-delimited JSON-RPC 2.0 messages until EOF on `reader`.
    pub fn serve_stdio<R: BufRead, W: Write>(
        &mut self,
        mut reader: R,
        mut writer: W,
    ) -> Result<(), McpError> {
        let mut line = String::new();
        loop {
            line.clear();
            let bytes = reader.read_line(&mut line)?;
            if bytes == 0 {
                break;
            }
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }

            if let Some(response) = self.handle_line(trimmed) {
                let encoded = serde_json::to_string(&response)?;
                writeln!(writer, "{encoded}")?;
                writer.flush()?;
            }
        }
        Ok(())
    }

    /// Handles a single JSON-RPC 2.0 request line, returning `None` for notifications.
    pub fn handle_line(&mut self, line: &str) -> Option<Value> {
        let req: JsonRpcRequest = match serde_json::from_str(line) {
            Ok(r) => r,
            Err(e) => {
                return Some(json!({
                    "jsonrpc": "2.0",
                    "id": Value::Null,
                    "error": {
                        "code": -32700,
                        "message": format!("Parse error: {e}")
                    }
                }));
            }
        };

        // JSON-RPC notifications have no `id` and expect no response.
        let id = req.id?;

        match req.method.as_str() {
            "initialize" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": MCP_PROTOCOL_VERSION,
                    "capabilities": {
                        "tools": {}
                    },
                    "serverInfo": {
                        "name": "vanta-desk",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }
            })),
            "ping" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {}
            })),
            "tools/list" => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": mcp_tool_catalog()
                }
            })),
            "tools/call" => {
                let name = req
                    .params
                    .get("name")
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let args = req
                    .params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                let (payload, is_error) = self.dispatch_tool(name, &args);
                let text = self.redact_text(
                    &serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string()),
                );
                Some(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{
                            "type": "text",
                            "text": text
                        }],
                        "isError": is_error
                    }
                }))
            }
            other => Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "error": {
                    "code": -32601,
                    "message": format!("Method not found: {other}")
                }
            })),
        }
    }

    fn dispatch_tool(&mut self, name: &str, args: &Value) -> (Value, bool) {
        match name {
            "desk_doctor" => {
                if !self.config.allow_read_only {
                    return (
                        json!({
                            "error": {
                                "code": ErrorCode::DeskScopeDenied.as_str(),
                                "message": "read-only MCP tools disabled by server policy"
                            }
                        }),
                        true,
                    );
                }
                let _ = self.runtime.journal().append_audit_event(&NewAuditEvent {
                    session_id: self.config.session_id.clone(),
                    caller: self.config.caller.clone(),
                    bot_id: None,
                    event_type: AuditEventType::Observe,
                    plane: Some(AuditPlane::Control),
                    action_type: Some("desk_doctor".to_string()),
                    scope: None,
                    outcome: AuditOutcome::Allow,
                    code: None,
                    reason: Some("MCP desk_doctor probe".to_string()),
                    action_id: None,
                    observation_id: None,
                    args_sha256: None,
                    evidence_sha256: None,
                });
                (
                    json!({
                        "status": "OK",
                        "engine": "vanta-desk",
                        "version": env!("CARGO_PKG_VERSION"),
                        "protocol": PROTOCOL_VERSION,
                        "mcp_protocol": MCP_PROTOCOL_VERSION,
                        "os": std::env::consts::OS,
                        "arch": std::env::consts::ARCH,
                    }),
                    false,
                )
            }
            "desk_audit_verify" => {
                if !self.config.allow_read_only {
                    return (
                        json!({
                            "error": {
                                "code": ErrorCode::DeskScopeDenied.as_str(),
                                "message": "read-only MCP tools disabled by server policy"
                            }
                        }),
                        true,
                    );
                }
                match self.runtime.journal().verify_audit_chain() {
                    Ok(v) => (
                        json!({
                            "valid": true,
                            "events_checked": v.verified_count,
                            "head_hash": v.head_hash,
                        }),
                        false,
                    ),
                    Err(e) => (
                        json!({
                            "error": {
                                "code": ErrorCode::DeskAuditLockdown.as_str(),
                                "message": e.to_string()
                            }
                        }),
                        true,
                    ),
                }
            }
            "desk_observe" => match self.runtime.observe(&self.config.session_id) {
                Ok(obs) => (serde_json::to_value(obs).unwrap_or(Value::Null), false),
                Err(e) => (
                    json!({
                        "error": {
                            "code": e.code().as_str(),
                            "message": e.to_string()
                        }
                    }),
                    true,
                ),
            },
            "desk_browser_observe" => match self.runtime.observe_browser(&self.config.session_id) {
                Ok(obs) => (serde_json::to_value(obs).unwrap_or(Value::Null), false),
                Err(e) => (
                    json!({
                        "error": {
                            "code": e.code().as_str(),
                            "message": e.to_string()
                        }
                    }),
                    true,
                ),
            },
            "desk_act" => self.dispatch_act(Plane::Computer, args),
            "desk_browser_act" => self.dispatch_act(Plane::Browser, args),
            "desk_terminal_exec" => {
                let req = ActionRequest {
                    action_id: format!("act_mcp_{}", Uuid::new_v4().simple()),
                    plane: Plane::Terminal,
                    action_type: ActionType::TerminalExec,
                    observation_id: None,
                    target: None,
                    args: args.clone(),
                    timeout_ms: args.get("timeout_ms").and_then(Value::as_u64),
                    approval_token: None, // MCP tools NEVER self-approve
                    reason: Some("MCP desk_terminal_exec".to_string()),
                };
                self.execute_runtime_action(&req)
            }
            unknown => (
                json!({
                    "error": {
                        "code": ErrorCode::DeskTargetNotFound.as_str(),
                        "message": format!("unknown MCP tool: {unknown}")
                    }
                }),
                true,
            ),
        }
    }

    fn dispatch_act(&mut self, plane: Plane, args: &Value) -> (Value, bool) {
        let action_type: ActionType =
            match serde_json::from_value(args.get("action_type").cloned().unwrap_or(Value::Null)) {
                Ok(t) => t,
                Err(e) => {
                    return (
                        json!({
                            "error": {
                                "code": ErrorCode::DeskScopeDenied.as_str(),
                                "message": format!("invalid action_type: {e}")
                            }
                        }),
                        true,
                    );
                }
            };
        let target: Option<ActionTarget> = match args
            .get("target")
            .cloned()
            .filter(|v| !v.is_null())
            .map(serde_json::from_value)
            .transpose()
        {
            Ok(t) => t,
            Err(e) => {
                return (
                    json!({
                        "error": {
                            "code": ErrorCode::DeskTargetNotFound.as_str(),
                            "message": format!("invalid target: {e}")
                        }
                    }),
                    true,
                );
            }
        };

        let req = ActionRequest {
            action_id: format!("act_mcp_{}", Uuid::new_v4().simple()),
            plane,
            action_type,
            observation_id: args
                .get("observation_id")
                .and_then(Value::as_str)
                .map(String::from),
            target,
            args: args.get("args").cloned().unwrap_or_else(|| json!({})),
            timeout_ms: Some(10_000),
            approval_token: None, // MCP tools NEVER self-approve
            reason: args.get("reason").and_then(Value::as_str).map(String::from),
        };
        self.execute_runtime_action(&req)
    }

    fn execute_runtime_action(&mut self, req: &ActionRequest) -> (Value, bool) {
        match self.runtime.act(&self.config.session_id, req) {
            Ok(res) => {
                let is_err = res.state != ActionState::Succeeded;
                (serde_json::to_value(res).unwrap_or(Value::Null), is_err)
            }
            Err(e) => (
                json!({
                    "error": {
                        "code": e.code().as_str(),
                        "message": e.to_string()
                    }
                }),
                true,
            ),
        }
    }

    fn redact_text(&self, text: &str) -> String {
        if self.redaction_secrets.is_empty() {
            return text.to_string();
        }
        let refs: Vec<&SecretValue> = self.redaction_secrets.iter().collect();
        redact_secrets(text, &refs)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use chrono::Duration as ChronoDuration;
    use vanta_desk_core::{ApprovalAuthority, DeskRuntime, FreshnessPolicy, Session};
    use vanta_desk_journal::ActionJournal;
    use vanta_desk_mock::MockComputerAdapter;

    use super::*;

    #[test]
    fn mcp_stdio_handshake_tools_list_and_fail_closed_policy() {
        let journal = ActionJournal::open_in_memory().unwrap();
        let mut runtime = DeskRuntime::new(
            MockComputerAdapter::new(),
            journal,
            ApprovalAuthority::new([0x33u8; 32]),
            FreshnessPolicy::default(),
        );
        // Register default deny-by-default session (all 14 scopes Off)
        let session = Session::new("ses_mcp", "mcp-test-client", ChronoDuration::minutes(5));
        runtime.register_session(session).unwrap();

        let input = [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":2,"method":"ping"}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/list"}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"desk_doctor","arguments":{}}}),
            json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"desk_act","arguments":{"action_type":"pointer.click","observation_id":"obs_1","args":{}}}}),
            json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"desk_audit_verify","arguments":{}}}),
        ]
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n")
            + "\n";

        let mut output = Vec::new();
        {
            let mut server = McpServer::new(&mut runtime, McpServerConfig::default());
            server
                .serve_stdio(Cursor::new(input.as_bytes()), &mut output)
                .unwrap();
        }

        let out_str = String::from_utf8(output).unwrap();
        let lines: Vec<Value> = out_str
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        // 6 responses (notification produces no response)
        assert_eq!(lines.len(), 6);

        // id=1 initialize
        assert_eq!(lines[0]["id"], 1);
        assert_eq!(lines[0]["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
        assert_eq!(lines[0]["result"]["serverInfo"]["name"], "vanta-desk");

        // id=2 ping
        assert_eq!(lines[1]["id"], 2);
        assert_eq!(lines[1]["result"], json!({}));

        // id=3 tools/list
        let tools = lines[2]["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 7);

        // id=4 desk_doctor
        assert_eq!(lines[3]["result"]["isError"], false);
        let doc_text = lines[3]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(doc_text.contains("vanta-desk"));

        // id=5 desk_act must fail closed (DESK_SCOPE_DENIED)
        assert_eq!(lines[4]["result"]["isError"], true);
        let act_text = lines[4]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(act_text.contains("DESK_SCOPE_DENIED"));

        // id=6 desk_audit_verify must confirm intact hash chain
        assert_eq!(lines[5]["result"]["isError"], false);
        let audit_text = lines[5]["result"]["content"][0]["text"].as_str().unwrap();
        assert!(audit_text.contains("\"valid\": true"));
    }
}
