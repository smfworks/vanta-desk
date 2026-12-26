//! Pure-Rust `vanta.desk/v1` loopback HTTP/1.1 + SSE gateway daemon.

pub mod console;
pub mod http;
pub mod rpc;

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use vanta_desk_core::{ComputerAdapter, DeskRuntime};
use vanta_desk_protocol::{ActionRequest, Observation, PROTOCOL_VERSION, Plane};
use zeroize::Zeroizing;

use crate::console::CONSOLE_HTML;
use crate::http::{
    HttpParseError, read_http_request, write_http_response, write_sse_frame, write_sse_headers,
};
#[cfg(test)]
use crate::rpc::dispatch_rpc;

/// Environment variable checked for a preconfigured gateway Bearer token.
pub const GATEWAY_TOKEN_ENV: &str = "VANTA_DESK_GATEWAY_TOKEN";

/// Default loopback bind address.
pub const DEFAULT_BIND_ADDR: &str = "127.0.0.1:8787";

const MAX_EVENT_HISTORY: usize = 256;

/// Errors returned by the gateway daemon.
#[derive(Debug, Error)]
pub enum GatewayError {
    #[error("non-loopback bind address '{0}' refused (pass allow_non_loopback=true to override)")]
    NonLoopbackBindRefused(String),
    #[error("invalid bind address '{0}': {1}")]
    InvalidBindAddr(String, String),
    #[error("failed to generate CSPRNG gateway token: {0}")]
    RandomFailure(String),
    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Configuration for the loopback gateway daemon.
#[derive(Debug, Clone)]
pub struct GatewayConfig {
    pub bind_addr: String,
    pub allow_non_loopback: bool,
    pub bearer_token: Option<String>,
    pub adapter_label: String,
}

impl Default for GatewayConfig {
    fn default() -> Self {
        Self {
            bind_addr: DEFAULT_BIND_ADDR.to_string(),
            allow_non_loopback: false,
            bearer_token: None,
            adapter_label: "native".to_string(),
        }
    }
}

/// Lifecycle state of a pending HITL Approval Card.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalStatus {
    Pending,
    Approved,
    Denied,
    Expired,
}

/// Operator-facing HITL Approval Card created when policy returns `Ask`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ApprovalCard {
    pub approval_id: String,
    pub session_id: String,
    pub action_id: String,
    pub action_type: String,
    pub plane: Plane,
    pub scope: String,
    pub summary: String,
    pub args_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observation_hash: Option<String>,
    pub request: Option<ActionRequest>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub status: ApprovalStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolved_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub approver: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resolution_reason: Option<String>,
}

/// Event pushed to SSE subscribers on `GET /events`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SseEvent {
    pub id: u64,
    pub event_type: String,
    pub timestamp: DateTime<Utc>,
    pub data: Value,
}

/// Shared mutable gateway daemon state.
pub struct GatewayState<A: ComputerAdapter> {
    pub runtime: DeskRuntime<A>,
    pub adapter_label: String,
    pub approvals: HashMap<String, ApprovalCard>,
    pub last_observation: Option<Observation>,
    next_event_id: u64,
    events: VecDeque<SseEvent>,
}

impl<A: ComputerAdapter> GatewayState<A> {
    pub fn new(runtime: DeskRuntime<A>, adapter_label: impl Into<String>) -> Self {
        Self {
            runtime,
            adapter_label: adapter_label.into(),
            approvals: HashMap::new(),
            last_observation: None,
            next_event_id: 1,
            events: VecDeque::with_capacity(MAX_EVENT_HISTORY),
        }
    }

    pub fn configure_operator(&mut self, gateway: &str, secret: String) {
        let secret = Zeroizing::new(secret);
        let distinct = !constant_time_eq(secret.as_bytes(), gateway.as_bytes());
        self.runtime
            .set_capture_operator(distinct.then_some(secret.as_str()));
    }

    pub fn publish_event(&mut self, event_type: &str, data: Value) -> u64 {
        let id = self.next_event_id;
        self.next_event_id = self.next_event_id.saturating_add(1);
        if self.events.len() >= MAX_EVENT_HISTORY {
            self.events.pop_front();
        }
        self.events.push_back(SseEvent {
            id,
            event_type: event_type.to_string(),
            timestamp: Utc::now(),
            data,
        });
        id
    }

    pub fn events_after(&self, after_id: u64) -> Vec<SseEvent> {
        self.events
            .iter()
            .filter(|e| e.id > after_id)
            .cloned()
            .collect()
    }
}

/// Returns `true` if the host component of `bind_addr` is strictly loopback.
#[must_use]
pub fn is_loopback_bind(bind_addr: &str) -> bool {
    let host = extract_host(bind_addr);
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn extract_host(bind_addr: &str) -> &str {
    let trimmed = bind_addr.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((ip, _)) = rest.split_once(']') {
            return ip;
        }
    }
    if let Some((host, _port)) = trimmed.rsplit_once(':') {
        return host;
    }
    trimmed
}

/// Constant-time byte-slice equality comparison (prevents timing leaks on Bearer tokens).
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Generates a fresh 32-byte CSPRNG hex token (64 hex chars).
pub fn generate_gateway_token() -> Result<String, GatewayError> {
    let mut buf = [0u8; 32];
    getrandom::getrandom(&mut buf).map_err(|e| GatewayError::RandomFailure(e.to_string()))?;
    Ok(hex::encode(buf))
}

/// Running loopback gateway handle.
pub struct GatewayHandle {
    addr: SocketAddr,
    token: Zeroizing<String>,
    shutdown: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl GatewayHandle {
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn shutdown(&mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(100));
        if let Some(handle) = self.join.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for GatewayHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Pure-Rust `vanta.desk/v1` loopback HTTP/1.1 + SSE gateway server.
pub struct GatewayServer<A: ComputerAdapter + 'static> {
    listener: TcpListener,
    addr: SocketAddr,
    token: Zeroizing<String>,
    state: Arc<Mutex<GatewayState<A>>>,
    shutdown: Arc<AtomicBool>,
}

impl<A: ComputerAdapter + 'static> GatewayServer<A> {
    pub fn bind(config: GatewayConfig, runtime: DeskRuntime<A>) -> Result<Self, GatewayError> {
        if !config.allow_non_loopback && !is_loopback_bind(&config.bind_addr) {
            return Err(GatewayError::NonLoopbackBindRefused(config.bind_addr));
        }

        let token = match config.bearer_token {
            Some(t) if !t.trim().is_empty() => Zeroizing::new(t.trim().to_string()),
            _ => match std::env::var(GATEWAY_TOKEN_ENV) {
                Ok(env_tok) if !env_tok.trim().is_empty() => {
                    Zeroizing::new(env_tok.trim().to_string())
                }
                _ => Zeroizing::new(generate_gateway_token()?),
            },
        };

        let listener = TcpListener::bind(&config.bind_addr)
            .map_err(|e| GatewayError::InvalidBindAddr(config.bind_addr.clone(), e.to_string()))?;
        listener.set_nonblocking(true)?;
        let addr = listener.local_addr()?;

        let mut state = GatewayState::new(runtime, config.adapter_label);
        if let Ok(secret) = std::env::var("VANTA_DESK_CAPTURE_OPERATOR_TOKEN") {
            state.configure_operator(&token, secret);
        }
        Ok(Self {
            listener,
            addr,
            token,
            state: Arc::new(Mutex::new(state)),
            shutdown: Arc::new(AtomicBool::new(false)),
        })
    }

    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    #[must_use]
    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn run_blocking(self) {
        accept_loop(
            self.listener,
            Arc::new(self.token),
            self.state,
            self.shutdown,
        );
    }

    #[must_use]
    pub fn spawn(self) -> GatewayHandle {
        let addr = self.addr;
        let token_copy = Zeroizing::new(self.token.to_string());
        let shutdown = Arc::clone(&self.shutdown);
        let token_arc = Arc::new(self.token);
        let state = self.state;
        let listener = self.listener;
        let loop_shutdown = Arc::clone(&shutdown);

        let join = thread::spawn(move || {
            accept_loop(listener, token_arc, state, loop_shutdown);
        });

        GatewayHandle {
            addr,
            token: token_copy,
            shutdown,
            join: Some(join),
        }
    }
}

fn accept_loop<A: ComputerAdapter + 'static>(
    listener: TcpListener,
    token: Arc<Zeroizing<String>>,
    state: Arc<Mutex<GatewayState<A>>>,
    shutdown: Arc<AtomicBool>,
) {
    let cancellations = state.lock().unwrap().runtime.cancellations();
    while !shutdown.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok((stream, _peer)) => {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let _ = stream.set_nonblocking(false);
                let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
                let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
                let tok = Arc::clone(&token);
                let st = Arc::clone(&state);
                let cancels = cancellations.clone();
                let sd = Arc::clone(&shutdown);
                thread::spawn(move || {
                    handle_connection(stream, &tok, &st, &cancels, &sd);
                });
            }
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(25));
            }
        }
    }
}

fn authorize_bearer(headers: &HashMap<String, String>, expected_token: &str) -> bool {
    let Some(auth) = headers.get("authorization") else {
        return false;
    };
    let Some(provided) = auth.strip_prefix("Bearer ") else {
        return false;
    };
    constant_time_eq(provided.trim().as_bytes(), expected_token.as_bytes())
}

fn dispatch_authenticated<A: ComputerAdapter>(
    state: &Mutex<GatewayState<A>>,
    cancellations: &vanta_desk_core::SessionCancellations,
    body: &[u8],
    secret: Option<&str>,
) -> Value {
    // Signal before waiting for execution to finish. Normal dispatch persists revocation.
    if let Ok(payload) = serde_json::from_slice::<Value>(body) {
        if payload["jsonrpc"] == "2.0" && payload["method"] == "desk.session.revoke" {
            if let Some(id) = payload["params"]["session_id"].as_str() {
                cancellations.cancel(id);
            }
        }
    }
    match state.lock() {
        Ok(mut guard) => rpc::dispatch_with_operator_token(&mut guard, body, secret),
        Err(_) => json!({
            "jsonrpc": "2.0",
            "id": null,
            "error": { "code": -32603, "message": "gateway state lock poisoned" }
        }),
    }
}

fn handle_connection<A: ComputerAdapter>(
    mut stream: TcpStream,
    expected_token: &str,
    state: &Arc<Mutex<GatewayState<A>>>,
    cancellations: &vanta_desk_core::SessionCancellations,
    shutdown: &Arc<AtomicBool>,
) {
    let req = match read_http_request(&mut stream) {
        Ok(r) => r,
        Err(HttpParseError::Eof) => return,
        Err(HttpParseError::PayloadTooLarge) => {
            let _ = write_http_response(
                &mut stream,
                413,
                "Payload Too Large",
                "application/json",
                br#"{"error":"payload too large"}"#,
            );
            return;
        }
        Err(HttpParseError::BadRequest(msg)) => {
            let body = json!({ "error": msg }).to_string();
            let _ = write_http_response(
                &mut stream,
                400,
                "Bad Request",
                "application/json",
                body.as_bytes(),
            );
            return;
        }
        Err(HttpParseError::Io(_)) => return,
    };

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/healthz") => {
            let body = json!({
                "status": "ok",
                "protocol": PROTOCOL_VERSION,
            })
            .to_string();
            let _ =
                write_http_response(&mut stream, 200, "OK", "application/json", body.as_bytes());
        }
        ("GET", "/") => {
            let _ = write_http_response(
                &mut stream,
                200,
                "OK",
                "text/html; charset=utf-8",
                CONSOLE_HTML.as_bytes(),
            );
        }
        ("POST", "/rpc") => {
            if !authorize_bearer(&req.headers, expected_token) {
                let _ = write_http_response(
                    &mut stream,
                    401,
                    "Unauthorized",
                    "application/json",
                    br#"{"error":"missing or invalid bearer token"}"#,
                );
                return;
            }
            let response = dispatch_authenticated(
                state,
                cancellations,
                &req.body,
                req.headers
                    .get("x-desk-capture-operator")
                    .map(String::as_str),
            );
            let body = response.to_string();
            let _ =
                write_http_response(&mut stream, 200, "OK", "application/json", body.as_bytes());
        }
        ("GET", "/events") => {
            if !authorize_bearer(&req.headers, expected_token) {
                let _ = write_http_response(
                    &mut stream,
                    401,
                    "Unauthorized",
                    "application/json",
                    br#"{"error":"missing or invalid bearer token"}"#,
                );
                return;
            }
            handle_sse_stream(&mut stream, state, shutdown);
        }
        (_, "/healthz" | "/" | "/rpc" | "/events") => {
            let _ = write_http_response(
                &mut stream,
                405,
                "Method Not Allowed",
                "application/json",
                br#"{"error":"method not allowed"}"#,
            );
        }
        _ => {
            let _ = write_http_response(
                &mut stream,
                404,
                "Not Found",
                "application/json",
                br#"{"error":"not found"}"#,
            );
        }
    }
}

fn handle_sse_stream<A: ComputerAdapter>(
    stream: &mut TcpStream,
    state: &Arc<Mutex<GatewayState<A>>>,
    shutdown: &Arc<AtomicBool>,
) {
    if write_sse_headers(stream).is_err() {
        return;
    }

    let mut last_id = 0u64;
    let mut idle_ticks = 0u32;

    if write_sse_frame(
        stream,
        0,
        "audit_event",
        &json!({ "event": "stream.connected", "protocol": PROTOCOL_VERSION }).to_string(),
    )
    .is_err()
    {
        return;
    }

    while !shutdown.load(Ordering::SeqCst) {
        let pending = match state.lock() {
            Ok(guard) => guard.events_after(last_id),
            Err(_) => break,
        };

        if pending.is_empty() {
            idle_ticks += 1;
            if idle_ticks >= 40 {
                if std::io::Write::write_all(stream, b": keep-alive\n\n").is_err()
                    || std::io::Write::flush(stream).is_err()
                {
                    break;
                }
                idle_ticks = 0;
            }
            thread::sleep(Duration::from_millis(50));
            continue;
        }

        idle_ticks = 0;
        for ev in pending {
            let data = ev.data.to_string();
            if write_sse_frame(stream, ev.id, &ev.event_type, &data).is_err() {
                return;
            }
            last_id = ev.id;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use vanta_desk_core::{ApprovalAuthority, FreshnessPolicy};
    use vanta_desk_journal::ActionJournal;
    use vanta_desk_mock::MockComputerAdapter;

    fn raw_http(
        addr: SocketAddr,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String) {
        let mut stream = TcpStream::connect(addr).expect("connect loopback gateway");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set timeout");
        let payload = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n",
            payload.len()
        );
        if body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
        }
        if let Some(t) = token {
            req.push_str(&format!("Authorization: Bearer {t}\r\n"));
        }
        req.push_str("Connection: close\r\n\r\n");
        req.push_str(payload);
        stream.write_all(req.as_bytes()).expect("write request");
        stream.flush().expect("flush");

        let mut resp = String::new();
        stream.read_to_string(&mut resp).expect("read response");
        let (head, body_part) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        (status, body_part.to_string())
    }

    fn spawn_test_gateway() -> GatewayHandle {
        let runtime = DeskRuntime::new(
            MockComputerAdapter::new(),
            ActionJournal::open_in_memory().expect("in-memory journal"),
            ApprovalAuthority::new([0x42u8; 32]),
            FreshnessPolicy::default(),
        );
        let cfg = GatewayConfig {
            bind_addr: "127.0.0.1:0".to_string(),
            allow_non_loopback: false,
            bearer_token: Some("test-gateway-token-0123456789abcdef".to_string()),
            adapter_label: "mock".to_string(),
        };
        GatewayServer::bind(cfg, runtime)
            .expect("bind loopback")
            .spawn()
    }

    #[test]
    fn refuses_non_loopback_bind_by_default() {
        let runtime = DeskRuntime::new(
            MockComputerAdapter::new(),
            ActionJournal::open_in_memory().expect("journal"),
            ApprovalAuthority::new([0x11u8; 32]),
            FreshnessPolicy::default(),
        );
        let cfg = GatewayConfig {
            bind_addr: "0.0.0.0:8787".to_string(),
            allow_non_loopback: false,
            ..GatewayConfig::default()
        };
        let err = match GatewayServer::bind(cfg, runtime) {
            Ok(_) => panic!("0.0.0.0 must be refused"),
            Err(e) => e,
        };
        assert!(matches!(err, GatewayError::NonLoopbackBindRefused(_)));
    }

    #[test]
    fn constant_time_eq_and_loopback_checks() {
        assert!(constant_time_eq(b"secret", b"secret"));
        assert!(!constant_time_eq(b"secret", b"secrex"));
        assert!(!constant_time_eq(b"secret", b"short"));
        assert!(is_loopback_bind("127.0.0.1:8787"));
        assert!(is_loopback_bind("[::1]:8787"));
        assert!(is_loopback_bind("localhost:8787"));
        assert!(!is_loopback_bind("0.0.0.0:8787"));
        assert!(!is_loopback_bind("192.168.1.10:8787"));
    }

    #[test]
    fn full_loopback_rpc_approval_card_and_audit_roundtrip() {
        let mut gw = spawn_test_gateway();
        let addr = gw.addr();
        let token = gw.token().to_string();

        let (st, health_body) = raw_http(addr, "GET", "/healthz", None, None);
        assert_eq!(st, 200);
        assert!(health_body.contains("vanta.desk/v1"));
        assert!(!health_body.contains(&token));

        let (st, html) = raw_http(addr, "GET", "/", None, None);
        assert_eq!(st, 200);
        assert!(html.contains("Vanta Desk"));
        assert!(!html.contains("localStorage"));

        let (st, _) = raw_http(
            addr,
            "POST",
            "/rpc",
            None,
            Some(r#"{"jsonrpc":"2.0","id":1,"method":"desk.doctor"}"#),
        );
        assert_eq!(st, 401);
        let (st, _) = raw_http(addr, "GET", "/events", Some("wrong-token"), None);
        assert_eq!(st, 401);

        let (st, body) = raw_http(
            addr,
            "POST",
            "/rpc",
            Some(&token),
            Some(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "desk.session.create",
                    "params": {
                        "caller": "integration-test",
                        "scopes": {
                            "desk.screen.observe": "allow",
                            "desk.accessibility.read": "allow",
                            "desk.input.pointer": "ask"
                        },
                        "ttl_seconds": 300
                    }
                })
                .to_string(),
            ),
        );
        assert_eq!(st, 200);
        let session_resp: Value = serde_json::from_str(&body).expect("session json");
        let session_id = session_resp["result"]["session_id"]
            .as_str()
            .expect("session_id")
            .to_string();

        let (st, body) = raw_http(
            addr,
            "POST",
            "/rpc",
            Some(&token),
            Some(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "desk.observe",
                    "params": { "session_id": session_id }
                })
                .to_string(),
            ),
        );
        assert_eq!(st, 200);
        let obs_resp: Value = serde_json::from_str(&body).expect("obs json");
        let obs_id = obs_resp["result"]["observation_id"]
            .as_str()
            .expect("observation_id")
            .to_string();

        let (st, body) = raw_http(
            addr,
            "POST",
            "/rpc",
            Some(&token),
            Some(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "desk.act",
                    "params": {
                        "session_id": session_id,
                        "plane": "computer",
                        "action_type": "pointer.click",
                        "observation_id": obs_id,
                        "target": { "kind": "element", "element_ref": "el_btn_save" },
                        "args": { "button": "left" }
                    }
                })
                .to_string(),
            ),
        );
        assert_eq!(st, 200);
        let act_resp: Value = serde_json::from_str(&body).expect("act json");
        assert_eq!(act_resp["result"]["result"]["state"], "awaiting_approval");
        let approval_id = act_resp["result"]["approval_card"]["approval_id"]
            .as_str()
            .expect("approval_id")
            .to_string();

        let (st, body) = raw_http(
            addr,
            "POST",
            "/rpc",
            Some(&token),
            Some(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "desk.approvals.list",
                    "params": { "session_id": session_id }
                })
                .to_string(),
            ),
        );
        assert_eq!(st, 200);
        let list_resp: Value = serde_json::from_str(&body).expect("list json");
        assert_eq!(
            list_resp["result"]["approvals"].as_array().map(Vec::len),
            Some(1)
        );

        let (st, body) = raw_http(
            addr,
            "POST",
            "/rpc",
            Some(&token),
            Some(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "desk.approvals.resolve",
                    "params": {
                        "approval_id": approval_id,
                        "decision": "approve",
                        "approver": "test-operator",
                        "execute": true
                    }
                })
                .to_string(),
            ),
        );
        assert_eq!(st, 200);
        let res_resp: Value = serde_json::from_str(&body).expect("resolve json");
        assert_eq!(res_resp["result"]["approval_card"]["status"], "approved");
        assert_eq!(res_resp["result"]["execution_result"]["state"], "succeeded");

        let (st, body) = raw_http(
            addr,
            "POST",
            "/rpc",
            Some(&token),
            Some(
                &json!({
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "desk.audit.verify",
                    "params": {}
                })
                .to_string(),
            ),
        );
        assert_eq!(st, 200);
        let audit_resp: Value = serde_json::from_str(&body).expect("audit json");
        assert_eq!(audit_resp["result"]["valid"], true);
        assert!(audit_resp["result"]["verified_count"].as_u64().unwrap_or(0) >= 5);

        gw.shutdown();
    }

    /// Reads a full raw HTTP response (status line, headers, and body) as text.
    fn raw_http_full(
        addr: SocketAddr,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<&str>,
    ) -> String {
        let mut stream = TcpStream::connect(addr).expect("connect loopback gateway");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set timeout");
        let payload = body.unwrap_or("");
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n",
            payload.len()
        );
        if body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
        }
        if let Some(t) = token {
            req.push_str(&format!("Authorization: Bearer {t}\r\n"));
        }
        req.push_str("Connection: close\r\n\r\n");
        req.push_str(payload);
        stream.write_all(req.as_bytes()).expect("write request");
        stream.flush().expect("flush");
        let mut resp = String::new();
        stream.read_to_string(&mut resp).expect("read response");
        resp
    }

    /// Asserts RFC 9110/9112 header formatting: no header line starts with SP or HTAB.
    fn assert_no_indented_headers(resp: &str, label: &str) {
        let (head, _) = resp
            .split_once("\r\n\r\n")
            .unwrap_or_else(|| panic!("{label}: response has no header terminator"));
        let mut lines = head.split("\r\n");
        let status = lines.next().unwrap_or("");
        assert!(
            status.starts_with("HTTP/1.1 "),
            "{label}: bad status line {status:?}"
        );
        let mut count = 0;
        for line in lines {
            assert!(
                !line.starts_with(' ') && !line.starts_with('\t'),
                "{label}: header line has leading whitespace: {line:?}"
            );
            assert!(
                line.contains(':'),
                "{label}: malformed header line {line:?}"
            );
            count += 1;
        }
        assert!(count > 0, "{label}: no headers found");
    }

    fn rpc_call(addr: SocketAddr, token: &str, id: u64, method: &str, params: Value) -> Value {
        let (_, body) = raw_http(
            addr,
            "POST",
            "/rpc",
            Some(token),
            Some(
                &json!({ "jsonrpc": "2.0", "id": id, "method": method, "params": params })
                    .to_string(),
            ),
        );
        serde_json::from_str(&body).expect("rpc json")
    }

    #[test]
    fn http_response_headers_have_no_leading_whitespace() {
        let mut gw = spawn_test_gateway();
        let addr = gw.addr();
        let token = gw.token().to_string();

        let health = raw_http_full(addr, "GET", "/healthz", None, None);
        assert_no_indented_headers(&health, "GET /healthz");
        assert!(health.contains("\r\nContent-Type: application/json\r\n"));

        let console = raw_http_full(addr, "GET", "/", None, None);
        assert_no_indented_headers(&console, "GET /");

        let unauth = raw_http_full(
            addr,
            "POST",
            "/rpc",
            None,
            Some(r#"{"jsonrpc":"2.0","id":1,"method":"desk.doctor"}"#),
        );
        assert!(unauth.starts_with("HTTP/1.1 401"));
        assert_no_indented_headers(&unauth, "POST /rpc 401");

        let rpc = raw_http_full(
            addr,
            "POST",
            "/rpc",
            Some(&token),
            Some(r#"{"jsonrpc":"2.0","id":2,"method":"desk.doctor"}"#),
        );
        assert_no_indented_headers(&rpc, "POST /rpc");

        let missing = raw_http_full(addr, "GET", "/does-not-exist", None, None);
        assert_no_indented_headers(&missing, "GET /does-not-exist");

        // SSE stream: read until the header terminator arrives.
        let mut stream = TcpStream::connect(addr).expect("connect sse");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("set timeout");
        let req = format!(
            "GET /events HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {token}\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).expect("write sse request");
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = stream.read(&mut chunk).expect("read sse headers");
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        let sse = String::from_utf8_lossy(&buf).to_string();
        assert!(sse.contains("text/event-stream"), "sse headers: {sse:?}");
        assert_no_indented_headers(&sse, "GET /events");
        drop(stream);

        gw.shutdown();
    }

    #[test]
    fn session_list_and_active_count_track_revocation() {
        let mut gw = spawn_test_gateway();
        let addr = gw.addr();
        let token = gw.token().to_string();

        let doctor = rpc_call(addr, &token, 1, "desk.doctor", json!({}));
        assert_eq!(doctor["result"]["sessions_active"], 0);
        let list = rpc_call(addr, &token, 2, "desk.session.list", json!({}));
        assert_eq!(list["result"]["sessions"].as_array().map(Vec::len), Some(0));

        let created = rpc_call(
            addr,
            &token,
            3,
            "desk.session.create",
            json!({
                "caller": "session-list-test",
                "scopes": { "desk.screen.observe": "allow" },
                "ttl_seconds": 300
            }),
        );
        let session_id = created["result"]["session_id"]
            .as_str()
            .expect("session_id")
            .to_string();
        let session_token = created["result"]["token"]
            .as_str()
            .expect("token")
            .to_string();

        let list = rpc_call(addr, &token, 4, "desk.session.list", json!({}));
        let sessions = list["result"]["sessions"].as_array().expect("sessions");
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0]["session_id"], session_id.as_str());
        assert_eq!(sessions[0]["caller"], "session-list-test");
        assert_eq!(sessions[0]["scopes"]["desk.screen.observe"], "allow");
        assert!(sessions[0]["expires_at"].is_string());
        assert!(sessions[0].get("token").is_none());
        assert!(
            !list.to_string().contains(&session_token),
            "session list must never expose bearer tokens"
        );
        assert_eq!(list["result"]["sessions_active"], 1);
        let doctor = rpc_call(addr, &token, 5, "desk.doctor", json!({}));
        assert_eq!(doctor["result"]["sessions_active"], 1);

        let revoked = rpc_call(
            addr,
            &token,
            6,
            "desk.session.revoke",
            json!({ "session_id": session_id }),
        );
        assert_eq!(revoked["result"]["revoked"], true);

        let list = rpc_call(addr, &token, 7, "desk.session.list", json!({}));
        assert_eq!(list["result"]["sessions"].as_array().map(Vec::len), Some(0));
        assert_eq!(list["result"]["sessions_active"], 0);
        let doctor = rpc_call(addr, &token, 8, "desk.doctor", json!({}));
        assert_eq!(doctor["result"]["sessions_active"], 0);

        // Unauthenticated callers cannot list sessions.
        let (st, _) = raw_http(
            addr,
            "POST",
            "/rpc",
            None,
            Some(r#"{"jsonrpc":"2.0","id":9,"method":"desk.session.list"}"#),
        );
        assert_eq!(st, 401);

        gw.shutdown();
    }

    #[test]
    fn expired_sessions_are_not_counted_as_active() {
        let mut gw = spawn_test_gateway();
        let addr = gw.addr();
        let token = gw.token().to_string();

        // Minimum allowed TTL is 30 seconds.
        let created = rpc_call(
            addr,
            &token,
            1,
            "desk.session.create",
            json!({ "caller": "expiry-test", "ttl_seconds": 30 }),
        );
        assert!(created["result"]["session_id"].is_string());
        let doctor = rpc_call(addr, &token, 2, "desk.doctor", json!({}));
        assert_eq!(doctor["result"]["sessions_active"], 1);

        thread::sleep(Duration::from_secs(31));

        let doctor = rpc_call(addr, &token, 3, "desk.doctor", json!({}));
        assert_eq!(doctor["result"]["sessions_active"], 0);
        let list = rpc_call(addr, &token, 4, "desk.session.list", json!({}));
        assert_eq!(list["result"]["sessions"].as_array().map(Vec::len), Some(0));

        gw.shutdown();
    }
    use vanta_desk_core::{Session, conformance::ConformanceAdapter};
    use vanta_desk_protocol::{CapabilityScope::*, ErrorCode, ScopeState::*, SensitiveState};

    fn security_runtime(journal: ActionJournal) -> DeskRuntime<MockComputerAdapter> {
        DeskRuntime::new(
            MockComputerAdapter::new(),
            journal,
            ApprovalAuthority::new([1; 32]),
            FreshnessPolicy::default(),
        )
    }
    fn test_session() -> Session {
        Session::new("test", "client", chrono::Duration::minutes(5))
    }

    #[test]
    fn observation_requires_allow_and_filters_cached_tree() {
        for read in [Off, Ask, Allow] {
            let mut rt = security_runtime(ActionJournal::open_in_memory().unwrap());
            let mut session = test_session();
            session.set_scope(DeskScreenObserve, Allow);
            session.set_scope(DeskAccessibilityRead, read);
            rt.register_session(session).unwrap();
            let obs = rt.observe("test").unwrap();
            assert_eq!(obs.accessibility_tree.is_some(), read == Allow);
            assert_eq!(
                rt.get_observation(&obs.observation_id)
                    .unwrap()
                    .accessibility_tree
                    .is_some(),
                read == Allow
            );
            rt.adapter().set_sensitive_state(SensitiveState::Unknown);
            assert_eq!(
                rt.observe("test").unwrap_err().code(),
                ErrorCode::DeskSensitiveSurface
            );
        }
        let mut rt = security_runtime(ActionJournal::open_in_memory().unwrap());
        let mut session = test_session();
        for scope in [DeskScreenObserve, DeskBrowserControl, DeskBrowserNavigate] {
            session.set_scope(scope, Ask);
        }
        rt.register_session(session).unwrap();
        assert_eq!(
            rt.observe("test").unwrap_err().code(),
            ErrorCode::DeskScopeDenied
        );
        assert_eq!(
            rt.observe_browser("test").unwrap_err().code(),
            ErrorCode::DeskScopeDenied
        );
    }

    #[test]
    fn revoke_signals_while_execution_holds_gateway_lock() {
        let mut rt = security_runtime(ActionJournal::open_in_memory().unwrap());
        rt.register_session(test_session()).unwrap();
        let handle = rt.session_cancel_handle("test").unwrap();
        let cancellations = rt.cancellations();
        let state = Mutex::new(GatewayState::new(rt, "mock"));
        thread::scope(|scope| {
            let guard = state.lock().unwrap();
            let task=scope.spawn(||dispatch_authenticated(&state,&cancellations,br#"{"jsonrpc":"2.0","method":"desk.session.revoke","params":{"session_id":"test"}}"#,None));
            let start = std::time::Instant::now();
            while !handle.is_cancelled() && start.elapsed() < Duration::from_secs(2) {
                thread::sleep(Duration::from_millis(5));
            }
            let signaled = handle.is_cancelled();
            drop(guard);
            assert_eq!(task.join().unwrap()["result"]["revoked"], true);
            assert!(signaled);
        });
    }

    #[test]
    fn failed_audit_keeps_approval_pending() {
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut rt = security_runtime(ActionJournal::open(file.path()).unwrap());
        let mut session = test_session();
        session.set_scope(DeskScreenObserve, Allow);
        session.set_scope(DeskAccessibilityRead, Allow);
        session.set_scope(DeskInputPointer, Ask);
        rt.register_session(session).unwrap();
        let obs = rt.observe("test").unwrap();
        let mut state = GatewayState::new(rt, "mock");
        let request = json!({"jsonrpc":"2.0","method":"desk.act","params":{"session_id":"test","plane":"computer","action_type":"pointer.click","observation_id":obs.observation_id,"target":{"kind":"element","element_ref":"el_btn_save"},"args":{"button":"left"}}});
        let result = dispatch_rpc(&mut state, request.to_string().as_bytes());
        let id = result["result"]["approval_card"]["approval_id"]
            .as_str()
            .unwrap();
        rusqlite::Connection::open(file.path()).unwrap().execute_batch("CREATE TRIGGER fail_write BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'audit unavailable'); END;").unwrap();
        for decision in ["approve", "deny", "expire"] {
            if decision == "expire" {
                state.approvals.get_mut(id).unwrap().expires_at =
                    chrono::Utc::now() - chrono::Duration::seconds(1);
            }
            let request = json!({"jsonrpc":"2.0","method":"desk.approvals.resolve","params":{"approval_id":id,"decision":decision,"execute":true}});
            let response = dispatch_rpc(&mut state, request.to_string().as_bytes());
            assert_eq!(response["error"]["code"], -32603);
            assert_eq!(state.approvals[id].status, ApprovalStatus::Pending);
        }
    }
}

#[cfg(test)]
mod capture_tests;
