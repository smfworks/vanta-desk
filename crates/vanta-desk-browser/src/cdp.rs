//! CDP discovery, JSON-RPC 2.0 session client, and `BrowserAdapter` implementation.

use std::sync::Mutex;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::{Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;
use vanta_desk_core::{ActionExecution, BrowserAdapter, DeskError};
use vanta_desk_protocol::{
    ActionRequest, ActionType, AxNode, BackendKind, BrowserObservation, CoordinateSpace,
    DisplayInfo, ErrorCode, FrameInfo, FrameMediaType, Observation, Plane, Rect, SensitiveState,
    WindowInfo, canonical_args_sha256, sha256_hex,
};

use crate::policy::{BrowserError, BrowserPolicy, validate_cdp_endpoint, validate_navigation_url};
use crate::sensitive::{DomNodeSnapshot, redact_png_regions, sanitize_ax_tree, sanitize_dom_nodes};
use crate::ws::{WsClient, http_get_json};

/// Configuration for connecting to a Chromium/Chrome/Edge CDP endpoint.
#[derive(Debug, Clone)]
pub struct CdpConfig {
    /// Base HTTP endpoint (e.g. `http://127.0.0.1:9222`).
    pub endpoint: String,
    /// Socket read/write timeout.
    pub timeout: Duration,
    /// Browser URL, domain, and loopback policy.
    pub policy: BrowserPolicy,
    /// Whether to embed redacted PNG screenshot as base64 in `Observation.frame`.
    pub embed_frame_base64: bool,
}

impl Default for CdpConfig {
    fn default() -> Self {
        Self {
            endpoint: "http://127.0.0.1:9222".to_string(),
            timeout: Duration::from_secs(10),
            policy: BrowserPolicy::default(),
            embed_frame_base64: false,
        }
    }
}

/// Summary of an inspectable CDP target from `/json/list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserTargetInfo {
    pub id: String,
    #[serde(rename = "type", default)]
    pub target_type: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub url: String,
    #[serde(rename = "webSocketDebuggerUrl", default)]
    pub web_socket_debugger_url: Option<String>,
}

/// Result of a read-only CDP discovery probe (`/json/version` + `/json/list`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserProbeResult {
    pub endpoint: String,
    pub browser: String,
    pub protocol_version: String,
    pub web_socket_debugger_url: Option<String>,
    pub targets: Vec<BrowserTargetInfo>,
}

/// Typed browser actions supported by `BrowserPlane`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BrowserAction {
    Navigate { url: String },
    Click { x: f64, y: f64 },
    Type { text: String },
    Scroll { delta_x: f64, delta_y: f64 },
    Wait { duration_ms: u64 },
    Eval { expression: String },
}

/// Probes a CDP HTTP endpoint (`/json/version` and `/json/list`) under the loopback guard.
pub fn probe_cdp_endpoint(
    endpoint: &str,
    allow_non_loopback: bool,
    timeout: Duration,
) -> Result<BrowserProbeResult, BrowserError> {
    let parsed = validate_cdp_endpoint(endpoint, allow_non_loopback)?;
    let version_raw = http_get_json(&parsed, "/json/version", timeout)?;
    let version_json: Value = serde_json::from_str(&version_raw)
        .map_err(|e| BrowserError::Transport(format!("invalid /json/version JSON: {e}")))?;

    let list_raw = http_get_json(&parsed, "/json/list", timeout)?;
    let targets: Vec<BrowserTargetInfo> = serde_json::from_str(&list_raw)
        .map_err(|e| BrowserError::Transport(format!("invalid /json/list JSON: {e}")))?;

    Ok(BrowserProbeResult {
        endpoint: endpoint.to_string(),
        browser: version_json
            .get("Browser")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string(),
        protocol_version: version_json
            .get("Protocol-Version")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_string(),
        web_socket_debugger_url: version_json
            .get("webSocketDebuggerUrl")
            .and_then(Value::as_str)
            .map(String::from),
        targets,
    })
}

/// JSON-RPC 2.0 client over an RFC 6455 WebSocket CDP connection.
pub struct CdpClient {
    ws: WsClient,
    next_id: u64,
}

impl CdpClient {
    /// Connects to a CDP WebSocket URL (enforcing the loopback guard by default).
    pub fn connect(
        ws_url: &str,
        allow_non_loopback: bool,
        timeout: Duration,
    ) -> Result<Self, BrowserError> {
        let parsed = validate_cdp_endpoint(ws_url, allow_non_loopback)?;
        let ws = WsClient::connect(&parsed, timeout)?;
        Ok(Self { ws, next_id: 1 })
    }

    /// Sends a JSON-RPC 2.0 CDP command and waits for the matching `id` response.
    pub fn call(&mut self, method: &str, params: Value) -> Result<Value, BrowserError> {
        let id = self.next_id;
        self.next_id = self.next_id.saturating_add(1);
        let payload = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        let text = serde_json::to_string(&payload)
            .map_err(|e| BrowserError::Transport(format!("JSON encode failed: {e}")))?;
        self.ws.send_text(&text)?;

        loop {
            let raw = self.ws.recv_text()?;
            let msg: Value = serde_json::from_str(&raw)
                .map_err(|e| BrowserError::Transport(format!("invalid CDP JSON response: {e}")))?;
            // Skip asynchronous CDP events without an `id`
            let Some(resp_id) = msg.get("id").and_then(Value::as_u64) else {
                continue;
            };
            if resp_id != id {
                continue;
            }
            if let Some(err) = msg.get("error") {
                let code = err.get("code").and_then(Value::as_i64).unwrap_or(-32000);
                let message = err
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown CDP error")
                    .to_string();
                return Err(BrowserError::CdpProtocol { code, message });
            }
            return Ok(msg.get("result").cloned().unwrap_or(Value::Null));
        }
    }

    /// `Page.navigate`
    pub fn page_navigate(&mut self, url: &str) -> Result<Value, BrowserError> {
        self.call("Page.navigate", json!({ "url": url }))
    }

    /// `Page.captureScreenshot` returning raw decoded PNG bytes.
    pub fn capture_screenshot_png(&mut self) -> Result<Vec<u8>, BrowserError> {
        let res = self.call("Page.captureScreenshot", json!({ "format": "png" }))?;
        let b64 = res
            .get("data")
            .and_then(Value::as_str)
            .ok_or_else(|| BrowserError::Transport("missing screenshot base64 data".to_string()))?;
        BASE64
            .decode(b64)
            .map_err(|e| BrowserError::Transport(format!("invalid screenshot base64: {e}")))
    }

    /// `DOM.getDocument`
    pub fn dom_get_document(&mut self) -> Result<Value, BrowserError> {
        self.call("DOM.getDocument", json!({ "depth": 4 }))
    }

    /// `Accessibility.getFullAXTree`
    pub fn accessibility_get_full_ax_tree(&mut self) -> Result<Value, BrowserError> {
        self.call("Accessibility.getFullAXTree", json!({}))
    }

    /// `Input.dispatchMouseEvent`
    pub fn dispatch_mouse_click(&mut self, x: f64, y: f64) -> Result<(), BrowserError> {
        self.call(
            "Input.dispatchMouseEvent",
            json!({ "type": "mousePressed", "x": x, "y": y, "button": "left", "clickCount": 1 }),
        )?;
        self.call(
            "Input.dispatchMouseEvent",
            json!({ "type": "mouseReleased", "x": x, "y": y, "button": "left", "clickCount": 1 }),
        )?;
        Ok(())
    }

    /// `Input.dispatchKeyEvent` (one character per key event).
    pub fn dispatch_text(&mut self, text: &str) -> Result<(), BrowserError> {
        for ch in text.chars() {
            self.call(
                "Input.dispatchKeyEvent",
                json!({ "type": "char", "text": ch.to_string() }),
            )?;
        }
        Ok(())
    }

    /// `Input.dispatchMouseEvent` with `mouseWheel`.
    pub fn dispatch_scroll(&mut self, delta_x: f64, delta_y: f64) -> Result<(), BrowserError> {
        self.call(
            "Input.dispatchMouseEvent",
            json!({ "type": "mouseWheel", "x": 0.0, "y": 0.0, "deltaX": delta_x, "deltaY": delta_y }),
        )?;
        Ok(())
    }

    /// `Runtime.evaluate` (only invoked when policy `allow_eval` is explicitly true).
    pub fn runtime_evaluate(&mut self, expression: &str) -> Result<Value, BrowserError> {
        self.call(
            "Runtime.evaluate",
            json!({ "expression": expression, "returnByValue": true }),
        )
    }
}

/// Complete redacted browser observation snapshot with deterministic hashes.
#[derive(Debug, Clone)]
pub struct BrowserSnapshot {
    pub observation: Observation,
    pub dom_nodes: Vec<DomNodeSnapshot>,
    pub dom_hash: String,
    pub redacted_png: Vec<u8>,
    pub redacted_regions: Vec<Rect>,
}

/// High-level Browser plane adapter implementing `vanta_desk_core::BrowserAdapter`.
pub struct BrowserPlane {
    config: CdpConfig,
    ws_url: String,
    client: Mutex<CdpClient>,
    current_url: Mutex<String>,
}

impl BrowserPlane {
    /// Discovers the first page target on `config.endpoint` and connects over WebSocket CDP.
    pub fn connect(config: CdpConfig) -> Result<Self, BrowserError> {
        let probe = probe_cdp_endpoint(
            &config.endpoint,
            config.policy.allow_non_loopback,
            config.timeout,
        )?;
        let target = probe
            .targets
            .iter()
            .find(|t| t.target_type == "page" && t.web_socket_debugger_url.is_some())
            .or_else(|| {
                probe
                    .targets
                    .iter()
                    .find(|t| t.web_socket_debugger_url.is_some())
            });

        let ws_url = target
            .and_then(|t| t.web_socket_debugger_url.clone())
            .or(probe.web_socket_debugger_url)
            .ok_or_else(|| {
                BrowserError::Transport(
                    "no WebSocket debugger URL found on CDP endpoint".to_string(),
                )
            })?;
        let initial_url = target
            .map(|t| t.url.clone())
            .filter(|u| !u.is_empty())
            .unwrap_or_else(|| "https://example.com".to_string());

        let client = CdpClient::connect(&ws_url, config.policy.allow_non_loopback, config.timeout)?;

        Ok(Self {
            config,
            ws_url,
            client: Mutex::new(client),
            current_url: Mutex::new(initial_url),
        })
    }

    /// Returns the connected WebSocket debugger URL.
    #[must_use]
    pub fn ws_url(&self) -> &str {
        &self.ws_url
    }

    /// Captures DOM + AX + screenshot, redacts all sensitive fields/regions, and computes hashes.
    pub fn capture_snapshot(&self, session_id: &str) -> Result<BrowserSnapshot, BrowserError> {
        let mut client = self
            .client
            .lock()
            .map_err(|_| BrowserError::Transport("CDP client lock poisoned".to_string()))?;

        let dom_json = client.dom_get_document()?;
        let ax_json = client.accessibility_get_full_ax_tree()?;
        let raw_png = client.capture_screenshot_png()?;
        drop(client);

        let url = self
            .current_url
            .lock()
            .map(|u| u.clone())
            .unwrap_or_else(|_| "https://example.com".to_string());

        let mut dom_nodes = extract_dom_nodes(&dom_json);
        let mut sensitive_regions = sanitize_dom_nodes(&mut dom_nodes);

        let mut ax_tree = extract_ax_tree(&ax_json);
        if let Some(root) = ax_tree.as_mut() {
            let ax_regions = sanitize_ax_tree(root);
            sensitive_regions.extend(ax_regions);
        }

        let redacted_png = redact_png_regions(&raw_png, &sensitive_regions)?;
        let screen_hash = sha256_hex(&redacted_png);
        let dom_val = serde_json::to_value(&dom_nodes).unwrap_or(Value::Null);
        let dom_hash = canonical_args_sha256(&dom_val);
        let page_state_hash = canonical_args_sha256(&json!({
            "url": url,
            "dom_hash": dom_hash,
            "screen_hash": screen_hash,
        }));

        let url_sensitive = validate_navigation_url(&url, &self.config.policy)
            .map(|r| r.is_sensitive)
            .unwrap_or(false);
        let sensitive_state = if !sensitive_regions.is_empty() {
            SensitiveState::PasswordFieldFocused
        } else if url_sensitive {
            SensitiveState::ProtectedAppFocused
        } else {
            SensitiveState::Clear
        };

        let now = Utc::now();
        let frame = FrameInfo {
            media_type: Some(FrameMediaType::ImagePng),
            width: Some(1280),
            height: Some(720),
            data_base64: if self.config.embed_frame_base64 {
                Some(BASE64.encode(&redacted_png))
            } else {
                None
            },
            artifact_ref: None,
            redactions: if sensitive_regions.is_empty() {
                None
            } else {
                Some(sensitive_regions.clone())
            },
        };

        let obs = Observation {
            observation_id: format!("obs_cdp_{}", Uuid::new_v4().simple()),
            session_id: session_id.to_string(),
            plane: Plane::Browser,
            captured_at: now,
            expires_at: Some(now + ChronoDuration::seconds(30)),
            coordinate_space: CoordinateSpace::LogicalPx,
            scale_factor: Some(1.0),
            displays: vec![DisplayInfo {
                display_id: "browser_viewport".to_string(),
                x: 0,
                y: 0,
                width: 1280,
                height: 720,
                primary: Some(true),
            }],
            focused_window_id: Some("browser_tab_0".to_string()),
            screen_hash: screen_hash.clone(),
            frame: Some(frame),
            windows: vec![WindowInfo {
                window_id: "browser_tab_0".to_string(),
                app_id: "chromium-cdp".to_string(),
                title: Some(url.clone()),
                bounds: Rect {
                    x: 0,
                    y: 0,
                    width: 1280,
                    height: 720,
                },
                window_hash: page_state_hash.clone(),
                minimized: Some(false),
                protected: Some(sensitive_state != SensitiveState::Clear),
            }],
            accessibility_tree: ax_tree,
            browser: Some(BrowserObservation {
                browser_session_id: Some("cdp_session_0".to_string()),
                url: Some(url),
                page_state_hash: Some(page_state_hash),
            }),
            sensitive_state,
            backend: Some(BackendKind::Cdp),
        };

        Ok(BrowserSnapshot {
            observation: obs,
            dom_nodes,
            dom_hash,
            redacted_png,
            redacted_regions: sensitive_regions,
        })
    }

    /// Executes a typed `BrowserAction` under the configured `BrowserPolicy`.
    pub fn execute_action(&self, action: &BrowserAction) -> Result<Value, BrowserError> {
        match action {
            BrowserAction::Navigate { url } => {
                validate_navigation_url(url, &self.config.policy)?;
                let mut client = self
                    .client
                    .lock()
                    .map_err(|_| BrowserError::Transport("CDP client lock poisoned".to_string()))?;
                let res = client.page_navigate(url)?;
                if let Ok(mut cur) = self.current_url.lock() {
                    *cur = url.clone();
                }
                Ok(res)
            }
            BrowserAction::Click { x, y } => {
                let mut client = self
                    .client
                    .lock()
                    .map_err(|_| BrowserError::Transport("CDP client lock poisoned".to_string()))?;
                client.dispatch_mouse_click(*x, *y)?;
                Ok(json!({ "clicked": true, "x": x, "y": y }))
            }
            BrowserAction::Type { text } => {
                let mut client = self
                    .client
                    .lock()
                    .map_err(|_| BrowserError::Transport("CDP client lock poisoned".to_string()))?;
                client.dispatch_text(text)?;
                Ok(json!({ "typed_len": text.len() }))
            }
            BrowserAction::Scroll { delta_x, delta_y } => {
                let mut client = self
                    .client
                    .lock()
                    .map_err(|_| BrowserError::Transport("CDP client lock poisoned".to_string()))?;
                client.dispatch_scroll(*delta_x, *delta_y)?;
                Ok(json!({ "scrolled": true }))
            }
            BrowserAction::Wait { duration_ms } => {
                let capped = (*duration_ms).min(10_000);
                std::thread::sleep(Duration::from_millis(capped));
                Ok(json!({ "waited_ms": capped }))
            }
            BrowserAction::Eval { expression } => {
                if !self.config.policy.allow_eval {
                    return Err(BrowserError::EvalDisabled);
                }
                let mut client = self
                    .client
                    .lock()
                    .map_err(|_| BrowserError::Transport("CDP client lock poisoned".to_string()))?;
                client.runtime_evaluate(expression)
            }
        }
    }
}

impl BrowserAdapter for BrowserPlane {
    fn observe_browser(&self, session_id: &str) -> Result<Observation, DeskError> {
        self.capture_snapshot(session_id)
            .map(|s| s.observation)
            .map_err(|e| DeskError::protocol(e.error_code(), e.to_string()))
    }

    fn execute_browser_action(&self, req: &ActionRequest) -> Result<ActionExecution, DeskError> {
        let action = match req.action_type {
            ActionType::BrowserNavigate => {
                let url = req.args.get("url").and_then(Value::as_str).ok_or_else(|| {
                    DeskError::protocol(
                        ErrorCode::DeskTargetNotFound,
                        "browser.navigate requires args.url",
                    )
                })?;
                BrowserAction::Navigate {
                    url: url.to_string(),
                }
            }
            ActionType::BrowserClick => {
                let x = req.args.get("x").and_then(Value::as_f64).unwrap_or(0.0);
                let y = req.args.get("y").and_then(Value::as_f64).unwrap_or(0.0);
                BrowserAction::Click { x, y }
            }
            ActionType::BrowserType => {
                let text = req
                    .args
                    .get("text")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                BrowserAction::Type { text }
            }
            ActionType::BrowserScroll => {
                let delta_x = req
                    .args
                    .get("delta_x")
                    .and_then(Value::as_f64)
                    .unwrap_or(0.0);
                let delta_y = req
                    .args
                    .get("delta_y")
                    .and_then(Value::as_f64)
                    .unwrap_or(120.0);
                BrowserAction::Scroll { delta_x, delta_y }
            }
            _ => {
                return Err(DeskError::protocol(
                    ErrorCode::DeskScopeDenied,
                    format!(
                        "unsupported browser action type: {}",
                        req.action_type.as_str()
                    ),
                ));
            }
        };

        let meta = self
            .execute_action(&action)
            .map_err(|e| DeskError::protocol(e.error_code(), e.to_string()))?;
        let post = self
            .capture_snapshot("browser_post")
            .map(|s| s.observation)
            .ok();
        Ok(ActionExecution {
            hit_element: Some(meta),
            post_observation: post,
        })
    }
}

fn extract_dom_nodes(dom_json: &Value) -> Vec<DomNodeSnapshot> {
    let mut out = Vec::new();
    if let Some(root) = dom_json.get("root") {
        collect_dom_recursive(root, &mut out);
    }
    out
}

fn collect_dom_recursive(node: &Value, out: &mut Vec<DomNodeSnapshot>) {
    let node_id = node
        .get("nodeId")
        .and_then(Value::as_i64)
        .map_or_else(|| "0".to_string(), |n| n.to_string());
    let tag = node
        .get("nodeName")
        .and_then(Value::as_str)
        .unwrap_or("NODE")
        .to_ascii_lowercase();

    let mut input_type = None;
    let mut autocomplete = None;
    let mut name = None;
    let mut value = node
        .get("nodeValue")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(String::from);

    if let Some(attrs) = node.get("attributes").and_then(Value::as_array) {
        let mut i = 0;
        while i + 1 < attrs.len() {
            if let (Some(k), Some(v)) = (attrs[i].as_str(), attrs[i + 1].as_str()) {
                match k.to_ascii_lowercase().as_str() {
                    "type" => input_type = Some(v.to_string()),
                    "autocomplete" => autocomplete = Some(v.to_string()),
                    "name" => name = Some(v.to_string()),
                    "value" => value = Some(v.to_string()),
                    _ => {}
                }
            }
            i += 2;
        }
    }

    let bounds = node.get("bounds").and_then(|b| {
        Some(Rect {
            x: b.get("x")?.as_i64()? as i32,
            y: b.get("y")?.as_i64()? as i32,
            width: b.get("width")?.as_i64()? as i32,
            height: b.get("height")?.as_i64()? as i32,
        })
    });

    if tag != "#document" {
        out.push(DomNodeSnapshot {
            node_id,
            tag,
            input_type,
            autocomplete,
            name,
            value,
            bounds,
            is_sensitive: false,
        });
    }

    if let Some(children) = node.get("children").and_then(Value::as_array) {
        for child in children {
            collect_dom_recursive(child, out);
        }
    }
}

fn extract_ax_tree(ax_json: &Value) -> Option<AxNode> {
    let nodes = ax_json.get("nodes")?.as_array()?;
    let mut children = Vec::new();
    for node in nodes {
        let element_ref = node
            .get("nodeId")
            .and_then(Value::as_str)
            .unwrap_or("ax_0")
            .to_string();
        let role = node
            .get("role")
            .and_then(|r| r.get("value"))
            .and_then(Value::as_str)
            .unwrap_or("generic")
            .to_string();
        let name = node
            .get("name")
            .and_then(|n| n.get("value"))
            .and_then(Value::as_str)
            .map(String::from);
        let bounds = node.get("bounds").and_then(|b| {
            Some(Rect {
                x: b.get("x")?.as_i64()? as i32,
                y: b.get("y")?.as_i64()? as i32,
                width: b.get("width")?.as_i64()? as i32,
                height: b.get("height")?.as_i64()? as i32,
            })
        });
        let is_password = role.to_ascii_lowercase().contains("password");
        children.push(AxNode {
            element_ref,
            role,
            name,
            value: None,
            states: None,
            bounds,
            actions: None,
            is_password: if is_password { Some(true) } else { None },
            children: None,
        });
    }
    Some(AxNode {
        element_ref: "ax_root".to_string(),
        role: "RootWebArea".to_string(),
        name: Some("Browser Document".to_string()),
        value: None,
        states: None,
        bounds: Some(Rect {
            x: 0,
            y: 0,
            width: 1280,
            height: 720,
        }),
        actions: None,
        is_password: None,
        children: Some(children),
    })
}
