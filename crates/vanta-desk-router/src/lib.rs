//! Pure-Rust OpenAI-compatible host model router for Vanta Desk.
//!
//! Supports local OpenAI-compatible servers (`llama.cpp`, Ollama, vLLM, LM Studio) over
//! `std::net::TcpStream` and cloud OpenAI-compatible providers with API keys resolved
//! strictly via `vanta-desk-secrets` or environment variable names (never hardcoded,
//! never logged, and always redacted in errors).

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use thiserror::Error;
use vanta_desk_secrets::{SecretStore, SecretValue, redact_secrets};

const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Errors returned by the host model router.
#[derive(Debug, Error)]
pub enum RouterError {
    #[error("provider '{id}' not found in registry")]
    ProviderNotFound { id: String },

    #[error("invalid provider endpoint '{url}': {reason}")]
    InvalidEndpoint { url: String, reason: String },

    #[error("missing API key credential: {0}")]
    MissingCredential(String),

    #[error("budget exceeded ({kind}): {message}")]
    BudgetExceeded { kind: &'static str, message: String },

    #[error("HTTP {status} from model provider: {body}")]
    HttpStatus { status: u16, body: String },

    #[error("transport error: {0}")]
    Transport(String),

    #[error("response parse error: {0}")]
    Parse(String),
}

/// Model provider deployment kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    /// Local loopback OpenAI-compatible server (llama.cpp, Ollama, vLLM, LM Studio).
    LocalOpenAi,
    /// Cloud OpenAI-compatible provider requiring an API key from SecretStore or env var.
    CloudOpenAi,
}

/// Configuration for a single registered model provider.
///
/// Never stores plaintext API keys — only the secret name or environment variable name.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProviderConfig {
    pub id: String,
    pub kind: ProviderKind,
    /// Full chat completions URL, e.g. `http://127.0.0.1:8080/v1/chat/completions`.
    pub endpoint_url: String,
    pub model: String,
    /// Secret name in `SecretStore` (for cloud providers).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_key_secret_name: Option<String>,
    /// Environment variable name holding the API key (fallback if secret store not set).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_key_env: Option<String>,
    pub timeout_ms: u64,
    pub max_retries: u32,
    pub base_backoff_ms: u64,
}

impl ProviderConfig {
    /// Creates a local loopback OpenAI-compatible provider config.
    #[must_use]
    pub fn local(id: impl Into<String>, port: u16, model: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            kind: ProviderKind::LocalOpenAi,
            endpoint_url: format!("http://127.0.0.1:{port}/v1/chat/completions"),
            model: model.into(),
            api_key_secret_name: None,
            api_key_env: None,
            timeout_ms: 30_000,
            max_retries: 2,
            base_backoff_ms: 100,
        }
    }

    /// Creates a cloud OpenAI-compatible provider config referencing a secret/env var by name.
    #[must_use]
    pub fn cloud(
        id: impl Into<String>,
        endpoint_url: impl Into<String>,
        model: impl Into<String>,
        api_key_secret_name: Option<String>,
        api_key_env: Option<String>,
    ) -> Self {
        Self {
            id: id.into(),
            kind: ProviderKind::CloudOpenAi,
            endpoint_url: endpoint_url.into(),
            model: model.into(),
            api_key_secret_name,
            api_key_env,
            timeout_ms: 30_000,
            max_retries: 3,
            base_backoff_ms: 200,
        }
    }
}

/// Registry of configured model providers.
#[derive(Debug, Default, Clone)]
pub struct ProviderRegistry {
    providers: HashMap<String, ProviderConfig>,
    default_id: Option<String>,
}

impl ProviderRegistry {
    /// Creates an empty provider registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a provider. The first registered provider becomes the default unless overridden.
    pub fn register(&mut self, config: ProviderConfig) {
        if self.default_id.is_none() {
            self.default_id = Some(config.id.clone());
        }
        self.providers.insert(config.id.clone(), config);
    }

    /// Sets the default provider id.
    pub fn set_default(&mut self, id: impl Into<String>) -> Result<(), RouterError> {
        let id = id.into();
        if !self.providers.contains_key(&id) {
            return Err(RouterError::ProviderNotFound { id });
        }
        self.default_id = Some(id);
        Ok(())
    }

    /// Looks up a provider by id.
    pub fn get(&self, id: &str) -> Result<&ProviderConfig, RouterError> {
        self.providers
            .get(id)
            .ok_or_else(|| RouterError::ProviderNotFound { id: id.to_string() })
    }

    /// Returns the default provider configuration.
    pub fn default_provider(&self) -> Result<&ProviderConfig, RouterError> {
        let id = self
            .default_id
            .as_deref()
            .ok_or_else(|| RouterError::ProviderNotFound {
                id: "<default>".to_string(),
            })?;
        self.get(id)
    }

    /// Lists all registered provider ids.
    #[must_use]
    pub fn list_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.providers.keys().cloned().collect();
        ids.sort();
        ids
    }
}

/// Strict token, step, and latency caps enforced by `ModelRouter`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct BudgetConfig {
    pub max_steps: u32,
    pub max_total_tokens: u64,
    pub max_latency_ms: u64,
}

impl Default for BudgetConfig {
    fn default() -> Self {
        Self {
            max_steps: 25,
            max_total_tokens: 100_000,
            max_latency_ms: 120_000,
        }
    }
}

/// Live budget accounting snapshot.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct BudgetUsage {
    pub steps_used: u32,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
    pub cumulative_latency_ms: u64,
}

/// Stateful budget tracker enforcing `BudgetConfig`.
#[derive(Debug, Clone)]
pub struct BudgetTracker {
    config: BudgetConfig,
    usage: BudgetUsage,
}

impl BudgetTracker {
    #[must_use]
    pub const fn new(config: BudgetConfig) -> Self {
        Self {
            config,
            usage: BudgetUsage {
                steps_used: 0,
                prompt_tokens: 0,
                completion_tokens: 0,
                total_tokens: 0,
                cumulative_latency_ms: 0,
            },
        }
    }

    /// Verifies that another step is permitted before sending a model request.
    pub fn check_before_step(&self) -> Result<(), RouterError> {
        if self.usage.steps_used >= self.config.max_steps {
            return Err(RouterError::BudgetExceeded {
                kind: "steps",
                message: format!(
                    "step limit reached ({}/{})",
                    self.usage.steps_used, self.config.max_steps
                ),
            });
        }
        if self.usage.total_tokens >= self.config.max_total_tokens {
            return Err(RouterError::BudgetExceeded {
                kind: "tokens",
                message: format!(
                    "token limit reached ({}/{})",
                    self.usage.total_tokens, self.config.max_total_tokens
                ),
            });
        }
        if self.usage.cumulative_latency_ms >= self.config.max_latency_ms {
            return Err(RouterError::BudgetExceeded {
                kind: "latency",
                message: format!(
                    "latency limit reached ({}ms/{}ms)",
                    self.usage.cumulative_latency_ms, self.config.max_latency_ms
                ),
            });
        }
        Ok(())
    }

    /// Records usage from a completed step and fails closed if any cap was crossed.
    pub fn record_step(&mut self, tokens: TokenUsage, latency_ms: u64) -> Result<(), RouterError> {
        self.usage.steps_used = self.usage.steps_used.saturating_add(1);
        self.usage.prompt_tokens = self
            .usage
            .prompt_tokens
            .saturating_add(tokens.prompt_tokens);
        self.usage.completion_tokens = self
            .usage
            .completion_tokens
            .saturating_add(tokens.completion_tokens);
        self.usage.total_tokens = self.usage.total_tokens.saturating_add(tokens.total_tokens);
        self.usage.cumulative_latency_ms =
            self.usage.cumulative_latency_ms.saturating_add(latency_ms);

        if self.usage.total_tokens > self.config.max_total_tokens {
            return Err(RouterError::BudgetExceeded {
                kind: "tokens",
                message: format!(
                    "token cap exceeded ({}/{})",
                    self.usage.total_tokens, self.config.max_total_tokens
                ),
            });
        }
        if self.usage.cumulative_latency_ms > self.config.max_latency_ms {
            return Err(RouterError::BudgetExceeded {
                kind: "latency",
                message: format!(
                    "latency cap exceeded ({}ms/{}ms)",
                    self.usage.cumulative_latency_ms, self.config.max_latency_ms
                ),
            });
        }
        Ok(())
    }

    /// Returns the current usage snapshot.
    #[must_use]
    pub const fn usage(&self) -> BudgetUsage {
        self.usage
    }
}

/// OpenAI-compatible chat message role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChatRole {
    System,
    User,
    Assistant,
    Tool,
}

/// Chat message in a completions request or response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ChatMessage {
    pub role: ChatRole,
    pub content: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<String>,
}

/// JSON Schema tool definition passed to OpenAI-compatible models.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolDefinition {
    pub name: String,
    pub description: String,
    pub parameters: Value,
}

/// Structured tool call returned by a model.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ToolCall {
    pub id: String,
    pub name: String,
    pub arguments: Value,
}

/// Token usage reported by the provider.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenUsage {
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub total_tokens: u64,
}

/// Chat completions request passed to a `ModelProvider`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatRequest {
    pub model: String,
    pub messages: Vec<ChatMessage>,
    #[serde(default)]
    pub tools: Vec<ToolDefinition>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_tokens: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f32>,
}

/// Chat completions response returned by a `ModelProvider`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChatResponse {
    pub model: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content: Option<String>,
    #[serde(default)]
    pub tool_calls: Vec<ToolCall>,
    pub usage: TokenUsage,
    pub latency_ms: u64,
}

/// Trait implemented by real HTTP providers and deterministic mock providers.
pub trait ModelProvider: Send + Sync {
    fn chat(&self, req: &ChatRequest) -> Result<ChatResponse, RouterError>;
}

/// Pure-Rust OpenAI-compatible HTTP provider with secret redaction and 429/5xx retries.
pub struct OpenAiHttpProvider {
    config: ProviderConfig,
    secret_store: Option<Arc<dyn SecretStore>>,
}

impl OpenAiHttpProvider {
    /// Creates a new HTTP provider with an optional `SecretStore` for cloud API keys.
    #[must_use]
    pub fn new(config: ProviderConfig, secret_store: Option<Arc<dyn SecretStore>>) -> Self {
        Self {
            config,
            secret_store,
        }
    }

    fn resolve_api_key(&self) -> Result<Option<SecretValue>, RouterError> {
        if let Some(secret_name) = self.config.api_key_secret_name.as_deref() {
            if let Some(store) = self.secret_store.as_deref() {
                if let Ok(val) = store.get(secret_name) {
                    return Ok(Some(val));
                }
            }
        }
        if let Some(env_name) = self.config.api_key_env.as_deref() {
            if let Ok(val) = std::env::var(env_name) {
                if !val.is_empty() {
                    return Ok(Some(SecretValue::new(val)));
                }
            }
        }
        if self.config.kind == ProviderKind::CloudOpenAi {
            return Err(RouterError::MissingCredential(
                "cloud provider requires API key in SecretStore or configured env var".to_string(),
            ));
        }
        Ok(None)
    }

    fn redact_error(&self, raw: &str, api_key: Option<&SecretValue>) -> String {
        if let Some(key) = api_key {
            redact_secrets(raw, &[key])
        } else {
            raw.to_string()
        }
    }
}

impl ModelProvider for OpenAiHttpProvider {
    fn chat(&self, req: &ChatRequest) -> Result<ChatResponse, RouterError> {
        let api_key = self.resolve_api_key()?;
        let (host, port, path) = parse_http_endpoint(&self.config.endpoint_url)?;

        let mut payload = json!({
            "model": if req.model.is_empty() { &self.config.model } else { &req.model },
            "messages": req.messages,
        });
        if !req.tools.is_empty() {
            let tools_wire: Vec<Value> = req
                .tools
                .iter()
                .map(|t| {
                    json!({
                        "type": "function",
                        "function": {
                            "name": t.name,
                            "description": t.description,
                            "parameters": t.parameters,
                        }
                    })
                })
                .collect();
            payload["tools"] = Value::Array(tools_wire);
        }
        if let Some(mt) = req.max_tokens {
            payload["max_tokens"] = json!(mt);
        }
        if let Some(temp) = req.temperature {
            payload["temperature"] = json!(temp);
        }
        let body = serde_json::to_string(&payload)
            .map_err(|e| RouterError::Parse(format!("failed to encode request JSON: {e}")))?;

        let timeout = Duration::from_millis(self.config.timeout_ms);
        let mut attempt: u32 = 0;

        loop {
            let started = Instant::now();
            let http_res = post_http_json(
                &host,
                port,
                &path,
                &body,
                api_key.as_ref().map(SecretValue::expose),
                timeout,
            );
            let elapsed_ms = started.elapsed().as_millis() as u64;

            match http_res {
                Ok((status, resp_body)) if (200..300).contains(&status) => {
                    let safe_body = self.redact_error(&resp_body, api_key.as_ref());
                    return parse_openai_response(&safe_body, &self.config.model, elapsed_ms);
                }
                Ok((status, resp_body)) => {
                    let safe_body = self.redact_error(&resp_body, api_key.as_ref());
                    let retryable = status == 429 || (500..600).contains(&status);
                    if retryable && attempt < self.config.max_retries {
                        let backoff_ms = self
                            .config
                            .base_backoff_ms
                            .saturating_mul(1u64.checked_shl(attempt).unwrap_or(16));
                        thread::sleep(Duration::from_millis(backoff_ms.min(5_000)));
                        attempt += 1;
                        continue;
                    }
                    return Err(RouterError::HttpStatus {
                        status,
                        body: safe_body,
                    });
                }
                Err(err_msg) => {
                    let safe_err = self.redact_error(&err_msg, api_key.as_ref());
                    if attempt < self.config.max_retries {
                        let backoff_ms = self
                            .config
                            .base_backoff_ms
                            .saturating_mul(1u64.checked_shl(attempt).unwrap_or(16));
                        thread::sleep(Duration::from_millis(backoff_ms.min(5_000)));
                        attempt += 1;
                        continue;
                    }
                    return Err(RouterError::Transport(safe_err));
                }
            }
        }
    }
}

/// Budget-enforcing model router wrapping any `ModelProvider`.
pub struct ModelRouter<P: ModelProvider> {
    provider: P,
    budget: Mutex<BudgetTracker>,
}

impl<P: ModelProvider> ModelRouter<P> {
    /// Creates a new router enforcing `budget`.
    #[must_use]
    pub fn new(provider: P, budget: BudgetConfig) -> Self {
        Self {
            provider,
            budget: Mutex::new(BudgetTracker::new(budget)),
        }
    }

    /// Executes one chat completion step while enforcing step, token, and latency caps.
    pub fn chat(&self, req: &ChatRequest) -> Result<ChatResponse, RouterError> {
        {
            let guard = self
                .budget
                .lock()
                .map_err(|_| RouterError::Transport("budget lock poisoned".to_string()))?;
            guard.check_before_step()?;
        }
        let resp = self.provider.chat(req)?;
        {
            let mut guard = self
                .budget
                .lock()
                .map_err(|_| RouterError::Transport("budget lock poisoned".to_string()))?;
            guard.record_step(resp.usage, resp.latency_ms)?;
        }
        Ok(resp)
    }

    /// Returns the cumulative budget usage so far.
    #[must_use]
    pub fn usage(&self) -> BudgetUsage {
        self.budget.lock().map(|g| g.usage()).unwrap_or_default()
    }
}

/// Deterministic scripted provider for offline unit, integration, and conformance tests.
pub struct MockModelProvider {
    responses: Mutex<Vec<ChatResponse>>,
    recorded_requests: Mutex<Vec<ChatRequest>>,
}

impl MockModelProvider {
    /// Creates a mock provider that replays `responses` in FIFO order.
    #[must_use]
    pub fn new(mut responses: Vec<ChatResponse>) -> Self {
        responses.reverse();
        Self {
            responses: Mutex::new(responses),
            recorded_requests: Mutex::new(Vec::new()),
        }
    }

    /// Returns all requests received so far.
    #[must_use]
    pub fn recorded_requests(&self) -> Vec<ChatRequest> {
        self.recorded_requests
            .lock()
            .map(|r| r.clone())
            .unwrap_or_default()
    }
}

impl ModelProvider for MockModelProvider {
    fn chat(&self, req: &ChatRequest) -> Result<ChatResponse, RouterError> {
        if let Ok(mut log) = self.recorded_requests.lock() {
            log.push(req.clone());
        }
        let mut queue = self
            .responses
            .lock()
            .map_err(|_| RouterError::Transport("mock lock poisoned".to_string()))?;
        queue
            .pop()
            .ok_or_else(|| RouterError::Transport("MockModelProvider exhausted".to_string()))
    }
}

fn parse_http_endpoint(url: &str) -> Result<(String, u16, String), RouterError> {
    let trimmed = url.trim();
    let Some((scheme, rest)) = trimmed.split_once("://") else {
        return Err(RouterError::InvalidEndpoint {
            url: trimmed.to_string(),
            reason: "missing scheme".to_string(),
        });
    };
    if !scheme.eq_ignore_ascii_case("http") {
        return Err(RouterError::InvalidEndpoint {
            url: trimmed.to_string(),
            reason: format!(
                "direct TcpStream transport expects http:// (got '{scheme}://'; route https:// through a local TLS proxy or custom ModelProvider)"
            ),
        });
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/v1/chat/completions".to_string()),
    };
    let (host, port) = if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p.parse::<u16>().map_err(|_| RouterError::InvalidEndpoint {
            url: trimmed.to_string(),
            reason: format!("invalid port '{p}'"),
        })?;
        (h.to_string(), port)
    } else {
        (authority.to_string(), 80u16)
    };
    if host.is_empty() {
        return Err(RouterError::InvalidEndpoint {
            url: trimmed.to_string(),
            reason: "empty host".to_string(),
        });
    }
    Ok((host, port, path))
}

fn post_http_json(
    host: &str,
    port: u16,
    path: &str,
    body: &str,
    bearer_token: Option<&str>,
    timeout: Duration,
) -> Result<(u16, String), String> {
    let mut stream =
        TcpStream::connect(format!("{host}:{port}")).map_err(|e| format!("connect failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));

    let auth_header = bearer_token
        .map(|tok| format!("Authorization: Bearer {tok}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}:{port}\r\nContent-Type: application/json\r\n{auth_header}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream
        .write_all(req.as_bytes())
        .map_err(|e| format!("write failed: {e}"))?;
    let _ = stream.flush();

    let mut reader = BufReader::new(stream);
    let mut status_line = String::new();
    reader
        .read_line(&mut status_line)
        .map_err(|e| format!("status read failed: {e}"))?;
    let status = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("malformed HTTP status line: {}", status_line.trim()))?;

    let mut content_length: Option<usize> = None;
    loop {
        let mut line = String::new();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("header read failed: {e}"))?;
        if n == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                content_length = v.trim().parse::<usize>().ok();
            }
        }
    }

    let resp_bytes = if let Some(len) = content_length {
        if len > MAX_RESPONSE_BYTES {
            return Err("response body exceeded maximum size".to_string());
        }
        let mut buf = vec![0u8; len];
        reader
            .read_exact(&mut buf)
            .map_err(|e| format!("body read failed: {e}"))?;
        buf
    } else {
        let mut buf = Vec::new();
        reader
            .take(MAX_RESPONSE_BYTES as u64)
            .read_to_end(&mut buf)
            .map_err(|e| format!("body read failed: {e}"))?;
        buf
    };

    let text = String::from_utf8(resp_bytes).map_err(|e| format!("non-UTF8 body: {e}"))?;
    Ok((status, text))
}

fn parse_openai_response(
    raw: &str,
    fallback_model: &str,
    latency_ms: u64,
) -> Result<ChatResponse, RouterError> {
    let v: Value = serde_json::from_str(raw)
        .map_err(|e| RouterError::Parse(format!("invalid JSON from model provider: {e}")))?;

    let model = v
        .get("model")
        .and_then(Value::as_str)
        .unwrap_or(fallback_model)
        .to_string();

    let message = v
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|arr| arr.first())
        .and_then(|c| c.get("message"))
        .ok_or_else(|| RouterError::Parse("missing choices[0].message".to_string()))?;

    let content = message
        .get("content")
        .and_then(Value::as_str)
        .map(String::from);

    let mut tool_calls = Vec::new();
    if let Some(calls) = message.get("tool_calls").and_then(Value::as_array) {
        for call in calls {
            let id = call
                .get("id")
                .and_then(Value::as_str)
                .unwrap_or("call_0")
                .to_string();
            let func = call.get("function").unwrap_or(&Value::Null);
            let name = func
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string();
            let arguments = match func.get("arguments") {
                Some(Value::String(s)) => {
                    serde_json::from_str(s).unwrap_or(Value::String(s.clone()))
                }
                Some(other) => other.clone(),
                None => json!({}),
            };
            tool_calls.push(ToolCall {
                id,
                name,
                arguments,
            });
        }
    }

    let usage_val = v.get("usage").unwrap_or(&Value::Null);
    let prompt_tokens = usage_val
        .get("prompt_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let completion_tokens = usage_val
        .get("completion_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let total_tokens = usage_val
        .get("total_tokens")
        .and_then(Value::as_u64)
        .unwrap_or(prompt_tokens + completion_tokens);

    Ok(ChatResponse {
        model,
        content,
        tool_calls,
        usage: TokenUsage {
            prompt_tokens,
            completion_tokens,
            total_tokens,
        },
        latency_ms,
    })
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::thread;

    use vanta_desk_secrets::{MemorySecretStore, SecretStore, SecretValue};

    use super::*;

    #[test]
    fn http_provider_retries_429_and_parses_tool_calls() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let hits = Arc::new(AtomicU32::new(0));
        let hits_srv = Arc::clone(&hits);

        let srv = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let mut content_len = 0usize;
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            content_len = v.trim().parse().unwrap_or(0);
                        }
                    }
                }
                let mut req_body = vec![0u8; content_len];
                let _ = reader.read_exact(&mut req_body);

                let n = hits_srv.fetch_add(1, Ordering::SeqCst);
                let (status, body) = if n == 0 {
                    (
                        "429 Too Many Requests",
                        r#"{"error":"rate limited"}"#.to_string(),
                    )
                } else {
                    (
                        "200 OK",
                        json!({
                            "model": "local-test-model",
                            "choices": [{
                                "message": {
                                    "role": "assistant",
                                    "content": null,
                                    "tool_calls": [{
                                        "id": "call_1",
                                        "type": "function",
                                        "function": {
                                            "name": "desk_observe",
                                            "arguments": "{}"
                                        }
                                    }]
                                }
                            }],
                            "usage": {
                                "prompt_tokens": 12,
                                "completion_tokens": 8,
                                "total_tokens": 20
                            }
                        })
                        .to_string(),
                    )
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
        });

        let mut cfg = ProviderConfig::local("local", addr.port(), "local-test-model");
        cfg.base_backoff_ms = 10;
        let provider = OpenAiHttpProvider::new(cfg, None);
        let router = ModelRouter::new(provider, BudgetConfig::default());

        let resp = router
            .chat(&ChatRequest {
                model: "local-test-model".to_string(),
                messages: vec![ChatMessage {
                    role: ChatRole::User,
                    content: "inspect screen".to_string(),
                    tool_call_id: None,
                }],
                tools: vec![],
                max_tokens: Some(128),
                temperature: Some(0.0),
            })
            .expect("should succeed after 429 retry");

        srv.join().unwrap();
        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(resp.tool_calls.len(), 1);
        assert_eq!(resp.tool_calls[0].name, "desk_observe");
        assert_eq!(router.usage().total_tokens, 20);
    }

    #[test]
    fn cloud_provider_redacts_api_key_canary_in_errors() {
        let canary = "sk-canary-secret-token-987654321";
        let store = Arc::new(MemorySecretStore::new());
        store
            .set("cloud_api_key", &SecretValue::new(canary))
            .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let canary_srv = canary.to_string();
        let srv = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                if line == "\r\n" || line.is_empty() {
                    break;
                }
            }
            let body = format!(r#"{{"error":"invalid key {canary_srv}"}}"#);
            let resp = format!(
                "HTTP/1.1 401 Unauthorized\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(resp.as_bytes()).unwrap();
        });

        let mut cfg = ProviderConfig::cloud(
            "cloud",
            format!("http://{addr}/v1/chat/completions"),
            "cloud-model",
            Some("cloud_api_key".to_string()),
            None,
        );
        cfg.max_retries = 0;

        let provider = OpenAiHttpProvider::new(cfg, Some(store));
        let err = provider
            .chat(&ChatRequest {
                model: "cloud-model".to_string(),
                messages: vec![],
                tools: vec![],
                max_tokens: None,
                temperature: None,
            })
            .unwrap_err();
        srv.join().unwrap();

        let err_str = err.to_string();
        assert!(
            !err_str.contains(canary),
            "API key canary leaked in error: {err_str}"
        );
        assert!(err_str.contains("[REDACTED]"));
    }

    #[test]
    fn budget_tracker_enforces_step_and_token_caps() {
        let mock = MockModelProvider::new(vec![
            ChatResponse {
                model: "mock".to_string(),
                content: Some("step 1".to_string()),
                tool_calls: vec![],
                usage: TokenUsage {
                    prompt_tokens: 40,
                    completion_tokens: 20,
                    total_tokens: 60,
                },
                latency_ms: 5,
            },
            ChatResponse {
                model: "mock".to_string(),
                content: Some("step 2".to_string()),
                tool_calls: vec![],
                usage: TokenUsage {
                    prompt_tokens: 40,
                    completion_tokens: 20,
                    total_tokens: 60,
                },
                latency_ms: 5,
            },
        ]);
        let router = ModelRouter::new(
            mock,
            BudgetConfig {
                max_steps: 5,
                max_total_tokens: 100,
                max_latency_ms: 10_000,
            },
        );
        let req = ChatRequest {
            model: "mock".to_string(),
            messages: vec![],
            tools: vec![],
            max_tokens: None,
            temperature: None,
        };
        assert!(router.chat(&req).is_ok());
        assert!(matches!(
            router.chat(&req),
            Err(RouterError::BudgetExceeded { kind: "tokens", .. })
        ));
    }
}
