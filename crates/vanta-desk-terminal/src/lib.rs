//! Cross-platform PTY (Linux/macOS) and ConPTY (Windows) terminal plane adapter.
//!
//! Enforces working-directory allowlist confinement, environment variable scrubbing,
//! bounded output capture, secret redaction, wall-clock timeouts, and immediate child
//! process termination upon session revocation or emergency stop.

use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use portable_pty::{CommandBuilder, PtySize, native_pty_system};
use serde::{Deserialize, Serialize};
use vanta_desk_core::{DeskError, SessionCancelHandle, TerminalAdapter};
use vanta_desk_protocol::{ActionRequest, ErrorCode, TerminalOutput};
use vanta_desk_secrets::{SecretValue, redact_secrets};

/// A single streamed chunk of terminal output with byte offset and elapsed timestamp.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputChunk {
    pub offset: usize,
    pub data: String,
    pub timestamp_ms: u64,
}

/// Callback type invoked as terminal output chunks arrive.
pub type ChunkCallback = Arc<dyn Fn(OutputChunk) + Send + Sync>;

/// Security and execution policy for [`PtyTerminalAdapter`].
#[derive(Debug, Clone)]
pub struct TerminalPolicy {
    /// Canonicalizable root directories where commands are allowed to execute.
    pub allowed_roots: Vec<PathBuf>,
    /// Explicit environment variable names permitted in addition to the safe OS baseline.
    pub allowed_env: Vec<String>,
    /// Default wall-clock timeout if `timeout_ms` is omitted in the action request.
    pub default_timeout: Duration,
    /// Hard upper bound on wall-clock timeout regardless of request `timeout_ms`.
    pub max_timeout: Duration,
    /// Maximum captured output bytes before setting `truncated = true`.
    pub max_output_bytes: usize,
    /// Polling interval for child exit, timeout, and session revocation (must be <= 250 ms).
    pub poll_interval: Duration,
    /// Secret values that must always be scrubbed from terminal output.
    pub redact_values: Vec<SecretValue>,
}

impl TerminalPolicy {
    /// Creates a policy confined to `allowed_roots` with conservative defaults.
    #[must_use]
    pub fn new(allowed_roots: Vec<PathBuf>) -> Self {
        Self {
            allowed_roots,
            allowed_env: Vec::new(),
            default_timeout: Duration::from_secs(30),
            max_timeout: Duration::from_secs(300),
            max_output_bytes: 64 * 1024,
            poll_interval: Duration::from_millis(25),
            redact_values: Vec::new(),
        }
    }
}

#[derive(Debug, Deserialize)]
struct ExecArgs {
    command: String,
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
    #[serde(default)]
    timeout_ms: Option<u64>,
}

struct CaptureState {
    bytes: Vec<u8>,
    /// Set when output beyond the capture limit (cap + secret overlap) was dropped.
    truncated: bool,
    total_offset: usize,
}

/// Longest suffix of DATA that is a proper prefix of any secret.
///
/// Streaming redaction holds this many trailing bytes back so a secret split
/// across two reads is never emitted in pieces.
fn partial_secret_suffix_len(data: &[u8], secrets: &[SecretValue]) -> usize {
    let longest = secrets.iter().map(|s| s.expose().len()).max().unwrap_or(0);
    let max_k = longest.saturating_sub(1).min(data.len());
    for k in (1..=max_k).rev() {
        let tail = &data[data.len() - k..];
        if secrets
            .iter()
            .any(|s| s.expose().len() > k && s.expose().as_bytes().starts_with(tail))
        {
            return k;
        }
    }
    0
}

const MARKER: &str = "[REDACTED]";

/// Truncates TEXT to at most MAX_BYTES, never cutting inside a UTF-8
/// character or inside a redaction marker.
fn truncate_redacted(text: &str, max_bytes: usize) -> &str {
    if text.len() <= max_bytes {
        return text;
    }
    let mut end = max_bytes;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    // If the cut lands inside a marker, drop the partial marker entirely.
    if let Some(start) = text[..end].rfind('[') {
        let frag = &text[start..end];
        if frag.len() < MARKER.len() && MARKER.starts_with(frag) {
            end = start;
        }
    }
    &text[..end]
}

/// Finalizes captured output: redacts secrets over the full capture (including
/// the overlap kept past the cap), then applies the byte cap.
fn finalize_output(
    raw_bytes: &[u8],
    discarded: bool,
    max_bytes: usize,
    secrets: &[SecretValue],
) -> (String, bool) {
    let raw = String::from_utf8_lossy(raw_bytes);
    let refs: Vec<&SecretValue> = secrets.iter().collect();
    let redacted = redact_secrets(&raw, &refs);
    let capped = truncate_redacted(&redacted, max_bytes);
    let truncated = discarded || capped.len() < redacted.len();
    (capped.to_string(), truncated)
}

/// Cross-platform PTY/ConPTY implementation of [`TerminalAdapter`].
pub struct PtyTerminalAdapter {
    policy: TerminalPolicy,
    on_chunk: Option<ChunkCallback>,
}

impl PtyTerminalAdapter {
    /// Creates a new PTY terminal adapter governed by `policy`.
    #[must_use]
    pub fn new(policy: TerminalPolicy) -> Self {
        Self {
            policy,
            on_chunk: None,
        }
    }

    /// Attaches a streaming chunk observer invoked as output arrives.
    #[must_use]
    pub fn with_chunk_callback(mut self, cb: ChunkCallback) -> Self {
        self.on_chunk = Some(cb);
        self
    }

    /// Resolves and canonicalizes `requested_cwd` and enforces that it stays inside `allowed_roots`.
    pub fn resolve_cwd(&self, requested_cwd: Option<&str>) -> Result<PathBuf, DeskError> {
        let canonical_roots: Vec<PathBuf> = self
            .policy
            .allowed_roots
            .iter()
            .filter_map(|p| fs::canonicalize(p).ok())
            .collect();
        if canonical_roots.is_empty() {
            return Err(DeskError::protocol(
                ErrorCode::DeskPathOutsideRoot,
                "no valid allowed_roots configured for terminal execution",
            ));
        }

        let candidate = match requested_cwd {
            None => canonical_roots[0].clone(),
            Some(raw) => {
                let p = Path::new(raw);
                if p.is_relative() {
                    canonical_roots[0].join(p)
                } else {
                    p.to_path_buf()
                }
            }
        };

        let canonical = fs::canonicalize(&candidate).map_err(|_| {
            DeskError::protocol(
                ErrorCode::DeskPathOutsideRoot,
                format!(
                    "working directory does not exist or cannot be canonicalized: {}",
                    candidate.display()
                ),
            )
        })?;

        if !canonical_roots
            .iter()
            .any(|root| canonical.starts_with(root))
        {
            return Err(DeskError::protocol(
                ErrorCode::DeskPathOutsideRoot,
                format!(
                    "working directory {} escapes allowed roots",
                    canonical.display()
                ),
            ));
        }

        Ok(canonical)
    }

    fn build_scrubbed_env(&self, requested: &BTreeMap<String, String>) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();

        #[cfg(windows)]
        const BASELINE: &[&str] = &[
            "PATH",
            "SYSTEMROOT",
            "COMSPEC",
            "PATHEXT",
            "WINDIR",
            "TEMP",
            "TMP",
        ];
        #[cfg(not(windows))]
        const BASELINE: &[&str] = &["PATH", "LANG", "LC_ALL", "TERM"];

        for key in BASELINE {
            if let Ok(val) = env::var(key) {
                out.insert((*key).to_string(), val);
            }
        }
        #[cfg(not(windows))]
        out.entry("TERM".to_string())
            .or_insert_with(|| "xterm-256color".to_string());

        for key in &self.policy.allowed_env {
            if let Ok(val) = env::var(key) {
                out.insert(key.clone(), val);
            }
        }

        for (k, v) in requested {
            if self.policy.allowed_env.iter().any(|allowed| allowed == k) {
                out.insert(k.clone(), v.clone());
            }
        }

        out
    }

    /// Executes `req` inside a PTY/ConPTY while polling `cancel` for immediate revocation.
    pub fn exec_pty(
        &self,
        req: &ActionRequest,
        cancel: &SessionCancelHandle,
    ) -> Result<TerminalOutput, DeskError> {
        if cancel.is_cancelled() {
            return Err(DeskError::protocol(
                ErrorCode::DeskSessionRevoked,
                "session revoked before terminal execution",
            ));
        }

        let parsed: ExecArgs = serde_json::from_value(req.args.clone()).map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("invalid terminal exec args: {e}"),
            )
        })?;

        if parsed.command.trim().is_empty() {
            return Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                "terminal command must be non-empty",
            ));
        }

        let cwd = self.resolve_cwd(parsed.cwd.as_deref())?;
        let timeout = parsed
            .timeout_ms
            .or(req.timeout_ms)
            .map(Duration::from_millis)
            .unwrap_or(self.policy.default_timeout)
            .min(self.policy.max_timeout);
        let poll = self.policy.poll_interval.min(Duration::from_millis(250));

        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(PtySize {
                rows: 24,
                cols: 120,
                pixel_width: 0,
                pixel_height: 0,
            })
            .map_err(|e| {
                DeskError::protocol(
                    ErrorCode::DeskBackendUnavailable,
                    format!("failed to open PTY: {e}"),
                )
            })?;

        let mut cmd = CommandBuilder::new(&parsed.command);
        cmd.args(&parsed.args);
        cmd.cwd(&cwd);
        cmd.env_clear();
        for (k, v) in self.build_scrubbed_env(&parsed.env) {
            cmd.env(k, v);
        }

        let mut child = pair.slave.spawn_command(cmd).map_err(|e| {
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("failed to spawn command in PTY: {e}"),
            )
        })?;
        // Drop slave end immediately so master observes EOF when child exits.
        drop(pair.slave);

        let mut reader = pair.master.try_clone_reader().map_err(|e| {
            let _ = child.kill();
            DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                format!("failed to clone PTY reader: {e}"),
            )
        })?;

        let start = Instant::now();
        let capture = Arc::new(Mutex::new(CaptureState {
            bytes: Vec::new(),
            truncated: false,
            total_offset: 0,
        }));
        let capture_bg = Arc::clone(&capture);
        let max_bytes = self.policy.max_output_bytes;
        // Keep up to (longest secret - 1) bytes past the cap so a secret that
        // straddles the cap can still be matched and redacted in full.
        let overlap = self
            .policy
            .redact_values
            .iter()
            .map(|s| s.expose().len())
            .max()
            .unwrap_or(0)
            .saturating_sub(1);
        let capture_limit = max_bytes.saturating_add(overlap);
        let cb = self.on_chunk.clone();
        let redact_bg = self.policy.redact_values.clone();

        let reader_handle = thread::spawn(move || {
            let mut buf = [0u8; 4096];
            // Bytes read but held back from the streaming callback until it is
            // certain they are not the leading part of a split secret.
            let mut pending: Vec<u8> = Vec::new();
            let mut pending_offset = 0usize;
            let emit = |callback: &ChunkCallback, offset: usize, bytes: &[u8]| {
                if bytes.is_empty() {
                    return;
                }
                let raw_text = String::from_utf8_lossy(bytes);
                let refs: Vec<&SecretValue> = redact_bg.iter().collect();
                let safe = redact_secrets(&raw_text, &refs);
                callback(OutputChunk {
                    offset,
                    data: safe,
                    timestamp_ms: u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
                });
            };
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let slice = &buf[..n];
                        let chunk_offset = {
                            let mut guard = match capture_bg.lock() {
                                Ok(g) => g,
                                Err(_) => break,
                            };
                            let offset = guard.total_offset;
                            guard.total_offset = guard.total_offset.saturating_add(n);
                            let remaining = capture_limit.saturating_sub(guard.bytes.len());
                            if remaining > 0 {
                                let take = remaining.min(n);
                                guard.bytes.extend_from_slice(&slice[..take]);
                                if take < n {
                                    guard.truncated = true;
                                }
                            } else {
                                guard.truncated = true;
                            }
                            offset
                        };
                        if let Some(ref callback) = cb {
                            if pending.is_empty() {
                                pending_offset = chunk_offset;
                            }
                            pending.extend_from_slice(slice);
                            let hold = partial_secret_suffix_len(&pending, &redact_bg);
                            let emit_len = pending.len() - hold;
                            emit(callback, pending_offset, &pending[..emit_len]);
                            pending.drain(..emit_len);
                            pending_offset = pending_offset.saturating_add(emit_len);
                        }
                    }
                    Err(_) => break,
                }
            }
            if let Some(ref callback) = cb {
                emit(callback, pending_offset, &pending);
            }
        });

        let mut exit_code: Option<i32> = None;
        let mut signal: Option<String> = None;
        let mut timed_out = false;
        let mut revoked = false;

        loop {
            if cancel.is_cancelled() {
                let _ = child.kill();
                let _ = child.wait();
                revoked = true;
                break;
            }

            match child.try_wait() {
                Ok(Some(status)) => {
                    exit_code = i32::try_from(status.exit_code()).ok();
                    signal = None;
                    break;
                }
                Ok(None) => {
                    if start.elapsed() >= timeout {
                        let _ = child.kill();
                        let _ = child.wait();
                        timed_out = true;
                        break;
                    }
                    thread::sleep(poll);
                }
                Err(_) => {
                    let _ = child.kill();
                    break;
                }
            }
        }

        // Drop master PTY so the reader thread sees EOF and exits cleanly.
        drop(pair.master);
        let _ = reader_handle.join();

        if revoked {
            return Err(DeskError::protocol(
                ErrorCode::DeskSessionRevoked,
                "session revoked during terminal execution; child process terminated",
            ));
        }

        let duration_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let (raw_bytes, truncated) = match capture.lock() {
            Ok(g) => (g.bytes.clone(), g.truncated),
            Err(_) => (Vec::new(), false),
        };
        let (stdout, truncated) = finalize_output(
            &raw_bytes,
            truncated,
            self.policy.max_output_bytes,
            &self.policy.redact_values,
        );

        Ok(TerminalOutput {
            exit_code,
            signal,
            duration_ms,
            timed_out,
            truncated,
            stdout,
            stderr: String::new(),
        })
    }
}

impl TerminalAdapter for PtyTerminalAdapter {
    fn exec(&self, req: &ActionRequest) -> Result<TerminalOutput, DeskError> {
        let cancel = SessionCancelHandle::new();
        self.exec_pty(req, &cancel)
    }

    fn exec_with_cancel(
        &self,
        req: &ActionRequest,
        cancel: &SessionCancelHandle,
    ) -> Result<TerminalOutput, DeskError> {
        self.exec_pty(req, cancel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vanta_desk_protocol::{ActionType, Plane};

    fn shell_args(script: &str, cwd: Option<&Path>, timeout_ms: Option<u64>) -> ActionRequest {
        #[cfg(windows)]
        let (cmd, args) = ("cmd.exe", vec!["/C", script]);
        #[cfg(not(windows))]
        let (cmd, args) = ("/bin/sh", vec!["-c", script]);

        let mut body = serde_json::json!({
            "command": cmd,
            "args": args,
        });
        if let Some(dir) = cwd {
            body["cwd"] = serde_json::json!(dir.to_string_lossy());
        }
        if let Some(ms) = timeout_ms {
            body["timeout_ms"] = serde_json::json!(ms);
        }
        ActionRequest {
            action_id: "act_term_test".to_string(),
            plane: Plane::Terminal,
            action_type: ActionType::TerminalExec,
            observation_id: None,
            target: None,
            args: body,
            timeout_ms,
            approval_token: None,
            reason: Some("terminal unit test".to_string()),
        }
    }

    #[test]
    fn spawns_command_and_captures_stdout_and_exit_codes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let adapter = PtyTerminalAdapter::new(TerminalPolicy::new(vec![dir.path().to_path_buf()]));

        let req = shell_args("echo hello-vanta-desk", Some(dir.path()), Some(5_000));
        let out = adapter.exec(&req).expect("exec echo");
        assert_eq!(out.exit_code, Some(0));
        assert!(!out.timed_out);
        assert!(
            out.stdout.contains("hello-vanta-desk"),
            "stdout: {:?}",
            out.stdout
        );

        let req_fail = shell_args("exit 7", Some(dir.path()), Some(5_000));
        let out_fail = adapter.exec(&req_fail).expect("exec exit 7");
        assert_eq!(out_fail.exit_code, Some(7));
    }

    #[test]
    fn rejects_cwd_outside_allowed_roots_and_traversal() {
        let outer = tempfile::tempdir().expect("outer");
        let allowed = outer.path().join("sandbox");
        fs::create_dir_all(&allowed).expect("mkdir sandbox");
        let adapter = PtyTerminalAdapter::new(TerminalPolicy::new(vec![allowed.clone()]));

        // Direct parent directory outside root
        let req_outer = shell_args("echo nope", Some(outer.path()), Some(5_000));
        let err = adapter.exec(&req_outer).expect_err("must reject outer dir");
        assert!(matches!(
            err,
            DeskError::Protocol {
                code: ErrorCode::DeskPathOutsideRoot,
                ..
            }
        ));

        // Relative path traversal with `..`
        let mut req_trav = shell_args("echo nope", None, Some(5_000));
        req_trav.args["cwd"] = serde_json::json!("..");
        let err2 = adapter
            .exec(&req_trav)
            .expect_err("must reject .. traversal");
        assert!(matches!(
            err2,
            DeskError::Protocol {
                code: ErrorCode::DeskPathOutsideRoot,
                ..
            }
        ));
    }

    #[test]
    fn scrubs_sensitive_environment_variables() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut policy = TerminalPolicy::new(vec![dir.path().to_path_buf()]);
        policy.allowed_env.push("VANTA_ALLOWED_VAR".to_string());
        let adapter = PtyTerminalAdapter::new(policy);

        #[cfg(windows)]
        let script = "echo ALLOWED=%VANTA_ALLOWED_VAR% SECRET=%VANTA_BLOCKED_SECRET%";
        #[cfg(not(windows))]
        let script = "echo ALLOWED=$VANTA_ALLOWED_VAR SECRET=$VANTA_BLOCKED_SECRET";

        let mut req = shell_args(script, Some(dir.path()), Some(5_000));
        req.args["env"] = serde_json::json!({
            "VANTA_ALLOWED_VAR": "visible_ok",
            "VANTA_BLOCKED_SECRET": "must_never_appear",
        });
        let out = adapter.exec(&req).expect("exec env test");
        assert!(
            out.stdout.contains("ALLOWED=visible_ok"),
            "stdout: {:?}",
            out.stdout
        );
        assert!(
            !out.stdout.contains("must_never_appear"),
            "leaked env: {:?}",
            out.stdout
        );
    }

    #[test]
    fn enforces_timeout_and_kills_child() {
        let dir = tempfile::tempdir().expect("tempdir");
        let adapter = PtyTerminalAdapter::new(TerminalPolicy::new(vec![dir.path().to_path_buf()]));

        #[cfg(windows)]
        let script = "ping -n 10 127.0.0.1 >nul";
        #[cfg(not(windows))]
        let script = "sleep 10";

        let start = Instant::now();
        let req = shell_args(script, Some(dir.path()), Some(250));
        let out = adapter.exec(&req).expect("exec timeout");
        assert!(out.timed_out);
        assert!(start.elapsed() < Duration::from_secs(4));
    }

    #[test]
    fn mid_stream_session_revocation_terminates_process() {
        let dir = tempfile::tempdir().expect("tempdir");
        let adapter = PtyTerminalAdapter::new(TerminalPolicy::new(vec![dir.path().to_path_buf()]));
        let cancel = SessionCancelHandle::new();
        let cancel_bg = cancel.clone();

        thread::spawn(move || {
            thread::sleep(Duration::from_millis(120));
            cancel_bg.cancel();
        });

        #[cfg(windows)]
        let script = "ping -n 10 127.0.0.1 >nul";
        #[cfg(not(windows))]
        let script = "sleep 10";

        let start = Instant::now();
        let req = shell_args(script, Some(dir.path()), Some(10_000));
        let err = adapter
            .exec_with_cancel(&req, &cancel)
            .expect_err("revoked session must terminate running process");
        assert!(matches!(
            err,
            DeskError::Protocol {
                code: ErrorCode::DeskSessionRevoked,
                ..
            }
        ));
        assert!(start.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn redacts_canary_secret() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut policy = TerminalPolicy::new(vec![dir.path().to_path_buf()]);
        policy
            .redact_values
            .push(SecretValue::new("CANARY_SECRET_XYZ"));
        let adapter = PtyTerminalAdapter::new(policy);

        let req = shell_args(
            "echo token=CANARY_SECRET_XYZ",
            Some(dir.path()),
            Some(5_000),
        );
        let out = adapter.exec(&req).expect("exec canary");
        assert!(!out.truncated);
        assert!(
            !out.stdout.contains("CANARY_SECRET_XYZ"),
            "canary leaked: {:?}",
            out.stdout
        );
        assert!(
            out.stdout.contains("[REDACTED]"),
            "expected redaction: {:?}",
            out.stdout
        );
    }

    #[test]
    fn caps_large_output_and_never_leaks_canary() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut policy = TerminalPolicy::new(vec![dir.path().to_path_buf()]);
        policy.max_output_bytes = 64;
        policy
            .redact_values
            .push(SecretValue::new("CANARY_SECRET_XYZ"));
        let adapter = PtyTerminalAdapter::new(policy);

        // Long output that mentions the canary. Windows ConPTY prepends control
        // sequences and a prompt, so the canary may fall outside the first 64
        // bytes there; wherever it lands, the capped result must stay bounded
        // and secret-free.
        let req = shell_args(
            "echo token=CANARY_SECRET_XYZ_and_more_padding_0123456789_0123456789_0123456789_0123456789_0123456789_0123456789",
            Some(dir.path()),
            Some(5_000),
        );
        let out = adapter.exec(&req).expect("exec canary");
        assert!(out.truncated);
        assert!(
            out.stdout.len() <= 64,
            "len {}: {:?}",
            out.stdout.len(),
            out.stdout
        );
        assert!(
            !out.stdout.contains("CANARY_SECRET_XYZ"),
            "canary leaked: {:?}",
            out.stdout
        );
    }

    #[test]
    fn finalize_redacts_secret_straddling_the_cap() {
        let secrets = vec![SecretValue::new("CANARY_SECRET_XYZ")];
        // Cap falls in the middle of the secret.
        let raw = b"0123456789CANARY_SECRET_XYZtail";
        let (out, truncated) = finalize_output(raw, false, 16, &secrets);
        assert!(truncated);
        assert!(!out.contains("CANARY"), "partial secret leaked: {out:?}");
        assert!(out.len() <= 16);

        // Nothing dropped and under the cap: not truncated.
        let (out2, truncated2) = finalize_output(b"abc CANARY_SECRET_XYZ", false, 64, &secrets);
        assert!(!truncated2);
        assert_eq!(out2, "abc [REDACTED]");

        // Discarded bytes beyond the overlap always mark truncation.
        let (_, truncated3) = finalize_output(b"short", true, 64, &secrets);
        assert!(truncated3);
    }

    #[test]
    fn truncate_never_splits_redaction_marker() {
        assert_eq!(truncate_redacted("abc[REDACTED]xyz", 6), "abc");
        assert_eq!(truncate_redacted("abc[REDACTED]xyz", 13), "abc[REDACTED]");
        assert_eq!(truncate_redacted("abcdef", 3), "abc");
        assert_eq!(truncate_redacted("a\u{e9}bc", 2), "a");
    }

    #[test]
    fn partial_suffix_detects_split_secret_prefix() {
        let secrets = vec![SecretValue::new("CANARY")];
        assert_eq!(partial_secret_suffix_len(b"hello CAN", &secrets), 3);
        assert_eq!(partial_secret_suffix_len(b"hello CANARY", &secrets), 0);
        assert_eq!(partial_secret_suffix_len(b"hello", &secrets), 0);
        assert_eq!(partial_secret_suffix_len(b"C", &secrets), 1);
        assert_eq!(partial_secret_suffix_len(b"xyz", &[]), 0);
    }
}
