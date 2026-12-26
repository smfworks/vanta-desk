//! Slice 6 CLI handlers (`vanta-desk serve`, `vanta-desk bench`) and conformance checks.

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use vanta_desk_bench::{BenchConfig, run_benchmarks};
use vanta_desk_browser::{BrowserPlane, CdpConfig};
use vanta_desk_core::conformance::ConformanceCaseResult;
use vanta_desk_core::{ApprovalAuthority, DeskRuntime, FreshnessPolicy};
use vanta_desk_gateway::{GatewayConfig, GatewayError, GatewayServer};
use vanta_desk_journal::ActionJournal;
use vanta_desk_mock::MockComputerAdapter;
use vanta_desk_terminal::{PtyTerminalAdapter, TerminalPolicy};

use crate::adapter::NativeComputerAdapter;

/// Runs `vanta-desk serve` (pure-Rust `vanta.desk/v1` loopback HTTP/1.1 + SSE gateway daemon).
pub fn run_serve(
    bind: &str,
    allow_non_loopback: bool,
    audit_db: Option<&Path>,
    use_mock: bool,
    allow_terminal: bool,
    browser_endpoint: Option<&str>,
) -> ExitCode {
    let journal = match audit_db {
        Some(path) => match ActionJournal::open(path) {
            Ok(j) => j,
            Err(e) => {
                eprintln!("serve: failed to open audit db {}: {e}", path.display());
                return ExitCode::FAILURE;
            }
        },
        None => match ActionJournal::open_in_memory() {
            Ok(j) => j,
            Err(e) => {
                eprintln!("serve: failed to open in-memory audit db: {e}");
                return ExitCode::FAILURE;
            }
        },
    };

    let adapter = NativeComputerAdapter::select(use_mock);
    let adapter_label = adapter.label().to_string();

    let mut approval_secret = [0u8; 32];
    if let Err(e) = fill_random_32(&mut approval_secret) {
        eprintln!("serve: failed to generate CSPRNG approval secret: {e}");
        return ExitCode::FAILURE;
    }

    let mut runtime = DeskRuntime::new(
        adapter,
        journal,
        ApprovalAuthority::new(approval_secret),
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
                eprintln!("serve: browser connect warning ({ep}): {e}");
            }
        }
    }

    let config = GatewayConfig {
        bind_addr: bind.to_string(),
        allow_non_loopback,
        bearer_token: None,
        adapter_label: adapter_label.clone(),
    };

    let server = match GatewayServer::bind(config, runtime) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("serve: {e}");
            return ExitCode::FAILURE;
        }
    };

    let addr = server.addr();
    let token_from_env = std::env::var(vanta_desk_gateway::GATEWAY_TOKEN_ENV)
        .ok()
        .is_some_and(|v| !v.trim().is_empty());

    eprintln!("Vanta Desk Gateway (vanta.desk/v1)");
    eprintln!("  listen:  http://{addr}");
    eprintln!("  console: http://{addr}/");
    eprintln!("  health:  http://{addr}/healthz");
    eprintln!("  rpc:     POST http://{addr}/rpc");
    eprintln!("  events:  GET  http://{addr}/events");
    eprintln!("  adapter: {adapter_label}");
    if token_from_env {
        eprintln!(
            "  auth:    Bearer token loaded from {}",
            vanta_desk_gateway::GATEWAY_TOKEN_ENV
        );
    } else {
        eprintln!(
            "  auth:    generated ephemeral Bearer token (keep private): {}",
            server.token()
        );
    }

    server.run_blocking();
    ExitCode::SUCCESS
}

fn fill_random_32(dst: &mut [u8; 32]) -> Result<(), String> {
    let tok = vanta_desk_gateway::generate_gateway_token().map_err(|e| e.to_string())?;
    let bytes = tok.as_bytes();
    for (i, slot) in dst.iter_mut().enumerate() {
        *slot = bytes[i % bytes.len()];
    }
    Ok(())
}

/// Runs `vanta-desk bench --runs <N> --format json|markdown|text [--out <path>]`.
pub fn run_bench(runs: usize, format: &str, out: Option<&Path>) -> ExitCode {
    let scorecard = run_benchmarks(BenchConfig { runs: runs.max(1) });
    let rendered = match format.to_ascii_lowercase().as_str() {
        "json" => match scorecard.to_json_pretty() {
            Ok(s) => s,
            Err(e) => {
                eprintln!("bench: JSON serialization error: {e}");
                return ExitCode::FAILURE;
            }
        },
        "markdown" | "md" => scorecard.to_markdown(),
        "text" | "txt" => scorecard.to_text(),
        other => {
            eprintln!("bench: unsupported format '{other}' (expected json, markdown, or text)");
            return ExitCode::FAILURE;
        }
    };

    if let Some(path) = out {
        if let Err(e) = fs::write(path, &rendered) {
            eprintln!(
                "bench: failed to write scorecard to {}: {e}",
                path.display()
            );
            return ExitCode::FAILURE;
        }
    }
    println!("{rendered}");

    if scorecard.all_passed() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn run_case(name: &str, f: impl FnOnce() -> Result<String, String>) -> ConformanceCaseResult {
    let start = Instant::now();
    match f() {
        Ok(detail) => ConformanceCaseResult {
            name: name.to_string(),
            passed: true,
            duration_ms: start.elapsed().as_millis(),
            detail,
        },
        Err(detail) => ConformanceCaseResult {
            name: name.to_string(),
            passed: false,
            duration_ms: start.elapsed().as_millis(),
            detail,
        },
    }
}

fn http_call(
    addr: SocketAddr,
    method: &str,
    path: &str,
    token: Option<&str>,
    body: Option<&str>,
) -> Result<(u16, String), String> {
    let mut stream = TcpStream::connect(addr).map_err(|e| e.to_string())?;
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;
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
    stream
        .write_all(req.as_bytes())
        .map_err(|e| e.to_string())?;
    stream.flush().map_err(|e| e.to_string())?;

    let mut resp = String::new();
    stream
        .read_to_string(&mut resp)
        .map_err(|e| e.to_string())?;
    let (head, body_part) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    Ok((status, body_part.to_string()))
}

/// Deterministic Slice 6 conformance checks (gateway loopback auth/approval/audit + bench scorecard).
pub fn run_slice6_conformance_cases() -> Vec<ConformanceCaseResult> {
    vec![
        run_case("slice6.gateway_refuses_non_loopback_bind", || {
            let runtime = DeskRuntime::new(
                MockComputerAdapter::new(),
                ActionJournal::open_in_memory().map_err(|e| e.to_string())?,
                ApprovalAuthority::new([0x61u8; 32]),
                FreshnessPolicy::default(),
            );
            let cfg = GatewayConfig {
                bind_addr: "0.0.0.0:8787".to_string(),
                allow_non_loopback: false,
                ..GatewayConfig::default()
            };
            match GatewayServer::bind(cfg, runtime) {
                Err(GatewayError::NonLoopbackBindRefused(_)) => {
                    Ok("0.0.0.0 bind refused fail-closed".to_string())
                }
                Err(other) => Err(format!("unexpected error: {other}")),
                Ok(_) => Err("non-loopback bind unexpectedly succeeded".to_string()),
            }
        }),
        run_case("slice6.gateway_loopback_auth_approvals_audit", || {
            let runtime = DeskRuntime::new(
                MockComputerAdapter::new(),
                ActionJournal::open_in_memory().map_err(|e| e.to_string())?,
                ApprovalAuthority::new([0x62u8; 32]),
                FreshnessPolicy::default(),
            );
            let cfg = GatewayConfig {
                bind_addr: "127.0.0.1:0".to_string(),
                allow_non_loopback: false,
                bearer_token: Some("conformance-bearer-token-abcdef".to_string()),
                adapter_label: "mock".to_string(),
            };
            let mut handle = GatewayServer::bind(cfg, runtime)
                .map_err(|e| e.to_string())?
                .spawn();
            let addr = handle.addr();
            let token = handle.token().to_string();

            let (st_unauth, _) = http_call(
                addr,
                "POST",
                "/rpc",
                None,
                Some(r#"{"jsonrpc":"2.0","id":1,"method":"desk.doctor"}"#),
            )?;
            if st_unauth != 401 {
                return Err(format!(
                    "expected 401 for unauthenticated /rpc, got {st_unauth}"
                ));
            }

            let (_, s_body) = http_call(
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
                            "caller": "conformance",
                            "scopes": {
                                "desk.screen.observe": "allow",
                                "desk.accessibility.read": "allow",
                                "desk.input.pointer": "ask"
                            }
                        }
                    })
                    .to_string(),
                ),
            )?;
            let s_val: Value = serde_json::from_str(&s_body).map_err(|e| e.to_string())?;
            let sid = s_val["result"]["session_id"]
                .as_str()
                .ok_or_else(|| "missing session_id".to_string())?
                .to_string();

            let (_, o_body) = http_call(
                addr,
                "POST",
                "/rpc",
                Some(&token),
                Some(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "desk.observe",
                        "params": { "session_id": sid }
                    })
                    .to_string(),
                ),
            )?;
            let o_val: Value = serde_json::from_str(&o_body).map_err(|e| e.to_string())?;
            let oid = o_val["result"]["observation_id"]
                .as_str()
                .ok_or_else(|| "missing observation_id".to_string())?
                .to_string();

            let (_, a_body) = http_call(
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
                            "session_id": sid,
                            "plane": "computer",
                            "action_type": "pointer.click",
                            "observation_id": oid,
                            "target": { "kind": "element", "element_ref": "el_btn_save" },
                            "args": { "button": "left" }
                        }
                    })
                    .to_string(),
                ),
            )?;
            let a_val: Value = serde_json::from_str(&a_body).map_err(|e| e.to_string())?;
            let aid = a_val["result"]["approval_card"]["approval_id"]
                .as_str()
                .ok_or_else(|| "missing approval_card.approval_id".to_string())?
                .to_string();

            let (_, r_body) = http_call(
                addr,
                "POST",
                "/rpc",
                Some(&token),
                Some(
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 5,
                        "method": "desk.approvals.resolve",
                        "params": {
                            "approval_id": aid,
                            "decision": "approve",
                            "execute": true
                        }
                    })
                    .to_string(),
                ),
            )?;
            let r_val: Value = serde_json::from_str(&r_body).map_err(|e| e.to_string())?;
            if r_val["result"]["execution_result"]["state"] != "succeeded" {
                return Err(format!("expected completed execution, got {r_val}"));
            }

            let (_, v_body) = http_call(
                addr,
                "POST",
                "/rpc",
                Some(&token),
                Some(r#"{"jsonrpc":"2.0","id":6,"method":"desk.audit.verify","params":{}}"#),
            )?;
            let v_val: Value = serde_json::from_str(&v_body).map_err(|e| e.to_string())?;
            if v_val["result"]["valid"] != true {
                return Err(format!("audit verify failed: {v_val}"));
            }

            handle.shutdown();
            Ok(format!(
                "401 auth gate + approval card + execution + audit chain ({} rows) verified",
                v_val["result"]["verified_count"]
            ))
        }),
        run_case("slice6.bench_harness_scorecard_contract", || {
            let sc = run_benchmarks(BenchConfig { runs: 1 });
            if !sc.all_passed() {
                return Err(format!("benchmark task failed: {}", sc.to_text()));
            }
            let md = sc.to_markdown();
            if !md.contains("Methodology limiter") || !md.contains("min / p50 / p95 / max") {
                return Err("markdown scorecard missing required spread/limiter fields".to_string());
            }
            Ok(format!(
                "{}/{} benchmark tasks passed with spread and limiter metadata",
                sc.total_passed, sc.total_runs
            ))
        }),
    ]
}
