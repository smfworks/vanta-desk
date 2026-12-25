//! Vanta Desk native CLI binary (`vanta-desk`).

mod adapter;
mod slice5;
mod slice6;

use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::thread;
use std::time::{Duration, Instant};

use chrono::Duration as ChronoDuration;
use clap::{Parser, Subcommand};
use uuid::Uuid;
use vanta_desk_core::conformance::{ConformanceCaseResult, run_conformance_suite};
use vanta_desk_core::{ApprovalAuthority, DeskRuntime, FreshnessPolicy};
use vanta_desk_journal::ActionJournal;
use vanta_desk_linux::conformance_linux::run_linux_conformance_checks;
use vanta_desk_linux::probe::LinuxSessionProbe;
use vanta_desk_linux::{LinuxAdapterConfig, LinuxBackendPreference, LinuxComputerAdapter};
use vanta_desk_macos::{
    MacosAdapterConfig, MacosComputerAdapter, conformance_macos::run_macos_conformance_checks,
    probe::MacosSessionProbe,
};
use vanta_desk_mock::MockComputerAdapter;
use vanta_desk_protocol::{
    ActionRequest, ActionState, ActionType, CapabilityScope, ErrorCode, PROTOCOL_VERSION, Plane,
    ScopeState,
};
use vanta_desk_secrets::{
    MemorySecretStore, OsKeychainStore, SecretStore, SecretValue, redact_secrets,
};
use vanta_desk_terminal::{PtyTerminalAdapter, TerminalPolicy};
use vanta_desk_windows::{
    WindowsAdapterConfig, WindowsComputerAdapter,
    conformance_windows::run_windows_conformance_checks, probe::WindowsSessionProbe,
};

#[derive(Debug, Parser)]
#[command(
    name = "vanta-desk",
    version,
    about = "Vanta Desk — clean-room cross-platform computer-use engine"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Print version, protocol version, and target platform.
    Version,
    /// Inspect host OS, architecture, display server, portal/AT-SPI2, keychain, and readiness.
    Doctor,
    /// Capture a live Computer-plane observation snapshot JSON (and optional redacted PNG).
    Observe {
        /// Optional explicit X11 display (e.g. ":99"); forces X11 backend when set.
        #[arg(long)]
        display: Option<String>,
        /// Write the redacted PNG screenshot to this path.
        #[arg(long)]
        out: Option<PathBuf>,
        /// Embed the redacted PNG as base64 inside the observation JSON.
        #[arg(long, default_value_t = false)]
        embed_base64: bool,
        /// Skip AT-SPI2 accessibility tree walking.
        #[arg(long, default_value_t = false)]
        no_atspi: bool,
    },
    /// Run the shared conformance suite (Slice 0 + Slice 1 + Slice 2 checks).
    Conformance,
    /// Inspect and verify the hash-chained SQLite audit log.
    Audit {
        #[command(subcommand)]
        action: AuditCommands,
    },
    /// Execute commands through the governed PTY/ConPTY terminal plane.
    Terminal {
        #[command(subcommand)]
        action: TerminalCommands,
    },
    /// Run the standards-compliant MCP (Model Context Protocol) JSON-RPC 2.0 stdio server.
    Mcp {
        #[command(subcommand)]
        action: McpCommands,
    },
    /// Inspect and interact with the Browser CDP plane.
    Browser {
        #[command(subcommand)]
        action: BrowserCommands,
    },
    /// Run the evidence-gated Observe -> Plan -> Policy -> Approve -> Act -> Verify agent loop.
    Agent {
        #[command(subcommand)]
        action: AgentCommands,
    },
    /// Run the vanta.desk/v1 loopback HTTP/1.1 + SSE gateway daemon with Live View & Approval Cards.
    Serve {
        /// Loopback bind address (default 127.0.0.1:8787).
        #[arg(long, default_value = "127.0.0.1:8787")]
        bind: String,
        /// Explicitly allow binding to a non-loopback address (refused by default).
        #[arg(long, default_value_t = false)]
        allow_non_loopback: bool,
        /// Optional SQLite audit/journal database path (uses in-memory DB if omitted).
        #[arg(long)]
        audit_db: Option<PathBuf>,
        /// Use deterministic MockComputerAdapter instead of the native OS Computer adapter.
        #[arg(long, default_value_t = false)]
        mock: bool,
        /// Wire the confined PTY/ConPTY Terminal adapter rooted at the current working directory.
        #[arg(long, default_value_t = false)]
        allow_terminal: bool,
        /// Optional loopback CDP HTTP endpoint (e.g. http://127.0.0.1:9222).
        #[arg(long)]
        browser_endpoint: Option<String>,
    },
    /// Run the deterministic cross-platform OSWorld-style benchmark harness.
    Bench {
        /// Measured runs per benchmark task (default 3).
        #[arg(long, default_value_t = 3)]
        runs: usize,
        /// Output format: text, markdown, or json.
        #[arg(long, default_value = "text")]
        format: String,
        /// Optional file path to save the rendered scorecard.
        #[arg(long)]
        out: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum McpCommands {
    /// Serve MCP JSON-RPC 2.0 over stdin/stdout (logs strictly to stderr).
    Serve {
        /// Optional SQLite audit/journal database path (uses in-memory DB if omitted).
        #[arg(long)]
        audit_db: Option<PathBuf>,
        /// Allow read-only tools (desk_doctor, desk_audit_verify). Default: true.
        #[arg(long, default_value_t = true)]
        allow_read_only: bool,
        /// Enable Computer-plane observation scope in the MCP session.
        #[arg(long, default_value_t = false)]
        allow_observe: bool,
        /// Enable Computer-plane input scopes in the MCP session (off by default).
        #[arg(long, default_value_t = false)]
        allow_computer: bool,
        /// Enable Terminal-plane execution scope in the MCP session (off by default).
        #[arg(long, default_value_t = false)]
        allow_terminal: bool,
        /// Enable Browser-plane scopes in the MCP session (off by default).
        #[arg(long, default_value_t = false)]
        allow_browser: bool,
        /// Optional loopback CDP HTTP endpoint (e.g. http://127.0.0.1:9222).
        #[arg(long)]
        browser_endpoint: Option<String>,
        /// Use deterministic MockComputerAdapter instead of the native OS Computer adapter.
        #[arg(long, default_value_t = false)]
        mock: bool,
    },
}

#[derive(Debug, Subcommand)]
enum BrowserCommands {
    /// Read-only CDP discovery probe (/json/version and /json/list).
    Probe {
        /// Loopback CDP HTTP endpoint (default http://127.0.0.1:9222).
        #[arg(long, default_value = "http://127.0.0.1:9222")]
        endpoint: String,
        /// Explicitly allow non-loopback CDP endpoints (refused by default).
        #[arg(long, default_value_t = false)]
        allow_non_loopback: bool,
    },
}

#[derive(Debug, Subcommand)]
enum AgentCommands {
    /// Run the evidence-gated agent loop (use --mock for deterministic offline verification).
    Run {
        /// Task goal description.
        #[arg(long)]
        goal: String,
        /// Run deterministic mock dry-run replay without a live model server.
        #[arg(long, default_value_t = false)]
        mock: bool,
        /// OpenAI-compatible chat completions endpoint URL.
        #[arg(long, default_value = "http://127.0.0.1:8080/v1/chat/completions")]
        endpoint: String,
        /// Model name to request from the provider.
        #[arg(long, default_value = "local-default")]
        model: String,
        /// Maximum agent steps before halting.
        #[arg(long, default_value_t = 10)]
        max_steps: u32,
        /// Optional SQLite audit/journal database path.
        #[arg(long)]
        audit_db: Option<PathBuf>,
    },
}

#[derive(Debug, Subcommand)]
enum AuditCommands {
    /// Verify the SHA-256 hash chain and monotonic row IDs of an audit database.
    Verify {
        /// Path to the SQLite audit/journal database.
        #[arg(long)]
        db: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum TerminalCommands {
    /// Run a single command in a confined PTY/ConPTY under a scoped ephemeral session.
    Exec {
        /// Allowed working directory root (and initial cwd) for the command.
        #[arg(long)]
        cwd: PathBuf,
        /// Optional SQLite audit/journal database path (uses in-memory DB if omitted).
        #[arg(long)]
        db: Option<PathBuf>,
        /// Wall-clock timeout in milliseconds (default 30000).
        #[arg(long, default_value_t = 30_000)]
        timeout_ms: u64,
        /// Additional environment variable names to allow through scrubbing.
        #[arg(long = "allow-env")]
        allow_env: Vec<String>,
        /// Command and arguments to execute after `--`.
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.command {
        Commands::Version => {
            println!("vanta-desk {}", env!("CARGO_PKG_VERSION"));
            println!("protocol: {PROTOCOL_VERSION}");
            println!("target: {}/{}", env::consts::OS, env::consts::ARCH);
            ExitCode::SUCCESS
        }
        Commands::Doctor => {
            run_doctor();
            ExitCode::SUCCESS
        }
        Commands::Observe {
            display,
            out,
            embed_base64,
            no_atspi,
        } => run_observe(display, out.as_deref(), embed_base64, no_atspi),
        Commands::Conformance => run_conformance(),
        Commands::Audit { action } => match action {
            AuditCommands::Verify { db } => run_audit_verify(&db),
        },
        Commands::Terminal { action } => match action {
            TerminalCommands::Exec {
                cwd,
                db,
                timeout_ms,
                allow_env,
                cmd,
            } => run_terminal_exec(&cwd, db.as_deref(), timeout_ms, allow_env, &cmd),
        },
        Commands::Mcp { action } => match action {
            McpCommands::Serve {
                audit_db,
                allow_read_only,
                allow_observe,
                allow_computer,
                allow_terminal,
                allow_browser,
                browser_endpoint,
                mock,
            } => slice5::run_mcp_serve(
                audit_db.as_deref(),
                allow_read_only,
                allow_observe,
                allow_computer,
                allow_terminal,
                allow_browser,
                browser_endpoint.as_deref(),
                mock,
            ),
        },
        Commands::Browser { action } => match action {
            BrowserCommands::Probe {
                endpoint,
                allow_non_loopback,
            } => slice5::run_browser_probe(&endpoint, allow_non_loopback),
        },
        Commands::Agent { action } => match action {
            AgentCommands::Run {
                goal,
                mock,
                endpoint,
                model,
                max_steps,
                audit_db,
            } => slice5::run_agent(
                &goal,
                mock,
                &endpoint,
                &model,
                max_steps,
                audit_db.as_deref(),
            ),
        },
        Commands::Serve {
            bind,
            allow_non_loopback,
            audit_db,
            mock,
            allow_terminal,
            browser_endpoint,
        } => slice6::run_serve(
            &bind,
            allow_non_loopback,
            audit_db.as_deref(),
            mock,
            allow_terminal,
            browser_endpoint.as_deref(),
        ),
        Commands::Bench { runs, format, out } => slice6::run_bench(runs, &format, out.as_deref()),
    }
}

fn run_doctor() {
    println!("Vanta Desk Doctor");
    println!("-----------------");
    println!("version:   {}", env!("CARGO_PKG_VERSION"));
    println!("protocol:  {PROTOCOL_VERSION}");
    println!("os:        {}", env::consts::OS);
    println!("arch:      {}", env::consts::ARCH);
    println!(
        "slice:     6 (All 6 slices complete — Gateway + Live View + Approval Cards + Bench + Releases)"
    );
    println!(
        "gateway:   vanta.desk/v1 loopback HTTP/1.1 + SSE ready (Bearer auth, Live View, Approval Cards)"
    );
    println!("bench:     6-task cross-platform scorecard ready (run count + spread + limiter)");
    println!("terminal:  PTY/ConPTY ready (portable-pty)");
    println!("browser:   pure-Rust CDP ready (loopback-only default, DOM/PNG redaction)");
    println!("mcp:       stdio JSON-RPC 2.0 ready (protocol 2024-11-05, 7 tools, fail-closed)");
    println!("keychain:  {}", OsKeychainStore::backend_name());

    match env::consts::OS {
        "linux" => {
            let probe = LinuxSessionProbe::detect();
            println!("compositor: {}", probe.compositor.as_str());
            println!(
                "display:    session_type={}, WAYLAND_DISPLAY={}, DISPLAY={}, XDG_CURRENT_DESKTOP={}",
                probe.env.xdg_session_type.as_deref().unwrap_or("unset"),
                probe.env.wayland_display.as_deref().unwrap_or("unset"),
                probe.env.display.as_deref().unwrap_or("unset"),
                probe.env.xdg_current_desktop.as_deref().unwrap_or("unset"),
            );
            println!(
                "portal:     dbus={}, desktop_portal={}, ScreenCast={}, RemoteDesktop={}, EIS={}",
                probe.portal.dbus_session_bus,
                probe.portal.portal_desktop_present,
                probe
                    .portal
                    .screen_cast_version
                    .map_or_else(|| "unavailable".to_string(), |v| format!("v{v}")),
                probe
                    .portal
                    .remote_desktop_version
                    .map_or_else(|| "unavailable".to_string(), |v| format!("v{v}")),
                probe.portal.remote_desktop_eis_supported,
            );
            println!(
                "at-spi2:    bus={}, IsEnabled={}, ScreenReader={}",
                probe.atspi.a11y_bus_present,
                probe
                    .atspi
                    .is_enabled
                    .map_or_else(|| "unknown".to_string(), |v| v.to_string()),
                probe
                    .atspi
                    .screen_reader_enabled
                    .map_or_else(|| "unknown".to_string(), |v| v.to_string()),
            );
            println!(
                "helpers:    hyprland_ipc={}, gstreamer_pipewire={}, grim={}, uinput_writable={}, ydotool={}, wtype={}, pw-record={}",
                probe.helpers.hyprland_ipc,
                probe.helpers.gstreamer_pipewire,
                probe.helpers.grim,
                probe.helpers.uinput_accessible,
                probe.helpers.ydotool,
                probe.helpers.wtype,
                probe.helpers.pw_record,
            );
            println!(
                "computer:   recommended={:?} ({})",
                probe.recommended_backend, probe.recommendation_reason
            );
            for warn in &probe.warnings {
                println!("warning:    {warn}");
            }
        }
        "macos" => {
            let probe = MacosSessionProbe::detect();
            println!(
                "permissions: screen_recording={}, accessibility={}",
                probe.permissions.screen_recording, probe.permissions.accessibility
            );
            println!(
                "displays:   count={}, screencapture={}",
                probe.displays.len(),
                probe.screencapture_available
            );
            for d in &probe.displays {
                println!(
                    "display:    id={} {}x{}pt ({}x{}px, scale={}x, primary={})",
                    d.display_id,
                    d.logical_width,
                    d.logical_height,
                    d.pixel_width,
                    d.pixel_height,
                    d.scale_factor,
                    d.primary
                );
            }
            println!("computer:   readiness={:?}", probe.readiness);
            for warn in &probe.warnings {
                println!("warning:    {warn}");
            }
        }
        "windows" => {
            let probe = WindowsSessionProbe::detect();
            println!(
                "desktop:    window={}, input_desktop={}, elevated={}, uia={}, wgc={}",
                probe.desktop_window_present,
                probe.input_desktop_accessible,
                probe.elevation.is_elevated,
                probe.uia_available,
                probe.wgc_available
            );
            println!("displays:   count={}", probe.displays.len());
            for d in &probe.displays {
                println!(
                    "display:    id={} ({}) {}x{} at ({},{}) dpi={}x{} (scale={}x, primary={})",
                    d.display_id,
                    d.device_name,
                    d.width,
                    d.height,
                    d.x,
                    d.y,
                    d.dpi_x,
                    d.dpi_y,
                    d.scale_factor,
                    d.primary
                );
            }
            println!("computer:   readiness={:?}", probe.readiness);
            for warn in &probe.warnings {
                println!("warning:    {warn}");
            }
        }
        other => {
            println!("computer:  mock ready; native adapter not targeted for {other}");
        }
    }
    println!("status:    OK");
}

fn run_observe(
    display: Option<String>,
    out: Option<&Path>,
    embed_base64: bool,
    no_atspi: bool,
) -> ExitCode {
    if env::consts::OS == "macos" {
        let mut cfg = MacosAdapterConfig::with_defaults();
        if let Some(disp) = display {
            match disp.parse::<usize>() {
                Ok(idx) if idx >= 1 => cfg.display_index = Some(idx),
                _ => {
                    let err_json = serde_json::json!({
                        "error": {
                            "code": ErrorCode::DeskTargetNotFound.as_str(),
                            "message": format!("invalid macOS display index '{disp}' (expected 1-based integer)"),
                        }
                    });
                    eprintln!(
                        "{}",
                        serde_json::to_string_pretty(&err_json).unwrap_or_default()
                    );
                    return ExitCode::FAILURE;
                }
            }
        }
        cfg.embed_frame_base64 = embed_base64;
        cfg.enable_ax = !no_atspi;

        let adapter = match MacosComputerAdapter::connect(cfg) {
            Ok(a) => a,
            Err(err) => {
                let err_json = serde_json::json!({
                    "error": {
                        "code": err.code().as_str(),
                        "message": err.to_string(),
                    }
                });
                eprintln!(
                    "{}",
                    serde_json::to_string_pretty(&err_json).unwrap_or_default()
                );
                return ExitCode::FAILURE;
            }
        };

        return match adapter.observe_with_png("cli_observe") {
            Ok((obs, png_bytes)) => {
                if let Some(path) = out {
                    if let Err(e) = fs::write(path, &png_bytes) {
                        eprintln!("failed to write PNG to {}: {e}", path.display());
                        return ExitCode::FAILURE;
                    }
                }
                match serde_json::to_string_pretty(&obs) {
                    Ok(json) => {
                        println!("{json}");
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("failed to serialize observation: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
            Err(err) => {
                let err_json = serde_json::json!({
                    "error": {
                        "code": err.code().as_str(),
                        "message": err.to_string(),
                    }
                });
                eprintln!(
                    "{}",
                    serde_json::to_string_pretty(&err_json).unwrap_or_default()
                );
                ExitCode::FAILURE
            }
        };
    }

    if env::consts::OS == "windows" {
        let mut cfg = WindowsAdapterConfig::with_defaults();
        if let Some(disp) = display {
            match disp.parse::<usize>() {
                Ok(idx) if idx >= 1 => cfg.display_index = Some(idx),
                _ => {
                    let err_json = serde_json::json!({
                        "error": {
                            "code": ErrorCode::DeskTargetNotFound.as_str(),
                            "message": format!("invalid Windows display index '{disp}' (expected 1-based integer)"),
                        }
                    });
                    eprintln!(
                        "{}",
                        serde_json::to_string_pretty(&err_json).unwrap_or_default()
                    );
                    return ExitCode::FAILURE;
                }
            }
        }
        cfg.embed_frame_base64 = embed_base64;
        cfg.enable_uia = !no_atspi;

        let adapter = match WindowsComputerAdapter::connect(cfg) {
            Ok(a) => a,
            Err(err) => {
                let err_json = serde_json::json!({
                    "error": {
                        "code": err.code().as_str(),
                        "message": err.to_string(),
                    }
                });
                eprintln!(
                    "{}",
                    serde_json::to_string_pretty(&err_json).unwrap_or_default()
                );
                return ExitCode::FAILURE;
            }
        };

        return match adapter.observe_with_png("cli_observe") {
            Ok((obs, png_bytes)) => {
                if let Some(path) = out {
                    if let Err(e) = fs::write(path, &png_bytes) {
                        eprintln!("failed to write PNG to {}: {e}", path.display());
                        return ExitCode::FAILURE;
                    }
                }
                match serde_json::to_string_pretty(&obs) {
                    Ok(json) => {
                        println!("{json}");
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("failed to serialize observation: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
            Err(err) => {
                let err_json = serde_json::json!({
                    "error": {
                        "code": err.code().as_str(),
                        "message": err.to_string(),
                    }
                });
                eprintln!(
                    "{}",
                    serde_json::to_string_pretty(&err_json).unwrap_or_default()
                );
                ExitCode::FAILURE
            }
        };
    }

    if env::consts::OS != "linux" {
        let err_json = serde_json::json!({
            "error": {
                "code": ErrorCode::DeskBackendUnavailable.as_str(),
                "message": format!("native observe is not supported on {}", env::consts::OS),
            }
        });
        eprintln!(
            "{}",
            serde_json::to_string_pretty(&err_json).unwrap_or_default()
        );
        return ExitCode::FAILURE;
    }

    let mut cfg = LinuxAdapterConfig::with_defaults();
    if let Some(disp) = display {
        cfg.preference = LinuxBackendPreference::X11Only;
        cfg.x11_display = Some(disp);
    }
    cfg.embed_frame_base64 = embed_base64;
    cfg.enable_atspi = !no_atspi;

    let adapter = match LinuxComputerAdapter::connect(cfg) {
        Ok(a) => a,
        Err(err) => {
            let err_json = serde_json::json!({
                "error": {
                    "code": err.code().as_str(),
                    "message": err.to_string(),
                }
            });
            eprintln!(
                "{}",
                serde_json::to_string_pretty(&err_json).unwrap_or_default()
            );
            return ExitCode::FAILURE;
        }
    };

    match adapter.observe_with_png("cli_observe") {
        Ok((obs, png_bytes)) => {
            if let Some(path) = out {
                if let Err(e) = fs::write(path, &png_bytes) {
                    eprintln!("failed to write PNG to {}: {e}", path.display());
                    return ExitCode::FAILURE;
                }
            }
            match serde_json::to_string_pretty(&obs) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("failed to serialize observation: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        Err(err) => {
            let err_json = serde_json::json!({
                "error": {
                    "code": err.code().as_str(),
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

fn run_audit_verify(db: &Path) -> ExitCode {
    if !db.exists() {
        eprintln!(
            "audit verify FAILED: database does not exist: {}",
            db.display()
        );
        return ExitCode::FAILURE;
    }
    match ActionJournal::open(db) {
        Ok(journal) => match journal.verify_audit_chain() {
            Ok(v) => {
                println!("audit verify OK");
                println!("db:      {}", db.display());
                println!("events:  {}", v.verified_count);
                println!("head:    {}", v.head_hash);
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("audit verify FAILED: {err}");
                ExitCode::FAILURE
            }
        },
        Err(err) => {
            eprintln!(
                "audit verify FAILED: could not open {}: {err}",
                db.display()
            );
            ExitCode::FAILURE
        }
    }
}

fn run_terminal_exec(
    cwd: &Path,
    db: Option<&Path>,
    timeout_ms: u64,
    allow_env: Vec<String>,
    cmd: &[String],
) -> ExitCode {
    let Some((program, args)) = cmd.split_first() else {
        eprintln!("terminal exec FAILED: missing command");
        return ExitCode::FAILURE;
    };

    let journal = match db {
        Some(path) => match ActionJournal::open(path) {
            Ok(j) => j,
            Err(err) => {
                eprintln!(
                    "terminal exec FAILED: could not open db {}: {err}",
                    path.display()
                );
                return ExitCode::FAILURE;
            }
        },
        None => match ActionJournal::open_in_memory() {
            Ok(j) => j,
            Err(err) => {
                eprintln!("terminal exec FAILED: {err}");
                return ExitCode::FAILURE;
            }
        },
    };

    let mut policy = TerminalPolicy::new(vec![cwd.to_path_buf()]);
    policy.allowed_env = allow_env;
    policy.default_timeout = Duration::from_millis(timeout_ms);
    policy.max_timeout = Duration::from_millis(timeout_ms.max(300_000));

    let mut runtime = DeskRuntime::new(
        MockComputerAdapter::new(),
        journal,
        ApprovalAuthority::new([0x51u8; 32]),
        FreshnessPolicy::default(),
    )
    .with_terminal_adapter(PtyTerminalAdapter::new(policy));

    let mut scopes = HashMap::new();
    scopes.insert(CapabilityScope::DeskTerminalExec, ScopeState::Allow);

    let issued = match runtime.issue_session(
        "vanta-desk-cli",
        Some("ephemeral-terminal-exec".to_string()),
        scopes,
        ChronoDuration::minutes(10),
    ) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("terminal exec FAILED: could not issue session: {err}");
            return ExitCode::FAILURE;
        }
    };

    let req = ActionRequest {
        action_id: format!("act_{}", Uuid::new_v4().simple()),
        plane: Plane::Terminal,
        action_type: ActionType::TerminalExec,
        observation_id: None,
        target: None,
        args: serde_json::json!({
            "command": program,
            "args": args,
            "cwd": cwd.to_string_lossy(),
            "timeout_ms": timeout_ms,
        }),
        timeout_ms: Some(timeout_ms),
        approval_token: None,
        reason: Some("cli terminal exec".to_string()),
    };

    let result = match runtime.act_with_token(&issued.token, &req) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("terminal exec FAILED: {err}");
            return ExitCode::FAILURE;
        }
    };

    if let Some(term) = result.terminal {
        print!("{}", term.stdout);
        if !term.stderr.is_empty() {
            eprint!("{}", term.stderr);
        }
        if term.timed_out {
            eprintln!("terminal exec timed out after {} ms", term.duration_ms);
            return ExitCode::from(124);
        }
        let code = term.exit_code.unwrap_or(1);
        return ExitCode::from(u8::try_from(code.clamp(0, 255)).unwrap_or(1));
    }

    if let Some(err) = result.error {
        eprintln!("terminal exec DENIED ({}): {}", err.code, err.message);
    }
    ExitCode::FAILURE
}

fn run_conformance() -> ExitCode {
    let mut report = run_conformance_suite(MockComputerAdapter::new);
    report.cases.extend(run_slice1_conformance_cases());
    report.cases.extend(run_linux_conformance_checks());
    report.cases.extend(run_macos_conformance_checks());
    report.cases.extend(run_windows_conformance_checks());
    report.cases.extend(slice5::run_slice5_conformance_cases());
    report.cases.extend(slice6::run_slice6_conformance_cases());
    println!(
        "Vanta Desk Conformance Suite (backend: {}, protocol: {PROTOCOL_VERSION})",
        report.backend
    );
    println!("---------------------------------------------------------------------");
    for case in &report.cases {
        let badge = if case.passed { "PASS" } else { "FAIL" };
        println!(
            "[{badge}] {:<50} ({:>2} ms) - {}",
            case.name, case.duration_ms, case.detail
        );
    }
    println!("---------------------------------------------------------------------");
    println!(
        "Result: {}/{} passed",
        report.passed_count(),
        report.cases.len()
    );

    if report.all_passed() {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn slice1_shell_cmd(script: &str) -> (&'static str, Vec<&str>) {
    #[cfg(windows)]
    {
        ("cmd.exe", vec!["/C", script])
    }
    #[cfg(not(windows))]
    {
        ("/bin/sh", vec!["-c", script])
    }
}

fn make_temp_sandbox(tag: &str) -> PathBuf {
    let dir = env::temp_dir().join(format!("vanta-desk-conf-{tag}-{}", Uuid::new_v4().simple()));
    fs::create_dir_all(&dir).expect("create conformance sandbox");
    dir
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

fn run_slice1_conformance_cases() -> Vec<ConformanceCaseResult> {
    vec![
        run_case("slice1.terminal_pty_exec_and_audit", || {
            let dir = make_temp_sandbox("pty");
            let mut runtime = DeskRuntime::new(
                MockComputerAdapter::new(),
                ActionJournal::open_in_memory().map_err(|e| e.to_string())?,
                ApprovalAuthority::new([0x11u8; 32]),
                FreshnessPolicy::default(),
            )
            .with_terminal_adapter(PtyTerminalAdapter::new(TerminalPolicy::new(vec![
                dir.clone(),
            ])));
            let mut scopes = HashMap::new();
            scopes.insert(CapabilityScope::DeskTerminalExec, ScopeState::Allow);
            let issued = runtime
                .issue_session("conformance", None, scopes, ChronoDuration::minutes(5))
                .map_err(|e| e.to_string())?;
            let (cmd, args) = slice1_shell_cmd("echo slice1-pty-ok");
            let req = ActionRequest {
                action_id: "act_s1_pty".to_string(),
                plane: Plane::Terminal,
                action_type: ActionType::TerminalExec,
                observation_id: None,
                target: None,
                args: serde_json::json!({
                    "command": cmd,
                    "args": args,
                    "cwd": dir.to_string_lossy(),
                    "timeout_ms": 5000,
                }),
                timeout_ms: None,
                approval_token: None,
                reason: Some("conformance PTY exec".to_string()),
            };
            let res = runtime
                .act_with_token(&issued.token, &req)
                .map_err(|e| e.to_string())?;
            let _ = fs::remove_dir_all(&dir);
            let term = res
                .terminal
                .ok_or_else(|| "missing terminal output".to_string())?;
            if res.state != ActionState::Succeeded
                || term.exit_code != Some(0)
                || !term.stdout.contains("slice1-pty-ok")
            {
                return Err(format!(
                    "unexpected result: state={:?}, exit={:?}, stdout={:?}",
                    res.state, term.exit_code, term.stdout
                ));
            }
            let verified = runtime
                .journal()
                .verify_audit_chain()
                .map_err(|e| e.to_string())?;
            Ok(format!("exit=0, audit_events={}", verified.verified_count))
        }),
        run_case("slice1.terminal_cwd_allowlist_denial", || {
            let outer = make_temp_sandbox("cwd");
            let inner = outer.join("allowed");
            fs::create_dir_all(&inner).map_err(|e| e.to_string())?;
            let mut runtime = DeskRuntime::new(
                MockComputerAdapter::new(),
                ActionJournal::open_in_memory().map_err(|e| e.to_string())?,
                ApprovalAuthority::new([0x22u8; 32]),
                FreshnessPolicy::default(),
            )
            .with_terminal_adapter(PtyTerminalAdapter::new(TerminalPolicy::new(vec![
                inner.clone(),
            ])));
            let mut scopes = HashMap::new();
            scopes.insert(CapabilityScope::DeskTerminalExec, ScopeState::Allow);
            let issued = runtime
                .issue_session("conformance", None, scopes, ChronoDuration::minutes(5))
                .map_err(|e| e.to_string())?;
            let (cmd, args) = slice1_shell_cmd("echo blocked");
            let req = ActionRequest {
                action_id: "act_s1_cwd".to_string(),
                plane: Plane::Terminal,
                action_type: ActionType::TerminalExec,
                observation_id: None,
                target: None,
                args: serde_json::json!({
                    "command": cmd,
                    "args": args,
                    "cwd": "..",
                    "timeout_ms": 5000,
                }),
                timeout_ms: None,
                approval_token: None,
                reason: None,
            };
            let res = runtime
                .act_with_token(&issued.token, &req)
                .map_err(|e| e.to_string())?;
            let _ = fs::remove_dir_all(&outer);
            let code = res.error.as_ref().map(|e| e.code);
            if code != Some(ErrorCode::DeskPathOutsideRoot) {
                return Err(format!("expected DESK_PATH_OUTSIDE_ROOT, got {code:?}"));
            }
            Ok("rejected .. path traversal with DESK_PATH_OUTSIDE_ROOT".to_string())
        }),
        run_case("slice1.terminal_env_scrubbing", || {
            let dir = make_temp_sandbox("env");
            let mut policy = TerminalPolicy::new(vec![dir.clone()]);
            policy.allowed_env.push("VDESK_SAFE".to_string());
            let mut runtime = DeskRuntime::new(
                MockComputerAdapter::new(),
                ActionJournal::open_in_memory().map_err(|e| e.to_string())?,
                ApprovalAuthority::new([0x33u8; 32]),
                FreshnessPolicy::default(),
            )
            .with_terminal_adapter(PtyTerminalAdapter::new(policy));
            let mut scopes = HashMap::new();
            scopes.insert(CapabilityScope::DeskTerminalExec, ScopeState::Allow);
            let issued = runtime
                .issue_session("conformance", None, scopes, ChronoDuration::minutes(5))
                .map_err(|e| e.to_string())?;
            #[cfg(windows)]
            let script = "echo SAFE=%VDESK_SAFE% LEAK=%VDESK_SECRET%";
            #[cfg(not(windows))]
            let script = "echo SAFE=$VDESK_SAFE LEAK=$VDESK_SECRET";
            let (cmd, args) = slice1_shell_cmd(script);
            let req = ActionRequest {
                action_id: "act_s1_env".to_string(),
                plane: Plane::Terminal,
                action_type: ActionType::TerminalExec,
                observation_id: None,
                target: None,
                args: serde_json::json!({
                    "command": cmd,
                    "args": args,
                    "cwd": dir.to_string_lossy(),
                    "env": { "VDESK_SAFE": "ok", "VDESK_SECRET": "top_secret_leak" },
                    "timeout_ms": 5000,
                }),
                timeout_ms: None,
                approval_token: None,
                reason: None,
            };
            let res = runtime
                .act_with_token(&issued.token, &req)
                .map_err(|e| e.to_string())?;
            let _ = fs::remove_dir_all(&dir);
            let out = res
                .terminal
                .ok_or_else(|| "missing terminal output".to_string())?;
            if !out.stdout.contains("SAFE=ok") || out.stdout.contains("top_secret_leak") {
                return Err(format!("env scrubbing failed: {:?}", out.stdout));
            }
            Ok("allowlisted env passed; unallowlisted secret scrubbed".to_string())
        }),
        run_case("slice1.mid_stream_session_revocation", || {
            let dir = make_temp_sandbox("revoke");
            let mut runtime = DeskRuntime::new(
                MockComputerAdapter::new(),
                ActionJournal::open_in_memory().map_err(|e| e.to_string())?,
                ApprovalAuthority::new([0x44u8; 32]),
                FreshnessPolicy::default(),
            )
            .with_terminal_adapter(PtyTerminalAdapter::new(TerminalPolicy::new(vec![
                dir.clone(),
            ])));
            let mut scopes = HashMap::new();
            scopes.insert(CapabilityScope::DeskTerminalExec, ScopeState::Allow);
            let issued = runtime
                .issue_session("conformance", None, scopes, ChronoDuration::minutes(5))
                .map_err(|e| e.to_string())?;
            let cancel_handle = runtime
                .session_cancel_handle(&issued.session_id)
                .ok_or_else(|| "missing session cancel handle".to_string())?;
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(120));
                cancel_handle.cancel();
            });
            #[cfg(windows)]
            let script = "ping -n 10 127.0.0.1 >nul";
            #[cfg(not(windows))]
            let script = "sleep 10";
            let (cmd, args) = slice1_shell_cmd(script);
            let req = ActionRequest {
                action_id: "act_s1_revoke".to_string(),
                plane: Plane::Terminal,
                action_type: ActionType::TerminalExec,
                observation_id: None,
                target: None,
                args: serde_json::json!({
                    "command": cmd,
                    "args": args,
                    "cwd": dir.to_string_lossy(),
                    "timeout_ms": 10000,
                }),
                timeout_ms: None,
                approval_token: None,
                reason: None,
            };
            let start = Instant::now();
            let res = runtime
                .act_with_token(&issued.token, &req)
                .map_err(|e| e.to_string())?;
            let elapsed = start.elapsed();
            let _ = fs::remove_dir_all(&dir);
            let code = res.error.as_ref().map(|e| e.code);
            if code != Some(ErrorCode::DeskSessionRevoked) || elapsed >= Duration::from_secs(2) {
                return Err(format!(
                    "expected DESK_SESSION_REVOKED <2s, got {code:?} in {elapsed:?}"
                ));
            }
            Ok(format!(
                "killed running PTY in {} ms with DESK_SESSION_REVOKED",
                elapsed.as_millis()
            ))
        }),
        run_case("slice1.secrets_redaction_and_crud", || {
            let store = MemorySecretStore::new();
            let canary = SecretValue::new("vdesk_canary_9999");
            if format!("{canary:?}") != "[REDACTED]" || format!("{canary}") != "[REDACTED]" {
                return Err("SecretValue leaked in Debug/Display".to_string());
            }
            store.set("api.key", &canary).map_err(|e| e.to_string())?;
            let fetched = store.get("api.key").map_err(|e| e.to_string())?;
            if fetched.expose() != canary.expose() {
                return Err("MemorySecretStore round-trip mismatch".to_string());
            }
            let scrubbed = redact_secrets("token=vdesk_canary_9999!", &[&canary]);
            if scrubbed != "token=[REDACTED]!" {
                return Err(format!("canary redaction failed: {scrubbed}"));
            }
            store.delete("api.key").map_err(|e| e.to_string())?;
            Ok("SecretValue redacted, CRUD verified, canary scrubbed".to_string())
        }),
        run_case("slice1.audit_chain_integrity_lockdown", || {
            let mut runtime = DeskRuntime::new(
                MockComputerAdapter::new(),
                ActionJournal::open_in_memory().map_err(|e| e.to_string())?,
                ApprovalAuthority::new([0x55u8; 32]),
                FreshnessPolicy::default(),
            );
            let mut scopes = HashMap::new();
            scopes.insert(CapabilityScope::DeskTerminalExec, ScopeState::Allow);
            let issued = runtime
                .issue_session("conformance", None, scopes, ChronoDuration::minutes(5))
                .map_err(|e| e.to_string())?;
            runtime
                .journal()
                .tamper_audit_reason_for_conformance(1, "tampered")
                .map_err(|e| e.to_string())?;
            let req = ActionRequest {
                action_id: "act_s1_lockdown".to_string(),
                plane: Plane::Terminal,
                action_type: ActionType::TerminalExec,
                observation_id: None,
                target: None,
                args: serde_json::json!({ "command": "echo", "args": ["nope"] }),
                timeout_ms: None,
                approval_token: None,
                reason: None,
            };
            let res = runtime
                .act_with_token(&issued.token, &req)
                .map_err(|e| e.to_string())?;
            let code = res.error.as_ref().map(|e| e.code);
            if code != Some(ErrorCode::DeskAuditLockdown) {
                return Err(format!("expected DESK_AUDIT_LOCKDOWN, got {code:?}"));
            }
            Ok("tampered audit chain triggered DESK_AUDIT_LOCKDOWN".to_string())
        }),
    ]
}
