//! Vanta Desk native CLI binary (`vanta-desk`).

use std::env;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use vanta_desk_core::conformance::run_conformance_suite;
use vanta_desk_mock::MockComputerAdapter;
use vanta_desk_protocol::PROTOCOL_VERSION;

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
    /// Inspect host OS, architecture, display server, and readiness for upcoming slices.
    Doctor,
    /// Run the shared conformance suite against the deterministic mock adapter.
    Conformance,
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
        Commands::Conformance => run_conformance(),
    }
}

fn run_doctor() {
    println!("Vanta Desk Doctor");
    println!("-----------------");
    println!("version:   {}", env!("CARGO_PKG_VERSION"));
    println!("protocol:  {PROTOCOL_VERSION}");
    println!("os:        {}", env::consts::OS);
    println!("arch:      {}", env::consts::ARCH);
    println!("slice:     0 (protocol, WAL journal, audit chain, freshness guard, mock adapter)");

    match env::consts::OS {
        "linux" => {
            let wayland = env::var("WAYLAND_DISPLAY").ok();
            let x11 = env::var("DISPLAY").ok();
            let dbus = env::var("DBUS_SESSION_BUS_ADDRESS").ok();
            let session_type = env::var("XDG_SESSION_TYPE").ok();
            println!(
                "display:   session_type={}, WAYLAND_DISPLAY={}, DISPLAY={}",
                session_type.as_deref().unwrap_or("unset"),
                wayland.as_deref().unwrap_or("unset"),
                x11.as_deref().unwrap_or("unset"),
            );
            println!(
                "portal:    DBUS_SESSION_BUS_ADDRESS={}",
                if dbus.is_some() {
                    "set"
                } else {
                    "unset (headless/container)"
                }
            );
            println!("backend:   mock ready; Wayland Portal/PipeWire/EIS + X11 planned in Slice 2");
        }
        "macos" => {
            println!(
                "backend:   mock ready; ScreenCaptureKit + Accessibility + Keychain planned in Slice 3"
            );
        }
        "windows" => {
            println!(
                "backend:   mock ready; Windows Graphics Capture + UIA + ConPTY planned in Slice 4"
            );
        }
        other => {
            println!("backend:   mock ready; native adapter not targeted for {other}");
        }
    }
    println!("status:    OK");
}

fn run_conformance() -> ExitCode {
    let report = run_conformance_suite(MockComputerAdapter::new);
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
