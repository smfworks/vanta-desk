//! Platform Computer-plane adapter selector shared by `vanta-desk serve` and `vanta-desk mcp serve`.

use std::env;

use vanta_desk_core::{ActionExecution, ComputerAdapter, DeskError};
use vanta_desk_linux::{LinuxAdapterConfig, LinuxComputerAdapter};
use vanta_desk_macos::{MacosAdapterConfig, MacosComputerAdapter};
use vanta_desk_mock::MockComputerAdapter;
use vanta_desk_protocol::{ActionRequest, BackendKind, ErrorCode, Observation};
use vanta_desk_windows::{WindowsAdapterConfig, WindowsComputerAdapter};

/// Concrete Computer-plane adapter selected at daemon startup (native OS or deterministic mock).
pub enum NativeComputerAdapter {
    Linux(Box<LinuxComputerAdapter>),
    Macos(Box<MacosComputerAdapter>),
    Windows(Box<WindowsComputerAdapter>),
    Mock(MockComputerAdapter),
    Unavailable(String),
}

impl NativeComputerAdapter {
    /// Selects the native OS Computer adapter unless `use_mock` is true.
    ///
    /// If native display/compositor initialization fails (for example on a headless server),
    /// returns `NativeComputerAdapter::Unavailable` so `serve` / `mcp serve` can still start
    /// and fail closed with `DESK_BACKEND_UNAVAILABLE` on Computer-plane observe/act calls.
    #[must_use]
    pub fn select(use_mock: bool) -> Self {
        if use_mock {
            return Self::Mock(MockComputerAdapter::new());
        }
        match env::consts::OS {
            "linux" => {
                let mut cfg = LinuxAdapterConfig::with_defaults();
                cfg.embed_frame_base64 = true;
                match LinuxComputerAdapter::connect(cfg) {
                    Ok(a) => Self::Linux(Box::new(a)),
                    Err(e) => Self::Unavailable(format!("linux adapter unavailable: {e}")),
                }
            }
            "macos" => {
                let mut cfg = MacosAdapterConfig::with_defaults();
                cfg.embed_frame_base64 = true;
                match MacosComputerAdapter::connect(cfg) {
                    Ok(a) => Self::Macos(Box::new(a)),
                    Err(e) => Self::Unavailable(format!("macos adapter unavailable: {e}")),
                }
            }
            "windows" => {
                let mut cfg = WindowsAdapterConfig::with_defaults();
                cfg.embed_frame_base64 = true;
                match WindowsComputerAdapter::connect(cfg) {
                    Ok(a) => Self::Windows(Box::new(a)),
                    Err(e) => Self::Unavailable(format!("windows adapter unavailable: {e}")),
                }
            }
            other => Self::Unavailable(format!("no native Computer adapter for OS '{other}'")),
        }
    }

    /// Human-readable adapter label for `desk.doctor` and startup banners.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Linux(_) => "linux-native",
            Self::Macos(_) => "macos-native",
            Self::Windows(_) => "windows-native",
            Self::Mock(_) => "mock",
            Self::Unavailable(_) => "native-unavailable",
        }
    }
}

impl ComputerAdapter for NativeComputerAdapter {
    fn backend_kind(&self) -> BackendKind {
        match self {
            Self::Linux(a) => a.backend_kind(),
            Self::Macos(a) => a.backend_kind(),
            Self::Windows(a) => a.backend_kind(),
            Self::Mock(a) => a.backend_kind(),
            Self::Unavailable(_) => BackendKind::Mock,
        }
    }

    fn observe_approved(
        &self,
        session_id: &str,
        permit: vanta_desk_core::CapturePermit,
    ) -> Result<Observation, DeskError> {
        match self {
            Self::Linux(a) => a.observe_approved(session_id, permit),
            _ => self.observe(session_id),
        }
    }
    fn observe(&self, session_id: &str) -> Result<Observation, DeskError> {
        match self {
            Self::Linux(a) => a.observe(session_id),
            Self::Macos(a) => a.observe(session_id),
            Self::Windows(a) => a.observe(session_id),
            Self::Mock(a) => a.observe(session_id),
            Self::Unavailable(msg) => Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                msg.clone(),
            )),
        }
    }

    fn execute_computer_action(&self, req: &ActionRequest) -> Result<ActionExecution, DeskError> {
        match self {
            Self::Linux(a) => a.execute_computer_action(req),
            Self::Macos(a) => a.execute_computer_action(req),
            Self::Windows(a) => a.execute_computer_action(req),
            Self::Mock(a) => a.execute_computer_action(req),
            Self::Unavailable(msg) => Err(DeskError::protocol(
                ErrorCode::DeskBackendUnavailable,
                msg.clone(),
            )),
        }
    }

    fn release_all(&self) -> Result<(), DeskError> {
        match self {
            Self::Linux(a) => a.release_all(),
            Self::Macos(a) => a.release_all(),
            Self::Windows(a) => a.release_all(),
            Self::Mock(a) => a.release_all(),
            Self::Unavailable(_) => Ok(()),
        }
    }
}
