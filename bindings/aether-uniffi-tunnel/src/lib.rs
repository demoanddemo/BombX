//! UniFFI data-plane bindings (`AetherCoreTunnel`).
//!
//! Exposes `aether_facade::DataPlaneFacade` to iOS NEPacketTunnelProvider and
//! Android `:vpn` (Kotlin). Never links control-plane crates (`aether-ir`,
//! `aether-storage`, `rusqlite`, YAML, `reqwest`, jemalloc).

// UniFFI proc-macros generate FFI extern glue that requires unsafe code.
#![allow(unsafe_code)]

use std::sync::Arc;
use thiserror::Error;

uniffi::setup_scaffolding!();

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum ErrorCode {
    InvalidArgument,
    StorageError,
    ParseFailed,
    CircularDetour,
    CompileFailed,
    IpcDisconnected,
    IpcTimeout,
    IpcProtocolMismatch,
    EngineStartFailed,
    MemoryLimitExceeded,
    SyncCryptoFailed,
    InternalError,
    Unsupported,
}

impl From<aether_facade::ErrorCode> for ErrorCode {
    fn from(value: aether_facade::ErrorCode) -> Self {
        match value {
            aether_facade::ErrorCode::InvalidArgument => Self::InvalidArgument,
            aether_facade::ErrorCode::StorageError => Self::StorageError,
            aether_facade::ErrorCode::ParseFailed => Self::ParseFailed,
            aether_facade::ErrorCode::CircularDetour => Self::CircularDetour,
            aether_facade::ErrorCode::CompileFailed => Self::CompileFailed,
            aether_facade::ErrorCode::IpcDisconnected => Self::IpcDisconnected,
            aether_facade::ErrorCode::IpcTimeout => Self::IpcTimeout,
            aether_facade::ErrorCode::IpcProtocolMismatch => Self::IpcProtocolMismatch,
            aether_facade::ErrorCode::EngineStartFailed => Self::EngineStartFailed,
            aether_facade::ErrorCode::MemoryLimitExceeded => Self::MemoryLimitExceeded,
            aether_facade::ErrorCode::SyncCryptoFailed => Self::SyncCryptoFailed,
            aether_facade::ErrorCode::InternalError => Self::InternalError,
            aether_facade::ErrorCode::Unsupported => Self::Unsupported,
        }
    }
}

#[derive(Debug, Clone, Error, uniffi::Error)]
pub enum AetherError {
    #[error("[{code:?}] {message}")]
    Facade {
        code: ErrorCode,
        message: String,
        recoverable: bool,
    },
}

impl From<aether_facade::AetherError> for AetherError {
    fn from(err: aether_facade::AetherError) -> Self {
        Self::Facade {
            code: err.code.into(),
            message: err.message,
            recoverable: err.recoverable,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum MemoryPressureLevel {
    Normal,
    Warning,
    Critical,
}

impl From<MemoryPressureLevel> for aether_facade::MemoryPressureLevel {
    fn from(v: MemoryPressureLevel) -> Self {
        match v {
            MemoryPressureLevel::Normal => Self::Normal,
            MemoryPressureLevel::Warning => Self::Warning,
            MemoryPressureLevel::Critical => Self::Critical,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum TakeoverMode {
    Tun,
    SystemProxy,
}

impl From<aether_facade::TakeoverMode> for TakeoverMode {
    fn from(v: aether_facade::TakeoverMode) -> Self {
        match v {
            aether_facade::TakeoverMode::Tun => Self::Tun,
            aether_facade::TakeoverMode::SystemProxy => Self::SystemProxy,
        }
    }
}

impl From<TakeoverMode> for aether_facade::TakeoverMode {
    fn from(v: TakeoverMode) -> Self {
        match v {
            TakeoverMode::Tun => Self::Tun,
            TakeoverMode::SystemProxy => Self::SystemProxy,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Record)]
pub struct TakeoverConfig {
    pub mode: TakeoverMode,
    pub proxy_port: u16,
}

/// Takeover mode and local proxy port the app published for this tunnel (M4.9).
#[uniffi::export]
pub fn read_takeover_config(shared_dir: String) -> TakeoverConfig {
    let c = aether_facade::read_takeover_config(shared_dir);
    TakeoverConfig {
        mode: c.mode.into(),
        proxy_port: c.proxy_port,
    }
}

#[uniffi::export]
pub fn hello_facade() -> String {
    aether_facade::hello_facade()
}

#[derive(Debug, Clone, uniffi::Record)]
pub struct ScriptNotice {
    pub script_name: String,
    pub title: String,
    pub subtitle: String,
    pub body: String,
    pub open_url: Option<String>,
    pub media_url: Option<String>,
}

impl From<aether_facade::ScriptNotice> for ScriptNotice {
    fn from(n: aether_facade::ScriptNotice) -> Self {
        Self {
            script_name: n.script_name,
            title: n.title,
            subtitle: n.subtitle,
            body: n.body,
            open_url: n.open_url,
            media_url: n.media_url,
        }
    }
}

#[uniffi::export(callback_interface)]
pub trait ScriptEventSink: Send + Sync {
    fn on_script_notification(&self, notice: ScriptNotice);
}

struct ScriptEventSinkAdapter(Box<dyn ScriptEventSink>);

impl aether_facade::ScriptEventSink for ScriptEventSinkAdapter {
    fn on_script_notification(&self, notice: aether_facade::ScriptNotice) {
        self.0.on_script_notification(notice.into());
    }
}

#[derive(uniffi::Object)]
pub struct DataPlaneFacade {
    inner: aether_facade::DataPlaneFacade,
}

#[uniffi::export]
impl DataPlaneFacade {
    #[uniffi::constructor]
    pub fn start_with_tun_fd(
        tun_fd: i32,
        shared_dir: String,
        ipc_endpoint: String,
        is_mobile_constrained: bool,
    ) -> Result<Arc<Self>, AetherError> {
        let inner = aether_facade::DataPlaneFacade::start_with_tun_fd(
            tun_fd,
            shared_dir,
            ipc_endpoint,
            is_mobile_constrained,
        )?;
        Ok(Arc::new(Self { inner }))
    }

    pub fn reload_runtime(&self) -> Result<u64, AetherError> {
        self.inner.reload_runtime().map_err(Into::into)
    }

    pub fn notify_network_changed(
        &self,
        interface_name: String,
        is_cellular: bool,
        mtu: u32,
    ) -> Result<(), AetherError> {
        self.inner
            .notify_network_changed(interface_name, is_cellular, mtu)
            .map_err(Into::into)
    }

    /// Current Wi-Fi name (`None` off Wi-Fi or unknown); per-network rules (ADR-0019).
    pub fn notify_wifi(&self, ssid: Option<String>) {
        self.inner.notify_wifi(ssid);
    }

    pub fn notify_power_state(&self, is_screen_on: bool, is_low_power_mode: bool) {
        self.inner
            .notify_power_state(is_screen_on, is_low_power_mode);
    }

    pub fn sleep(&self) {
        self.inner.sleep();
    }

    pub fn wake(&self) {
        self.inner.wake();
    }

    pub fn report_memory_footprint(&self, bytes: u64) {
        self.inner.report_memory_footprint(bytes);
    }

    pub fn notify_memory_pressure(&self, level: MemoryPressureLevel) {
        self.inner.notify_memory_pressure(level.into());
    }

    pub fn set_script_event_sink(&self, sink: Option<Box<dyn ScriptEventSink>>) {
        self.inner.set_script_event_sink(sink.map(|s| {
            Box::new(ScriptEventSinkAdapter(s)) as Box<dyn aether_facade::ScriptEventSink>
        }));
    }

    pub fn stop(&self) -> Result<(), AetherError> {
        self.inner.stop().map_err(Into::into)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn hello_facade_delegates() {
        assert!(hello_facade().starts_with("aether-facade v"));
    }
}
