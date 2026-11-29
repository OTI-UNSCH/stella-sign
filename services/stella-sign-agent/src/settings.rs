//! `config/agent.toml` shape and the per-user folders.

use std::path::PathBuf;

use serde::Deserialize;
use sign_platform::TelemetryConfig;
use sign_runtime::{AuditSettings, SigningSettings, StampSettings, WatermarkSettings};

pub const DEFAULTS: &str = include_str!("../../../config/agent.toml");

#[derive(Debug, Clone, Deserialize)]
pub struct Settings {
    pub agent: Agent,
    pub signing: SigningSettings,
    pub stamp: StampSettings,
    pub watermark: WatermarkSettings,
    pub audit: AuditSettings,
    pub telemetry: TelemetryConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Agent {
    pub host: String,
    pub port: u16,
    pub allowed_origins: Vec<String>,
    pub confirm_signing: bool,
    pub dnie: bool,
    pub os_store: bool,
    pub request_timeout_secs: u64,
}

fn env_dir(var: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn home() -> PathBuf {
    env_dir("HOME")
        .or_else(|| env_dir("USERPROFILE"))
        .unwrap_or_else(|| ".".into())
}

/// Per-user configuration folder.
pub fn config_dir() -> PathBuf {
    if cfg!(windows) {
        env_dir("APPDATA").unwrap_or_else(home).join("stella-sign")
    } else if cfg!(target_os = "macos") {
        home().join("Library/Application Support/stella-sign")
    } else {
        env_dir("XDG_CONFIG_HOME")
            .unwrap_or_else(|| home().join(".config"))
            .join("stella-sign")
    }
}

/// Per-user data folder (audit log).
pub fn data_dir() -> PathBuf {
    if cfg!(windows) {
        env_dir("LOCALAPPDATA")
            .unwrap_or_else(home)
            .join("stella-sign")
    } else if cfg!(target_os = "macos") {
        home().join("Library/Application Support/stella-sign")
    } else {
        env_dir("XDG_DATA_HOME")
            .unwrap_or_else(|| home().join(".local/share"))
            .join("stella-sign")
    }
}

/// `agent.toml` next to the executable: the institution's settings (allowed origins…), written by
/// the installer. The user's own files and the environment still override it.
pub fn system_file() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    Some(exe.parent()?.join("agent.toml"))
}

pub fn sources(file: Option<PathBuf>) -> sign_platform::Sources {
    let mut s = sign_platform::Sources::from_env("agent", DEFAULTS)
        .with_system_file(system_file())
        .with_file(file)
        .with_list_keys(&["agent.allowed_origins", "signing.trust_anchors"]);
    if std::env::var_os("STELLA_CONFIG_DIR").is_none() {
        s.dir = config_dir();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_defaults_parse() {
        let s: Settings = sign_platform::Sources {
            app: "nada".into(),
            defaults: DEFAULTS,
            system: None,
            dir: "no-existe".into(),
            env: None,
            file: None,
            list_keys: vec![],
        }
        .load()
        .unwrap();
        assert_eq!((s.agent.host.as_str(), s.agent.port), ("127.0.0.1", 8765));
        assert!(s.agent.confirm_signing);
    }
}
