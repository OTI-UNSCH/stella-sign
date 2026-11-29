//! `config/server.toml` shape.

use std::path::PathBuf;

use serde::Deserialize;
use sign_platform::TelemetryConfig;
use sign_runtime::{AuditSettings, SigningSettings, StampSettings, WatermarkSettings};

pub const DEFAULTS: &str = include_str!("../../../config/server.toml");

#[derive(Debug, Clone, Deserialize)]
pub struct Settings {
    pub server: Server,
    pub signing: SigningSettings,
    pub stamp: StampSettings,
    pub watermark: WatermarkSettings,
    pub audit: AuditSettings,
    #[serde(default)]
    pub certificates: Vec<CertificateProfile>,
    #[serde(default)]
    pub clients: Vec<Client>,
    pub telemetry: TelemetryConfig,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Server {
    pub host: String,
    pub port: u16,
    pub cors_origins: Vec<String>,
    pub request_timeout_secs: u64,
    pub shutdown_grace_secs: u64,
}

#[derive(Clone, Deserialize)]
pub struct CertificateProfile {
    pub id: String,
    pub pfx: PathBuf,
    /// Environment variable with the PFX password.
    #[serde(default)]
    pub password_env: String,
    /// File whose content (trimmed) is the password (Docker/Kubernetes secrets); wins over `password_env`.
    #[serde(default)]
    pub password_file: Option<PathBuf>,
}

impl std::fmt::Debug for CertificateProfile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CertificateProfile")
            .field("id", &self.id)
            .field("pfx", &self.pfx)
            .field("password_env", &self.password_env)
            .field("password_file", &self.password_file)
            .finish()
    }
}

#[derive(Debug, Clone, Deserialize)]
pub struct Client {
    pub id: String,
    pub name: String,
    /// SHA-256 hex of the API key.
    pub key_sha256: String,
    pub certificates: Vec<String>,
    /// Disabled clients keep their entry for the audit trail but cannot sign.
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

pub fn sources(file: Option<PathBuf>) -> sign_platform::Sources {
    sign_platform::Sources::from_env("server", DEFAULTS)
        .with_file(file)
        .with_list_keys(&["server.cors_origins", "signing.trust_anchors"])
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
        assert_eq!(s.server.port, 8080);
        assert!(s.clients.is_empty() && s.certificates.is_empty());
        assert_eq!(s.stamp.logo, "builtin");
    }
}
