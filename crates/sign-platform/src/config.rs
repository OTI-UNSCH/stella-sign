//! Layered configuration, lowest to highest precedence:
//!
//! 1. Built-in defaults (`config/<app>.toml` embedded by each binary at compile time).
//! 2. `system` file, when set and present (the agent's installer drops `agent.toml` next to the
//!    executable with the institution's settings).
//! 3. `<dir>/<app>.toml`
//! 4. `<dir>/<app>.<env>.toml` (`STELLA_ENV=production`)
//! 5. `<dir>/<app>.local.toml` (git-ignored, per machine)
//! 6. File given with `--config` / `STELLA_CONFIG`.
//! 7. Environment: `STELLA__SECTION__KEY` (e.g. `STELLA__SERVER__PORT=9000`); lists are comma-separated.
//!
//! `<dir>` is `STELLA_CONFIG_DIR` or `./config`. Secrets (PFX passwords, API keys) go in the
//! environment or in files outside the repository, never in the committed TOML.

use std::path::{Path, PathBuf};

use config::{Config, Environment, File, FileFormat};
use serde::de::DeserializeOwned;

pub const ENV_PREFIX: &str = "STELLA";

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("configuración inválida: {0}")]
    Invalid(#[from] config::ConfigError),
    #[error("no existe el archivo de configuración {0}")]
    Missing(PathBuf),
}

/// Where and how to look for configuration files.
#[derive(Debug, Clone)]
pub struct Sources {
    /// File stem: `server` → `server.toml`, `server.production.toml`…
    pub app: String,
    /// Embedded defaults (TOML text).
    pub defaults: &'static str,
    /// Optional file below `dir` (installer-provided defaults); ignored when missing.
    pub system: Option<PathBuf>,
    pub dir: PathBuf,
    pub env: Option<String>,
    /// Explicit file (`--config`); must exist.
    pub file: Option<PathBuf>,
    /// Keys parsed as comma-separated lists from the environment (`server.cors_origins`).
    pub list_keys: Vec<&'static str>,
}

impl Sources {
    /// `dir` and `env` from `STELLA_CONFIG_DIR` / `STELLA_ENV`, `file` from `STELLA_CONFIG`.
    pub fn from_env(app: &str, defaults: &'static str) -> Self {
        let var = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
        Self {
            app: app.into(),
            defaults,
            system: None,
            dir: var("STELLA_CONFIG_DIR")
                .map(PathBuf::from)
                .unwrap_or_else(|| "config".into()),
            env: var("STELLA_ENV"),
            file: var("STELLA_CONFIG").map(PathBuf::from),
            list_keys: Vec::new(),
        }
    }

    pub fn with_file(mut self, file: Option<PathBuf>) -> Self {
        if file.is_some() {
            self.file = file;
        }
        self
    }

    pub fn with_system_file(mut self, file: Option<PathBuf>) -> Self {
        self.system = file;
        self
    }

    pub fn with_list_keys(mut self, keys: &[&'static str]) -> Self {
        self.list_keys.extend_from_slice(keys);
        self
    }

    fn optional(&self, name: &str) -> File<config::FileSourceFile, FileFormat> {
        File::from(self.dir.join(name))
            .format(FileFormat::Toml)
            .required(false)
    }

    /// Files actually present, in load order (for the startup log).
    pub fn present_files(&self) -> Vec<PathBuf> {
        let mut out: Vec<PathBuf> = self
            .system
            .iter()
            .cloned()
            .chain(self.candidates().into_iter().map(|n| self.dir.join(n)))
            .filter(|p| p.is_file())
            .collect();
        out.extend(self.file.clone());
        out
    }

    fn candidates(&self) -> Vec<String> {
        let mut names = vec![format!("{}.toml", self.app)];
        if let Some(env) = &self.env {
            names.push(format!("{}.{env}.toml", self.app));
        }
        names.push(format!("{}.local.toml", self.app));
        names
    }

    pub fn load<T: DeserializeOwned>(&self) -> Result<T, ConfigError> {
        let mut builder =
            Config::builder().add_source(File::from_str(self.defaults, FileFormat::Toml));
        if let Some(system) = &self.system {
            builder = builder.add_source(
                File::from(system.as_path())
                    .format(FileFormat::Toml)
                    .required(false),
            );
        }
        for name in self.candidates() {
            builder = builder.add_source(self.optional(&name));
        }
        if let Some(file) = &self.file {
            if !file.is_file() {
                return Err(ConfigError::Missing(file.clone()));
            }
            builder = builder.add_source(File::from(file.as_path()).format(FileFormat::Toml));
        }
        let mut env = Environment::with_prefix(ENV_PREFIX)
            .prefix_separator("__")
            .separator("__")
            .try_parsing(true);
        if !self.list_keys.is_empty() {
            env = env.list_separator(",");
            for key in &self.list_keys {
                env = env.with_list_parse_key(key);
            }
        }
        Ok(builder.add_source(env).build()?.try_deserialize()?)
    }
}

/// Resolves `path` against `base` when relative (paths in a config file are relative to the working dir).
pub fn resolve(base: &Path, path: &Path) -> PathBuf {
    if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, serde::Deserialize)]
    struct Settings {
        server: Server,
    }
    #[derive(Debug, serde::Deserialize)]
    struct Server {
        port: u16,
        host: String,
        origins: Vec<String>,
    }

    const DEFAULTS: &str = "[server]\nport = 1\nhost = \"a\"\norigins = []\n";

    #[test]
    fn files_override_defaults_in_order() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("app.toml"), "[server]\nport = 2\n").unwrap();
        std::fs::write(dir.path().join("app.prod.toml"), "[server]\nport = 3\n").unwrap();
        std::fs::write(
            dir.path().join("app.local.toml"),
            "[server]\nhost = \"b\"\n",
        )
        .unwrap();
        let sources = Sources {
            app: "app".into(),
            defaults: DEFAULTS,
            system: None,
            dir: dir.path().into(),
            env: Some("prod".into()),
            file: None,
            list_keys: vec!["server.origins"],
        };
        let s: Settings = sources.load().unwrap();
        assert_eq!((s.server.port, s.server.host.as_str()), (3, "b"));
        assert!(s.server.origins.is_empty());
        assert_eq!(sources.present_files().len(), 3);
    }

    #[test]
    fn system_file_sits_below_the_config_dir() {
        let dir = tempfile::tempdir().unwrap();
        let system = dir.path().join("system.toml");
        std::fs::write(&system, "[server]\nport = 5\nhost = \"sys\"\n").unwrap();
        std::fs::write(dir.path().join("app.toml"), "[server]\nport = 6\n").unwrap();
        let mut sources = Sources {
            app: "app".into(),
            defaults: DEFAULTS,
            system: Some(system),
            dir: dir.path().into(),
            env: None,
            file: None,
            list_keys: vec![],
        };
        let s: Settings = sources.load().unwrap();
        assert_eq!((s.server.port, s.server.host.as_str()), (6, "sys"));
        assert_eq!(sources.present_files().len(), 2);
        sources.system = Some(dir.path().join("no-existe.toml"));
        assert_eq!(sources.load::<Settings>().unwrap().server.host, "a");
    }

    #[test]
    fn explicit_file_must_exist() {
        let sources = Sources {
            app: "app".into(),
            defaults: DEFAULTS,
            system: None,
            dir: "no-existe".into(),
            env: None,
            file: Some("no-existe/x.toml".into()),
            list_keys: vec![],
        };
        assert!(matches!(
            sources.load::<Settings>(),
            Err(ConfigError::Missing(_))
        ));
    }
}
