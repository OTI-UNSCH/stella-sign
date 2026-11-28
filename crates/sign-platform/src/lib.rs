//! Shared by the binaries (composition roots): layered configuration and telemetry.
//!
//! Not part of the hexagon: the domain and use cases never depend on this crate.

pub mod config;

pub use config::{ConfigError, Sources};
