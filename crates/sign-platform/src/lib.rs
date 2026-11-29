//! Shared by the binaries (composition roots): layered configuration and telemetry.
//!
//! Not part of the hexagon: the domain and use cases never depend on this crate.

pub mod config;
pub mod telemetry;

pub use config::{ConfigError, Sources};
pub use telemetry::{LogFormat, Telemetry, TelemetryConfig, current_trace_id};
