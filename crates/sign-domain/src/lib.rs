//! stella-sign domain: entities, errors and ports (traits).
//!
//! No I/O and no infrastructure dependencies (tokio, axum, reqwest, OS APIs): everything here is
//! testable in memory. Adapters in `crates/adapters/*` implement the ports.

pub mod error;
pub mod model;
pub mod ports;

pub use error::{DomainError, Result};
