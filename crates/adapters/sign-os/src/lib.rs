//! Outbound OS adapters: system clock, native signing confirmation and the JSONL audit log.

pub mod clock;
pub mod confirm;
pub mod journal;

pub use clock::SystemClock;
pub use confirm::OsConfirmer;
pub use journal::JsonlAuditLog;
