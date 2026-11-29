//! Peruvian DNIe over PC/SC; APDU logic runs over [`CardTransport`] (simulated in tests, PC/SC for real).

pub mod apdu;
pub mod pcsc_card;
#[cfg(feature = "test-util")]
pub mod sim;
pub mod store;

pub use apdu::{CardTransport, DnieVersion};
pub use store::DnieStore;
