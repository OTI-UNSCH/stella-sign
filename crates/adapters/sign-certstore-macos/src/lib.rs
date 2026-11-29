//! macOS Keychain as a `CertificateStore` (`certificates/macos.py`); macOS asks for authorization itself, so the PIN is unused.

#[cfg(target_os = "macos")]
mod imp;

#[cfg(target_os = "macos")]
pub use imp::KeychainStore;
