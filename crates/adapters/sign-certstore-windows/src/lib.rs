//! Windows "MY" store as a `CertificateStore`; DNIe arrives via the RENIEC minidriver, signs via CNG/CAPI.

#[cfg(windows)]
mod ffi;
#[cfg(windows)]
mod imp;

#[cfg(windows)]
pub use imp::WindowsStore;
