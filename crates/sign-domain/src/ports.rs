//! Ports implemented by `crates/adapters/*`.
//!
//! Async operations return [`BoxFuture`] so `Arc<dyn Port>` works on any runtime.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use crate::Result;
use crate::model::{
    ApiClient, AuditEntry, CertificateDer, CertificateInfo, DigestAlgorithm, SignApproval,
    TrustedIssuers,
};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Injectable current time (deterministic tests).
pub trait Clock: Send + Sync {
    /// Seconds since the Unix epoch (UTC).
    fn now_unix(&self) -> i64;
    /// Current year in local time.
    fn current_year(&self) -> i32;
}

// Keys and certificates

/// Signs a digest; the private key never leaves the device (DNIe, OS store) or the process (`.pfx`).
///
/// RSA returns PKCS#1 v1.5 over `DigestInfo`; ECDSA returns DER `{ r, s }`.
pub trait Signer: Send + Sync {
    /// Signer certificate first, then its chain if known (without the root).
    fn certificate_chain(&self) -> &[CertificateDer];

    fn sign_digest<'a>(
        &'a self,
        algorithm: DigestAlgorithm,
        digest: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>>>;
}

/// A source of certificates with private keys: DNIe, Windows store, macOS Keychain, server `.pfx` profiles.
pub trait CertificateStore: Send + Sync {
    /// Name for logs.
    fn name(&self) -> &'static str;

    /// Whether to keep going with other sources on failure (DNIe: "no reader" is normal).
    fn best_effort(&self) -> bool {
        false
    }

    /// Signing certificates; `can` filters DNIe certificates by DNI/CAN where applicable.
    fn list<'a>(&'a self, can: &'a str) -> BoxFuture<'a, Result<Vec<CertificateInfo>>>;

    /// Messages for the user about certificates this source sees but cannot use
    /// (Windows: installed in the machine store instead of the user's).
    fn notices(&self) -> BoxFuture<'_, Vec<String>> {
        Box::pin(async { Vec::new() })
    }

    /// Certificate by id; `Ok(None)` = this source doesn't know the id.
    fn find<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<CertificateDer>>>;

    /// `Signer` for the id; `Ok(None)` = this source doesn't know the id.
    fn signer<'a>(
        &'a self,
        id: &'a str,
        pin: &'a str,
    ) -> BoxFuture<'a, Result<Option<Box<dyn Signer>>>>;
}

/// Opens a PKCS#12 (`.pfx`) as a `Signer`.
pub trait Pkcs12Opener: Send + Sync {
    fn open(&self, data: &[u8], password: &str) -> Result<Box<dyn Signer>>;
}

// Trust, time-stamping and revocation

/// Accredited issuers (INDECOPI TSL); never fails: empty set when the TSL is unavailable (fail-open).
pub trait TrustList: Send + Sync {
    fn trusted_issuers(&self) -> BoxFuture<'_, Arc<TrustedIssuers>>;
}

/// Gets an RFC 3161 time-stamp token for `message_imprint`.
pub trait Timestamper: Send + Sync {
    fn timestamp<'a>(
        &'a self,
        algorithm: DigestAlgorithm,
        message_imprint: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>>>;
}

/// Creates a `Timestamper` for a TSA URL.
pub trait TimestamperFactory: Send + Sync {
    fn for_url(&self, url: &str) -> Result<Box<dyn Timestamper>>;
}

/// Network access for chains and revocation (AIA, CRL, OCSP).
pub trait RevocationSource: Send + Sync {
    /// GET of a certificate (AIA `caIssuers`) or a CRL.
    fn fetch<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<Vec<u8>>>;
    /// POST of an OCSP request (`application/ocsp-request`).
    fn ocsp<'a>(&'a self, url: &'a str, request: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>>>;
}

// Callers, approval and audit

/// Registered systems (server): resolves an API key to its client.
pub trait ClientDirectory: Send + Sync {
    /// `None` = unknown or revoked key.
    fn authenticate(&self, api_key: &str) -> Option<ApiClient>;
}

/// Asks the user, outside the browser, to approve a web page's signature (agent); false = rejected.
pub trait SignConfirmer: Send + Sync {
    fn confirm<'a>(&'a self, approval: &'a SignApproval) -> BoxFuture<'a, Result<bool>>;
}

/// Append-only record of every signature attempt.
pub trait AuditLog: Send + Sync {
    fn record(&self, entry: AuditEntry) -> BoxFuture<'_, Result<()>>;
}
