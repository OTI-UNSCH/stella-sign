//! Domain entities.

/// Digest algorithm used when signing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestAlgorithm {
    Sha256,
    Sha384,
    Sha512,
}

impl DigestAlgorithm {
    /// Digest length in bytes.
    pub fn output_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }

    /// DER `DigestInfo` prefix (PKCS#1 v1.5) for this algorithm.
    pub fn digest_info_prefix(self) -> &'static [u8] {
        match self {
            Self::Sha256 => &[
                0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x01, 0x05, 0x00, 0x04, 0x20,
            ],
            Self::Sha384 => &[
                0x30, 0x41, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x02, 0x05, 0x00, 0x04, 0x30,
            ],
            Self::Sha512 => &[
                0x30, 0x51, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02,
                0x03, 0x05, 0x00, 0x04, 0x40,
            ],
        }
    }

    /// Full `DigestInfo`: prefix + digest.
    pub fn digest_info(self, digest: &[u8]) -> Vec<u8> {
        [self.digest_info_prefix(), digest].concat()
    }
}

/// DER X.509 certificate, as returned by a store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateDer(pub Vec<u8>);

/// Signing certificate available on the machine, as returned by `list_certificates`; dates are Unix seconds (UTC).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateInfo {
    pub id: String,
    /// RFC 4514 in the same format as Python `cryptography` (reversed order).
    pub subject: String,
    pub issuer: String,
    /// Serial number in hex, without leading zeros.
    pub serial_number: String,
    pub not_before: i64,
    pub not_after: i64,
    pub common_name: String,
    pub is_valid: bool,
    /// Origin: `dnie-v2-native`, `macos-keychain`, `windows-capi-my-store`, ...
    pub source: String,
    pub dni: String,
    pub der: CertificateDer,
}

/// Technical details of a certificate (`certificate_details`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateDetails {
    pub subject: String,
    pub issuer: String,
    /// Serial number in decimal.
    pub serial_number: String,
    pub not_before: i64,
    pub not_after: i64,
    /// Hash of the certificate signature algorithm ("sha256", ...) or "unknown".
    pub signature_hash: String,
}

/// INDECOPI-accredited issuers (TSL) at the three 1.x matching levels; empty means TSL unavailable (fail-open).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TrustedIssuers {
    /// DER of each CA's subject `Name`.
    pub subject_ders: std::collections::HashSet<Vec<u8>>,
    /// Lowercase RFC 4514.
    pub subject_strings: std::collections::HashSet<String>,
    /// Lowercase `O=` values (older CAs from the same provider).
    pub organizations: std::collections::HashSet<String>,
    /// DER certificates of the TSL CAs: trust roots for validation.
    pub certificates: Vec<Vec<u8>>,
}

impl TrustedIssuers {
    pub fn is_empty(&self) -> bool {
        self.subject_ders.is_empty()
            && self.subject_strings.is_empty()
            && self.organizations.is_empty()
    }
}

// Callers and auditing

/// Who asks for a signature; the inbound adapter authenticates it, the use cases authorize it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Caller {
    /// A university system with an API key (server).
    ApiClient(ApiClient),
    /// A web page talking to the local agent (`Origin` already checked against the allowlist).
    WebOrigin(String),
}

impl Caller {
    /// Name for logs, audit and the signature's location.
    pub fn name(&self) -> &str {
        match self {
            Self::ApiClient(c) => &c.name,
            Self::WebOrigin(o) => o,
        }
    }
}

/// A system registered on the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApiClient {
    /// Stable id (`sga`, `intranet`…).
    pub id: String,
    /// Human name (`Sistema de Gestión Académica`).
    pub name: String,
    /// Certificate profile ids this client may sign with; `*` = any.
    pub certificates: Vec<String>,
}

impl ApiClient {
    pub fn may_use(&self, certificate_id: &str) -> bool {
        self.certificates
            .iter()
            .any(|c| c == "*" || c == certificate_id)
    }
}

/// What the user approves before a web page signs with their certificate (agent).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SignApproval {
    pub origin: String,
    pub filename: String,
    /// Certificate as the user knows it (common name).
    pub certificate: String,
    /// Documents to sign (1, or more for a batch).
    pub documents: usize,
}

/// One audit record per signature attempt.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuditEntry {
    /// Unix seconds.
    pub time: i64,
    pub caller: String,
    pub certificate_id: String,
    pub filename: String,
    pub success: bool,
    pub error: String,
    pub cert_subject: String,
    pub cert_serial: String,
    pub pages: usize,
    /// Hex SHA-256 of the signed PDF (empty on failure).
    pub sha256: String,
    /// OpenTelemetry trace id, to correlate with the traces.
    pub trace_id: String,
}
