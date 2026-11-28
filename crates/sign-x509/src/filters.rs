//! Which certificates can sign (`certificates/common.py`, `macos.py`).

use crate::ParsedCert;
use crate::name::{OID_CN, OID_O};

/// Not a CA, and KU digitalSignature/nonRepudiation; without Key Usage, RENIEC's naming convention.
pub fn is_signature_cert(cert: &ParsedCert) -> bool {
    if cert.is_ca() {
        return false;
    }
    if cert.key_usage_allows_signing() == Some(true) {
        return true;
    }
    let Some(cn) = cert.subject_attr(OID_CN) else {
        return false;
    };
    let cn = cn.to_uppercase();
    if cn.contains(" HARD") {
        return cn.contains(" FIR ");
    }
    cn.contains(" FAU ") || cn.contains(" SOFT")
}

/// macOS Keychain: also drops code signing and Apple issuers (any dev Mac has several with digitalSignature).
pub fn is_personal_signing_cert(cert: &ParsedCert) -> bool {
    is_signature_cert(cert)
        && !cert.has_code_signing_eku()
        && !cert
            .issuer_attrs(OID_O)
            .iter()
            .any(|o| o.to_uppercase().contains("APPLE"))
}
