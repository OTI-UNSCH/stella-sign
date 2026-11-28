//! INDECOPI TSL: CA extraction and 3-level comparison (`tsl.py`).

use base64::Engine;
use sign_domain::model::TrustedIssuers;

use crate::ParsedCert;
use crate::name::OID_O;

/// Extracts the subjects of every `<…X509Certificate>` in the XML.
pub fn parse(xml: &str) -> TrustedIssuers {
    let mut out = TrustedIssuers::default();
    for b64 in x509_elements(xml) {
        let clean: String = b64.chars().filter(|c| !c.is_whitespace()).collect();
        let Ok(der) = base64::engine::general_purpose::STANDARD.decode(clean) else {
            continue;
        };
        let Ok(cert) = ParsedCert::from_der(&der) else {
            continue;
        };
        out.subject_ders.insert(cert.subject_der());
        out.certificates.push(cert.der.clone());
        out.subject_strings
            .insert(cert.subject_rfc4514().to_lowercase());
        if let Some(org) = cert
            .subject_attr(OID_O)
            .map(|o| o.trim().to_lowercase())
            .filter(|o| !o.is_empty())
        {
            out.organizations.insert(org);
        }
    }
    out
}

/// Texts of elements whose local name is `X509Certificate` (with or without a namespace prefix, e.g. `ds:`).
fn x509_elements(xml: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find('<') {
        rest = &rest[start + 1..];
        let Some(end) = rest.find('>') else { break };
        let tag = &rest[..end];
        rest = &rest[end + 1..];
        if tag.starts_with('/') || tag.ends_with('/') {
            continue;
        }
        let name = tag.split_whitespace().next().unwrap_or("");
        let local = name.rsplit(':').next().unwrap_or(name);
        if local != "X509Certificate" {
            continue;
        }
        if let Some(close) = rest.find(&format!("</{name}>")) {
            found.push(&rest[..close]);
            rest = &rest[close..];
        }
    }
    found
}

/// Is `cert`'s issuer accredited? Fail-open: yes when the TSL is empty.
pub fn issued_by_trusted(cert: &ParsedCert, issuers: &TrustedIssuers) -> bool {
    if issuers.is_empty() {
        return true;
    }
    issuers.subject_ders.contains(&cert.issuer_der())
        || issuers
            .subject_strings
            .contains(&cert.issuer_rfc4514().to_lowercase())
        || cert
            .issuer_attrs(OID_O)
            .first()
            .map(|o| o.trim().to_lowercase())
            .is_some_and(|o| !o.is_empty() && issuers.organizations.contains(&o))
}
