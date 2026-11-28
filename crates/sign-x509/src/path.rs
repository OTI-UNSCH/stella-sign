//! Certification path building (offline: the caller adds AIA-fetched certs and retries).

use crate::ParsedCert;

#[derive(Debug, Clone)]
pub enum PathOutcome {
    /// Chain from the certificate up to a trusted root (included).
    Trusted(Vec<ParsedCert>),
    /// This certificate's issuer was not found (can be looked up via AIA).
    MissingIssuer {
        chain: Vec<ParsedCert>,
        of: Box<ParsedCert>,
    },
    /// The chain ends in an untrusted self-signed certificate.
    UntrustedRoot(Vec<ParsedCert>),
    /// Some certificate was not valid at the validation instant.
    Expired {
        chain: Vec<ParsedCert>,
        subject: String,
    },
}

fn is_anchor(cert: &ParsedCert, anchors: &[ParsedCert]) -> bool {
    anchors.iter().any(|a| {
        a.der == cert.der
            || (a.subject_der() == cert.subject_der() && a.spki_der() == cert.spki_der())
    })
}

/// Chain of `leaf` using issuers from `pool` and `anchors`, valid at `at`.
pub fn build(
    leaf: &ParsedCert,
    pool: &[ParsedCert],
    anchors: &[ParsedCert],
    at: i64,
) -> PathOutcome {
    let mut chain = vec![leaf.clone()];
    for _ in 0..10 {
        let current = chain.last().unwrap().clone();
        if !current.is_valid_at(at) {
            return PathOutcome::Expired {
                subject: current.subject_rfc4514(),
                chain,
            };
        }
        if is_anchor(&current, anchors) {
            return PathOutcome::Trusted(chain);
        }
        let issuer = anchors
            .iter()
            .chain(pool)
            .find(|c| c.der != current.der && current.is_issued_by(c));
        match issuer {
            Some(i) if !chain.iter().any(|c| c.der == i.der) => chain.push(i.clone()),
            _ if current.is_self_signed() => return PathOutcome::UntrustedRoot(chain),
            _ => {
                return PathOutcome::MissingIssuer {
                    chain,
                    of: Box::new(current),
                };
            }
        }
    }
    PathOutcome::UntrustedRoot(chain)
}
