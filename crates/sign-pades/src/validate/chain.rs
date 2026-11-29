//! Chain building (with AIA fetching) and revocation lookup (embedded, OCSP, CRL).

use sign_x509::ParsedCert;
use sign_x509::ocsp::{self, Status};
use sign_x509::path::{self, PathOutcome};
use tracing::debug;

use super::{Context, Dss};
use crate::parse;

/// Completes the chain by fetching issuers via AIA (at most 4 attempts).
pub async fn build_chain(
    leaf: &ParsedCert,
    pool: &mut Vec<ParsedCert>,
    ctx: &Context<'_>,
    at: i64,
) -> PathOutcome {
    for _ in 0..4 {
        let outcome = path::build(leaf, pool, &ctx.anchors, at);
        let PathOutcome::MissingIssuer { of, .. } = &outcome else {
            return outcome;
        };
        let Some(net) = ctx.network else {
            return outcome;
        };
        let mut added = false;
        for uri in of
            .ca_issuer_uris()
            .into_iter()
            .filter(|u| u.starts_with("http"))
        {
            if let Ok(bytes) = net.fetch(&uri).await {
                for der in certificates_from(&bytes) {
                    if let Ok(c) = ParsedCert::from_der(&der) {
                        debug!("AIA: emisor descargado de {uri}");
                        pool.push(c);
                        added = true;
                    }
                }
            }
        }
        if !added {
            return outcome;
        }
    }
    path::build(leaf, pool, &ctx.anchors, at)
}

/// Certificates from an AIA response: DER, PEM or PKCS#7 "certs-only".
pub fn certificates_from(bytes: &[u8]) -> Vec<Vec<u8>> {
    if let Some(text) = std::str::from_utf8(bytes)
        .ok()
        .filter(|t| t.contains("-----BEGIN"))
    {
        use base64::Engine;
        return text
            .split("-----BEGIN CERTIFICATE-----")
            .skip(1)
            .filter_map(|b| b.split("-----END").next())
            .filter_map(|b| {
                base64::engine::general_purpose::STANDARD
                    .decode(b.chars().filter(|c| !c.is_whitespace()).collect::<String>())
                    .ok()
            })
            .collect();
    }
    if ParsedCert::from_der(bytes).is_ok() {
        return vec![bytes.to_vec()];
    }
    parse::parse_signed_data(bytes)
        .map(|sd| sd.certificates)
        .unwrap_or_default()
}

/// Revocation status of `cert` (embedded first, then online OCSP and CRL), plus the data used (to embed for LTV).
pub async fn revocation(
    cert: &ParsedCert,
    issuer: &ParsedCert,
    dss: &Dss,
    ctx: &Context<'_>,
) -> (Status, Option<RevocationData>) {
    for resp in &dss.ocsps {
        if let Ok((s, _)) = ocsp::parse_response(resp, cert, issuer) {
            return (s, None);
        }
    }
    for crl in &dss.crls {
        if let Ok(s) = ocsp::crl_status(crl, cert, issuer) {
            return (s, None);
        }
    }
    let Some(net) = ctx.network else {
        return (Status::Unknown, None);
    };
    let request = ocsp::request(cert, issuer);
    for uri in cert
        .ocsp_uris()
        .into_iter()
        .filter(|u| u.starts_with("http"))
    {
        if let Ok(resp) = net.ocsp(&uri, &request).await
            && let Ok((s, raw)) = ocsp::parse_response(&resp, cert, issuer)
        {
            return (s, Some(RevocationData::Ocsp(raw)));
        }
    }
    for uri in cert
        .crl_uris()
        .into_iter()
        .filter(|u| u.starts_with("http"))
    {
        if let Ok(crl) = net.fetch(&uri).await
            && let Ok(s) = ocsp::crl_status(&crl, cert, issuer)
        {
            return (s, Some(RevocationData::Crl(crl)));
        }
    }
    (Status::Unknown, None)
}

#[derive(Debug, Clone)]
pub enum RevocationData {
    Ocsp(Vec<u8>),
    Crl(Vec<u8>),
}
