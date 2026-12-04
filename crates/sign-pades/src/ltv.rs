//! PAdES-B-LT: embeds in `/DSS` the certificates and revocation info (OCSP or CRL) needed to validate offline.

use lopdf::{Dictionary, Object, Stream};
use sign_domain::Result;
use sign_x509::ParsedCert;
use sign_x509::ocsp;
use sign_x509::path::PathOutcome;

use crate::document::PdfDocument;
use crate::parse;
use crate::revision::{self, Revision};
use crate::validate::{self, Context, Dss, RevocationData, read_dss};

#[derive(Debug, Default, Clone)]
pub struct LtvReport {
    pub certs: usize,
    pub ocsps: usize,
    pub crls: usize,
    /// Every certificate (except roots) has revocation info.
    pub complete: bool,
    pub problems: Vec<String>,
}

fn push_unique(list: &mut Vec<Vec<u8>>, item: Vec<u8>) {
    if !list.contains(&item) {
        list.push(item);
    }
}

/// Revocation info for `cert` already gathered (for an earlier signature of the same document).
fn already_collected(cert: &ParsedCert, issuer: &ParsedCert, out: &Dss) -> bool {
    out.ocsps
        .iter()
        .any(|r| ocsp::parse_response(r, cert, issuer).is_ok())
        || out
            .crls
            .iter()
            .any(|c| ocsp::crl_status(c, cert, issuer).is_ok())
}

/// Collects chain and revocation for `leaf`; returns `false` if incomplete.
async fn collect(
    leaf: &ParsedCert,
    pool: &mut Vec<ParsedCert>,
    existing: &Dss,
    ctx: &Context<'_>,
    at: i64,
    out: &mut Dss,
    report: &mut LtvReport,
) -> bool {
    let chain = match validate::build_chain(leaf, pool, ctx, at).await {
        PathOutcome::Trusted(chain) => chain,
        PathOutcome::MissingIssuer { of, .. } => {
            report.problems.push(format!(
                "no se encontró el emisor de {}",
                of.subject_rfc4514()
            ));
            return false;
        }
        PathOutcome::UntrustedRoot(chain) => {
            report.problems.push(format!(
                "la raíz {} no es de confianza",
                chain
                    .last()
                    .map(|c| c.subject_rfc4514())
                    .unwrap_or_default()
            ));
            return false;
        }
        PathOutcome::Expired { subject, .. } => {
            report
                .problems
                .push(format!("certificado no vigente: {subject}"));
            return false;
        }
    };
    let mut complete = true;
    for (i, cert) in chain.iter().enumerate() {
        push_unique(&mut out.certs, cert.der.clone());
        let Some(issuer) = chain.get(i + 1) else {
            continue;
        }; // the root is not revoked
        if already_collected(cert, issuer, out) {
            // Another signature of this document has the same chain: no second request.
            continue;
        }
        match validate::revocation(cert, issuer, existing, ctx).await {
            (_, Some(RevocationData::Ocsp(r))) => push_unique(&mut out.ocsps, r),
            (_, Some(RevocationData::Crl(c))) => push_unique(&mut out.crls, c),
            (sign_x509::ocsp::Status::Unknown, None) => {
                complete = false;
                report.problems.push(format!(
                    "sin información de revocación para {}",
                    cert.subject_rfc4514()
                ));
            }
            _ => {} // already in the DSS
        }
    }
    complete
}

/// Adds (or extends) the `/DSS` with what every signature in the PDF needs.
pub async fn add_ltv(bytes: &[u8], ctx: &Context<'_>) -> Result<(Vec<u8>, LtvReport)> {
    let pdf = PdfDocument::parse(bytes)?;
    let existing = read_dss(&pdf).unwrap_or_default();
    let mut new = Dss::default();
    let mut report = LtvReport {
        complete: true,
        ..Default::default()
    };

    for field in pdf.signature_fields() {
        let Some(sig) = field.value else { continue };
        let contents = match sig.get(b"Contents").ok().map(|o| pdf.resolve(o)) {
            Some(Object::String(s, _)) => s.clone(),
            _ => continue,
        };
        let Some(sd) = parse::parse_signed_data(&contents) else {
            continue;
        };
        let mut pool: Vec<ParsedCert> = sd
            .certificates
            .iter()
            .chain(&existing.certs)
            .chain(&new.certs)
            .filter_map(|c| ParsedCert::from_der(c).ok())
            .collect();
        let mut at = ctx.now;
        if let Some(token) = &sd.signer.timestamp_token
            && let Ok(ts) = parse::verify_timestamp(token, &sd.signer.signature)
        {
            at = ts.time;
            let mut ts_pool: Vec<ParsedCert> = ts
                .certificates
                .iter()
                .filter_map(|c| ParsedCert::from_der(c).ok())
                .collect();
            if let Some(tsa) = ts
                .tsa_certificate
                .as_ref()
                .and_then(|c| ParsedCert::from_der(c).ok())
            {
                report.complete &= collect(
                    &tsa,
                    &mut ts_pool,
                    &existing,
                    ctx,
                    ctx.now,
                    &mut new,
                    &mut report,
                )
                .await;
            }
        }
        if let Some(leaf) = sd
            .signer_certificate()
            .and_then(|c| ParsedCert::from_der(c).ok())
        {
            report.complete &=
                collect(&leaf, &mut pool, &existing, ctx, at, &mut new, &mut report).await;
        }
    }

    new.certs.retain(|c| !existing.certs.contains(c));
    new.ocsps.retain(|c| !existing.ocsps.contains(c));
    new.crls.retain(|c| !existing.crls.contains(c));
    (report.certs, report.ocsps, report.crls) = (new.certs.len(), new.ocsps.len(), new.crls.len());
    if new.certs.is_empty() && new.ocsps.is_empty() && new.crls.is_empty() {
        return Ok((bytes.to_vec(), report));
    }

    let mut rev = Revision::new(&pdf);
    let refs = |items: &[Vec<u8>], rev: &mut Revision| -> Vec<Object> {
        items
            .iter()
            .map(|data| {
                let id = rev.alloc();
                rev.put(
                    id,
                    &Object::Stream(Stream::new(Dictionary::new(), data.clone())),
                );
                Object::Reference(id)
            })
            .collect()
    };
    let (certs, ocsps, crls) = (
        refs(&new.certs, &mut rev),
        refs(&new.ocsps, &mut rev),
        refs(&new.crls, &mut rev),
    );

    let (catalog_id, catalog) = pdf.catalog()?;
    let mut catalog = catalog.clone();
    // Keep whatever the DSS already had.
    let old = catalog
        .get(b"DSS")
        .ok()
        .map(|o| pdf.resolve(o))
        .and_then(|o| o.as_dict().ok())
        .cloned()
        .unwrap_or_default();
    let merged = |key: &[u8], extra: Vec<Object>| -> Object {
        let mut arr = old
            .get(key)
            .ok()
            .map(|o| pdf.resolve(o))
            .and_then(|o| o.as_array().ok())
            .cloned()
            .unwrap_or_default();
        arr.extend(extra);
        Object::Array(arr)
    };
    let mut dss = Dictionary::new();
    dss.set("Type", Object::Name(b"DSS".to_vec()));
    dss.set("Certs", merged(b"Certs", certs));
    dss.set("OCSPs", merged(b"OCSPs", ocsps));
    dss.set("CRLs", merged(b"CRLs", crls));
    let dss_id = rev.alloc();
    rev.put(dss_id, &Object::Dictionary(dss));
    catalog.set("DSS", Object::Reference(dss_id));
    rev.put(catalog_id, &Object::Dictionary(catalog));

    Ok((revision::write(&pdf, &rev, b"dss").bytes, report))
}
