//! PAdES validation (integrity, signature, coverage, trust, revocation, TSA); stricter than 1.x.

mod chain;
mod dss;

use lopdf::Object;
use sign_domain::ports::RevocationSource;
use sign_x509::ParsedCert;
use sign_x509::ocsp::Status;
use sign_x509::path::PathOutcome;

use crate::document::PdfDocument;
use crate::parse::{self, SignedData};
pub use chain::{RevocationData, build_chain, certificates_from, revocation};
use dss::coverage;
pub use dss::{Dss, read_dss};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coverage {
    EntireFile,
    EntireRevision,
    Partial,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revocation {
    Good,
    Revoked,
    Unknown,
}

#[derive(Debug, Clone)]
pub struct SignatureValidation {
    pub field_name: String,
    /// The `ByteRange` lies within the file (the 1.x criterion).
    pub structural_valid: bool,
    /// The digest of the signed bytes matches `messageDigest`.
    pub intact: bool,
    /// The cryptographic signature is correct for the certificate.
    pub signature_valid: bool,
    pub coverage: Coverage,
    /// There is a chain up to a trusted root.
    pub trusted: bool,
    pub revocation: Revocation,
    /// Verified timestamp (Unix seconds).
    pub timestamp: Option<i64>,
    /// The document has a DSS (long-term validation info).
    pub has_ltv: bool,
    pub problems: Vec<String>,
}

impl SignatureValidation {
    /// Valid if intact, correctly signed, no non-incremental changes and not revoked; trust is reported separately.
    pub fn valid(&self) -> bool {
        self.structural_valid
            && self.intact
            && self.signature_valid
            && self.coverage != Coverage::Partial
            && self.revocation != Revocation::Revoked
    }
}

pub struct Context<'a> {
    /// Trust roots (INDECOPI TSL plus those configured by the entity).
    pub anchors: Vec<ParsedCert>,
    /// `None` = offline (only what the PDF carries).
    pub network: Option<&'a dyn RevocationSource>,
    /// Validation instant when there is no timestamp.
    pub now: i64,
}

pub async fn validate(
    bytes: &[u8],
    ctx: &Context<'_>,
) -> sign_domain::Result<Vec<SignatureValidation>> {
    let pdf = PdfDocument::parse(bytes)?;
    let dss = read_dss(&pdf);
    let has_ltv = dss.is_some();
    let dss = dss.unwrap_or_default();
    let mut out = Vec::new();
    for field in pdf.signature_fields() {
        let Some(sig) = field.value else { continue };
        let mut v = SignatureValidation {
            field_name: field.name.clone(),
            structural_valid: false,
            intact: false,
            signature_valid: false,
            coverage: Coverage::Partial,
            trusted: false,
            revocation: Revocation::Unknown,
            timestamp: None,
            has_ltv,
            problems: Vec::new(),
        };
        let br: Vec<i64> = sig
            .get(b"ByteRange")
            .ok()
            .and_then(|o| pdf.resolve(o).as_array().ok())
            .map(|a| a.iter().filter_map(|x| x.as_i64().ok()).collect())
            .unwrap_or_default();
        v.structural_valid =
            br.len() == 4 && br.iter().all(|x| *x >= 0) && (br[2] + br[3]) as usize <= bytes.len();
        v.coverage = coverage(bytes, &br);
        let contents = match sig.get(b"Contents").ok().map(|o| pdf.resolve(o)) {
            Some(Object::String(s, _)) => s.clone(),
            _ => Vec::new(),
        };
        let Some(sd) = parse::parse_signed_data(&contents) else {
            v.problems.push("la firma no es un CMS legible".into());
            out.push(v);
            continue;
        };
        if !v.structural_valid {
            v.problems
                .push("el ByteRange no está dentro del archivo".into());
            out.push(v);
            continue;
        }
        check_signature(&mut v, bytes, &br, &sd, &dss, ctx).await;
        out.push(v);
    }
    Ok(out)
}

async fn check_signature(
    v: &mut SignatureValidation,
    bytes: &[u8],
    br: &[i64],
    sd: &SignedData,
    dss: &Dss,
    ctx: &Context<'_>,
) {
    let Some(hash) = sd.signer.digest else {
        v.problems.push("algoritmo de digest no soportado".into());
        return;
    };
    let (a, b, c) = (br[1] as usize, br[2] as usize, br[3] as usize);
    let digest = hash.digest_parts(&[&bytes[..a], &bytes[b..b + c]]);
    let Some(cert) = sd
        .signer_certificate()
        .and_then(|c| ParsedCert::from_der(c).ok())
    else {
        v.problems
            .push("la firma no incluye el certificado del firmante".into());
        return;
    };
    (v.intact, v.signature_valid) = sd.verify(&cert.spki_der(), &digest);
    if !v.intact {
        v.problems
            .push("el documento fue modificado después de firmarse".into());
    }
    if !v.signature_valid {
        v.problems
            .push("la firma criptográfica no es válida".into());
    }
    if v.coverage == Coverage::Partial {
        v.problems
            .push("la firma no cubre su revisión completa".into());
    }

    if let Some(token) = &sd.signer.timestamp_token {
        match parse::verify_timestamp(token, &sd.signer.signature) {
            Ok(ts) => v.timestamp = Some(ts.time),
            Err(e) => v.problems.push(format!("sello de tiempo: {e}")),
        }
    }
    let at = v.timestamp.unwrap_or(ctx.now);

    let mut pool: Vec<ParsedCert> = sd
        .certificates
        .iter()
        .chain(&dss.certs)
        .filter_map(|c| ParsedCert::from_der(c).ok())
        .collect();
    match build_chain(&cert, &mut pool, ctx, at).await {
        PathOutcome::Trusted(chain) => {
            v.trusted = true;
            if let Some(issuer) = chain.get(1) {
                let (status, _) = revocation(&cert, issuer, dss, ctx).await;
                v.revocation = match status {
                    Status::Good => Revocation::Good,
                    // Revoked after the timestamp: the signature stays valid.
                    Status::Revoked(when) if v.timestamp.is_some_and(|t| when > t) => {
                        Revocation::Good
                    }
                    Status::Revoked(_) => Revocation::Revoked,
                    Status::Unknown => Revocation::Unknown,
                };
                if v.revocation == Revocation::Revoked {
                    v.problems
                        .push("el certificado del firmante está revocado".into());
                }
            }
        }
        PathOutcome::MissingIssuer { of, .. } => v.problems.push(format!(
            "no se encontró el emisor de {}",
            of.subject_rfc4514()
        )),
        PathOutcome::UntrustedRoot(chain) => v.problems.push(format!(
            "la raíz {} no es de confianza",
            chain
                .last()
                .map(|c| c.subject_rfc4514())
                .unwrap_or_default()
        )),
        PathOutcome::Expired { subject, .. } => v.problems.push(format!(
            "certificado no vigente en la fecha de validación: {subject}"
        )),
    }
}
