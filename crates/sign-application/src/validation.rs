//! Validation use case: integrity, signature, coverage, chain up to the INDECOPI TSL, revocation and TSA.

use std::sync::Arc;

use sign_domain::model::CertificateDer;
use sign_domain::ports::{Clock, RevocationSource, TrustList};
use sign_domain::{DomainError, Result};
use sign_pades::PdfDocument;
use sign_pades::objects::decode_text;
use sign_pades::validate::{self, Context, SignatureValidation};
use sign_x509::ParsedCert;
use sign_x509::name::{OID_CN, OID_SERIAL_NUMBER};
use tracing::instrument;

/// What the signature says about itself (unverified).
#[derive(Debug, Clone, PartialEq)]
pub struct SignatureInfo {
    pub field_name: String,
    pub signer_name: String,
    pub dni: String,
    pub subject: String,
    pub issuer: String,
    /// Certificate serial number in decimal.
    pub serial: String,
    pub reason: Option<String>,
    pub location: Option<String>,
    /// `/M` without the `D:` prefix.
    pub date: String,
}

/// One signature: what it claims plus what was verified.
#[derive(Debug, Clone)]
pub struct ValidatedSignature {
    pub info: SignatureInfo,
    pub check: SignatureValidation,
}

#[derive(Clone)]
pub struct ValidationUseCases {
    /// INDECOPI TSL roots.
    pub trust: Arc<dyn TrustList>,
    /// Extra roots configured by the university.
    pub extra_anchors: Vec<CertificateDer>,
    /// `None` = validate only with what the PDF carries.
    pub network: Option<Arc<dyn RevocationSource>>,
    pub clock: Arc<dyn Clock>,
}

/// Signatures of the PDF in `/AcroForm /Fields` order.
pub fn list(bytes: &[u8]) -> Result<Vec<SignatureInfo>> {
    let pdf = PdfDocument::parse(bytes)?;
    let mut out = Vec::new();
    for field in pdf.signature_fields() {
        let Some(sig) = field.value else { continue };
        let text = |k: &[u8]| {
            sig.get(k)
                .ok()
                .and_then(|o| o.as_str().ok())
                .map(decode_text)
        };
        let contents = sig
            .get(b"Contents")
            .ok()
            .and_then(|o| o.as_str().ok())
            .unwrap_or_default();
        let Some(cert) = sign_pades::cms::signer_certificate(contents)
            .and_then(|der| ParsedCert::from_der(&der).ok())
        else {
            continue;
        };
        let cn = cert.subject_attr(OID_CN).unwrap_or_default();
        let serial_attr = cert.subject_attr(OID_SERIAL_NUMBER).unwrap_or_default();
        let (signer_name, dni) = sign_x509::dni::signer_name_and_dni(&cn, &serial_attr);
        out.push(SignatureInfo {
            field_name: field.name,
            signer_name,
            dni,
            subject: cert.subject_human(),
            issuer: cert.issuer_human(),
            serial: cert.serial_decimal(),
            reason: text(b"Reason"),
            location: text(b"Location"),
            date: text(b"M")
                .map(|d| d.strip_prefix("D:").map(str::to_string).unwrap_or(d))
                .unwrap_or_default(),
        });
    }
    Ok(out)
}

impl ValidationUseCases {
    pub async fn anchors(&self) -> Vec<ParsedCert> {
        let tsl = self.trust.trusted_issuers().await;
        tsl.certificates
            .iter()
            .chain(self.extra_anchors.iter().map(|c| &c.0))
            .filter_map(|der| ParsedCert::from_der(der).ok())
            .collect()
    }

    pub async fn context(&self) -> Context<'_> {
        Context {
            anchors: self.anchors().await,
            network: self.network.as_deref(),
            now: self.clock.now_unix(),
        }
    }

    #[instrument(name = "validate_document", skip_all, fields(bytes = bytes.len(), signatures = tracing::field::Empty))]
    pub async fn validate(&self, bytes: &[u8]) -> Result<Vec<ValidatedSignature>> {
        if !bytes.starts_with(b"%PDF-") {
            return Err(DomainError::UnsupportedDocument(
                "El documento no es un PDF".into(),
            ));
        }
        let infos = list(bytes)?;
        let checks = validate::validate(bytes, &self.context().await).await?;
        tracing::Span::current().record("signatures", infos.len());
        Ok(infos
            .into_iter()
            .filter_map(|info| {
                let check = checks
                    .iter()
                    .find(|c| c.field_name == info.field_name)?
                    .clone();
                Some(ValidatedSignature { info, check })
            })
            .collect())
    }
}
