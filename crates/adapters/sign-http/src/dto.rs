//! JSON shapes of the `/v1` API (stable contract: see `docs/openapi.yaml`).

use serde::{Deserialize, Serialize};
use sign_application::{
    LogoChoice, PageRef, Placement, SignatureInfo, SignedDocument, StampOptions, ValidatedSignature,
};
use sign_domain::model::CertificateInfo;

use crate::error::ApiError;

/// `options` part of `POST /v1/sign` (JSON text).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct SignOptions {
    /// Profile id (server) or certificate id from `GET /v1/certificates` (agent).
    pub certificate: String,
    /// DNIe PIN (agent only).
    pub pin: String,
    /// Where the signatures go: one signature per item. Empty = next free slot of the default page.
    pub placements: Vec<PlacementDto>,
    pub reason: String,
    pub role: String,
    /// Font id from `GET /v1/fonts`; absent = default.
    pub font: Option<String>,
    /// pt (4–16); absent = configured.
    pub font_size: Option<f64>,
    /// `false` = no logo; `true`/absent = the uploaded `logo` part, else the configured one.
    pub logo: Option<bool>,
    /// `null`/absent = configured default.
    pub watermark: Option<bool>,
    /// `false` skips the configured TSA.
    pub timestamp: Option<bool>,
}

/// One signature placement.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlacementDto {
    /// 1-based number, `"first"` or `"last"`.
    pub page: PageDto,
    /// Top-left corner of the stamp, fractions of the page from its top-left corner.
    /// Both absent = next free slot on that page.
    pub x: Option<f64>,
    pub y: Option<f64>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum PageDto {
    Number(usize),
    Named(String),
}

impl SignOptions {
    pub fn stamp(&self, uploaded_logo: Option<Vec<u8>>) -> Result<StampOptions, ApiError> {
        let placements = self
            .placements
            .iter()
            .map(|p| {
                let page = match &p.page {
                    PageDto::Number(0) => {
                        return Err(ApiError::bad_request(
                            "placements: las páginas empiezan en 1",
                        ));
                    }
                    PageDto::Number(n) => PageRef::Number(*n),
                    PageDto::Named(n) if n == "first" => PageRef::First,
                    PageDto::Named(n) if n == "last" => PageRef::Last,
                    PageDto::Named(n) => {
                        return Err(ApiError::bad_request(format!(
                            "placements: página inválida \"{n}\" (número, \"first\" o \"last\")"
                        )));
                    }
                };
                let position = match (p.x, p.y) {
                    (Some(x), Some(y)) => Some((x, y)),
                    (None, None) => None,
                    _ => {
                        return Err(ApiError::bad_request(
                            "placements: x e y van juntos (o ninguno, para ubicación automática)",
                        ));
                    }
                };
                Ok(Placement { page, position })
            })
            .collect::<Result<Vec<_>, _>>()?;
        let logo = match (self.logo, uploaded_logo) {
            (Some(false), _) => LogoChoice::None,
            (_, Some(png)) => LogoChoice::Custom(png),
            _ => LogoChoice::Default,
        };
        Ok(StampOptions {
            placements,
            reason: self.reason.clone(),
            role: self.role.clone(),
            font: self.font.clone(),
            font_size: self.font_size,
            logo,
        })
    }
}

/// `GET /v1/fonts`.
#[derive(Debug, Serialize)]
pub struct FontDto {
    pub id: String,
    /// PostScript name of the regular face.
    pub name: String,
    /// Has a bold face (used for the signer's name).
    pub bold: bool,
    pub default: bool,
}

#[derive(Debug, Serialize)]
pub struct SignerDto {
    pub common_name: String,
    pub subject: String,
    pub issuer: String,
    pub serial: String,
}

/// `POST /v1/sign` with `Accept: application/json`.
#[derive(Debug, Serialize)]
pub struct SignResponse {
    pub filename: String,
    pub sha256: String,
    pub level: &'static str,
    pub pages: Vec<usize>,
    pub fields: Vec<String>,
    pub watermarked: bool,
    pub timestamped: bool,
    pub ltv: bool,
    pub signer: SignerDto,
    /// Signed PDF in base64.
    pub document: String,
}

impl SignResponse {
    pub fn from(doc: SignedDocument) -> Self {
        use base64::Engine as _;
        Self {
            level: doc.level(),
            document: base64::engine::general_purpose::STANDARD.encode(&doc.bytes),
            filename: doc.filename,
            sha256: doc.sha256,
            pages: doc.pages,
            fields: doc.field_names,
            watermarked: doc.watermarked,
            timestamped: doc.timestamped,
            ltv: doc.ltv,
            signer: SignerDto {
                common_name: doc.signer.common_name,
                subject: doc.signer.subject,
                issuer: doc.signer.issuer,
                serial: doc.signer.serial,
            },
        }
    }
}

/// One document of a batch (`resultado.json` and the JSON answer).
#[derive(Debug, Serialize)]
pub struct BatchItemDto {
    /// Name as uploaded.
    pub filename: String,
    /// `signed` or `failed`.
    pub status: &'static str,
    /// Name inside the ZIP (or the suggested one in JSON).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signed_filename: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub level: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pages: Option<Vec<usize>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub watermarked: Option<bool>,
    /// Signed PDF in base64 (JSON answer only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub document: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<BatchError>,
    /// PDF bytes kept for the ZIP; never serialized.
    #[serde(skip)]
    pub bytes: Option<Vec<u8>>,
}

#[derive(Debug, Serialize)]
pub struct BatchError {
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub detail: String,
}

impl BatchItemDto {
    /// `document` stays empty: filled only for the JSON answer ([`Self::inline_document`]).
    pub fn signed(filename: String, doc: SignedDocument) -> Self {
        Self {
            filename,
            status: "signed",
            level: Some(doc.level()),
            document: None,
            signed_filename: Some(doc.filename),
            sha256: Some(doc.sha256),
            pages: Some(doc.pages),
            watermarked: Some(doc.watermarked),
            error: None,
            bytes: Some(doc.bytes),
        }
    }

    /// Moves the PDF into `document` as base64 (JSON answer).
    pub fn inline_document(&mut self) {
        use base64::Engine as _;
        if let Some(pdf) = self.bytes.take() {
            self.document = Some(base64::engine::general_purpose::STANDARD.encode(pdf));
        }
    }

    pub fn failed(filename: String, err: &ApiError) -> Self {
        Self {
            filename,
            status: "failed",
            signed_filename: None,
            sha256: None,
            level: None,
            pages: None,
            watermarked: None,
            document: None,
            error: Some(BatchError {
                kind: err.kind,
                detail: err.detail.clone(),
            }),
            bytes: None,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct BatchResponse {
    pub signed: usize,
    pub failed: usize,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub trace_id: String,
    pub documents: Vec<BatchItemDto>,
}

#[derive(Debug, Serialize)]
pub struct CertificateDto {
    pub id: String,
    pub common_name: String,
    pub subject: String,
    pub issuer: String,
    pub serial_number: String,
    pub dni: String,
    /// RFC 3339 (UTC).
    pub not_before: String,
    pub not_after: String,
    pub is_valid: bool,
    pub source: String,
}

fn rfc3339(unix: i64) -> String {
    let (y, mo, d, h, mi, s) = civil(unix);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// Civil date from Unix seconds (UTC), Howard Hinnant's algorithm.
fn civil(unix: i64) -> (i64, u32, u32, u32, u32, u32) {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (
        y,
        m,
        d,
        (secs / 3600) as u32,
        (secs % 3600 / 60) as u32,
        (secs % 60) as u32,
    )
}

impl From<CertificateInfo> for CertificateDto {
    fn from(c: CertificateInfo) -> Self {
        Self {
            not_before: rfc3339(c.not_before),
            not_after: rfc3339(c.not_after),
            id: c.id,
            common_name: c.common_name,
            subject: c.subject,
            issuer: c.issuer,
            serial_number: c.serial_number,
            dni: c.dni,
            is_valid: c.is_valid,
            source: c.source,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SignatureDto {
    pub field: String,
    pub signer_name: String,
    pub dni: String,
    pub subject: String,
    pub issuer: String,
    pub serial: String,
    pub reason: Option<String>,
    pub location: Option<String>,
    /// `/M` of the signature (`YYYYMMDDHHmmss-05'00'`).
    pub date: String,
    /// Intact, correctly signed, only incremental changes after it and not revoked.
    pub valid: bool,
    pub intact: bool,
    pub signature_valid: bool,
    /// `entire_file`, `entire_revision` or `partial`.
    pub coverage: &'static str,
    /// Chain up to the INDECOPI TSL (or a configured anchor).
    pub trusted: bool,
    /// `good`, `revoked` or `unknown`.
    pub revocation: &'static str,
    /// Verified time-stamp (RFC 3339).
    pub timestamp: Option<String>,
    pub ltv: bool,
    pub problems: Vec<String>,
}

impl From<ValidatedSignature> for SignatureDto {
    fn from(v: ValidatedSignature) -> Self {
        use sign_application::validation_types::{Coverage, Revocation};
        let SignatureInfo {
            field_name,
            signer_name,
            dni,
            subject,
            issuer,
            serial,
            reason,
            location,
            date,
        } = v.info;
        let c = v.check;
        Self {
            valid: c.valid(),
            field: field_name,
            signer_name,
            dni,
            subject,
            issuer,
            serial,
            reason,
            location,
            date,
            intact: c.intact,
            signature_valid: c.signature_valid,
            coverage: match c.coverage {
                Coverage::EntireFile => "entire_file",
                Coverage::EntireRevision => "entire_revision",
                Coverage::Partial => "partial",
            },
            trusted: c.trusted,
            revocation: match c.revocation {
                Revocation::Good => "good",
                Revocation::Revoked => "revoked",
                Revocation::Unknown => "unknown",
            },
            timestamp: c.timestamp.map(rfc3339),
            ltv: c.has_ltv,
            problems: c.problems,
        }
    }
}

#[derive(Debug, Serialize)]
pub struct ValidateResponse {
    /// At least one signature and all of them valid.
    pub valid: bool,
    pub signatures: Vec<SignatureDto>,
}

/// `GET /v1/info`.
#[derive(Debug, Clone, Serialize)]
pub struct ServiceInfo {
    pub name: String,
    pub version: String,
    /// `server` or `agent`.
    pub mode: &'static str,
    pub organization: String,
    pub features: Features,
}

#[derive(Debug, Clone, Serialize)]
pub struct Features {
    pub watermark: bool,
    pub watermark_default: bool,
    pub timestamp: bool,
    pub ltv: bool,
    pub max_document_mb: usize,
    pub max_batch_documents: usize,
    pub max_batch_mb: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_and_options() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(1_780_000_000), "2026-05-28T20:26:40Z");
        let o: SignOptions = serde_json::from_str(
            r#"{"certificate":"unsch","font":"roboto","placements":[{"page":1,"x":0.5,"y":0.9},{"page":"last"}]}"#,
        )
        .unwrap();
        let s = o.stamp(None).unwrap();
        assert_eq!(
            s.placements,
            vec![
                Placement {
                    page: PageRef::Number(1),
                    position: Some((0.5, 0.9))
                },
                Placement {
                    page: PageRef::Last,
                    position: None
                },
            ]
        );
        assert_eq!(s.logo, LogoChoice::Default);
        let o: SignOptions = serde_json::from_str(r#"{"logo":false}"#).unwrap();
        assert_eq!(o.stamp(Some(vec![1])).unwrap().logo, LogoChoice::None);
        let o: SignOptions = serde_json::from_str(r#"{}"#).unwrap();
        assert_eq!(
            o.stamp(Some(vec![1])).unwrap().logo,
            LogoChoice::Custom(vec![1])
        );
        for bad in [
            r#"{"placements":[{"page":"todas"}]}"#,
            r#"{"placements":[{"page":0}]}"#,
            r#"{"placements":[{"page":1,"x":0.5}]}"#,
        ] {
            let o: SignOptions = serde_json::from_str(bad).unwrap();
            assert!(o.stamp(None).is_err(), "{bad}");
        }
        assert!(serde_json::from_str::<SignOptions>(r#"{"style":"visto_bueno"}"#).is_err());
    }
}
