//! `/v1` handlers: parse the request, call one use case, map the result.

use axum::Json;
use axum::extract::{Multipart, Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use sign_application::{BatchRequest, RequestContext, SignRequest};
use sign_domain::model::Caller;
use tracing::instrument;

use crate::AppState;
use crate::auth::Authenticated;
use crate::dto::{
    BatchItemDto, BatchResponse, CertificateDto, FontDto, ServiceInfo, SignOptions, SignResponse,
    SignatureDto, ValidateResponse,
};
use crate::error::ApiError;
use crate::observability::current_trace_id;
use crate::zip::ZipWriter;

pub async fn health() -> impl IntoResponse {
    Json(serde_json::json!({ "status": "ok" }))
}

pub async fn info(State(state): State<AppState>) -> Json<ServiceInfo> {
    Json(state.info.clone())
}

/// Fonts available for the stamp.
pub async fn fonts(State(state): State<AppState>) -> Json<Vec<FontDto>> {
    let catalog = &state.signing.config.fonts;
    Json(
        catalog
            .families()
            .iter()
            .map(|f| FontDto {
                id: f.id.clone(),
                name: f.regular.postscript_name.clone(),
                bold: f.bold.is_some(),
                default: f.id == catalog.default_id(),
            })
            .collect(),
    )
}

#[derive(Debug, Default, Deserialize)]
pub struct CertificatesQuery {
    /// DNIe: DNI or CAN used to pick the card's certificates.
    #[serde(default)]
    can: String,
}

/// One `X-Certificate-Notice` header per card that is present but unusable (DNIe 3.0 on macOS),
/// so the page can tell the user instead of showing an empty list. The body stays an array.
pub const CERTIFICATE_NOTICE: &str = "x-certificate-notice";

#[instrument(skip_all)]
pub async fn certificates(
    State(state): State<AppState>,
    Authenticated(caller): Authenticated,
    Query(q): Query<CertificatesQuery>,
) -> Result<(HeaderMap, Json<Vec<CertificateDto>>), ApiError> {
    let list = state.certificates.list(&q.can).await?;
    let mut headers = HeaderMap::new();
    for notice in &list.notices {
        if let Ok(v) = HeaderValue::from_str(&percent_encode(notice)) {
            headers.append(CERTIFICATE_NOTICE, v);
        }
    }
    let visible = list
        .certificates
        .into_iter()
        .filter(|c| match &caller {
            Caller::ApiClient(client) => client.may_use(&c.id),
            Caller::WebOrigin(_) => true,
        })
        .map(CertificateDto::from)
        .collect();
    Ok((headers, Json(visible)))
}

/// Like JavaScript's `encodeURIComponent` (headers are ASCII; `decodeURIComponent` reverses it).
fn percent_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// Parts of a multipart upload.
#[derive(Default)]
struct Upload {
    /// (filename, bytes), in upload order.
    documents: Vec<(String, Vec<u8>)>,
    options: Option<String>,
    logo: Option<Vec<u8>>,
}

impl Upload {
    /// Exactly one `document`.
    fn single(&mut self) -> Result<(String, Vec<u8>), ApiError> {
        match self.documents.len() {
            1 => Ok(self.documents.remove(0)),
            0 => Err(ApiError::bad_request("Falta el archivo 'document' (PDF)")),
            n => Err(ApiError::bad_request(format!(
                "Se enviaron {n} documentos: para firmar varios usar POST /v1/sign/batch"
            ))),
        }
    }

    fn options(&self) -> Result<SignOptions, ApiError> {
        match self.options.as_deref().map(str::trim) {
            None | Some("") => Ok(SignOptions::default()),
            Some(json) => serde_json::from_str(json)
                .map_err(|e| ApiError::bad_request(format!("options: {e}"))),
        }
    }
}

/// Reads `document`/`documents` (repeatable), `options` and `logo`.
async fn read_upload(mut form: Multipart) -> Result<Upload, ApiError> {
    let mut up = Upload::default();
    while let Some(field) = form
        .next_field()
        .await
        .map_err(|e| ApiError::bad_request(format!("multipart inválido: {e}")))?
    {
        let name = field.name().unwrap_or_default().to_string();
        let filename = field.file_name().map(str::to_string);
        let bytes = field
            .bytes()
            .await
            .map_err(|e| ApiError::bad_request(format!("no se pudo leer '{name}': {e}")))?;
        match name.as_str() {
            "document" | "documents" => {
                let n = up.documents.len() + 1;
                up.documents.push((
                    filename
                        .filter(|f| !f.trim().is_empty())
                        .unwrap_or_else(|| format!("documento-{n}.pdf")),
                    bytes.to_vec(),
                ))
            }
            "options" => {
                up.options = Some(
                    String::from_utf8(bytes.to_vec())
                        .map_err(|_| ApiError::bad_request("options debe ser JSON en UTF-8"))?,
                )
            }
            "logo" => up.logo = Some(bytes.to_vec()),
            other => {
                return Err(ApiError::bad_request(format!(
                    "campo desconocido '{other}' (se aceptan document, documents, options y logo)"
                )));
            }
        }
    }
    Ok(up)
}

/// Certificate named in the options, or the client's only profile, or the default one.
fn certificate_for(state: &AppState, caller: &Caller, options: &SignOptions) -> String {
    if !options.certificate.is_empty() {
        return options.certificate.clone();
    }
    match caller {
        // A client allowed exactly one profile uses it without naming it.
        Caller::ApiClient(c) if c.certificates.len() == 1 && c.certificates[0] != "*" => {
            c.certificates[0].clone()
        }
        _ => state.default_certificate.clone().unwrap_or_default(),
    }
}

fn wants_json(headers: &HeaderMap) -> bool {
    headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|a| a.contains("application/json"))
}

/// `filename*` (RFC 6266) so accents survive.
fn content_disposition(filename: &str) -> HeaderValue {
    let ascii: String = filename
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._-[]() ".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    let encoded: String = filename
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"._-".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    HeaderValue::from_str(&format!(
        "attachment; filename=\"{ascii}\"; filename*=UTF-8''{encoded}"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static("attachment"))
}

#[instrument(skip_all, fields(filename = tracing::field::Empty))]
pub async fn sign(
    State(state): State<AppState>,
    Authenticated(caller): Authenticated,
    headers: HeaderMap,
    form: Multipart,
) -> Result<Response, ApiError> {
    let mut up = read_upload(form).await?;
    let (filename, document) = up.single()?;
    tracing::Span::current().record("filename", filename.as_str());
    let options = up.options()?;
    let request = SignRequest {
        document,
        filename,
        certificate_id: certificate_for(&state, &caller, &options),
        pin: options.pin.clone(),
        stamp: options.stamp(up.logo.take())?,
        watermark: options.watermark,
        timestamp: options.timestamp.unwrap_or(true),
    };
    let ctx = RequestContext {
        caller: caller.clone(),
        trace_id: current_trace_id(),
    };
    let size = request.document.len();
    let doc = match state.signing.sign(&ctx, request).await {
        Ok(doc) => doc,
        Err(e) => {
            let err = ApiError::from(e);
            state.metrics.sign_failed(caller.name(), err.kind);
            return Err(err);
        }
    };
    state
        .metrics
        .signed(caller.name(), doc.level(), doc.pages.len(), size);

    if wants_json(&headers) {
        return Ok(Json(SignResponse::from(doc)).into_response());
    }
    let mut res = (StatusCode::OK, doc.bytes.clone()).into_response();
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/pdf"),
    );
    h.insert(
        header::CONTENT_DISPOSITION,
        content_disposition(&doc.filename),
    );
    let meta = [
        ("x-signature-level", doc.level().to_string()),
        ("x-document-sha256", doc.sha256.clone()),
        (
            "x-signed-pages",
            doc.pages
                .iter()
                .map(usize::to_string)
                .collect::<Vec<_>>()
                .join(","),
        ),
        ("x-watermarked", doc.watermarked.to_string()),
    ];
    for (k, v) in meta {
        if let Ok(v) = HeaderValue::from_str(&v) {
            h.insert(k, v);
        }
    }
    Ok(res)
}

#[instrument(skip_all)]
pub async fn validate(
    State(state): State<AppState>,
    Authenticated(_caller): Authenticated,
    form: Multipart,
) -> Result<Json<ValidateResponse>, ApiError> {
    let (_, document) = read_upload(form).await?.single()?;
    let signatures: Vec<SignatureDto> = state
        .validation
        .validate(&document)
        .await?
        .into_iter()
        .map(SignatureDto::from)
        .collect();
    let valid = !signatures.is_empty() && signatures.iter().all(|s| s.valid);
    state.metrics.validated(valid);
    Ok(Json(ValidateResponse { valid, signatures }))
}

/// `POST /v1/sign/batch`: same certificate and options for every document.
///
/// Answers a ZIP with the signed PDFs and `resultado.json`, or JSON with `Accept: application/json`.
/// Documents that fail are listed with their error; if none could be signed the answer is an error.
#[instrument(skip_all, fields(documents = tracing::field::Empty))]
pub async fn sign_batch(
    State(state): State<AppState>,
    Authenticated(caller): Authenticated,
    headers: HeaderMap,
    form: Multipart,
) -> Result<Response, ApiError> {
    let mut up = read_upload(form).await?;
    if up.documents.is_empty() {
        return Err(ApiError::bad_request(
            "Faltan los archivos 'documents' (uno o más PDF)",
        ));
    }
    tracing::Span::current().record("documents", up.documents.len());
    let options = up.options()?;
    let request = BatchRequest {
        documents: std::mem::take(&mut up.documents),
        certificate_id: certificate_for(&state, &caller, &options),
        pin: options.pin.clone(),
        stamp: options.stamp(up.logo.take())?,
        watermark: options.watermark,
        timestamp: options.timestamp.unwrap_or(true),
    };
    let sizes: Vec<usize> = request.documents.iter().map(|(_, d)| d.len()).collect();
    let ctx = RequestContext {
        caller: caller.clone(),
        trace_id: current_trace_id(),
    };
    let result = state.signing.sign_batch(&ctx, request).await.map_err(|e| {
        let err = ApiError::from(e);
        state.metrics.sign_failed(caller.name(), err.kind);
        err
    })?;

    let mut items = Vec::with_capacity(result.items.len());
    for (item, size) in result.items.into_iter().zip(sizes) {
        match item.result {
            Ok(doc) => {
                state
                    .metrics
                    .signed(caller.name(), doc.level(), doc.pages.len(), size);
                items.push(BatchItemDto::signed(item.filename, doc));
            }
            Err(e) => {
                let err = ApiError::from(e);
                state.metrics.sign_failed(caller.name(), err.kind);
                items.push(BatchItemDto::failed(item.filename, &err));
            }
        }
    }
    let signed = items.iter().filter(|i| i.status == "signed").count();
    let failed = items.len() - signed;
    if signed == 0 {
        let detail = items
            .iter()
            .take(5)
            .map(|i| {
                format!(
                    "{}: {}",
                    i.filename,
                    i.error.as_ref().map_or("", |e| e.detail.as_str())
                )
            })
            .collect::<Vec<_>>()
            .join("; ");
        return Err(ApiError::new(
            StatusCode::UNPROCESSABLE_ENTITY,
            "batch_failed",
            "Ningún documento se pudo firmar",
            detail,
        ));
    }
    let trace_id = current_trace_id();

    let mut res = if wants_json(&headers) {
        items.iter_mut().for_each(BatchItemDto::inline_document);
        Json(BatchResponse {
            signed,
            failed,
            trace_id,
            documents: items,
        })
        .into_response()
    } else {
        let mut zip = ZipWriter::new(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs() as i64),
        );
        for item in &mut items {
            if let Some(pdf) = item.bytes.take() {
                item.signed_filename = Some(
                    zip.add(
                        item.signed_filename
                            .as_deref()
                            .unwrap_or("documento[F].pdf"),
                        &pdf,
                    ),
                );
            }
        }
        let manifest = BatchResponse {
            signed,
            failed,
            trace_id,
            documents: items,
        };
        let json = serde_json::to_vec_pretty(&manifest).unwrap_or_default();
        zip.add("resultado.json", &json);
        let mut res = (StatusCode::OK, zip.finish()).into_response();
        let h = res.headers_mut();
        h.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/zip"),
        );
        h.insert(
            header::CONTENT_DISPOSITION,
            content_disposition("firmados.zip"),
        );
        res
    };
    let h = res.headers_mut();
    for (k, v) in [("x-batch-signed", signed), ("x-batch-failed", failed)] {
        h.insert(k, HeaderValue::from(v));
    }
    Ok(res)
}

#[cfg(test)]
mod tests {
    #[test]
    fn percent_encode_matches_encode_uri_component() {
        // encodeURIComponent("Se detectó un DNIe 3.0, ok") in a browser:
        assert_eq!(
            super::percent_encode("Se detectó un DNIe 3.0, ok"),
            "Se%20detect%C3%B3%20un%20DNIe%203.0%2C%20ok"
        );
    }

    use super::*;

    #[test]
    fn disposition_keeps_accents_encoded() {
        let v = content_disposition("resolución[F].pdf");
        let s = v.to_str().unwrap();
        assert!(s.contains("filename=\"resoluci_n[F].pdf\""), "{s}");
        assert!(
            s.contains("filename*=UTF-8''resoluci%C3%B3n%5BF%5D.pdf"),
            "{s}"
        );
    }
}
