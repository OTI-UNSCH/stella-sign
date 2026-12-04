//! Signing use case: authorize, (optionally) watermark, place the stamps, sign, then add LTV.
//!
//! Each placement is its own PAdES signature in its own incremental revision; earlier
//! revisions (and earlier signatures) are never rewritten.

use std::sync::{Arc, LazyLock, Mutex};

use sha2::{Digest, Sha256};
use sign_domain::model::{AuditEntry, Caller, SignApproval};
use sign_domain::ports::{AuditLog, Clock, SignConfirmer, Signer, TimestamperFactory};
use sign_domain::{DomainError, Result};
use sign_pades::watermark::{self, Layer, Watermark};
use sign_pades::{PdfDocument, SignatureSpec, SigningTime, sign_pdf};
use sign_stamp::placement::{free_slot, rect_at};
use sign_stamp::{FontCatalog, Logo, StampLayout, StampStyle, StampText};
use sign_x509::ParsedCert;
use tracing::{Instrument, debug, info, info_span, instrument, warn};

use crate::{CertificateUseCases, ValidationUseCases};

/// Peru has no DST: fixed UTC-5.
pub const PERU_OFFSET_MINUTES: i32 = -300;

/// Largest PDF accepted, in bytes (the HTTP adapter enforces the same limit on the body).
pub const DEFAULT_MAX_DOCUMENT_BYTES: usize = 50 * 1024 * 1024;

/// Most placements accepted in one request.
pub const MAX_PLACEMENTS: usize = 50;

/// A page of the document.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PageRef {
    First,
    Last,
    /// 1-based.
    Number(usize),
}

impl PageRef {
    /// 0-based index, or an error if the document has no such page.
    pub fn index(self, total: usize) -> Result<usize> {
        match self {
            Self::First => Ok(0),
            Self::Last => Ok(total.saturating_sub(1)),
            Self::Number(n) if (1..=total).contains(&n) => Ok(n - 1),
            Self::Number(n) => Err(DomainError::invalid(format!(
                "La página {n} no existe: el documento tiene {total}"
            ))),
        }
    }
}

/// Where one signature goes.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Placement {
    pub page: PageRef,
    /// Top-left corner of the stamp as fractions of the displayed page (from the top-left);
    /// `None` = the next free slot of the page (bottom right first, never over another signature).
    pub position: Option<(f64, f64)>,
}

/// Logo of the stamp.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum LogoChoice {
    /// The configured logo.
    #[default]
    Default,
    /// No logo: text only.
    None,
    /// This PNG, for this request only.
    Custom(Vec<u8>),
}

/// Visible stamp options.
#[derive(Debug, Clone, Default)]
pub struct StampOptions {
    /// One signature per placement; empty = one signature in the next free slot of the default page.
    pub placements: Vec<Placement>,
    /// Signature reason; empty = "Firma Digital".
    pub reason: String,
    /// Signer's role (`cargo`), printed under the name.
    pub role: String,
    /// Font id from the catalog; `None` = default.
    pub font: Option<String>,
    /// pt; `None` = configured.
    pub font_size: Option<f64>,
    pub logo: LogoChoice,
}

/// A signing request, already authenticated by the inbound adapter.
#[derive(Debug, Clone, Default)]
pub struct SignRequest {
    pub document: Vec<u8>,
    pub filename: String,
    /// Certificate (server: profile id; agent: DNIe/Keychain/Windows id).
    pub certificate_id: String,
    /// PIN for the DNIe (agent); unused for server profiles.
    pub pin: String,
    pub stamp: StampOptions,
    /// `None` = configured default.
    pub watermark: Option<bool>,
    /// `false` skips the configured TSA (PAdES-B-B).
    pub timestamp: bool,
}

/// Who called and the trace to correlate the audit record with.
#[derive(Debug, Clone)]
pub struct RequestContext {
    pub caller: Caller,
    pub trace_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignerSummary {
    pub common_name: String,
    pub subject: String,
    pub issuer: String,
    /// Serial number in hex.
    pub serial: String,
}

#[derive(Debug, Clone)]
pub struct SignedDocument {
    pub filename: String,
    pub bytes: Vec<u8>,
    pub sha256: String,
    /// 1-based pages that got a stamp.
    pub pages: Vec<usize>,
    pub field_names: Vec<String>,
    pub watermarked: bool,
    /// PAdES-B-T.
    pub timestamped: bool,
    /// PAdES-B-LT.
    pub ltv: bool,
    pub signer: SignerSummary,
}

impl SignedDocument {
    /// PAdES baseline level reached.
    pub fn level(&self) -> &'static str {
        match (self.timestamped, self.ltv) {
            (_, true) => "PAdES-B-LT",
            (true, false) => "PAdES-B-T",
            _ => "PAdES-B-B",
        }
    }
}

/// Watermark settings from the configuration.
#[derive(Debug, Clone)]
pub struct WatermarkConfig {
    pub png: Vec<u8>,
    pub opacity: f64,
    pub scale: f64,
    pub layer: Layer,
    /// Applied when the request does not say.
    pub default_on: bool,
}

#[derive(Debug, Clone)]
pub struct SigningConfig {
    /// `stella-sign-server 0.1.0`: first part of the signature location.
    pub product: String,
    /// City printed in the signature location (`Ayacucho, Perú`).
    pub place: String,
    pub contact_info: String,
    /// RFC 3161 TSA; empty = PAdES-B-B.
    pub tsa_url: String,
    /// Default stamp logo (PNG); `None` = text only.
    pub logo: Option<Vec<u8>>,
    pub fonts: FontCatalog,
    /// pt
    pub font_size: f64,
    /// Stamp width in pt.
    pub stamp_width: f64,
    /// Page used when the request gives no placements.
    pub default_page: PageRef,
    pub watermark: Option<WatermarkConfig>,
    pub max_document_bytes: usize,
    /// Most documents in one batch.
    pub max_batch_documents: usize,
}

impl SigningConfig {
    /// Defaults for everything but the fonts.
    pub fn new(fonts: FontCatalog) -> Self {
        Self {
            product: concat!("stella-sign ", env!("CARGO_PKG_VERSION")).into(),
            place: String::new(),
            contact_info: String::new(),
            tsa_url: String::new(),
            logo: None,
            fonts,
            font_size: 6.5,
            stamp_width: 190.0,
            default_page: PageRef::Last,
            watermark: None,
            max_document_bytes: DEFAULT_MAX_DOCUMENT_BYTES,
            max_batch_documents: 100,
        }
    }
}

#[derive(Clone)]
pub struct SigningUseCases {
    pub certificates: CertificateUseCases,
    pub timestampers: Arc<dyn TimestamperFactory>,
    pub clock: Arc<dyn Clock>,
    /// For PAdES-B-LT (chains and revocation); `None` = no LTV.
    pub ltv: Option<ValidationUseCases>,
    /// Asks the user before a web page signs (agent); `None` = no confirmation.
    pub confirmer: Option<Arc<dyn SignConfirmer>>,
    pub audit: Option<Arc<dyn AuditLog>>,
    pub config: SigningConfig,
}

/// PNGs kept decoded: the configured logo and watermark, and custom logos sent again and again.
const KEPT_PNGS: usize = 16;

/// Decodes `png` once per content: the decoded logo also keeps its resampled, compressed sizes,
/// so the logo and the watermark are not decoded, resampled and deflated on every document.
fn decoded(png: &[u8]) -> Result<Arc<Logo>> {
    type Kept = Mutex<Vec<([u8; 32], Arc<Logo>)>>;
    static DECODED: LazyLock<Kept> = LazyLock::new(Mutex::default);
    let key: [u8; 32] = Sha256::digest(png).into();
    let mut kept = DECODED.lock().unwrap_or_else(|e| e.into_inner());
    if let Some((_, logo)) = kept.iter().find(|(k, _)| *k == key) {
        return Ok(logo.clone());
    }
    let logo = Arc::new(Logo::from_png(png)?);
    if kept.len() == KEPT_PNGS {
        kept.remove(0);
    }
    kept.push((key, logo.clone()));
    Ok(logo)
}

/// `{stem}[F].pdf`.
fn signed_filename(filename: &str) -> String {
    let path = std::path::Path::new(filename);
    let stem = path
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "documento".into());
    format!("{stem}[F].pdf")
}

/// First free `{prefix}N`.
fn next_name(prefix: &str, used: &[String]) -> String {
    (1..)
        .map(|n| format!("{prefix}{n}"))
        .find(|n| !used.contains(n))
        .expect("hay nombres libres")
}

fn check_document(document: &[u8], max: usize) -> Result<()> {
    if document.is_empty() {
        return Err(DomainError::invalid("document es requerido"));
    }
    if document.len() > max {
        return Err(DomainError::invalid(format!(
            "El documento supera el máximo de {} MB",
            max / (1024 * 1024)
        )));
    }
    if !document.starts_with(b"%PDF-") {
        return Err(DomainError::UnsupportedDocument(
            "El documento no es un PDF".into(),
        ));
    }
    Ok(())
}

fn check_options(certificate_id: &str, stamp: &StampOptions) -> Result<()> {
    if certificate_id.trim().is_empty() {
        return Err(DomainError::invalid("certificate es requerido"));
    }
    if stamp.placements.len() > MAX_PLACEMENTS {
        return Err(DomainError::invalid(format!(
            "Máximo {MAX_PLACEMENTS} firmas por documento"
        )));
    }
    for p in &stamp.placements {
        if let Some((x, y)) = p.position
            && !((0.0..=1.0).contains(&x) && (0.0..=1.0).contains(&y))
        {
            return Err(DomainError::invalid(
                "placements: x e y son fracciones de la página entre 0 y 1",
            ));
        }
    }
    if let Some(size) = stamp.font_size
        && !(4.0..=16.0).contains(&size)
    {
        return Err(DomainError::invalid("font_size debe estar entre 4 y 16 pt"));
    }
    Ok(())
}

/// A batch: the same certificate and stamp options for every document.
#[derive(Debug, Clone, Default)]
pub struct BatchRequest {
    /// (filename, PDF)
    pub documents: Vec<(String, Vec<u8>)>,
    pub certificate_id: String,
    pub pin: String,
    pub stamp: StampOptions,
    pub watermark: Option<bool>,
    pub timestamp: bool,
}

/// Outcome of one document of a batch.
#[derive(Debug)]
pub struct BatchItem {
    /// Original filename.
    pub filename: String,
    pub result: Result<SignedDocument>,
}

#[derive(Debug, Default)]
pub struct BatchResult {
    /// Same order as the request.
    pub items: Vec<BatchItem>,
}

impl BatchResult {
    pub fn signed(&self) -> usize {
        self.items.iter().filter(|i| i.result.is_ok()).count()
    }
    pub fn failed(&self) -> usize {
        self.items.len() - self.signed()
    }
}

/// Certificate opened (and, on the agent, approved by the user) once per request.
struct ReadySigner {
    signer: Box<dyn Signer>,
    leaf: ParsedCert,
}

/// Placements resolved against the document: (0-based page, position).
type Resolved = Vec<(usize, Option<(f64, f64)>)>;

impl SigningUseCases {
    /// Signs and records the attempt in the audit log, whatever the outcome.
    #[instrument(
        name = "sign_document",
        skip_all,
        fields(
            caller = ctx.caller.name(),
            certificate = %req.certificate_id,
            filename = %req.filename,
            bytes = req.document.len(),
            pages = tracing::field::Empty,
            pades_level = tracing::field::Empty,
        )
    )]
    pub async fn sign(&self, ctx: &RequestContext, req: SignRequest) -> Result<SignedDocument> {
        let mut audit = self.audit_entry(ctx, &req.certificate_id, &req.filename);
        let result = async {
            check_document(&req.document, self.config.max_document_bytes)?;
            check_options(&req.certificate_id, &req.stamp)?;
            self.authorize(ctx, &req.certificate_id)?;
            let pdf = PdfDocument::parse(&req.document)?;
            let placements = self.resolve(&req.stamp, &pdf)?;
            let ready = self
                .open_signer(ctx, &req.certificate_id, &req.pin, &req.filename, 1)
                .await;
            if let Ok(r) = &ready {
                audit.cert_subject = r.leaf.subject_rfc4514();
                audit.cert_serial = r.leaf.serial_hex();
            }
            self.sign_with(ctx, &req, pdf, placements, &ready?).await
        }
        .await;
        self.finish(audit, &result).await;
        result
    }

    /// Signs every document with one certificate load (one PIN, one user confirmation).
    ///
    /// Problems with the caller or the certificate reject the whole batch; problems with a
    /// document (not a PDF, missing page…) fail only that item. Every document is audited.
    #[instrument(
        name = "sign_batch",
        skip_all,
        fields(
            caller = ctx.caller.name(),
            certificate = %req.certificate_id,
            documents = req.documents.len(),
            signed = tracing::field::Empty,
            failed = tracing::field::Empty,
        )
    )]
    pub async fn sign_batch(&self, ctx: &RequestContext, req: BatchRequest) -> Result<BatchResult> {
        let max = self.config.max_batch_documents;
        let opened = async {
            if req.documents.is_empty() {
                return Err(DomainError::invalid("El lote no tiene documentos"));
            }
            if req.documents.len() > max {
                return Err(DomainError::invalid(format!(
                    "El lote supera el máximo de {max} documentos"
                )));
            }
            check_options(&req.certificate_id, &req.stamp)?;
            self.authorize(ctx, &req.certificate_id)?;
            let names: Vec<&str> = req.documents.iter().map(|(n, _)| n.as_str()).collect();
            let label = format!(
                "{} documentos: {}{}",
                names.len(),
                names.iter().take(5).copied().collect::<Vec<_>>().join(", "),
                if names.len() > 5 { ", …" } else { "" }
            );
            self.open_signer(ctx, &req.certificate_id, &req.pin, &label, names.len())
                .await
        }
        .await;
        let ready = match opened {
            Ok(r) => r,
            Err(e) => {
                for (filename, _) in &req.documents {
                    let mut audit = self.audit_entry(ctx, &req.certificate_id, filename);
                    audit.error = e.to_string();
                    self.record(audit).await;
                }
                warn!(error = %e, "lote rechazado");
                return Err(e);
            }
        };

        let mut out = BatchResult::default();
        for (index, (filename, document)) in req.documents.into_iter().enumerate() {
            let one = SignRequest {
                document,
                filename: filename.clone(),
                certificate_id: req.certificate_id.clone(),
                pin: String::new(),
                stamp: req.stamp.clone(),
                watermark: req.watermark,
                timestamp: req.timestamp,
            };
            let mut audit = self.audit_entry(ctx, &req.certificate_id, &filename);
            audit.cert_subject = ready.leaf.subject_rfc4514();
            audit.cert_serial = ready.leaf.serial_hex();
            let result = async {
                check_document(&one.document, self.config.max_document_bytes)?;
                let pdf = PdfDocument::parse(&one.document)?;
                let placements = self.resolve(&one.stamp, &pdf)?;
                self.sign_with(ctx, &one, pdf, placements, &ready).await
            }
            .instrument(info_span!("batch_item", index, filename = %filename))
            .await;
            self.finish(audit, &result).await;
            out.items.push(BatchItem { filename, result });
        }
        let span = tracing::Span::current();
        span.record("signed", out.signed());
        span.record("failed", out.failed());
        info!(signed = out.signed(), failed = out.failed(), "lote firmado");
        Ok(out)
    }

    fn audit_entry(
        &self,
        ctx: &RequestContext,
        certificate_id: &str,
        filename: &str,
    ) -> AuditEntry {
        AuditEntry {
            time: self.clock.now_unix(),
            caller: ctx.caller.name().to_string(),
            certificate_id: certificate_id.to_string(),
            filename: filename.to_string(),
            trace_id: ctx.trace_id.clone(),
            ..Default::default()
        }
    }

    async fn record(&self, audit: AuditEntry) {
        if let Some(log) = &self.audit
            && let Err(e) = log.record(audit).await
        {
            warn!(error = %e, "no se pudo escribir la auditoría");
        }
    }

    /// Logs the outcome and writes its audit record.
    async fn finish(&self, mut audit: AuditEntry, result: &Result<SignedDocument>) {
        match result {
            Ok(doc) => {
                let span = tracing::Span::current();
                span.record("pages", doc.pages.len());
                span.record("pades_level", doc.level());
                audit.success = true;
                audit.pages = doc.pages.len();
                audit.sha256.clone_from(&doc.sha256);
                info!(
                    filename = %audit.filename,
                    pages = doc.pages.len(),
                    pades_level = doc.level(),
                    watermarked = doc.watermarked,
                    sha256 = %doc.sha256,
                    "documento firmado"
                );
            }
            Err(e) => {
                audit.error = e.to_string();
                warn!(filename = %audit.filename, error = %e, "firma rechazada o fallida");
            }
        }
        self.record(audit).await;
    }

    fn authorize(&self, ctx: &RequestContext, certificate_id: &str) -> Result<()> {
        if let Caller::ApiClient(client) = &ctx.caller
            && !client.may_use(certificate_id)
        {
            return Err(DomainError::forbidden(format!(
                "El sistema '{}' no tiene permiso para firmar con '{}'",
                client.id, certificate_id
            )));
        }
        Ok(())
    }

    /// Placements resolved against `pdf` (or the default page's next free slot).
    fn resolve(&self, stamp: &StampOptions, pdf: &PdfDocument) -> Result<Resolved> {
        let total = pdf.page_count();
        if stamp.placements.is_empty() {
            return Ok(vec![(self.config.default_page.index(total)?, None)]);
        }
        stamp
            .placements
            .iter()
            .map(|p| Ok((p.page.index(total)?, p.position)))
            .collect()
    }

    /// Loads the certificate, checks it is valid now and, for web pages on the agent, asks the user.
    async fn open_signer(
        &self,
        ctx: &RequestContext,
        certificate_id: &str,
        pin: &str,
        what: &str,
        documents: usize,
    ) -> Result<ReadySigner> {
        let signer = self
            .certificates
            .signer(certificate_id, pin)
            .instrument(info_span!("load_signer"))
            .await?;
        let leaf = ParsedCert::from_der(&signer.certificate_chain()[0].0)?;
        if !leaf.is_valid_at(self.clock.now_unix()) {
            return Err(DomainError::forbidden(
                "El certificado de firma está vencido o aún no es válido",
            ));
        }
        if let (Caller::WebOrigin(origin), Some(confirmer)) = (&ctx.caller, &self.confirmer) {
            let approval = SignApproval {
                origin: origin.clone(),
                filename: what.to_string(),
                certificate: leaf.common_name(),
                documents,
            };
            let approved = confirmer
                .confirm(&approval)
                .instrument(info_span!("user_confirmation"))
                .await?;
            if !approved {
                return Err(DomainError::forbidden("El usuario rechazó la firma"));
            }
        }
        Ok(ReadySigner { signer, leaf })
    }

    /// Watermark, stamps, signatures and LTV for one document (already parsed) with an opened signer.
    async fn sign_with(
        &self,
        ctx: &RequestContext,
        req: &SignRequest,
        pdf: PdfDocument,
        placements: Resolved,
        ready: &ReadySigner,
    ) -> Result<SignedDocument> {
        let pages: Vec<usize> = placements.iter().map(|(i, _)| i + 1).collect();
        let font = self.config.fonts.get(req.stamp.font.as_deref())?;

        // Watermark goes first: it changes the pages, the signatures must cover it.
        let (current, watermarked) = self.watermark(req, &pdf)?;
        let pdf = if watermarked {
            PdfDocument::parse(&current)?
        } else {
            pdf
        };
        let time = SigningTime {
            unix: self.clock.now_unix(),
            utc_offset_minutes: PERU_OFFSET_MINUTES,
        };
        let leaf = &ready.leaf;
        let (signed, field_names, timestamped) = self
            .stamp_and_sign(
                &ctx.caller,
                req,
                &pdf,
                current,
                &placements,
                font,
                leaf,
                ready.signer.as_ref(),
                time,
            )
            .await?;
        let (signed, ltv) = self.add_ltv(signed, timestamped).await;

        Ok(SignedDocument {
            filename: signed_filename(&req.filename),
            sha256: hex::encode(Sha256::digest(&signed)),
            bytes: signed,
            pages,
            field_names,
            watermarked,
            timestamped,
            ltv,
            signer: SignerSummary {
                common_name: leaf.common_name(),
                subject: leaf.subject_human(),
                issuer: leaf.issuer_human(),
                serial: leaf.serial_hex(),
            },
        })
    }

    #[instrument(name = "watermark", skip_all, fields(applied = tracing::field::Empty))]
    fn watermark(&self, req: &SignRequest, pdf: &PdfDocument) -> Result<(Vec<u8>, bool)> {
        let config = self.config.watermark.as_ref();
        let wanted = req
            .watermark
            .unwrap_or_else(|| config.is_some_and(|c| c.default_on));
        let original = || (req.document.clone(), false);
        if !wanted {
            return Ok(original());
        }
        let Some(config) = config else {
            if req.watermark == Some(true) {
                return Err(DomainError::invalid(
                    "La marca de agua no está configurada en este firmador",
                ));
            }
            return Ok(original());
        };
        if pdf.signature_fields().iter().any(|f| f.value.is_some()) {
            // Explicit request on a signed PDF is an error; the default just skips it.
            if req.watermark == Some(true) {
                return Err(DomainError::invalid(
                    "El PDF ya tiene firmas: no se puede agregar la marca de agua sin invalidarlas",
                ));
            }
            debug!("PDF ya firmado: se omite la marca de agua");
            return Ok(original());
        }
        let logo = decoded(&config.png)?;
        let page = pdf.geometry(0);
        let (w, h) = watermark::display_size(
            (logo.width, logo.height),
            page.width.min(page.height),
            page.width.max(page.height),
            config.scale,
        );
        let wm = Watermark {
            image: logo.to_image(w, h),
            opacity: config.opacity,
            scale: config.scale,
            layer: config.layer,
        };
        let out = watermark::apply(&req.document, &wm, &[])?;
        tracing::Span::current().record("applied", true);
        Ok((out, true))
    }

    fn logo_for(&self, req: &SignRequest) -> Result<Option<Arc<Logo>>> {
        match &req.stamp.logo {
            LogoChoice::None => Ok(None),
            // The client sent it: a bad PNG is its error.
            LogoChoice::Custom(png) => decoded(png).map(Some),
            LogoChoice::Default => Ok(self.config.logo.as_ref().and_then(|png| {
                decoded(png)
                    .inspect_err(
                        |e| warn!(error = %e, "logo configurado inválido; se firma sin logo"),
                    )
                    .ok()
            })),
        }
    }

    /// PAdES `/Location`: `<product>, <place> | <caller>`.
    fn location(&self, caller: &Caller) -> String {
        let base = [self.config.product.as_str(), self.config.place.as_str()]
            .into_iter()
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join(", ");
        format!("{base} | {}", caller.name())
    }

    #[allow(clippy::too_many_arguments)]
    async fn stamp_and_sign(
        &self,
        caller: &Caller,
        req: &SignRequest,
        pdf: &PdfDocument,
        mut current: Vec<u8>,
        placements: &[(usize, Option<(f64, f64)>)],
        font: &sign_stamp::FontFamily,
        leaf: &ParsedCert,
        signer: &dyn Signer,
        time: SigningTime,
    ) -> Result<(Vec<u8>, Vec<String>, bool)> {
        let reason = if req.stamp.reason.trim().is_empty() {
            "Firma Digital".to_string()
        } else {
            req.stamp.reason.trim().to_string()
        };
        let logo = self.logo_for(req)?;
        let style = StampStyle {
            font,
            font_size: req.stamp.font_size.unwrap_or(self.config.font_size),
            width: self.config.stamp_width,
            logo: logo.as_deref(),
        };
        let text = StampText {
            signer: leaf.common_name(),
            role: req.stamp.role.clone(),
            reason: reason.clone(),
            time: Some(time),
        };
        let layout = StampLayout::new(&text, &style);

        // Rects are decided up front so automatic slots avoid each other and existing signatures.
        let mut rects: Vec<[f64; 4]> = Vec::with_capacity(placements.len());
        for &(page, position) in placements {
            let taken: Vec<[f64; 4]> = placements
                .iter()
                .zip(&rects)
                .filter(|((p, _), _)| *p == page)
                .map(|(_, r)| *r)
                .collect();
            let (x, y) = position
                .unwrap_or_else(|| free_slot(pdf, page, layout.width, layout.height, &taken));
            rects.push(rect_at(pdf, page, x, y, layout.width, layout.height));
        }

        let timestamper = if req.timestamp && !self.config.tsa_url.is_empty() {
            Some(self.timestampers.for_url(&self.config.tsa_url)?)
        } else {
            None
        };
        let location = self.location(caller);
        let mut used: Vec<String> = pdf.signature_fields().into_iter().map(|f| f.name).collect();
        let mut field_names = Vec::with_capacity(placements.len());
        for (&(page, _), rect) in placements.iter().zip(&rects) {
            let field_name = next_name("FirmaDigital", &used);
            used.push(field_name.clone());
            let spec = SignatureSpec {
                field_name: field_name.clone(),
                page_index: page,
                rect: *rect,
                appearance: layout.render(&style, pdf.geometry(page).rotate),
                reason: reason.clone(),
                location: location.clone(),
                contact_info: self.config.contact_info.clone(),
                time,
            };
            current = sign_pdf(&current, &spec, signer, timestamper.as_deref())
                .instrument(info_span!("sign_placement", page = page + 1, field = %field_name))
                .await?;
            field_names.push(field_name);
        }
        Ok((current, field_names, timestamper.is_some()))
    }

    /// PAdES-B-LT when there is a timestamp and the validation info is complete; otherwise B-T.
    async fn add_ltv(&self, signed: Vec<u8>, timestamped: bool) -> (Vec<u8>, bool) {
        let Some(validation) = self.ltv.as_ref().filter(|_| timestamped) else {
            return (signed, false);
        };
        let span = info_span!("ltv");
        async {
            match sign_pades::ltv::add_ltv(&signed, &validation.context().await).await {
                Ok((with_dss, report)) if report.complete => {
                    info!(
                        certs = report.certs,
                        ocsp = report.ocsps,
                        crl = report.crls,
                        "LTV agregado"
                    );
                    (with_dss, true)
                }
                Ok((_, report)) => {
                    warn!(problems = %report.problems.join("; "), "LTV incompleto; se entrega PAdES-B-T");
                    (signed, false)
                }
                Err(e) => {
                    warn!(error = %e, "no se pudo agregar LTV; se entrega PAdES-B-T");
                    (signed, false)
                }
            }
        }
        .instrument(span)
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn page_refs() {
        assert_eq!(PageRef::First.index(3).unwrap(), 0);
        assert_eq!(PageRef::Last.index(3).unwrap(), 2);
        assert_eq!(PageRef::Number(2).index(3).unwrap(), 1);
        assert!(PageRef::Number(4).index(3).is_err());
        assert!(PageRef::Number(0).index(3).is_err());
    }

    #[test]
    fn signed_names() {
        assert_eq!(signed_filename("oficio.pdf"), "oficio[F].pdf");
        assert_eq!(signed_filename(""), "documento[F].pdf");
        assert_eq!(
            next_name("FirmaDigital", &["FirmaDigital1".into()]),
            "FirmaDigital2"
        );
    }
}
