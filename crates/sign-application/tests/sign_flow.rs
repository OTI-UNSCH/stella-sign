//! Sign → validate with the test PKI (`testdata/test/pki`), no network.

use std::sync::{Arc, Mutex};

use sign_application::{
    BatchRequest, CertificateUseCases, Font, FontCatalog, FontFamily, LogoChoice, PageRef,
    Placement, RequestContext, SignRequest, SigningConfig, SigningUseCases, StampOptions,
    ValidationUseCases, WatermarkConfig, WatermarkLayer,
};
use sign_domain::model::{
    ApiClient, AuditEntry, Caller, CertificateDer, CertificateInfo, SignApproval, TrustedIssuers,
};
use sign_domain::ports::{
    AuditLog, BoxFuture, CertificateStore, Clock, SignConfirmer, Signer, Timestamper,
    TimestamperFactory, TrustList,
};
use sign_domain::{DomainError, Result};
use sign_pades::PdfDocument;
use sign_pkcs12::{Pkcs12Profile, Pkcs12Store};

const ROOT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../testdata/test/pki");
const REPO: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");

struct Now;
impl Clock for Now {
    fn now_unix(&self) -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }
    fn current_year(&self) -> i32 {
        2026
    }
}

struct NoTsl;
impl TrustList for NoTsl {
    fn trusted_issuers(&self) -> BoxFuture<'_, Arc<TrustedIssuers>> {
        Box::pin(async { Arc::new(TrustedIssuers::default()) })
    }
}

struct NoTsa;
impl TimestamperFactory for NoTsa {
    fn for_url(&self, _url: &str) -> Result<Box<dyn Timestamper>> {
        Err(DomainError::unavailable("sin TSA en pruebas"))
    }
}

#[derive(Default)]
struct MemoryAudit(Mutex<Vec<AuditEntry>>);
impl AuditLog for MemoryAudit {
    fn record(&self, entry: AuditEntry) -> BoxFuture<'_, Result<()>> {
        self.0.lock().unwrap().push(entry);
        Box::pin(async { Ok(()) })
    }
}

struct Answer(bool);
impl SignConfirmer for Answer {
    fn confirm<'a>(&'a self, _a: &'a SignApproval) -> BoxFuture<'a, Result<bool>> {
        let yes = self.0;
        Box::pin(async move { Ok(yes) })
    }
}

fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap()
}

fn save(name: &str, bytes: &[u8]) {
    let dir = format!("{REPO}/target/test-out");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(format!("{dir}/{name}"), bytes).unwrap();
}

fn font(file: &str) -> Font {
    Font::from_ttf(read(&format!("{REPO}/assets/fonts/{file}"))).unwrap()
}

fn fonts() -> FontCatalog {
    FontCatalog::new(
        vec![
            FontFamily {
                id: "liberation-sans".into(),
                regular: font("LiberationSans-Regular.ttf"),
                bold: Some(font("LiberationSans-Bold.ttf")),
            },
            FontFamily {
                id: "roboto".into(),
                regular: font("Roboto-Regular.ttf"),
                bold: None,
            },
            FontFamily {
                id: "agency-fb".into(),
                regular: font("AgencyFB-Regular.ttf"),
                bold: Some(font("AgencyFB-Bold.ttf")),
            },
        ],
        "liberation-sans",
    )
    .unwrap()
}

fn validation() -> ValidationUseCases {
    let root = sign_pades::validate::certificates_from(&read(&format!("{ROOT}/root-ca.pem")));
    ValidationUseCases {
        trust: Arc::new(NoTsl),
        extra_anchors: root.into_iter().map(CertificateDer).collect(),
        network: None,
        clock: Arc::new(Now),
    }
}

fn signing(audit: Arc<MemoryAudit>, confirmer: Option<Arc<dyn SignConfirmer>>) -> SigningUseCases {
    let profile =
        Pkcs12Profile::open("unsch", &read(&format!("{ROOT}/fir.p12")), "prueba123").unwrap();
    let store = Pkcs12Store::new(vec![profile], Arc::new(Now));
    SigningUseCases {
        certificates: CertificateUseCases::new(vec![Arc::new(store)], Arc::new(NoTsl)),
        timestampers: Arc::new(NoTsa),
        clock: Arc::new(Now),
        ltv: None,
        confirmer,
        audit: Some(audit),
        config: SigningConfig {
            place: "Ayacucho, Perú".into(),
            logo: Some(read(&format!("{REPO}/assets/logo.png"))),
            watermark: Some(WatermarkConfig {
                png: read(&format!("{REPO}/assets/watermark.png")),
                opacity: 0.1,
                scale: 0.6,
                layer: WatermarkLayer::Over,
                default_on: true,
            }),
            ..SigningConfig::new(fonts())
        },
    }
}

fn client(certs: &[&str]) -> RequestContext {
    RequestContext {
        caller: Caller::ApiClient(ApiClient {
            id: "sga".into(),
            name: "Sistema de Gestión Académica".into(),
            certificates: certs.iter().map(|c| c.to_string()).collect(),
        }),
        trace_id: "0af7651916cd43dd8448eb211c80319c".into(),
    }
}

fn request() -> SignRequest {
    SignRequest {
        document: read(&format!("{REPO}/testdata/pdf/vertical.pdf")),
        filename: "constancia.pdf".into(),
        certificate_id: "unsch".into(),
        stamp: StampOptions {
            reason: "Constancia de estudios".into(),
            role: "Jefe de la Oficina de Registro".into(),
            ..Default::default()
        },
        timestamp: true,
        ..Default::default()
    }
}

fn disjoint(a: &[f64; 4], b: &[f64; 4]) -> bool {
    a[2] <= b[0] || b[2] <= a[0] || a[3] <= b[1] || b[3] <= a[1]
}

#[tokio::test]
async fn two_signers_never_overlap_and_both_validate() {
    let audit = Arc::new(MemoryAudit::default());
    let uc = signing(audit.clone(), None);
    let doc = uc.sign(&client(&["unsch"]), request()).await.unwrap();
    assert_eq!(doc.filename, "constancia[F].pdf");
    assert!(doc.watermarked);
    assert_eq!(doc.level(), "PAdES-B-B");
    assert_eq!(doc.field_names, vec!["FirmaDigital1"]);

    let sigs = validation().validate(&doc.bytes).await.unwrap();
    assert_eq!(sigs.len(), 1);
    assert!(sigs[0].check.valid(), "{:?}", sigs[0].check.problems);
    assert!(sigs[0].check.trusted, "{:?}", sigs[0].check.problems);
    assert_eq!(
        sigs[0].info.reason.as_deref(),
        Some("Constancia de estudios")
    );

    // Second signer, another font: next free slot, first signature still valid,
    // default watermark skipped (the PDF is already signed).
    let mut second = request();
    second.document = doc.bytes.clone();
    second.stamp.font = Some("roboto".into());
    let doc2 = uc.sign(&client(&["*"]), second).await.unwrap();
    assert!(!doc2.watermarked);
    assert_eq!(doc2.field_names, vec!["FirmaDigital2"]);
    let sigs = validation().validate(&doc2.bytes).await.unwrap();
    assert_eq!(sigs.len(), 2);
    assert!(sigs.iter().all(|s| s.check.valid()));
    let rects = PdfDocument::parse(&doc2.bytes).unwrap().signature_rects(0);
    assert_eq!(rects.len(), 2);
    assert!(disjoint(&rects[0], &rects[1]), "se solapan: {rects:?}");
    save("two-signers.pdf", &doc2.bytes);

    let entries = audit.0.lock().unwrap();
    assert_eq!(entries.len(), 2);
    assert!(entries[0].success && entries[0].sha256 == doc.sha256);
    assert_eq!(entries[0].trace_id, "0af7651916cd43dd8448eb211c80319c");
}

#[tokio::test]
async fn several_placements_in_one_request() {
    let uc = signing(Arc::new(MemoryAudit::default()), None);
    let mut req = request();
    req.watermark = Some(false);
    req.stamp.logo = LogoChoice::None;
    req.stamp.placements = vec![
        Placement {
            page: PageRef::First,
            position: Some((0.05, 0.05)),
        },
        Placement {
            page: PageRef::Last,
            position: None,
        },
        Placement {
            page: PageRef::Number(1),
            position: None,
        },
    ];
    let doc = uc.sign(&client(&["*"]), req).await.unwrap();
    assert_eq!(
        doc.field_names,
        vec!["FirmaDigital1", "FirmaDigital2", "FirmaDigital3"]
    );
    let pdf = PdfDocument::parse(&doc.bytes).unwrap();
    let rects = pdf.signature_rects(0);
    assert_eq!(rects.len(), 3);
    for (i, a) in rects.iter().enumerate() {
        for b in &rects[i + 1..] {
            assert!(disjoint(a, b), "se solapan: {rects:?}");
        }
    }
    // Explicit position: top-left corner of the A4 page.
    assert!(
        rects.iter().any(|r| r[0] < 40.0 && r[3] > 790.0),
        "{rects:?}"
    );
    // The font files are embedded once and reused by the later signatures.
    let embedded = pdf
        .doc
        .objects
        .values()
        .filter(|o| o.as_dict().is_ok_and(|d| d.has(b"StellaFontId")))
        .count();
    assert_eq!(embedded, 2, "regular + bold, una sola vez");
    let sigs = validation().validate(&doc.bytes).await.unwrap();
    assert!(sigs.len() == 3 && sigs.iter().all(|s| s.check.valid()));
    save("three-placements.pdf", &doc.bytes);
}

#[tokio::test]
async fn the_logo_is_embedded_once_for_every_stamp() {
    let uc = signing(Arc::new(MemoryAudit::default()), None);
    let mut req = request();
    req.watermark = Some(false);
    req.stamp.placements = (0..3)
        .map(|_| Placement {
            page: PageRef::First,
            position: None,
        })
        .collect();
    let doc = uc.sign(&client(&["*"]), req).await.unwrap();
    let pdf = PdfDocument::parse(&doc.bytes).unwrap();
    let logos = pdf
        .doc
        .objects
        .values()
        .filter(|o| o.as_stream().is_ok_and(|s| s.dict.has(b"StellaImageId")))
        .count();
    assert_eq!(logos, 1, "un solo XObject del logo para las tres firmas");
    let sigs = validation().validate(&doc.bytes).await.unwrap();
    assert!(sigs.len() == 3 && sigs.iter().all(|s| s.check.valid()));
}

#[tokio::test]
async fn custom_logo_and_font_size() {
    let uc = signing(Arc::new(MemoryAudit::default()), None);
    let mut req = request();
    req.stamp.logo = LogoChoice::Custom(read(&format!("{REPO}/assets/watermark.png")));
    req.stamp.font_size = Some(9.0);
    let doc = uc.sign(&client(&["*"]), req).await.unwrap();
    assert!(
        validation().validate(&doc.bytes).await.unwrap()[0]
            .check
            .valid()
    );
}

#[tokio::test]
async fn rejects_bad_requests() {
    let audit = Arc::new(MemoryAudit::default());
    let uc = signing(audit.clone(), None);
    let err = uc
        .sign(&client(&["rectorado"]), request())
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::Forbidden(_)), "{err}");

    let mut req = request();
    req.stamp.font = Some("comic-sans".into());
    let err = uc.sign(&client(&["*"]), req).await.unwrap_err();
    assert!(err.to_string().contains("comic-sans"), "{err}");

    let mut req = request();
    req.stamp.placements = vec![Placement {
        page: PageRef::Number(9),
        position: None,
    }];
    assert!(uc.sign(&client(&["*"]), req).await.is_err());

    let mut req = request();
    req.stamp.placements = vec![Placement {
        page: PageRef::First,
        position: Some((1.5, 0.2)),
    }];
    assert!(matches!(
        uc.sign(&client(&["*"]), req).await.unwrap_err(),
        DomainError::InvalidParams(_)
    ));

    let mut req = request();
    req.stamp.logo = LogoChoice::Custom(b"no es png".to_vec());
    assert!(uc.sign(&client(&["*"]), req).await.is_err());

    let mut req = request();
    req.document = b"hola".to_vec();
    assert!(uc.sign(&client(&["*"]), req).await.is_err());

    let signed = uc.sign(&client(&["unsch"]), request()).await.unwrap();
    let mut again = request();
    again.document = signed.bytes;
    again.watermark = Some(true);
    let err = uc.sign(&client(&["unsch"]), again).await.unwrap_err();
    assert!(matches!(err, DomainError::InvalidParams(_)), "{err}");
}

#[tokio::test]
async fn web_origin_needs_the_users_approval() {
    let origin = RequestContext {
        caller: Caller::WebOrigin("https://intranet.unsch.edu.pe".into()),
        trace_id: String::new(),
    };
    let audit = Arc::new(MemoryAudit::default());
    let rejected = signing(audit.clone(), Some(Arc::new(Answer(false))));
    let err = rejected.sign(&origin, request()).await.unwrap_err();
    assert_eq!(err.to_string(), "El usuario rechazó la firma");
    let approved = signing(audit, Some(Arc::new(Answer(true))));
    assert!(approved.sign(&origin, request()).await.is_ok());
}

/// Counts how many times the certificate is opened.
struct Counting {
    inner: Pkcs12Store,
    opened: Arc<Mutex<usize>>,
}

impl sign_domain::ports::CertificateStore for Counting {
    fn name(&self) -> &'static str {
        "counting"
    }
    fn list<'a>(
        &'a self,
        can: &'a str,
    ) -> BoxFuture<'a, Result<Vec<sign_domain::model::CertificateInfo>>> {
        self.inner.list(can)
    }
    fn find<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<CertificateDer>>> {
        self.inner.find(id)
    }
    fn signer<'a>(
        &'a self,
        id: &'a str,
        pin: &'a str,
    ) -> BoxFuture<'a, Result<Option<Box<dyn sign_domain::ports::Signer>>>> {
        *self.opened.lock().unwrap() += 1;
        self.inner.signer(id, pin)
    }
}

#[derive(Default)]
struct CountingConfirmer(Mutex<Vec<SignApproval>>);
impl SignConfirmer for CountingConfirmer {
    fn confirm<'a>(&'a self, a: &'a SignApproval) -> BoxFuture<'a, Result<bool>> {
        self.0.lock().unwrap().push(a.clone());
        Box::pin(async { Ok(true) })
    }
}

#[tokio::test]
async fn batch_opens_the_certificate_once_and_isolates_failures() {
    let audit = Arc::new(MemoryAudit::default());
    let confirmer = Arc::new(CountingConfirmer::default());
    let mut uc = signing(audit.clone(), Some(confirmer.clone()));
    let opened = Arc::new(Mutex::new(0));
    let profile =
        Pkcs12Profile::open("unsch", &read(&format!("{ROOT}/fir.p12")), "prueba123").unwrap();
    uc.certificates = CertificateUseCases::new(
        vec![Arc::new(Counting {
            inner: Pkcs12Store::new(vec![profile], Arc::new(Now)),
            opened: opened.clone(),
        })],
        Arc::new(NoTsl),
    );
    let pdf = read(&format!("{REPO}/testdata/pdf/vertical.pdf"));
    let origin = RequestContext {
        caller: Caller::WebOrigin("https://intranet.unsch.edu.pe".into()),
        trace_id: "t".into(),
    };
    let batch = BatchRequest {
        documents: vec![
            ("a.pdf".into(), pdf.clone()),
            ("roto.pdf".into(), b"no soy pdf".to_vec()),
            ("b.pdf".into(), pdf.clone()),
            ("danado.pdf".into(), b"%PDF-1.7 truncado".to_vec()),
        ],
        certificate_id: "unsch".into(),
        stamp: StampOptions {
            reason: "Firma en lote".into(),
            font: Some("roboto".into()),
            ..Default::default()
        },
        timestamp: true,
        ..Default::default()
    };
    let res = uc.sign_batch(&origin, batch).await.unwrap();
    assert_eq!((res.signed(), res.failed()), (2, 2));
    assert!(res.items[0].result.is_ok() && res.items[2].result.is_ok());
    assert!(matches!(
        res.items[1].result,
        Err(DomainError::UnsupportedDocument(_))
    ));
    assert_eq!(*opened.lock().unwrap(), 1, "el certificado se abre una vez");
    let approvals = confirmer.0.lock().unwrap().clone();
    assert_eq!(approvals.len(), 1, "una sola confirmación");
    assert_eq!(approvals[0].documents, 4);
    assert!(approvals[0].filename.starts_with("4 documentos: a.pdf"));
    let entries = audit.0.lock().unwrap().clone();
    assert_eq!(entries.len(), 4);
    assert_eq!(entries.iter().filter(|e| e.success).count(), 2);
    for item in res.items.iter().filter_map(|i| i.result.as_ref().ok()) {
        let sigs = validation().validate(&item.bytes).await.unwrap();
        assert!(sigs.len() == 1 && sigs[0].check.valid());
    }
}

#[tokio::test]
async fn batch_rejected_as_a_whole_for_caller_or_limit_problems() {
    let audit = Arc::new(MemoryAudit::default());
    let mut uc = signing(audit.clone(), None);
    let pdf = read(&format!("{REPO}/testdata/pdf/vertical.pdf"));
    let batch = |n: usize| BatchRequest {
        documents: (0..n).map(|i| (format!("{i}.pdf"), pdf.clone())).collect(),
        certificate_id: "unsch".into(),
        timestamp: true,
        ..Default::default()
    };
    let err = uc
        .sign_batch(&client(&["rectorado"]), batch(3))
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::Forbidden(_)));
    // Every document of the rejected batch is audited as failed.
    assert_eq!(
        audit
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|e| !e.success)
            .count(),
        3
    );
    uc.config.max_batch_documents = 2;
    assert!(uc.sign_batch(&client(&["*"]), batch(3)).await.is_err());
    assert!(uc.sign_batch(&client(&["*"]), batch(0)).await.is_err());
}

#[tokio::test]
async fn horizontal_page_two_automatic_signers() {
    let uc = signing(Arc::new(MemoryAudit::default()), None);
    let mut req = request();
    req.document = read(&format!("{REPO}/testdata/pdf/horizontal.pdf"));
    let first = uc.sign(&client(&["*"]), req.clone()).await.unwrap();
    req.document = first.bytes;
    req.stamp.font = Some("agency-fb".into());
    let second = uc.sign(&client(&["*"]), req).await.unwrap();
    let rects = PdfDocument::parse(&second.bytes)
        .unwrap()
        .signature_rects(0);
    // Same bottom row, right to left, as the green guides of horizontal.pdf.
    assert_eq!(rects.len(), 2);
    assert!(
        (rects[0][0] - 624.0).abs() < 0.01 && (rects[1][0] - 428.0).abs() < 0.01,
        "{rects:?}"
    );
    let sigs = validation().validate(&second.bytes).await.unwrap();
    assert!(sigs.len() == 2 && sigs.iter().all(|s| s.check.valid()));
    save("horizontal-two-signers.pdf", &second.bytes);
}

/// A best-effort source (like the DNIe) that always fails with `error`.
struct FailingStore(DomainError);
impl CertificateStore for FailingStore {
    fn name(&self) -> &'static str {
        "DNIe"
    }
    fn best_effort(&self) -> bool {
        true
    }
    fn list<'a>(&'a self, _can: &'a str) -> BoxFuture<'a, Result<Vec<CertificateInfo>>> {
        Box::pin(async move { Err(self.0.clone()) })
    }
    fn find<'a>(&'a self, _id: &'a str) -> BoxFuture<'a, Result<Option<CertificateDer>>> {
        Box::pin(async { Ok(None) })
    }
    fn signer<'a>(
        &'a self,
        _id: &'a str,
        _pin: &'a str,
    ) -> BoxFuture<'a, Result<Option<Box<dyn Signer>>>> {
        Box::pin(async { Ok(None) })
    }
}

#[tokio::test]
async fn unsupported_card_becomes_a_notice_and_missing_reader_stays_silent() {
    let uc = CertificateUseCases::new(
        vec![
            Arc::new(FailingStore(DomainError::unsupported_card(
                "DNIe 3.0 no soportado",
            ))),
            Arc::new(FailingStore(DomainError::unavailable(
                "No se detectó ningún lector",
            ))),
        ],
        Arc::new(NoTsl),
    );
    let list = uc.list("").await.unwrap();
    assert!(list.certificates.is_empty());
    assert_eq!(list.notices, vec!["DNIe 3.0 no soportado".to_string()]);
}
