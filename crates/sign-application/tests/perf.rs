//! Timings of the signing paths (release build): `cargo test --release -p sign-application --test perf -- --ignored --nocapture`.

use std::sync::Arc;

use sign_application::{
    BatchRequest, CertificateUseCases, Font, FontCatalog, FontFamily, LogoChoice, PageRef,
    Placement, RequestContext, SignRequest, SigningConfig, SigningUseCases, StampOptions,
    WatermarkConfig, WatermarkLayer,
};
use sign_domain::model::{ApiClient, Caller, TrustedIssuers};
use sign_domain::ports::{BoxFuture, Clock, Timestamper, TimestamperFactory, TrustList};
use sign_domain::{DomainError, Result};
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

fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap()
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

fn signing() -> SigningUseCases {
    let profile =
        Pkcs12Profile::open("unsch", &read(&format!("{ROOT}/fir.p12")), "prueba123").unwrap();
    let store = Pkcs12Store::new(vec![profile], Arc::new(Now));
    SigningUseCases {
        certificates: CertificateUseCases::new(vec![Arc::new(store)], Arc::new(NoTsl)),
        timestampers: Arc::new(NoTsa),
        clock: Arc::new(Now),
        ltv: None,
        confirmer: None,
        audit: None,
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

fn ctx() -> RequestContext {
    RequestContext {
        caller: Caller::ApiClient(ApiClient {
            id: "sga".into(),
            name: "SGA".into(),
            certificates: vec!["*".into()],
        }),
        trace_id: String::new(),
    }
}

/// 12 pages, text and images.
fn big() -> Vec<u8> {
    read(&format!("{REPO}/docs/agente-servicio-web.pdf"))
}

fn req(document: Vec<u8>, placements: usize) -> SignRequest {
    SignRequest {
        document,
        filename: "doc.pdf".into(),
        certificate_id: "unsch".into(),
        stamp: StampOptions {
            reason: "Constancia".into(),
            placements: (0..placements)
                .map(|i| Placement {
                    page: PageRef::Number(i % 12 + 1),
                    position: None,
                })
                .collect(),
            ..Default::default()
        },
        timestamp: false,
        ..Default::default()
    }
}

async fn time<F: std::future::Future<Output = ()>>(label: &str, runs: u32, f: impl Fn() -> F) {
    f().await;
    let start = std::time::Instant::now();
    for _ in 0..runs {
        f().await;
    }
    println!(
        "{label:<42} {:>9.2} ms",
        start.elapsed().as_secs_f64() * 1000.0 / runs as f64
    );
}

#[tokio::test]
#[ignore]
async fn timings() {
    let uc = signing();
    let ctx = ctx();
    let small = read(&format!("{REPO}/testdata/pdf/vertical.pdf"));
    time("small, 1 firma, marca de agua", 20, || async {
        uc.sign(&ctx, req(small.clone(), 0)).await.unwrap();
    })
    .await;
    time("small, sin marca de agua", 20, || async {
        let mut r = req(small.clone(), 0);
        r.watermark = Some(false);
        uc.sign(&ctx, r).await.unwrap();
    })
    .await;
    time("small, sin marca ni logo", 20, || async {
        let mut r = req(small.clone(), 0);
        r.watermark = Some(false);
        r.stamp.logo = LogoChoice::None;
        uc.sign(&ctx, r).await.unwrap();
    })
    .await;
    time("12 páginas, 1 firma, marca de agua", 20, || async {
        uc.sign(&ctx, req(big(), 0)).await.unwrap();
    })
    .await;
    time("12 páginas, 12 firmas, marca de agua", 5, || async {
        uc.sign(&ctx, req(big(), 12)).await.unwrap();
    })
    .await;
    time("lote de 20 x 12 páginas, 1 firma", 3, || async {
        let r = uc
            .sign_batch(
                &ctx,
                BatchRequest {
                    documents: (0..20).map(|i| (format!("{i}.pdf"), big())).collect(),
                    certificate_id: "unsch".into(),
                    stamp: req(Vec::new(), 0).stamp,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(r.failed(), 0);
    })
    .await;
}
