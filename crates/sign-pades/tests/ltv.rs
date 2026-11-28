//! Online validation (AIA, OCSP, CRL) and PAdES-B-LT against an in-memory network serving `testdata/test/pki/ltv/`.

use std::path::PathBuf;
use std::sync::Mutex;

use sign_domain::ports::{BoxFuture, RevocationSource};
use sign_domain::{DomainError, Result};
use sign_pades::validate::{self, Context, Revocation};
use sign_pades::{Appearance, SignatureSpec, SigningTime, ltv, sign_pdf};
use sign_pkcs12::Pkcs12Signer;
use sign_x509::ParsedCert;

fn testdata() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata")
}

fn ltv_file(name: &str) -> Vec<u8> {
    std::fs::read(testdata().join("test/pki/ltv").join(name)).unwrap()
}

fn root() -> ParsedCert {
    ParsedCert::from_der(&ltv_file("root.crt")).unwrap()
}

/// In-memory `http://pki.td.test/*`; records every access.
#[derive(Default)]
struct MemNet {
    log: Mutex<Vec<String>>,
}

impl RevocationSource for MemNet {
    fn fetch<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<Vec<u8>>> {
        Box::pin(async move {
            self.log.lock().unwrap().push(format!("GET {url}"));
            let name = url
                .strip_prefix("http://pki.td.test/")
                .ok_or_else(|| DomainError::unavailable("host desconocido"))?;
            Ok(ltv_file(name))
        })
    }
    fn ocsp<'a>(&'a self, url: &'a str, request: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>>> {
        Box::pin(async move {
            self.log.lock().unwrap().push(format!("OCSP {url}"));
            // The revoked cert's serial is 0x4002.
            let revoked = request.windows(4).any(|w| w == [0x02, 0x02, 0x40, 0x02]);
            Ok(ltv_file(if revoked {
                "ocsp-revoked.der"
            } else {
                "ocsp-good.der"
            }))
        })
    }
}

async fn signed_with(p12: &str) -> Vec<u8> {
    let signer = Pkcs12Signer::from_pkcs12(&ltv_file(p12), "prueba123").unwrap();
    assert_eq!(
        signer_chain_len(&signer),
        1,
        "el .p12 trae solo la hoja: la intermedia se busca por AIA"
    );
    let spec = SignatureSpec {
        field_name: "FirmaDigital1".into(),
        page_index: 0,
        rect: [400.0, 760.0, 580.0, 800.0],
        appearance: Appearance::empty(180.0, 40.0),
        reason: "Prueba LTV".into(),
        location: "Firma (Rust)".into(),
        contact_info: "firma@example.gob.pe".into(),
        time: SigningTime {
            unix: 1_778_100_837,
            utc_offset_minutes: -300,
        },
    };
    sign_pdf(
        &std::fs::read(testdata().join("pdf/vertical.pdf")).unwrap(),
        &spec,
        &signer,
        None,
    )
    .await
    .unwrap()
}

fn signer_chain_len(s: &Pkcs12Signer) -> usize {
    use sign_domain::ports::Signer;
    s.certificate_chain().len()
}

#[tokio::test]
async fn online_validation_follows_aia_and_ocsp() {
    let net = MemNet::default();
    let ctx = Context {
        anchors: vec![root()],
        network: Some(&net),
        now: 1_800_000_000,
    };
    let r = &validate::validate(&signed_with("good.p12").await, &ctx)
        .await
        .unwrap()[0];
    assert!(r.valid() && r.trusted, "{:?}", r.problems);
    assert_eq!(r.revocation, Revocation::Good);
    let log = net.log.lock().unwrap();
    assert!(
        log.iter().any(|l| l.ends_with("/ica.crt")),
        "intermedia por AIA: {log:?}"
    );
    assert!(log.iter().any(|l| l.starts_with("OCSP")), "{log:?}");
}

#[tokio::test]
async fn revoked_certificate_invalidates_the_signature() {
    let net = MemNet::default();
    let ctx = Context {
        anchors: vec![root()],
        network: Some(&net),
        now: 1_800_000_000,
    };
    let r = &validate::validate(&signed_with("revoked.p12").await, &ctx)
        .await
        .unwrap()[0];
    assert!(r.intact && r.signature_valid && r.trusted);
    assert_eq!(r.revocation, Revocation::Revoked);
    assert!(!r.valid());
}

#[tokio::test]
async fn ltv_embeds_dss_and_validates_offline() {
    let net = MemNet::default();
    let online = Context {
        anchors: vec![root()],
        network: Some(&net),
        now: 1_800_000_000,
    };
    let (with_dss, report) = ltv::add_ltv(&signed_with("good.p12").await, &online)
        .await
        .unwrap();
    assert!(report.complete, "{:?}", report.problems);
    assert_eq!(
        (report.certs, report.ocsps, report.crls),
        (3, 1, 1),
        "hoja+intermedia+raíz; OCSP de la hoja; CRL de la intermedia"
    );

    // Offline: everything comes from the DSS.
    let offline = Context {
        anchors: vec![root()],
        network: None,
        now: 1_800_000_000,
    };
    let r = &validate::validate(&with_dss, &offline).await.unwrap()[0];
    assert!(r.valid() && r.trusted && r.has_ltv, "{:?}", r.problems);
    assert_eq!(r.revocation, Revocation::Good);
    // For manual checking with an external validator (must validate offline, DSS only).
    std::fs::create_dir_all(concat!(env!("CARGO_TARGET_TMPDIR"), "/td-signed-ltv")).unwrap();
    std::fs::write(
        concat!(
            env!("CARGO_TARGET_TMPDIR"),
            "/td-signed-ltv/ltv-good[F].pdf"
        ),
        &with_dss,
    )
    .unwrap();

    // Repeating duplicates nothing.
    let (again, report2) = ltv::add_ltv(&with_dss, &online).await.unwrap();
    assert_eq!((report2.certs, report2.ocsps, report2.crls), (0, 0, 0));
    assert_eq!(again, with_dss);
}

#[tokio::test]
async fn ltv_is_incomplete_without_network() {
    let offline = Context {
        anchors: vec![root()],
        network: None,
        now: 1_800_000_000,
    };
    let (_, report) = ltv::add_ltv(&signed_with("good.p12").await, &offline)
        .await
        .unwrap();
    assert!(!report.complete);
}
