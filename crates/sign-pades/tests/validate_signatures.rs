//! The validator on signatures made here, with the test PKI, on the two test PDFs
//! (`testdata/pdf/vertical.pdf` and `horizontal.pdf`).

use std::path::PathBuf;

use sign_pades::validate::{self, Context, Coverage, Revocation};
use sign_pades::{Appearance, SignatureSpec, SigningTime, sign_pdf};
use sign_pkcs12::Pkcs12Signer;
use sign_x509::ParsedCert;

fn testdata() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata")
}

fn read(path: &str) -> Vec<u8> {
    std::fs::read(testdata().join(path)).unwrap()
}

fn root() -> ParsedCert {
    let der = validate::certificates_from(&read("test/pki/root-ca.pem")).remove(0);
    ParsedCert::from_der(&der).unwrap()
}

fn ctx(anchors: Vec<ParsedCert>) -> Context<'static> {
    Context {
        anchors,
        network: None,
        now: 1_800_000_000,
    }
}

/// Signs `pdf` with `p12` (test PKI) in a box at `rect`.
async fn sign(pdf: &[u8], p12: &str, field: &str, rect: [f64; 4]) -> Vec<u8> {
    let signer = Pkcs12Signer::from_pkcs12(&read(&format!("test/pki/{p12}")), "prueba123").unwrap();
    let spec = SignatureSpec {
        field_name: field.into(),
        page_index: 0,
        rect,
        appearance: Appearance::empty(rect[2] - rect[0], rect[3] - rect[1]),
        reason: "Prueba".into(),
        location: "stella-sign (pruebas)".into(),
        contact_info: String::new(),
        time: SigningTime {
            unix: 1_778_100_837,
            utc_offset_minutes: -300,
        },
    };
    sign_pdf(pdf, &spec, &signer, None).await.unwrap()
}

#[tokio::test]
async fn signatures_on_both_orientations_are_valid_and_trusted() {
    for (pdf, rects) in [
        (
            "pdf/vertical.pdf",
            [[377.0, 28.0, 567.0, 71.0], [181.0, 28.0, 371.0, 71.0]],
        ),
        (
            "pdf/horizontal.pdf",
            [[624.0, 28.0, 814.0, 71.0], [428.0, 28.0, 618.0, 71.0]],
        ),
    ] {
        // Two signers (FIR and FAU certificates): the first stays valid after the second.
        let once = sign(&read(pdf), "fir.p12", "FirmaDigital1", rects[0]).await;
        let twice = sign(&once, "fau.p12", "FirmaDigital2", rects[1]).await;
        let results = validate::validate(&twice, &ctx(vec![root()]))
            .await
            .unwrap();
        assert_eq!(results.len(), 2, "{pdf}");
        for (i, r) in results.iter().enumerate() {
            assert!(
                r.valid() && r.trusted,
                "{pdf} {}: {:?}",
                r.field_name,
                r.problems
            );
            let expected = if i == 1 {
                Coverage::EntireFile
            } else {
                Coverage::EntireRevision
            };
            assert_eq!(r.coverage, expected, "{pdf} {}", r.field_name);
            assert_eq!(
                r.revocation,
                Revocation::Unknown,
                "sin red ni DSS no hay información de revocación"
            );
        }
    }
}

#[tokio::test]
async fn detects_tampering_inside_the_signed_range() {
    let mut bytes = sign(
        &read("pdf/vertical.pdf"),
        "fir.p12",
        "FirmaDigital1",
        [377.0, 28.0, 567.0, 71.0],
    )
    .await;
    // The test PDFs carry this marker in an uncompressed content stream.
    let i = bytes
        .windows(14)
        .position(|w| w == b"TEXTO-ORIGINAL")
        .unwrap();
    bytes[i..i + 14].copy_from_slice(b"TEXTO-ALTERADO");
    let r = &validate::validate(&bytes, &ctx(vec![root()]))
        .await
        .unwrap()[0];
    assert!(r.structural_valid, "el ByteRange sigue dentro del archivo");
    assert!(!r.intact && !r.valid());
    assert!(
        r.problems.iter().any(|p| p.contains("modificado")),
        "{:?}",
        r.problems
    );
}

#[tokio::test]
async fn untrusted_without_anchor() {
    let bytes = sign(
        &read("pdf/horizontal.pdf"),
        "fau.p12",
        "FirmaDigital1",
        [624.0, 28.0, 814.0, 71.0],
    )
    .await;
    let r = &validate::validate(&bytes, &ctx(vec![])).await.unwrap()[0];
    assert!(
        r.valid() && !r.trusted,
        "válida pero sin cadena de confianza"
    );
    assert!(
        r.problems
            .iter()
            .any(|p| p.contains("emisor") || p.contains("no es de confianza")),
        "{:?}",
        r.problems
    );
}
