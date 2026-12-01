//! The full APDU flow against simulated DNIe cards that really sign.

use std::sync::{Arc, Mutex};

use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use sha2::Digest;
use sign_dnie::sim::SimulatedCard;
use sign_dnie::{CardTransport, DnieStore};
use sign_domain::model::DigestAlgorithm;
use sign_domain::ports::{CertificateStore, Clock};
use sign_domain::{DomainError, Result};

fn pki(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/../../../testdata/test/pki/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn fir_der() -> Vec<u8> {
    use base64::Engine;
    let b64: String = pki("fir.pem")
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    base64::engine::general_purpose::STANDARD
        .decode(b64)
        .unwrap()
}

struct FixedClock;
impl Clock for FixedClock {
    fn now_unix(&self) -> i64 {
        1_800_000_000 // 2027
    }
    fn current_year(&self) -> i32 {
        2027
    }
}

fn sim_store(v1: bool, reject_dst: bool, present: bool) -> (DnieStore, Arc<Mutex<Vec<Vec<u8>>>>) {
    let apdus = Arc::new(Mutex::new(Vec::new()));
    let log = apdus.clone();
    let key = rsa::RsaPrivateKey::from_pkcs8_pem(&pki("fir.key.pem")).unwrap();
    // Real reads include padding after the DER.
    let cert = [fir_der(), vec![0x90, 0x00, 0xff, 0xff]].concat();
    let opener = Arc::new(move || -> Result<Box<dyn CardTransport + Send>> {
        if !present {
            return Err(DomainError::unavailable(
                "No se detectó ningún lector de tarjetas",
            ));
        }
        let mut card = SimulatedCard::v2(cert.clone(), key.clone());
        card.v1 = v1;
        card.reject_dst = reject_dst;
        card.apdus = log.clone();
        Ok(Box::new(card))
    });
    (DnieStore::with_opener(opener, Arc::new(FixedClock)), apdus)
}

fn verify(sig: &[u8], digest: &[u8]) {
    let cert = sign_x509::ParsedCert::from_der(&fir_der()).unwrap();
    let public = rsa::RsaPublicKey::from_public_key_der(&cert.spki_der()).unwrap();
    public
        .verify(rsa::Pkcs1v15Sign::new::<sha2::Sha256>(), digest, sig)
        .expect("firma verificable");
}

#[tokio::test]
async fn v2_lists_and_signs_with_at_fallback() {
    let (store, apdus) = sim_store(false, true, true);
    let certs = store.list("").await.unwrap();
    assert_eq!(certs.len(), 1);
    assert_eq!(
        (
            certs[0].id.as_str(),
            certs[0].source.as_str(),
            certs[0].dni.as_str()
        ),
        ("12345678-1001", "dnie-v2-native", "12345678")
    );
    assert_eq!(certs[0].der.0, fir_der(), "DER sin el relleno APDU");

    let signer = store
        .signer("12345678-1001", "1234")
        .await
        .unwrap()
        .unwrap();
    let digest = sha2::Sha256::digest(b"atributos firmados");
    let sig = signer
        .sign_digest(DigestAlgorithm::Sha256, &digest)
        .await
        .unwrap();
    verify(&sig, &digest);

    // The card rejected DST (B6) and it was retried with AT (A4).
    let log = apdus.lock().unwrap();
    let mse: Vec<u8> = log.iter().filter(|a| a[1] == 0x22).map(|a| a[3]).collect();
    assert_eq!(mse, vec![0xb6, 0xa4]);
    let pso = log.iter().find(|a| a[1] == 0x2a).unwrap();
    assert_eq!(
        pso.len(),
        5 + 19 + 32,
        "PSO:CDS sin Le, con DigestInfo SHA-256"
    );
}

#[tokio::test]
async fn v1_reads_binary_and_pads_pin() {
    let (store, apdus) = sim_store(true, false, true);
    assert_eq!(store.list("").await.unwrap()[0].source, "dnie-v1-native");
    let signer = store.signer("x", "1234").await.unwrap().unwrap();
    let digest = sha2::Sha256::digest(b"v1");
    verify(
        &signer
            .sign_digest(DigestAlgorithm::Sha256, &digest)
            .await
            .unwrap(),
        &digest,
    );
    let log = apdus.lock().unwrap();
    let verify_apdu = log.iter().find(|a| a[1] == 0x20).unwrap();
    assert_eq!(&verify_apdu[..5], &[0x00, 0x20, 0x00, 0x04, 0x08]);
}

#[tokio::test]
async fn wrong_pin_and_missing_reader() {
    let (store, _) = sim_store(false, false, true);
    let signer = store.signer("x", "9999").await.unwrap().unwrap();
    let err = signer
        .sign_digest(DigestAlgorithm::Sha256, &[0u8; 32])
        .await
        .unwrap_err();
    assert_eq!(
        err,
        DomainError::InvalidPin("PIN incorrecto, intentos restantes: 2".into())
    );

    let (absent, _) = sim_store(false, false, false);
    assert_eq!(
        absent.list("").await.unwrap_err().to_string(),
        "No se detectó ningún lector de tarjetas"
    );
    assert!(absent.best_effort());
}

#[tokio::test]
async fn any_id_returns_the_card_certificate() {
    let (store, _) = sim_store(false, false, true);
    assert_eq!(store.find("NOPE").await.unwrap().unwrap().0, fir_der());
}

/// A DNIe 3.0 (the ATR of a real card): reported as unsupported, not hidden like a missing reader.
struct V3Card;
impl CardTransport for V3Card {
    fn atr(&self) -> Vec<u8> {
        vec![
            0x3b, 0xdf, 0x96, 0x00, 0x81, 0x31, 0xfe, 0x45, 0x80, 0x73, 0x84, 0x21, 0xe0, 0x55,
            0x69, 0x78, 0x54, 0x00, 0x01, 0x83, 0x0f, 0x90, 0x00, 0xf9,
        ]
    }
    fn transmit(&mut self, _apdu: &[u8]) -> Result<(Vec<u8>, u16)> {
        panic!("un DNIe 3.0 no recibe APDUs");
    }
}

#[tokio::test]
async fn v3_is_reported_as_unsupported_card() {
    let opener = Arc::new(|| -> Result<Box<dyn CardTransport + Send>> { Ok(Box::new(V3Card)) });
    let store = DnieStore::with_opener(opener, Arc::new(FixedClock));
    match store.list("").await {
        Err(DomainError::UnsupportedCard(msg)) => assert!(msg.contains("DNIe 3.0"), "{msg}"),
        other => panic!("se esperaba UnsupportedCard: {other:?}"),
    }
}
