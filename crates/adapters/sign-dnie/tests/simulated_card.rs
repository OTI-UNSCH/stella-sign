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

fn v3_store(needs_pace: bool) -> (DnieStore, Arc<Mutex<Vec<Vec<u8>>>>) {
    let apdus = Arc::new(Mutex::new(Vec::new()));
    let log = apdus.clone();
    let key = rsa::RsaPrivateKey::from_pkcs8_pem(&pki("fir.key.pem")).unwrap();
    let cert = fir_der();
    let opener = Arc::new(move || -> Result<Box<dyn CardTransport + Send>> {
        let mut card = SimulatedCard::v2(cert.clone(), key.clone());
        card.v3 = true;
        card.needs_pace = needs_pace;
        card.apdus = log.clone();
        Ok(Box::new(card))
    });
    (DnieStore::with_opener(opener, Arc::new(FixedClock)), apdus)
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The APDUs of RENIEC's manual for the DNIe 3.0 (IAS applet), on a card with its real ATR.
#[tokio::test]
async fn v3_lists_and_signs_with_the_reniec_apdus() {
    let (store, apdus) = v3_store(false);
    let certs = store.list("").await.unwrap();
    assert_eq!(certs[0].source, "dnie-v3-native");
    assert_eq!(certs[0].der.0, fir_der());

    let signer = store.signer("x", "1234").await.unwrap().unwrap();
    let digest = sha2::Sha256::digest(b"v3");
    verify(
        &signer
            .sign_digest(DigestAlgorithm::Sha256, &digest)
            .await
            .unwrap(),
        &digest,
    );

    let log = apdus.lock().unwrap();
    let ias = hex("00A4040C10A000000077030C60000000FE00000500");
    let pki_app = hex("00A4040C0EE828BD080FD25047656E65726963");
    assert_eq!(log[0], ias);
    assert_eq!(log[1], pki_app);
    assert_eq!(log[2], hex("00A4020402CE82"));
    assert!(log.contains(&hex("002000030C31323334FFFFFFFFFFFFFFFF")));
    assert!(log.contains(&hex("002241B606840182800142")));
    let pso = log.iter().find(|a| a[1] == 0x2a).unwrap();
    assert_eq!(&pso[..5], &hex("002A9E9A20")[..]);
    assert_eq!(&pso[5..], &digest[..], "hash SHA-256 sin DigestInfo");
}

#[tokio::test]
async fn v3_rejects_other_digests_and_long_pins() {
    let (store, _) = v3_store(false);
    let signer = store.signer("x", "1234").await.unwrap().unwrap();
    let err = signer
        .sign_digest(DigestAlgorithm::Sha384, &[0u8; 48])
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::InvalidParams(_)), "{err:?}");
    let long = store.signer("x", "1234567890123").await.unwrap().unwrap();
    let err = long
        .sign_digest(DigestAlgorithm::Sha256, &[0u8; 32])
        .await
        .unwrap_err();
    assert!(matches!(err, DomainError::InvalidPin(_)), "{err:?}");
}

/// A DNIe 3.0 that wants a secure channel (PACE): reported as unsupported, not hidden.
#[tokio::test]
async fn v3_wanting_pace_is_reported_as_unsupported_card() {
    let (store, _) = v3_store(true);
    match store.list("").await {
        Err(DomainError::UnsupportedCard(msg)) => assert!(msg.contains("DNIe 3.0"), "{msg}"),
        other => panic!("se esperaba UnsupportedCard: {other:?}"),
    }
}
