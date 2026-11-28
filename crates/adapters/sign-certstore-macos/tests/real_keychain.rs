//! Real Keychain: imports the test PKI into a temp keychain, lists and signs; needs `TD_KEYCHAIN_TEST=1`; leaves no trace.
#![cfg(target_os = "macos")]

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use p256::pkcs8::DecodePublicKey as _;
use rsa::pkcs8::DecodePublicKey;
use sha2::Digest;
use sign_certstore_macos::KeychainStore;
use sign_domain::model::DigestAlgorithm;
use sign_domain::ports::{CertificateStore, Clock};

struct Now;
impl Clock for Now {
    fn now_unix(&self) -> i64 {
        1_800_000_000
    }
    fn current_year(&self) -> i32 {
        2027
    }
}

fn security(args: &[&str]) -> String {
    let out = Command::new("security")
        .args(args)
        .output()
        .expect("security");
    assert!(
        out.status.success(),
        "security {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

struct TempKeychain(PathBuf);

impl TempKeychain {
    fn create(dir: &Path) -> Self {
        let path = dir.join("td-test.keychain-db");
        let original: Vec<String> = security(&["list-keychains", "-d", "user"])
            .lines()
            .map(|l| l.trim().trim_matches('"').to_string())
            .filter(|l| !l.is_empty())
            .collect();
        security(&["create-keychain", "-p", "td-test", path.to_str().unwrap()]);
        // `create-keychain` adds it to the user's list, so restore it right away.
        let mut args = vec!["list-keychains", "-d", "user", "-s"];
        args.extend(original.iter().map(String::as_str));
        security(&args);
        security(&["unlock-keychain", "-p", "td-test", path.to_str().unwrap()]);
        let pki = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../testdata/test/pki");
        for p12 in ["fir-legacy.p12", "ec256-legacy.p12"] {
            security(&[
                "import",
                pki.join(p12).to_str().unwrap(),
                "-k",
                path.to_str().unwrap(),
                "-P",
                "prueba123",
                "-A",
            ]);
        }
        Self(path)
    }
}

impl Drop for TempKeychain {
    fn drop(&mut self) {
        let _ = Command::new("security")
            .args(["delete-keychain", self.0.to_str().unwrap()])
            .output();
    }
}

#[tokio::test]
async fn lists_and_signs_with_a_real_keychain() {
    if std::env::var("TD_KEYCHAIN_TEST").is_err() {
        eprintln!("omitido: definir TD_KEYCHAIN_TEST=1 para probar con un keychain real");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let kc = TempKeychain::create(dir.path());
    let store = KeychainStore::with_keychains(vec![kc.0.clone()], Arc::new(Now));

    let mut certs = store.list("").await.unwrap();
    certs.sort_by(|a, b| a.common_name.cmp(&b.common_name));
    let names: Vec<_> = certs.iter().map(|c| c.common_name.as_str()).collect();
    assert_eq!(
        names,
        [
            "CURVA ELIPTICA LUIS FIR 55667788 soft",
            "PRUEBA PEREZ JUAN CARLOS FIR 12345678 hard"
        ]
    );
    assert!(
        certs
            .iter()
            .all(|c| c.source == "macos-keychain" && c.id.starts_with("keychain-"))
    );

    let digest = sha2::Sha256::digest(b"atributos firmados");
    for cert in &certs {
        let parsed = sign_x509::ParsedCert::from_der(&cert.der.0).unwrap();
        let signer = store.signer(&cert.id, "").await.unwrap().expect("signer");
        let sig = signer
            .sign_digest(DigestAlgorithm::Sha256, &digest)
            .await
            .unwrap();
        match parsed.key_kind() {
            sign_x509::cert::KeyKind::Rsa => {
                rsa::RsaPublicKey::from_public_key_der(&parsed.spki_der())
                    .unwrap()
                    .verify(rsa::Pkcs1v15Sign::new::<sha2::Sha256>(), &digest, &sig)
                    .expect("RSA")
            }
            _ => {
                use p256::ecdsa::signature::hazmat::PrehashVerifier;
                let vk =
                    p256::ecdsa::VerifyingKey::from_public_key_der(&parsed.spki_der()).unwrap();
                vk.verify_prehash(
                    &digest,
                    &p256::ecdsa::Signature::from_der(&sig).expect("ECDSA en DER"),
                )
                .expect("ECDSA");
            }
        }
    }

    assert!(
        store.find("12345678-1001").await.unwrap().is_none(),
        "ids que no son de Keychain no son suyos"
    );
    let err = store.find("keychain-00").await.unwrap_err().to_string();
    assert_eq!(err, "'Identidad de Keychain no encontrada: keychain-00'");
}
