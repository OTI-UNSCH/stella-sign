//! In-memory PKCS#12 signer and the server's store of `.pfx` profiles.
//!
//! Signer details: PBES2 (AES) and legacy PBES1 (3DES/RC2); RSA PKCS#1 v1.5 and ECDSA P-256/P-384.

use p12_keystore::{KeyStore, Pkcs12ImportPolicy};
// `rsa` 0.9 and `p256`/`p384` 0.14 use different `pkcs8` versions.
use p256::pkcs8::{DecodePrivateKey as _, DecodePublicKey as _};
use rsa::pkcs8::DecodePrivateKey;
use rsa::traits::PublicKeyParts;
use sign_domain::model::{CertificateDer, DigestAlgorithm};
use sign_domain::ports::{BoxFuture, Signer};
use sign_domain::{DomainError, Result};
use sign_x509::ParsedCert;
use sign_x509::cert::KeyKind;

mod store;
pub use store::{Pkcs12Profile, Pkcs12Store};

#[derive(Clone)]
enum Key {
    Rsa(Box<rsa::RsaPrivateKey>),
    P256(p256::ecdsa::SigningKey),
    P384(p384::ecdsa::SigningKey),
}

#[derive(Clone)]
pub struct Pkcs12Signer {
    key: Key,
    chain: Vec<CertificateDer>,
}

impl Pkcs12Signer {
    /// Loads the first key/cert pair; the cert matching the private key goes first in the chain.
    pub fn from_pkcs12(data: &[u8], password: &str) -> Result<Self> {
        let store =
            KeyStore::from_pkcs12(data, password, Pkcs12ImportPolicy::Relaxed).map_err(|e| {
                DomainError::invalid(format!(
                    "No se pudo cargar el PFX (contraseña incorrecta?): {e}"
                ))
            })?;
        let (_, entry) = store
            .private_key_chain()
            .ok_or_else(|| DomainError::invalid("El PFX no contiene clave privada"))?;
        let pkcs8 = entry.key().as_der();
        let certs: Vec<ParsedCert> = entry
            .certs()
            .iter()
            .filter_map(|c| ParsedCert::from_der(c.as_der()).ok())
            .collect();
        if certs.is_empty() {
            return Err(DomainError::invalid("El PFX no contiene certificado"));
        }

        let key = if let Ok(k) = rsa::RsaPrivateKey::from_pkcs8_der(pkcs8) {
            Key::Rsa(Box::new(k))
        } else if let Ok(k) = p256::ecdsa::SigningKey::from_pkcs8_der(pkcs8) {
            Key::P256(k)
        } else if let Ok(k) = p384::ecdsa::SigningKey::from_pkcs8_der(pkcs8) {
            Key::P384(k)
        } else {
            return Err(DomainError::invalid(
                "Tipo de clave del PFX no soportado (se admite RSA, EC P-256 y P-384)",
            ));
        };

        let mut chain: Vec<ParsedCert> = certs;
        if let Some(pos) = chain.iter().position(|c| matches_key(&key, c)) {
            let leaf = chain.remove(pos);
            chain.insert(0, leaf);
        } else {
            return Err(DomainError::invalid(
                "Ningún certificado del PFX corresponde a su clave privada",
            ));
        }
        Ok(Self {
            key,
            chain: chain.into_iter().map(|c| CertificateDer(c.der)).collect(),
        })
    }
}

fn matches_key(key: &Key, cert: &ParsedCert) -> bool {
    use rsa::pkcs8::DecodePublicKey;
    let spki = cert.spki_der();
    match (key, cert.key_kind()) {
        (Key::Rsa(k), KeyKind::Rsa) => rsa::RsaPublicKey::from_public_key_der(&spki)
            .is_ok_and(|p| p.n() == k.n() && p.e() == k.e()),
        (Key::P256(k), KeyKind::EcP256) => p256::ecdsa::VerifyingKey::from_public_key_der(&spki)
            .is_ok_and(|p| &p == k.verifying_key()),
        (Key::P384(k), KeyKind::EcP384) => p384::ecdsa::VerifyingKey::from_public_key_der(&spki)
            .is_ok_and(|p| &p == k.verifying_key()),
        _ => false,
    }
}

impl Signer for Pkcs12Signer {
    fn certificate_chain(&self) -> &[CertificateDer] {
        &self.chain
    }

    fn sign_digest<'a>(
        &'a self,
        algorithm: DigestAlgorithm,
        digest: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>>> {
        Box::pin(async move { sign(&self.key, algorithm, digest) })
    }
}

fn sign(key: &Key, algorithm: DigestAlgorithm, digest: &[u8]) -> Result<Vec<u8>> {
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    if digest.len() != algorithm.output_len() {
        return Err(DomainError::invalid(format!(
            "digest de {} bytes para {algorithm:?}",
            digest.len()
        )));
    }
    let err = |e: &dyn std::fmt::Display| DomainError::internal(format!("firma con PFX: {e}"));
    match key {
        Key::Rsa(k) => {
            let scheme = match algorithm {
                DigestAlgorithm::Sha256 => rsa::Pkcs1v15Sign::new::<sha2::Sha256>(),
                DigestAlgorithm::Sha384 => rsa::Pkcs1v15Sign::new::<sha2::Sha384>(),
                DigestAlgorithm::Sha512 => rsa::Pkcs1v15Sign::new::<sha2::Sha512>(),
            };
            k.sign(scheme, digest).map_err(|e| err(&e))
        }
        Key::P256(k) => {
            let sig: p256::ecdsa::Signature = k.sign_prehash(digest).map_err(|e| err(&e))?;
            Ok(sig.to_der().as_bytes().to_vec())
        }
        Key::P384(k) => {
            let sig: p384::ecdsa::Signature = k.sign_prehash(digest).map_err(|e| err(&e))?;
            Ok(sig.to_der().as_bytes().to_vec())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs8::DecodePublicKey;
    use sha2::Digest;

    fn p12(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/../../../testdata/test/pki/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    fn leaf(s: &Pkcs12Signer) -> ParsedCert {
        ParsedCert::from_der(&s.certificate_chain()[0].0).unwrap()
    }

    #[tokio::test]
    async fn rsa_aes_and_legacy_3des_sign_verifiable() {
        for file in ["fir.p12", "fir-legacy.p12"] {
            let signer = Pkcs12Signer::from_pkcs12(&p12(file), "prueba123").unwrap();
            assert_eq!(signer.certificate_chain().len(), 2, "{file}: hoja + CA");
            assert!(
                leaf(&signer).common_name().contains("FIR 12345678"),
                "{file}: la hoja va primero"
            );
            let digest = sha2::Sha256::digest(b"atributos firmados");
            let sig = signer
                .sign_digest(DigestAlgorithm::Sha256, &digest)
                .await
                .unwrap();
            let public = rsa::RsaPublicKey::from_public_key_der(&leaf(&signer).spki_der()).unwrap();
            public
                .verify(rsa::Pkcs1v15Sign::new::<sha2::Sha256>(), &digest, &sig)
                .expect(file);
        }
    }

    #[tokio::test]
    async fn ec_p256_signature_is_der_and_verifies() {
        use p256::ecdsa::signature::hazmat::PrehashVerifier;
        let signer = Pkcs12Signer::from_pkcs12(&p12("ec256.p12"), "prueba123").unwrap();
        let digest = sha2::Sha256::digest(b"x");
        let sig = signer
            .sign_digest(DigestAlgorithm::Sha256, &digest)
            .await
            .unwrap();
        assert_eq!(sig[0], 0x30, "ECDSA en DER");
        let vk = p256::ecdsa::VerifyingKey::from_public_key_der(&leaf(&signer).spki_der()).unwrap();
        vk.verify_prehash(&digest, &p256::ecdsa::Signature::from_der(&sig).unwrap())
            .unwrap();
    }

    #[test]
    fn wrong_password_message() {
        let err = Pkcs12Signer::from_pkcs12(&p12("fir.p12"), "mala")
            .err()
            .unwrap()
            .to_string();
        assert!(
            err.starts_with("No se pudo cargar el PFX (contraseña incorrecta?)"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn rejects_wrong_digest_length() {
        let signer = Pkcs12Signer::from_pkcs12(&p12("fir.p12"), "prueba123").unwrap();
        assert!(
            signer
                .sign_digest(DigestAlgorithm::Sha256, &[0; 20])
                .await
                .is_err()
        );
    }
}

/// `Pkcs12Opener` for the use cases.
#[derive(Debug, Default, Clone, Copy)]
pub struct Pkcs12Files;

impl sign_domain::ports::Pkcs12Opener for Pkcs12Files {
    fn open(&self, data: &[u8], password: &str) -> Result<Box<dyn Signer>> {
        Ok(Box::new(Pkcs12Signer::from_pkcs12(data, password)?))
    }
}
