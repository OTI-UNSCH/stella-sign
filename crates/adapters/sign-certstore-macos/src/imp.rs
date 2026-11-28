use std::path::PathBuf;
use std::sync::Arc;

use security_framework::item::{ItemClass, ItemSearchOptions, Limit, Reference, SearchResult};
use security_framework::key::Algorithm;
use security_framework::os::macos::keychain::SecKeychain;
use sign_domain::model::{CertificateDer, CertificateInfo, DigestAlgorithm};
use sign_domain::ports::{BoxFuture, CertificateStore, Clock, Signer};
use sign_domain::{DomainError, Result};
use sign_x509::cert::KeyKind;
use sign_x509::models::{self, KEYCHAIN_PREFIX};
use sign_x509::{ParsedCert, filters};
use tracing::info;

/// `errSecItemNotFound`: the search found nothing.
const ERR_ITEM_NOT_FOUND: i32 = -25300;

#[derive(Clone)]
pub struct KeychainStore {
    /// Keychains to search; empty = the user's ones (like 1.x).
    keychains: Vec<PathBuf>,
    clock: Arc<dyn Clock>,
}

impl KeychainStore {
    pub fn user(clock: Arc<dyn Clock>) -> Self {
        Self {
            keychains: Vec::new(),
            clock,
        }
    }

    /// Only the given keychains (tests).
    pub fn with_keychains(keychains: Vec<PathBuf>, clock: Arc<dyn Clock>) -> Self {
        Self { keychains, clock }
    }

    /// (identity, certificate) of every identity with a private key.
    fn identities(
        keychains: &[PathBuf],
    ) -> Result<Vec<(security_framework::identity::SecIdentity, ParsedCert)>> {
        let mut opts = ItemSearchOptions::new();
        opts.class(ItemClass::identity())
            .load_refs(true)
            .limit(Limit::All);
        if !keychains.is_empty() {
            let opened = keychains
                .iter()
                .map(SecKeychain::open)
                .collect::<std::result::Result<Vec<_>, _>>()
                .map_err(|e| DomainError::internal(format!("No se pudo abrir el keychain: {e}")))?;
            opts.keychains(&opened);
        }
        let results = match opts.search() {
            Ok(r) => r,
            Err(e) if e.code() == ERR_ITEM_NOT_FOUND => return Ok(Vec::new()),
            Err(e) => {
                return Err(DomainError::internal(format!(
                    "Error leyendo el Keychain: {e}"
                )));
            }
        };
        Ok(results
            .into_iter()
            .filter_map(|r| match r {
                SearchResult::Ref(Reference::Identity(id)) => Some(id),
                _ => None,
            })
            .filter_map(|id| {
                let der = id.certificate().ok()?.to_der();
                Some((id, ParsedCert::from_der(&der).ok()?))
            })
            .collect())
    }

    fn find_identity(
        keychains: &[PathBuf],
        id: &str,
    ) -> Result<(security_framework::identity::SecIdentity, ParsedCert)> {
        Self::identities(keychains)?
            .into_iter()
            .find(|(_, cert)| format!("{KEYCHAIN_PREFIX}{}", cert.sha1_hex()) == id)
            // 1.x: `str(KeyError(...))` adds single quotes.
            .ok_or_else(|| {
                DomainError::not_found(format!("'Identidad de Keychain no encontrada: {id}'"))
            })
    }

    async fn blocking<T: Send + 'static>(
        &self,
        f: impl FnOnce(Vec<PathBuf>) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let keychains = self.keychains.clone();
        tokio::task::spawn_blocking(move || f(keychains))
            .await
            .map_err(|e| DomainError::internal(e.to_string()))?
    }
}

impl CertificateStore for KeychainStore {
    fn name(&self) -> &'static str {
        "Keychain de macOS"
    }

    fn list<'a>(&'a self, can: &'a str) -> BoxFuture<'a, Result<Vec<CertificateInfo>>> {
        Box::pin(async move {
            info!("Leyendo identidades del Keychain de macOS...");
            let now = self.clock.now_unix();
            let certs: Vec<ParsedCert> = self
                .blocking(|k| Ok(Self::identities(&k)?.into_iter().map(|(_, c)| c).collect()))
                .await?;
            let mut out = Vec::new();
            let mut skipped = 0;
            for cert in certs {
                if !filters::is_personal_signing_cert(&cert) {
                    skipped += 1;
                    continue;
                }
                let model = models::keychain(&cert, now);
                if !models::matches_can(&model, can) {
                    continue;
                }
                info!("Identidad de Keychain encontrada: {}", model.common_name);
                out.push(model);
            }
            info!(
                "Keychain: {} identidades de firma, {skipped} descartadas por tipo",
                out.len()
            );
            Ok(out)
        })
    }

    fn find<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<CertificateDer>>> {
        Box::pin(async move {
            if !id.starts_with(KEYCHAIN_PREFIX) {
                return Ok(None);
            }
            let id = id.to_string();
            let cert = self
                .blocking(move |k| Self::find_identity(&k, &id).map(|(_, c)| c))
                .await?;
            Ok(Some(CertificateDer(cert.der)))
        })
    }

    fn signer<'a>(
        &'a self,
        id: &'a str,
        _pin: &'a str,
    ) -> BoxFuture<'a, Result<Option<Box<dyn Signer>>>> {
        Box::pin(async move {
            if !id.starts_with(KEYCHAIN_PREFIX) {
                return Ok(None);
            }
            let owned = id.to_string();
            let cert = self
                .blocking(move |k| Self::find_identity(&k, &owned).map(|(_, c)| c))
                .await?;
            Ok(Some(Box::new(KeychainSigner {
                keychains: self.keychains.clone(),
                id: id.to_string(),
                kind: cert.key_kind(),
                chain: vec![CertificateDer(cert.der)],
            }) as Box<dyn Signer>))
        })
    }
}

/// Looks up the identity on every signature (the Security.framework handle isn't kept across threads).
struct KeychainSigner {
    keychains: Vec<PathBuf>,
    id: String,
    kind: KeyKind,
    chain: Vec<CertificateDer>,
}

impl Signer for KeychainSigner {
    fn certificate_chain(&self) -> &[CertificateDer] {
        &self.chain
    }

    fn sign_digest<'a>(
        &'a self,
        algorithm: DigestAlgorithm,
        digest: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>>> {
        let (keychains, id, kind, digest) = (
            self.keychains.clone(),
            self.id.clone(),
            self.kind,
            digest.to_vec(),
        );
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let alg = match (kind, algorithm) {
                    (KeyKind::Rsa, DigestAlgorithm::Sha256) => {
                        Algorithm::RSASignatureDigestPKCS1v15SHA256
                    }
                    (KeyKind::Rsa, DigestAlgorithm::Sha384) => {
                        Algorithm::RSASignatureDigestPKCS1v15SHA384
                    }
                    (KeyKind::Rsa, DigestAlgorithm::Sha512) => {
                        Algorithm::RSASignatureDigestPKCS1v15SHA512
                    }
                    (KeyKind::EcP256 | KeyKind::EcP384, DigestAlgorithm::Sha256) => {
                        Algorithm::ECDSASignatureDigestX962SHA256
                    }
                    (KeyKind::EcP256 | KeyKind::EcP384, DigestAlgorithm::Sha384) => {
                        Algorithm::ECDSASignatureDigestX962SHA384
                    }
                    (KeyKind::EcP256 | KeyKind::EcP384, DigestAlgorithm::Sha512) => {
                        Algorithm::ECDSASignatureDigestX962SHA512
                    }
                    (KeyKind::Other, _) => {
                        return Err(DomainError::invalid(
                            "Tipo de clave no soportado en el Keychain",
                        ));
                    }
                };
                let (identity, _) = KeychainStore::find_identity(&keychains, &id)?;
                let key = identity.private_key().map_err(|e| {
                    DomainError::internal(format!(
                        "No se pudo acceder a la clave privada en el Keychain (status={})",
                        e.code()
                    ))
                })?;
                key.create_signature(alg, &digest)
                    .map_err(|e| DomainError::internal(format!("SecKeyCreateSignature falló: {e}")))
            })
            .await
            .map_err(|e| DomainError::internal(e.to_string()))?
        })
    }
}
