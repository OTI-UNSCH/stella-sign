//! Signing certificates (phase 2): list, details and obtaining a `Signer`.

use std::sync::Arc;

use sign_domain::model::{CertificateDer, CertificateDetails, CertificateInfo};
use sign_domain::ports::{CertificateStore, Signer, TrustList};
use sign_domain::{DomainError, Result};
use sign_x509::{ParsedCert, models, tsl};
use tracing::info;

#[derive(Clone)]
pub struct CertificateUseCases {
    /// In listing order (macOS: DNIe, then Keychain).
    stores: Vec<Arc<dyn CertificateStore>>,
    trust: Arc<dyn TrustList>,
}

impl CertificateUseCases {
    pub fn new(stores: Vec<Arc<dyn CertificateStore>>, trust: Arc<dyn TrustList>) -> Self {
        Self { stores, trust }
    }

    /// Certificates from all stores; a failing `best_effort` store (e.g. no reader) is skipped, others propagate.
    pub async fn list(&self, can: &str) -> Result<Vec<CertificateInfo>> {
        let mut out = Vec::new();
        for store in &self.stores {
            match store.list(can).await {
                Ok(certs) => out.extend(certs),
                Err(e) if store.best_effort() => info!(
                    "{} no disponible ({e}); se continúa con otras fuentes",
                    store.name()
                ),
                Err(e) => return Err(e),
            }
        }
        info!("Encontrados {} certificados", out.len());
        Ok(out)
    }

    /// Lookup order: stores with own ids (Keychain, Windows) first, catch-all DNIe last, as in 1.x dispatch.
    fn lookup_order(&self) -> impl Iterator<Item = &Arc<dyn CertificateStore>> {
        self.stores
            .iter()
            .filter(|s| !s.best_effort())
            .chain(self.stores.iter().filter(|s| s.best_effort()))
    }

    pub async fn find(&self, id: &str) -> Result<CertificateDer> {
        for store in self.lookup_order() {
            if let Some(der) = store.find(id).await? {
                return Ok(der);
            }
        }
        Err(DomainError::not_found(format!(
            "Certificado no encontrado: {id}"
        )))
    }

    pub async fn details(&self, id: &str) -> Result<CertificateDetails> {
        let der = self.find(id).await?;
        Ok(models::details(&ParsedCert::from_der(&der.0)?))
    }

    pub async fn signer(&self, id: &str, pin: &str) -> Result<Box<dyn Signer>> {
        for store in self.lookup_order() {
            if let Some(signer) = store.signer(id, pin).await? {
                return Ok(signer);
            }
        }
        Err(DomainError::not_found(format!(
            "Certificado no encontrado para firmar: {id}"
        )))
    }

    /// Whether the issuer is in the INDECOPI TSL; false if the TSL is unavailable.
    pub async fn issuer_accredited(&self, der: &CertificateDer) -> bool {
        let issuers = self.trust.trusted_issuers().await;
        !issuers.is_empty()
            && ParsedCert::from_der(&der.0).is_ok_and(|c| tsl::issued_by_trusted(&c, &issuers))
    }
}
