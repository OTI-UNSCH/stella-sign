//! Server certificate profiles: each configured `.pfx` is opened once at startup and kept in memory.

use std::sync::Arc;

use sign_domain::model::{CertificateDer, CertificateInfo};
use sign_domain::ports::{BoxFuture, CertificateStore, Clock, Signer};
use sign_domain::{DomainError, Result};
use sign_x509::{ParsedCert, models};

use crate::Pkcs12Signer;

/// A named `.pfx` (`unsch`, `rectorado`…) that API clients may be allowed to use.
#[derive(Clone)]
pub struct Pkcs12Profile {
    pub id: String,
    signer: Pkcs12Signer,
}

impl Pkcs12Profile {
    pub fn open(id: impl Into<String>, data: &[u8], password: &str) -> Result<Self> {
        let id = id.into();
        let signer = Pkcs12Signer::from_pkcs12(data, password)
            .map_err(|e| DomainError::invalid(format!("perfil '{id}': {e}")))?;
        Ok(Self { id, signer })
    }

    pub fn leaf(&self) -> Result<ParsedCert> {
        ParsedCert::from_der(&self.signer.certificate_chain()[0].0)
    }
}

pub struct Pkcs12Store {
    profiles: Vec<Pkcs12Profile>,
    clock: Arc<dyn Clock>,
}

impl Pkcs12Store {
    pub fn new(profiles: Vec<Pkcs12Profile>, clock: Arc<dyn Clock>) -> Self {
        Self { profiles, clock }
    }

    fn get(&self, id: &str) -> Option<&Pkcs12Profile> {
        self.profiles.iter().find(|p| p.id == id)
    }
}

impl CertificateStore for Pkcs12Store {
    fn name(&self) -> &'static str {
        "pkcs12-profiles"
    }

    fn list<'a>(&'a self, _can: &'a str) -> BoxFuture<'a, Result<Vec<CertificateInfo>>> {
        Box::pin(async move {
            let now = self.clock.now_unix();
            self.profiles
                .iter()
                .map(|p| Ok(models::profile(&p.leaf()?, &p.id, now)))
                .collect()
        })
    }

    fn find<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<CertificateDer>>> {
        Box::pin(async move {
            Ok(self
                .get(id)
                .map(|p| p.signer.certificate_chain()[0].clone()))
        })
    }

    fn signer<'a>(
        &'a self,
        id: &'a str,
        _pin: &'a str,
    ) -> BoxFuture<'a, Result<Option<Box<dyn Signer>>>> {
        Box::pin(async move {
            Ok(self
                .get(id)
                .map(|p| Box::new(p.signer.clone()) as Box<dyn Signer>))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fixed;
    impl Clock for Fixed {
        fn now_unix(&self) -> i64 {
            1_780_000_000
        }
        fn current_year(&self) -> i32 {
            2026
        }
    }

    fn p12(name: &str) -> Vec<u8> {
        std::fs::read(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../../testdata/test/pki")
                .join(name),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn lists_and_signs_by_profile_id() {
        let profile = Pkcs12Profile::open("unsch", &p12("fir.p12"), "prueba123").unwrap();
        let store = Pkcs12Store::new(vec![profile], Arc::new(Fixed));
        let list = store.list("").await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "unsch");
        assert!(store.signer("unsch", "").await.unwrap().is_some());
        assert!(store.signer("otro", "").await.unwrap().is_none());
        assert!(Pkcs12Profile::open("x", &p12("fir.p12"), "mala").is_err());
    }
}
