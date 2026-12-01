//! The DNIe as a `CertificateStore` (macOS and Linux; on Windows it comes through the MY store via the RENIEC minidriver).

use std::sync::Arc;

use sign_domain::model::{CertificateDer, CertificateInfo, DigestAlgorithm};
use sign_domain::ports::{BoxFuture, Clock, Signer};
use sign_domain::{DomainError, Result};
use sign_x509::{ParsedCert, models};
use tracing::info;

use crate::apdu::{self, CardTransport, DnieVersion};
use crate::pcsc_card::PcscCard;

/// Opens the card; replaceable in tests.
pub type CardOpener = Arc<dyn Fn() -> Result<Box<dyn CardTransport + Send>> + Send + Sync>;

pub struct DnieStore {
    open: CardOpener,
    clock: Arc<dyn Clock>,
}

impl DnieStore {
    pub fn pcsc(clock: Arc<dyn Clock>) -> Self {
        Self::with_opener(
            Arc::new(|| {
                PcscCard::open_first().map(|c| Box::new(c) as Box<dyn CardTransport + Send>)
            }),
            clock,
        )
    }

    pub fn with_opener(open: CardOpener, clock: Arc<dyn Clock>) -> Self {
        Self { open, clock }
    }

    /// Reads the signing certificate: (version, trimmed DER).
    fn read(open: &CardOpener) -> Result<(DnieVersion, ParsedCert)> {
        let mut card = open()?;
        let version = apdu::detect_version(&card.atr());
        match version {
            DnieVersion::V1 => info!("DNIe V1 detectado."),
            DnieVersion::V2 => info!("DNIe V2 detectado."),
            DnieVersion::V3 => info!("DNIe V3 detectado."),
            DnieVersion::Unknown => {}
        }
        let raw = apdu::read_certificate(card.as_mut(), version)?;
        // 1.x built a "synthetic" cert with a fake key when the DER didn't parse, yielding invalid signatures; here it's an error.
        let cert = ParsedCert::from_der(&raw)
            .map_err(|_| DomainError::internal("No se pudo leer el certificado de la tarjeta"))?;
        Ok((version, cert))
    }

    async fn blocking<T: Send + 'static>(
        &self,
        f: impl FnOnce(CardOpener) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let open = self.open.clone();
        tokio::task::spawn_blocking(move || f(open))
            .await
            .map_err(|e| DomainError::internal(e.to_string()))?
    }
}

impl sign_domain::ports::CertificateStore for DnieStore {
    fn name(&self) -> &'static str {
        "DNIe"
    }

    fn best_effort(&self) -> bool {
        true
    }

    fn list<'a>(&'a self, _can: &'a str) -> BoxFuture<'a, Result<Vec<CertificateInfo>>> {
        Box::pin(async move {
            info!("Iniciando detección de hardware DNIe...");
            let now = self.clock.now_unix();
            let (version, cert) = self.blocking(|open| Self::read(&open)).await?;
            let source = match version {
                DnieVersion::V1 => "dnie-v1-native",
                DnieVersion::V3 => "dnie-v3-native",
                _ => "dnie-v2-native",
            };
            // 1.x doesn't filter the DNIe by CAN.
            Ok(vec![models::dnie(&cert, source, now)])
        })
    }

    /// The DNIe has a single signing certificate, so it answers any id (like 1.x, which doesn't compare the id).
    fn find<'a>(&'a self, _id: &'a str) -> BoxFuture<'a, Result<Option<CertificateDer>>> {
        Box::pin(async move {
            let (_, cert) = self.blocking(|open| Self::read(&open)).await?;
            Ok(Some(CertificateDer(cert.der)))
        })
    }

    fn signer<'a>(
        &'a self,
        _id: &'a str,
        pin: &'a str,
    ) -> BoxFuture<'a, Result<Option<Box<dyn Signer>>>> {
        Box::pin(async move {
            let (_, cert) = self.blocking(|open| Self::read(&open)).await?;
            Ok(Some(Box::new(DnieSigner {
                open: self.open.clone(),
                pin: pin.to_string(),
                chain: vec![CertificateDer(cert.der)],
            }) as Box<dyn Signer>))
        })
    }
}

/// Opens the card on every signature, like 1.x (the card may be removed between listing and signing).
pub struct DnieSigner {
    open: CardOpener,
    pin: String,
    chain: Vec<CertificateDer>,
}

impl Signer for DnieSigner {
    fn certificate_chain(&self) -> &[CertificateDer] {
        &self.chain
    }

    fn sign_digest<'a>(
        &'a self,
        algorithm: DigestAlgorithm,
        digest: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>>> {
        let (open, pin, digest) = (self.open.clone(), self.pin.clone(), digest.to_vec());
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                let mut card = open()?;
                let version = apdu::detect_version(&card.atr());
                apdu::sign(card.as_mut(), version, &pin, algorithm, &digest)
            })
            .await
            .map_err(|e| DomainError::internal(e.to_string()))?
        })
    }
}
