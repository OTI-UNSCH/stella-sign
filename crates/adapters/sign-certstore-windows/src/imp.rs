use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use sign_domain::model::{CertificateDer, CertificateInfo, DigestAlgorithm};
use sign_domain::ports::{BoxFuture, CertificateStore, Clock, Signer, TrustList};
use sign_domain::{DomainError, Result};
use sign_x509::cert::KeyKind;
use sign_x509::{ParsedCert, filters, models, tsl};
use tracing::info;

use crate::ffi::{self, Engine, Store};

pub struct WindowsStore {
    trust: Arc<dyn TrustList>,
    clock: Arc<dyn Clock>,
}

impl WindowsStore {
    pub fn new(trust: Arc<dyn TrustList>, clock: Arc<dyn Clock>) -> Self {
        Self { trust, clock }
    }

    fn all() -> Result<Vec<ParsedCert>> {
        Ok(Store::open_my()?
            .certificates()
            .iter()
            .filter_map(|der| ParsedCert::from_der(der).ok())
            .collect())
    }

    /// Signing certificates with a private key in "Equipo local" that are not also in the user's store.
    fn machine_only() -> Result<Vec<ParsedCert>> {
        let user = Store::open_my()?.certificates();
        Ok(Store::open_machine_my()?
            .certificates_with_key()
            .into_iter()
            .filter(|der| !user.contains(der))
            .filter_map(|der| ParsedCert::from_der(&der).ok())
            .collect())
    }
}

fn common_name(cert: &ParsedCert) -> String {
    cert.subject_attr(sign_x509::name::OID_CN)
        .unwrap_or_else(|| "<sin CN>".into())
}

fn machine_notice(names: &[String]) -> Option<String> {
    let first = names.first()?;
    let what = match names.len() {
        1 => format!("El certificado «{first}» está instalado"),
        n => format!("Hay {n} certificados de firma (entre ellos «{first}») instalados"),
    };
    Some(format!(
        "{what} en el almacén «Equipo local» de Windows, y el agente solo usa los del almacén \
         «Usuario actual». Vuelve a importar el archivo .pfx (doble clic) eligiendo «Usuario \
         actual» y pulsa Actualizar."
    ))
}

/// Like 1.x: accepts the id, the serial number (hex) or the CN.
fn matches_id(cert: &ParsedCert, id: &str) -> bool {
    let model = models::windows(cert, 0);
    model.id == id || model.serial_number == id || model.common_name == id
}

async fn blocking<T: Send + 'static>(f: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| DomainError::internal(e.to_string()))?
}

impl CertificateStore for WindowsStore {
    fn name(&self) -> &'static str {
        "almacén MY de Windows"
    }

    fn list<'a>(&'a self, can: &'a str) -> BoxFuture<'a, Result<Vec<CertificateInfo>>> {
        Box::pin(async move {
            info!("Leyendo certificados del almacén Windows (MY store)...");
            let trusted = self.trust.trusted_issuers().await;
            let now = self.clock.now_unix();
            let certs = blocking(Self::all).await?;
            info!("MY store: {} certificados totales", certs.len());
            let (mut tsl_skip, mut sig_skip, mut out) = (0, 0, Vec::new());
            for cert in certs {
                if !tsl::issued_by_trusted(&cert, &trusted) {
                    info!("[TSL skip] Emisor no en TSL: {}", cert.issuer_rfc4514());
                    tsl_skip += 1;
                    continue;
                }
                if !filters::is_signature_cert(&cert) {
                    info!("[SIG skip] no es cert de firma: {}", common_name(&cert));
                    sig_skip += 1;
                    continue;
                }
                let model = models::windows(&cert, now);
                if !models::matches_can(&model, can) {
                    continue;
                }
                info!("Certificado encontrado: {}", model.common_name);
                out.push(model);
            }
            info!("Filtrado: {tsl_skip} rechazados TSL, {sig_skip} rechazados tipo de firma");
            Ok(out)
        })
    }

    fn notices(&self) -> BoxFuture<'_, Vec<String>> {
        Box::pin(async move {
            let certs = match blocking(Self::machine_only).await {
                Ok(certs) => certs,
                Err(e) => {
                    info!("Almacén MY del equipo no disponible ({e})");
                    return Vec::new();
                }
            };
            let trusted = self.trust.trusted_issuers().await;
            let now = self.clock.now_unix();
            let names: Vec<String> = certs
                .iter()
                .filter(|c| {
                    c.is_valid_at(now)
                        && tsl::issued_by_trusted(c, &trusted)
                        && filters::is_signature_cert(c)
                })
                .map(common_name)
                .collect();
            if !names.is_empty() {
                info!(
                    "{} certificados de firma solo en el almacén del equipo: {names:?}",
                    names.len()
                );
            }
            machine_notice(&names).into_iter().collect()
        })
    }

    fn find<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<CertificateDer>>> {
        let id = id.to_string();
        Box::pin(async move {
            let cert = blocking(move || {
                Self::all()?
                    .into_iter()
                    .find(|c| matches_id(c, &id))
                    .ok_or_else(|| {
                        DomainError::not_found(format!("'Certificado no encontrado: {id}'"))
                    })
            })
            .await?;
            Ok(Some(CertificateDer(cert.der)))
        })
    }

    fn signer<'a>(
        &'a self,
        id: &'a str,
        pin: &'a str,
    ) -> BoxFuture<'a, Result<Option<Box<dyn Signer>>>> {
        Box::pin(async move {
            let Some(der) = self.find(id).await? else {
                return Ok(None);
            };
            let kind = ParsedCert::from_der(&der.0)?.key_kind();
            Ok(Some(Box::new(WindowsSigner {
                id: id.to_string(),
                pin: pin.to_string(),
                kind,
                chain: vec![der],
            }) as Box<dyn Signer>))
        })
    }
}

struct WindowsSigner {
    id: String,
    pin: String,
    kind: KeyKind,
    chain: Vec<CertificateDer>,
}

impl Signer for WindowsSigner {
    fn certificate_chain(&self) -> &[CertificateDer] {
        &self.chain
    }

    fn sign_digest<'a>(
        &'a self,
        algorithm: DigestAlgorithm,
        digest: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>>> {
        let (id, pin, digest) = (self.id.clone(), self.pin.clone(), digest.to_vec());
        let is_ec = matches!(self.kind, KeyKind::EcP256 | KeyKind::EcP384);
        Box::pin(async move {
            blocking(move || {
                info!("Windows: iniciando firma para certID: {id}");
                let stop = Arc::new(AtomicBool::new(false));
                let pump = {
                    let stop = stop.clone();
                    std::thread::spawn(move || ffi::pump_foreground(&stop))
                };
                let result = (|| {
                    let store = Store::open_my()?;
                    let ctx = store
                        .find(|der| ParsedCert::from_der(der).is_ok_and(|c| matches_id(&c, &id)))
                        .ok_or_else(|| {
                            DomainError::not_found(format!(
                                "Certificado no encontrado para firmar: {id}"
                            ))
                        })?;
                    let (raw, engine) = ffi::sign(&ctx, &pin, algorithm, &digest, is_ec)?;
                    info!(
                        "Firma {} exitosa: {} bytes",
                        if matches!(engine, Engine::Cng) {
                            "CNG"
                        } else {
                            "CAPI"
                        },
                        raw.len()
                    );
                    if is_ec {
                        sign_x509::ecdsa::p1363_to_der(&raw)
                            .ok_or_else(|| DomainError::internal("firma ECDSA inválida"))
                    } else {
                        Ok(raw)
                    }
                })();
                stop.store(true, Ordering::Relaxed);
                let _ = pump.join();
                result
            })
            .await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::machine_notice;

    #[test]
    fn machine_notice_names_the_certificate() {
        assert_eq!(machine_notice(&[]), None);
        let one = machine_notice(&["ANA PÉREZ".into()]).unwrap();
        assert!(
            one.starts_with(
                "El certificado «ANA PÉREZ» está instalado en el almacén «Equipo local»"
            )
        );
        let two = machine_notice(&["A".into(), "B".into()]).unwrap();
        assert!(two.starts_with("Hay 2 certificados de firma (entre ellos «A»)"));
    }
}
