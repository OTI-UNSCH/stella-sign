//! INDECOPI TSL (`tsl.py`): download, 24 h cache and fail-open.

use std::sync::Arc;
use std::time::{Duration, Instant};

use sign_domain::model::TrustedIssuers;
use sign_domain::ports::{BoxFuture, TrustList};
use tokio::sync::Mutex;
use tracing::{info, warn};

const CACHE_TTL: Duration = Duration::from_secs(24 * 3600);
/// Fails fast and lets certificates through (fail-open).
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// Some institutional networks block iofe.indecopi.gob.pe for good: after a failure, don't retry for this long.
const FAILURE_RETRY: Duration = Duration::from_secs(300);

#[derive(Default)]
struct State {
    cached: Option<(Arc<TrustedIssuers>, Instant)>,
    last_failure: Option<Instant>,
}

pub struct TslClient {
    url: String,
    client: reqwest::Client,
    state: Mutex<State>,
}

impl TslClient {
    /// Empty `url` = no TSL (every issuer is accepted).
    pub fn new(url: impl Into<String>) -> sign_domain::Result<Self> {
        let client = reqwest::Client::builder()
            .user_agent(crate::USER_AGENT)
            .timeout(FETCH_TIMEOUT)
            .build()
            .map_err(|e| sign_domain::DomainError::internal(format!("cliente HTTP: {e}")))?;
        Ok(Self {
            url: url.into(),
            client,
            state: Mutex::new(State::default()),
        })
    }

    async fn fetch(&self) -> Result<TrustedIssuers, String> {
        let resp = self
            .client
            .get(&self.url)
            .send()
            .await
            .map_err(|e| e.to_string())?;
        if !resp.status().is_success() {
            return Err(format!("HTTP {}", resp.status()));
        }
        let xml = resp.text().await.map_err(|e| e.to_string())?;
        Ok(sign_x509::tsl::parse(&xml))
    }
}

impl TrustList for TslClient {
    fn trusted_issuers(&self) -> BoxFuture<'_, Arc<TrustedIssuers>> {
        Box::pin(async move {
            if self.url.is_empty() {
                return Arc::new(TrustedIssuers::default());
            }
            // Lock held during the download so concurrent callers wait for it instead of repeating it.
            let mut state = self.state.lock().await;
            if let Some((issuers, at)) = &state.cached
                && at.elapsed() < CACHE_TTL
            {
                return issuers.clone();
            }
            let previous = state
                .cached
                .as_ref()
                .map(|(i, _)| i.clone())
                .unwrap_or_default();
            if state
                .last_failure
                .is_some_and(|at| at.elapsed() < FAILURE_RETRY)
            {
                return previous;
            }
            info!("Descargando TSL desde: {}", self.url);
            match self.fetch().await {
                Ok(issuers) => {
                    info!(
                        "TSL: {} CAs, {} organizaciones de confianza extraídas",
                        issuers.subject_ders.len(),
                        issuers.organizations.len()
                    );
                    let issuers = Arc::new(issuers);
                    state.cached = Some((issuers.clone(), Instant::now()));
                    state.last_failure = None;
                    issuers
                }
                Err(e) => {
                    warn!("No se pudo descargar la TSL ({e}). Usando caché anterior si existe.");
                    state.last_failure = Some(Instant::now());
                    previous
                }
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    async fn server(body: Option<String>) -> (String, Arc<AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/tsl-pe.xml", listener.local_addr().unwrap());
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = hits.clone();
        tokio::spawn(async move {
            loop {
                let (mut s, _) = listener.accept().await.unwrap();
                counter.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let resp = match &body {
                    Some(b) => format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}", b.len()),
                    None => "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".into(),
                };
                let _ = s.write_all(resp.as_bytes()).await;
            }
        });
        (url, hits)
    }

    fn tsl_xml() -> String {
        let pem = std::fs::read_to_string(format!(
            "{}/../../../testdata/test/pki/root-ca.pem",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap();
        let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        format!(
            "<TrustServiceStatusList><ds:X509Certificate>{b64}</ds:X509Certificate></TrustServiceStatusList>"
        )
    }

    #[tokio::test]
    async fn downloads_once_and_caches() {
        let (url, hits) = server(Some(tsl_xml())).await;
        let tsl = TslClient::new(url).unwrap();
        assert_eq!(tsl.trusted_issuers().await.subject_ders.len(), 1);
        assert_eq!(tsl.trusted_issuers().await.subject_ders.len(), 1);
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn fails_open_and_does_not_retry_immediately() {
        let (url, hits) = server(None).await;
        let tsl = TslClient::new(url).unwrap();
        assert!(tsl.trusted_issuers().await.is_empty());
        assert!(tsl.trusted_issuers().await.is_empty());
        assert_eq!(hits.load(Ordering::SeqCst), 1, "caché negativa de 5 min");
    }

    #[tokio::test]
    async fn empty_url_means_no_tsl() {
        assert!(
            TslClient::new("")
                .unwrap()
                .trusted_issuers()
                .await
                .is_empty()
        );
    }
}
