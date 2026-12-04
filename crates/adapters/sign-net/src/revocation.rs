//! AIA, CRL and OCSP over HTTP (`RevocationSource`).
//!
//! GETs (issuer certificates and CRLs) are kept for a few minutes: a batch signed with one
//! certificate, or one document with several stamps, downloads each of them once. OCSP is never
//! reused: LTV wants a response produced after each signature.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sign_domain::ports::{BoxFuture, RevocationSource};
use sign_domain::{DomainError, Result};

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BYTES: usize = 20 * 1024 * 1024;
/// How long a downloaded certificate or CRL is reused.
const KEEP_FOR: Duration = Duration::from_secs(600);
const KEPT_URLS: usize = 32;
/// Larger downloads are not kept (memory).
const KEPT_MAX_BYTES: usize = 8 * 1024 * 1024;

pub struct HttpRevocation {
    client: reqwest::Client,
    kept: Mutex<HashMap<String, (Instant, Vec<u8>)>>,
}

impl HttpRevocation {
    pub fn new() -> Result<Self> {
        Self::build(reqwest::Client::builder())
    }

    /// For tests: resolves `host` to `addr` (e.g. `pki.td.test` to a local server).
    pub fn with_resolve(host: &str, addr: SocketAddr) -> Result<Self> {
        Self::build(reqwest::Client::builder().resolve(host, addr))
    }

    fn build(b: reqwest::ClientBuilder) -> Result<Self> {
        let client = b
            .user_agent(crate::USER_AGENT)
            .timeout(TIMEOUT)
            .build()
            .map_err(|e| DomainError::internal(format!("cliente HTTP: {e}")))?;
        Ok(Self {
            client,
            kept: Mutex::default(),
        })
    }

    fn kept(&self, url: &str) -> Option<Vec<u8>> {
        let kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
        kept.get(url)
            .filter(|(at, _)| at.elapsed() < KEEP_FOR)
            .map(|(_, body)| body.clone())
    }

    fn keep(&self, url: &str, body: &[u8]) {
        if body.len() > KEPT_MAX_BYTES {
            return;
        }
        let mut kept = self.kept.lock().unwrap_or_else(|e| e.into_inner());
        kept.retain(|_, (at, _)| at.elapsed() < KEEP_FOR);
        if kept.len() >= KEPT_URLS
            && let Some(oldest) = kept
                .iter()
                .min_by_key(|(_, (at, _))| *at)
                .map(|(u, _)| u.clone())
        {
            kept.remove(&oldest);
        }
        kept.insert(url.to_string(), (Instant::now(), body.to_vec()));
    }

    async fn body(resp: reqwest::Response, url: &str) -> Result<Vec<u8>> {
        if !resp.status().is_success() {
            return Err(DomainError::unavailable(format!(
                "{url}: HTTP {}",
                resp.status().as_u16()
            )));
        }
        let bytes = resp
            .bytes()
            .await
            .map_err(|e| DomainError::unavailable(format!("{url}: {e}")))?;
        if bytes.len() > MAX_BYTES {
            return Err(DomainError::unavailable(format!(
                "{url}: respuesta demasiado grande"
            )));
        }
        Ok(bytes.to_vec())
    }
}

impl RevocationSource for HttpRevocation {
    fn fetch<'a>(&'a self, url: &'a str) -> BoxFuture<'a, Result<Vec<u8>>> {
        Box::pin(async move {
            if let Some(body) = self.kept(url) {
                tracing::debug!(%url, "descarga reutilizada");
                return Ok(body);
            }
            let resp = self
                .client
                .get(url)
                .send()
                .await
                .map_err(|e| DomainError::unavailable(format!("{url}: {e}")))?;
            let body = Self::body(resp, url).await?;
            self.keep(url, &body);
            Ok(body)
        })
    }

    fn ocsp<'a>(&'a self, url: &'a str, request: &'a [u8]) -> BoxFuture<'a, Result<Vec<u8>>> {
        Box::pin(async move {
            let resp = self
                .client
                .post(url)
                .header("Content-Type", "application/ocsp-request")
                .body(request.to_vec())
                .send()
                .await
                .map_err(|e| DomainError::unavailable(format!("{url}: {e}")))?;
            Self::body(resp, url).await
        })
    }
}
