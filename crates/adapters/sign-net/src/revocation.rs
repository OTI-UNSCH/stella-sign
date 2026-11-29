//! AIA, CRL and OCSP over HTTP (`RevocationSource`).

use std::net::SocketAddr;
use std::time::Duration;

use sign_domain::ports::{BoxFuture, RevocationSource};
use sign_domain::{DomainError, Result};

const TIMEOUT: Duration = Duration::from_secs(10);
const MAX_BYTES: usize = 20 * 1024 * 1024;

pub struct HttpRevocation {
    client: reqwest::Client,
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
        Ok(Self { client })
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
            let resp = self
                .client
                .get(url)
                .send()
                .await
                .map_err(|e| DomainError::unavailable(format!("{url}: {e}")))?;
            Self::body(resp, url).await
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
