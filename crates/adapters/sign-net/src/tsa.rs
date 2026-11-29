//! RFC 3161 timestamp client (PAdES-B-T).

use std::time::Duration;

use sign_domain::model::DigestAlgorithm;
use sign_domain::ports::{BoxFuture, Timestamper};
use sign_domain::{DomainError, Result};
use sign_pades::der::{self, boolean, octets, oid, seq, small_int, uint};

const TIMEOUT: Duration = Duration::from_secs(30);

pub struct HttpTimestamper {
    url: String,
    client: reqwest::Client,
}

impl HttpTimestamper {
    pub fn new(url: impl Into<String>) -> Result<Self> {
        let client = reqwest::Client::builder()
            .user_agent(crate::USER_AGENT)
            .timeout(TIMEOUT)
            .build()
            .map_err(|e| DomainError::internal(format!("cliente HTTP: {e}")))?;
        Ok(Self {
            url: url.into(),
            client,
        })
    }
}

fn digest_oid(alg: DigestAlgorithm) -> &'static str {
    match alg {
        DigestAlgorithm::Sha256 => "2.16.840.1.101.3.4.2.1",
        DigestAlgorithm::Sha384 => "2.16.840.1.101.3.4.2.2",
        DigestAlgorithm::Sha512 => "2.16.840.1.101.3.4.2.3",
    }
}

/// `TimeStampReq { version 1, messageImprint, nonce, certReq TRUE }`.
pub fn request(alg: DigestAlgorithm, imprint: &[u8], nonce: &[u8]) -> Vec<u8> {
    seq(&[
        small_int(1),
        seq(&[seq(&[oid(digest_oid(alg)), der::null()]), octets(imprint)]),
        uint(nonce),
        boolean(true),
    ])
}

/// Extracts the `TimeStampToken` from a `TimeStampResp` and checks it matches the requested digest and nonce.
pub fn parse_response(resp: &[u8], imprint: &[u8], nonce: &[u8]) -> Result<Vec<u8>> {
    let bad = |m: &str| DomainError::unavailable(format!("Respuesta inválida de la TSA: {m}"));
    let (top, _) = der::read(resp).ok_or_else(|| bad("no es DER"))?;
    let parts = der::children(top.content).ok_or_else(|| bad("estructura"))?;
    let status_info = parts.first().ok_or_else(|| bad("sin estado"))?;
    let status = der::children(status_info.content)
        .and_then(|c| c.first().map(|s| s.content.to_vec()))
        .ok_or_else(|| bad("sin estado"))?;
    // 0 = granted, 1 = grantedWithMods
    if status.len() != 1 || status[0] > 1 {
        return Err(DomainError::unavailable(format!(
            "La TSA rechazó la solicitud (estado {})",
            status.first().copied().unwrap_or(255)
        )));
    }
    let token = parts.get(1).ok_or_else(|| bad("sin token"))?.raw.to_vec();
    let contains = |needle: &[u8]| token.windows(needle.len()).any(|w| w == needle);
    if !contains(&octets(imprint)) {
        return Err(bad("el token no corresponde al digest enviado"));
    }
    if !contains(&uint(nonce)) {
        return Err(bad("el nonce no coincide"));
    }
    Ok(token)
}

impl Timestamper for HttpTimestamper {
    fn timestamp<'a>(
        &'a self,
        algorithm: DigestAlgorithm,
        imprint: &'a [u8],
    ) -> BoxFuture<'a, Result<Vec<u8>>> {
        Box::pin(async move {
            let mut nonce = [0u8; 8];
            getrandom::fill(&mut nonce).map_err(|e| DomainError::internal(e.to_string()))?;
            nonce[0] &= 0x7f;
            let body = request(algorithm, imprint, &nonce);
            let resp = self
                .client
                .post(&self.url)
                .header("Content-Type", "application/timestamp-query")
                .body(body)
                .send()
                .await
                .map_err(|e| {
                    DomainError::unavailable(format!(
                        "No se pudo contactar la TSA {}: {e}",
                        self.url
                    ))
                })?;
            if !resp.status().is_success() {
                return Err(DomainError::unavailable(format!(
                    "La TSA respondió HTTP {}",
                    resp.status().as_u16()
                )));
            }
            let bytes = resp
                .bytes()
                .await
                .map_err(|e| DomainError::unavailable(e.to_string()))?;
            parse_response(&bytes, imprint, &nonce)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejected_status() {
        // TimeStampResp { status { rejection(2) } }
        let resp = seq(&[seq(&[small_int(2)])]);
        assert!(
            parse_response(&resp, &[1; 32], &[1])
                .unwrap_err()
                .to_string()
                .contains("estado 2")
        );
    }

    #[test]
    fn checks_imprint_and_nonce() {
        let imprint = [7u8; 32];
        let token = seq(&[oid("1.2.840.113549.1.7.2"), octets(&imprint), uint(&[9, 9])]);
        let resp = seq(&[seq(&[small_int(0)]), token.clone()]);
        assert_eq!(parse_response(&resp, &imprint, &[9, 9]).unwrap(), token);
        assert!(parse_response(&resp, &[8; 32], &[9, 9]).is_err());
        assert!(parse_response(&resp, &imprint, &[1, 2]).is_err());
    }

    /// Needs network: `TD_TSA_URL=http://timestamp.digicert.com`.
    #[tokio::test]
    async fn real_tsa() {
        let Ok(url) = std::env::var("TD_TSA_URL") else {
            return;
        };
        let token = HttpTimestamper::new(url)
            .unwrap()
            .timestamp(DigestAlgorithm::Sha256, &[3u8; 32])
            .await
            .unwrap();
        assert_eq!(token[0], 0x30);
    }
}

/// `TimestamperFactory` HTTP.
#[derive(Debug, Default, Clone, Copy)]
pub struct HttpTimestampers;

impl sign_domain::ports::TimestamperFactory for HttpTimestampers {
    fn for_url(&self, url: &str) -> Result<Box<dyn Timestamper>> {
        Ok(Box::new(HttpTimestamper::new(url)?))
    }
}
