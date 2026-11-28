//! Outbound network adapters: TSA (RFC 3161), revocation (OCSP/CRL/AIA) and the INDECOPI TSL.
//!
//! TLS trusts the system roots plus Mozilla's; the proxy comes from the OS or the environment.

pub mod revocation;
pub mod tsa;
pub mod tsl;

use sign_domain::{DomainError, Result};

pub const USER_AGENT: &str = concat!("stella-sign/", env!("CARGO_PKG_VERSION"));

/// Only `http`/`https` URLs are accepted for outbound calls.
pub fn check_scheme(raw: &str) -> Result<url::Url> {
    let scheme = raw
        .split_once(':')
        .map(|(s, _)| s)
        .filter(|s| !s.contains('/'))
        .unwrap_or("");
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return Err(DomainError::invalid(format!(
            "Esquema de URL no permitido: '{scheme}'"
        )));
    }
    url::Url::parse(raw).map_err(|e| DomainError::invalid(format!("URL inválida: {raw} ({e})")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_http_schemes() {
        assert!(check_scheme("https://x.pe/a.pdf").is_ok());
        assert!(check_scheme("HTTP://x.pe/a.pdf").is_ok());
        let msg = |u: &str| check_scheme(u).unwrap_err().to_string();
        assert_eq!(msg("ftp://x/a.pdf"), "Esquema de URL no permitido: 'ftp'");
        assert_eq!(
            msg("file:///etc/passwd"),
            "Esquema de URL no permitido: 'file'"
        );
        assert_eq!(msg("/relativo.pdf"), "Esquema de URL no permitido: ''");
    }
}
