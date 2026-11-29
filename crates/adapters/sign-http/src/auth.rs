//! Caller authentication: API keys (server) or `Origin` allowlist (local agent).

use std::sync::Arc;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::{HeaderMap, header};
use sign_domain::model::Caller;
use sign_domain::ports::ClientDirectory;

use crate::AppState;
use crate::error::ApiError;

/// How the HTTP adapter authenticates callers.
#[derive(Clone)]
pub enum Access {
    /// Server: `Authorization: Bearer <key>` or `X-API-Key: <key>`.
    ApiKeys(Arc<dyn ClientDirectory>),
    /// Local agent: browser pages from these origins (`scheme://host[:port]`, or
    /// `scheme://*.domain[:port]` for every subdomain, see [`origin_allowed`]);
    /// requests without `Origin` (local programs) are accepted as `local`.
    /// Also enforces a loopback `Host` (DNS-rebinding protection).
    LocalOrigins(Vec<String>),
}

/// Name used for local programs that send no `Origin`.
pub const LOCAL_CALLER: &str = "aplicación local";

fn api_key(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| {
            v.strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
        })
        .or_else(|| headers.get("x-api-key").and_then(|v| v.to_str().ok()))
        .map(str::trim)
        .filter(|k| !k.is_empty())
}

/// Whether `origin` (the browser's `Origin` header) matches one of `patterns`:
/// `*` (any), an exact `scheme://host[:port]`, or `scheme://*.domain[:port]`, which matches
/// any subdomain at any depth (`https://a.unsch.edu.pe`, `https://a.b.unsch.edu.pe`) but not
/// the domain itself (`https://unsch.edu.pe`) nor another port. Case-insensitive.
pub fn origin_allowed(patterns: &[String], origin: &str) -> bool {
    patterns.iter().any(|p| origin_matches(p.trim(), origin))
}

fn origin_matches(pattern: &str, origin: &str) -> bool {
    if pattern == "*" {
        return true;
    }
    let (Some((p_scheme, p_rest)), Some((o_scheme, o_rest))) =
        (pattern.split_once("://"), origin.split_once("://"))
    else {
        return false;
    };
    if !p_scheme.eq_ignore_ascii_case(o_scheme) {
        return false;
    }
    let Some(suffix) = p_rest.strip_prefix('*') else {
        return p_rest.eq_ignore_ascii_case(o_rest);
    };
    // suffix = ".domain[:port]"; what precedes it in the origin must be plain DNS labels.
    if !suffix.starts_with('.') || o_rest.len() <= suffix.len() {
        return false;
    }
    let (labels, tail) = o_rest.split_at(o_rest.len() - suffix.len());
    tail.eq_ignore_ascii_case(suffix)
        && labels
            .split('.')
            .all(|l| !l.is_empty() && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

fn loopback_host(headers: &HeaderMap) -> bool {
    let Some(host) = headers.get(header::HOST).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or_default()
    } else {
        host.rsplit_once(':').map_or(host, |(h, _)| h)
    };
    matches!(name, "localhost" | "127.0.0.1" | "::1")
}

pub fn authenticate(access: &Access, headers: &HeaderMap) -> Result<Caller, ApiError> {
    match access {
        Access::ApiKeys(directory) => {
            let key = api_key(headers).ok_or_else(|| {
                ApiError::unauthorized("Falta la API key (Authorization: Bearer <key> o X-API-Key)")
            })?;
            directory
                .authenticate(key)
                .map(Caller::ApiClient)
                .ok_or_else(|| ApiError::unauthorized("API key inválida o revocada"))
        }
        Access::LocalOrigins(allowed) => {
            if !loopback_host(headers) {
                return Err(ApiError::forbidden(
                    "El agente solo atiende a localhost / 127.0.0.1",
                ));
            }
            match headers.get(header::ORIGIN).and_then(|v| v.to_str().ok()) {
                None => Ok(Caller::WebOrigin(LOCAL_CALLER.into())),
                Some(origin) if origin_allowed(allowed, origin) => {
                    Ok(Caller::WebOrigin(origin.to_string()))
                }
                Some(origin) => Err(ApiError::forbidden(format!(
                    "El origen {origin} no está autorizado en este agente (agent.allowed_origins)"
                ))),
            }
        }
    }
}

/// Extractor: the authenticated caller of the request.
pub struct Authenticated(pub Caller);

impl FromRequestParts<AppState> for Authenticated {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &AppState,
    ) -> Result<Self, Self::Rejection> {
        let caller = authenticate(&state.access, &parts.headers)?;
        tracing::Span::current().record("caller", caller.name());
        Ok(Self(caller))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sign_domain::model::ApiClient;

    struct One;
    impl ClientDirectory for One {
        fn authenticate(&self, key: &str) -> Option<ApiClient> {
            (key == "secreta").then(|| ApiClient {
                id: "sga".into(),
                name: "SGA".into(),
                certificates: vec!["*".into()],
            })
        }
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, v.parse().unwrap());
        }
        h
    }

    #[test]
    fn api_keys() {
        let access = Access::ApiKeys(Arc::new(One));
        assert!(authenticate(&access, &headers(&[("authorization", "Bearer secreta")])).is_ok());
        assert!(authenticate(&access, &headers(&[("x-api-key", "secreta")])).is_ok());
        assert!(authenticate(&access, &headers(&[("x-api-key", "otra")])).is_err());
        assert!(authenticate(&access, &headers(&[])).is_err());
    }

    #[test]
    fn local_origins_and_loopback_host() {
        let access = Access::LocalOrigins(vec!["https://intranet.unsch.edu.pe".into()]);
        let ok = headers(&[
            ("host", "127.0.0.1:8790"),
            ("origin", "https://intranet.unsch.edu.pe"),
        ]);
        assert_eq!(
            authenticate(&access, &ok).unwrap(),
            Caller::WebOrigin("https://intranet.unsch.edu.pe".into())
        );
        let evil = headers(&[
            ("host", "localhost:8790"),
            ("origin", "https://evil.example"),
        ]);
        assert!(authenticate(&access, &evil).is_err());
        let rebinding = headers(&[("host", "evil.example:8790")]);
        assert!(authenticate(&access, &rebinding).is_err());
        assert!(authenticate(&access, &headers(&[("host", "[::1]:8790")])).is_ok());
    }

    #[test]
    fn wildcard_origins() {
        let p = vec!["https://*.unsch.edu.pe".to_string()];
        for ok in [
            "https://intranet.unsch.edu.pe",
            "https://a.b.unsch.edu.pe",
            "HTTPS://Certificados.UNSCH.edu.pe",
        ] {
            assert!(origin_allowed(&p, ok), "{ok}");
        }
        for bad in [
            "https://unsch.edu.pe",
            "https://evilunsch.edu.pe",
            "https://unsch.edu.pe.evil.com",
            "http://intranet.unsch.edu.pe",
            "https://intranet.unsch.edu.pe:8443",
            "https://.unsch.edu.pe",
            "https://a..unsch.edu.pe",
            "https://evil.com/.unsch.edu.pe",
            "https://evil.com@x.unsch.edu.pe",
            "null",
        ] {
            assert!(!origin_allowed(&p, bad), "{bad}");
        }
        let port = vec!["http://*.localhost:5173".to_string()];
        assert!(origin_allowed(&port, "http://app.localhost:5173"));
        assert!(!origin_allowed(&port, "http://app.localhost"));
        let exact = vec!["https://intranet.unsch.edu.pe".to_string()];
        assert!(origin_allowed(&exact, "https://intranet.unsch.edu.pe"));
        assert!(!origin_allowed(&exact, "https://x.intranet.unsch.edu.pe"));
    }
}
