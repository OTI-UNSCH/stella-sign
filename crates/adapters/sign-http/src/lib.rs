//! Inbound HTTP adapter: the `/v1` REST API shared by the server and the local agent.
//!
//! | Method | Path               | Auth | Use case                         |
//! | ------ | ------------------ | ---- | -------------------------------- |
//! | GET    | `/health`          | no   | liveness                         |
//! | GET    | `/v1/info`         | no   | version, mode and features       |
//! | GET    | `/v1/fonts`        | no   | fonts for the signature stamp    |
//! | GET    | `/v1/certificates` | yes  | certificates the caller may use  |
//! | POST   | `/v1/sign`         | yes  | sign a PDF (multipart)           |
//! | POST   | `/v1/sign/batch`   | yes  | sign many PDFs (ZIP or JSON)     |
//! | POST   | `/v1/validate`     | yes  | validate a PDF's signatures      |

pub mod auth;
pub mod dto;
pub mod error;
pub mod handlers;
pub mod observability;
mod zip;

use std::time::Duration;

use axum::Router;
use axum::extract::DefaultBodyLimit;
use axum::http::{HeaderName, HeaderValue, Method, header};
use axum::routing::{get, post};
use sign_application::{CertificateUseCases, SigningUseCases, ValidationUseCases};
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::timeout::TimeoutLayer;

pub use auth::Access;
pub use dto::{Features, ServiceInfo};
pub use observability::Metrics;

#[derive(Clone)]
pub struct AppState {
    pub signing: SigningUseCases,
    pub validation: ValidationUseCases,
    pub certificates: CertificateUseCases,
    pub access: Access,
    pub info: ServiceInfo,
    /// Certificate used when the request names none (agent with a single card, server with one profile).
    pub default_certificate: Option<String>,
    pub metrics: Metrics,
}

#[derive(Debug, Clone)]
pub struct HttpOptions {
    /// Largest request body (PDF + logo + multipart overhead).
    pub body_limit: usize,
    /// Largest `POST /v1/sign/batch` body.
    pub batch_body_limit: usize,
    /// Browser origins allowed by CORS; empty = no CORS headers, `*` = any,
    /// `https://*.domain` = its subdomains (same rules as [`auth::origin_allowed`]).
    pub cors_origins: Vec<String>,
    /// Answer Chrome's Private Network Access preflight (public page → localhost agent).
    pub private_network: bool,
    pub request_timeout: Duration,
}

fn cors(opts: &HttpOptions) -> Option<CorsLayer> {
    if opts.cors_origins.is_empty() {
        return None;
    }
    let origin = if opts.cors_origins.iter().any(|o| o == "*") {
        AllowOrigin::any()
    } else {
        let patterns = opts.cors_origins.clone();
        AllowOrigin::predicate(move |origin: &HeaderValue, _| {
            origin
                .to_str()
                .is_ok_and(|o| auth::origin_allowed(&patterns, o))
        })
    };
    Some(
        CorsLayer::new()
            .allow_origin(origin)
            .allow_methods([Method::GET, Method::POST])
            .allow_headers([
                header::AUTHORIZATION,
                header::CONTENT_TYPE,
                header::ACCEPT,
                HeaderName::from_static("x-api-key"),
                HeaderName::from_static("traceparent"),
                HeaderName::from_static("tracestate"),
                HeaderName::from_static("x-request-id"),
            ])
            .expose_headers([
                header::CONTENT_DISPOSITION,
                HeaderName::from_static("x-signature-level"),
                HeaderName::from_static("x-document-sha256"),
                HeaderName::from_static("x-signed-pages"),
                HeaderName::from_static("x-watermarked"),
                HeaderName::from_static("x-batch-signed"),
                HeaderName::from_static("x-batch-failed"),
                HeaderName::from_static(handlers::CERTIFICATE_NOTICE),
                HeaderName::from_static("x-trace-id"),
                HeaderName::from_static("x-request-id"),
            ])
            .allow_private_network(opts.private_network)
            .max_age(Duration::from_secs(600)),
    )
}

pub fn router(state: AppState, opts: &HttpOptions) -> Router {
    let metrics = state.metrics.clone();
    let api = Router::new()
        .route("/health", get(handlers::health))
        .route("/v1/info", get(handlers::info))
        .route("/v1/fonts", get(handlers::fonts))
        .route("/v1/certificates", get(handlers::certificates))
        .route("/v1/sign", post(handlers::sign))
        .route(
            "/v1/sign/batch",
            post(handlers::sign_batch).layer(DefaultBodyLimit::max(opts.batch_body_limit)),
        )
        .route("/v1/validate", post(handlers::validate))
        .with_state(state)
        // route_layer: runs after routing, so the span knows the matched route.
        .route_layer(axum::middleware::from_fn_with_state(
            metrics,
            observability::trace_request,
        ))
        .layer(DefaultBodyLimit::max(opts.body_limit))
        .layer(TimeoutLayer::with_status_code(
            axum::http::StatusCode::REQUEST_TIMEOUT,
            opts.request_timeout,
        ));
    let api = match cors(opts) {
        Some(c) => api.layer(c),
        None => api,
    };
    api.layer(PropagateRequestIdLayer::x_request_id())
        .layer(SetRequestIdLayer::x_request_id(MakeRequestUuid))
}
