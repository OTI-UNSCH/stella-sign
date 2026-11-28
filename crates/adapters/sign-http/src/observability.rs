//! Per-request span (OpenTelemetry HTTP semantic conventions), W3C `traceparent` propagation and metrics.

use std::time::Instant;

use axum::extract::{MatchedPath, Request};
use axum::http::HeaderValue;
use axum::middleware::Next;
use axum::response::Response;
use opentelemetry::metrics::{Counter, Histogram, Meter};
use opentelemetry::trace::TraceContextExt;
use opentelemetry::{KeyValue, global};
use opentelemetry_http::HeaderExtractor;
use tracing::{Instrument, field};
use tracing_opentelemetry::OpenTelemetrySpanExt;

/// Instruments shared by the handlers.
#[derive(Clone)]
pub struct Metrics {
    request_duration: Histogram<f64>,
    signatures: Counter<u64>,
    signed_pages: Counter<u64>,
    document_bytes: Histogram<u64>,
    validations: Counter<u64>,
}

impl Metrics {
    pub fn new(meter: &Meter) -> Self {
        Self {
            request_duration: meter
                .f64_histogram("http.server.request.duration")
                .with_unit("s")
                .with_description("Duración de las solicitudes HTTP")
                .with_boundaries(vec![
                    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 30.0,
                ])
                .build(),
            signatures: meter
                .u64_counter("stella_sign.signatures")
                .with_unit("{document}")
                .with_description("Documentos firmados o rechazados, por resultado y nivel PAdES")
                .build(),
            signed_pages: meter
                .u64_counter("stella_sign.signed_pages")
                .with_unit("{page}")
                .with_description("Páginas con sello de firma")
                .build(),
            document_bytes: meter
                .u64_histogram("stella_sign.document.size")
                .with_unit("By")
                .with_description("Tamaño de los PDF recibidos para firmar")
                .build(),
            validations: meter
                .u64_counter("stella_sign.validations")
                .with_unit("{document}")
                .with_description("Documentos validados, por resultado")
                .build(),
        }
    }

    pub fn global() -> Self {
        Self::new(&global::meter("stella-sign"))
    }

    pub fn signed(&self, caller: &str, level: &str, pages: usize, bytes: usize) {
        let attrs = [
            KeyValue::new("outcome", "signed"),
            KeyValue::new("caller", caller.to_string()),
            KeyValue::new("pades.level", level.to_string()),
        ];
        self.signatures.add(1, &attrs);
        self.signed_pages.add(pages as u64, &attrs[1..2]);
        self.document_bytes.record(bytes as u64, &attrs[1..2]);
    }

    pub fn sign_failed(&self, caller: &str, kind: &'static str) {
        self.signatures.add(
            1,
            &[
                KeyValue::new("outcome", "failed"),
                KeyValue::new("caller", caller.to_string()),
                KeyValue::new("error.type", kind),
            ],
        );
    }

    pub fn validated(&self, all_valid: bool) {
        self.validations.add(
            1,
            &[KeyValue::new(
                "outcome",
                if all_valid { "valid" } else { "invalid" },
            )],
        );
    }
}

/// Hex trace id of the current span (empty without one).
pub fn current_trace_id() -> String {
    let cx = tracing::Span::current().context();
    let span = cx.span();
    let sc = span.span_context();
    if sc.is_valid() {
        sc.trace_id().to_string()
    } else {
        String::new()
    }
}

/// Middleware: server span named `METHOD /route`, parent taken from `traceparent`, and duration metric.
pub async fn trace_request(
    axum::extract::State(metrics): axum::extract::State<Metrics>,
    req: Request,
    next: Next,
) -> Response {
    let method = req.method().as_str().to_string();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "desconocida".into());
    let request_id = req
        .headers()
        .get("x-request-id")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let span = tracing::info_span!(
        "http_request",
        otel.name = format!("{method} {route}"),
        otel.kind = "server",
        otel.status_code = field::Empty,
        http.request.method = %method,
        http.route = %route,
        url.path = %req.uri().path(),
        http.response.status_code = field::Empty,
        user_agent.original = req
            .headers()
            .get(axum::http::header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default(),
        request_id = %request_id,
        trace_id = field::Empty,
        caller = field::Empty,
    );
    let parent = global::get_text_map_propagator(|p| p.extract(&HeaderExtractor(req.headers())));
    let _ = span.set_parent(parent);
    let trace_id = {
        let cx = span.context();
        let sc = cx.span().span_context().clone();
        if sc.is_valid() {
            sc.trace_id().to_string()
        } else {
            String::new()
        }
    };
    if !trace_id.is_empty() {
        span.record("trace_id", trace_id.as_str());
    }

    let start = Instant::now();
    let mut res = next.run(req).instrument(span.clone()).await;
    let status = res.status();
    span.record("http.response.status_code", status.as_u16());
    if status.is_server_error() {
        span.record("otel.status_code", "ERROR");
    }
    let elapsed = start.elapsed();
    metrics.request_duration.record(
        elapsed.as_secs_f64(),
        &[
            KeyValue::new("http.request.method", method),
            KeyValue::new("http.route", route),
            KeyValue::new("http.response.status_code", status.as_u16() as i64),
        ],
    );
    span.in_scope(|| {
        tracing::info!(
            status = status.as_u16(),
            latency_ms = elapsed.as_millis() as u64,
            "solicitud atendida"
        );
    });
    if !trace_id.is_empty()
        && let Ok(v) = HeaderValue::from_str(&trace_id)
    {
        res.headers_mut().insert("x-trace-id", v);
    }
    res
}
