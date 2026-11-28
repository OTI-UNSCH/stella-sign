//! Telemetry: `tracing` for spans and logs, exported with OpenTelemetry (OTLP gRPC or HTTP).
//!
//! - **Logs**: JSON lines (production), `pretty` or `compact` (development) on stdout; with OTLP
//!   the same events also go to the collector, correlated with their trace.
//! - **Traces**: every `tracing` span becomes an OpenTelemetry span. A tracer provider always
//!   exists (without OTLP it just generates ids), so `trace_id` reaches logs and the audit log.
//! - **Metrics**: the global meter, exported periodically when OTLP metrics are on.
//!
//! The standard `OTEL_*` variables (`OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_EXPORTER_OTLP_CERTIFICATE`…)
//! are honoured by the exporters; the endpoint in the config wins over `OTEL_EXPORTER_OTLP_ENDPOINT`.

use std::time::Duration;

use opentelemetry::trace::{TraceContextExt, TracerProvider as _};
use opentelemetry::{KeyValue, global};
use opentelemetry_appender_tracing::layer::OpenTelemetryTracingBridge;
use opentelemetry_otlp::{Protocol, WithExportConfig};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::logs::SdkLoggerProvider;
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider};
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::{Sampler, SdkTracerProvider};
use opentelemetry_semantic_conventions::attribute as semconv;
use serde::Deserialize;
use tracing_opentelemetry::OpenTelemetrySpanExt;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::{EnvFilter, Layer, Registry};

/// Noisy dependencies stay at `warn` unless the level names them explicitly.
const QUIET: &str = "h2=warn,hyper=warn,hyper_util=warn,tower=warn,tonic=warn,reqwest=warn,rustls=warn,opentelemetry_sdk=warn";
/// Never exported as OTLP logs: the exporter's own HTTP stack would feed itself.
const NOT_EXPORTED: &str = "h2=off,hyper=off,hyper_util=off,tonic=off,tower=off,reqwest=off,rustls=off,opentelemetry=off,opentelemetry_sdk=off,opentelemetry_otlp=off";

#[derive(Debug, Clone, Deserialize)]
pub struct TelemetryConfig {
    /// `service.name`; empty = the binary's name.
    #[serde(default)]
    pub service_name: String,
    /// `deployment.environment.name` (`development`, `staging`, `production`).
    pub environment: String,
    /// Spans kept for traces, independent of the log level (so `warn` logs still trace requests).
    #[serde(default = "default_trace_level")]
    pub trace_level: String,
    pub log: LogConfig,
    pub otlp: OtlpConfig,
}

fn default_trace_level() -> String {
    "info".into()
}

#[derive(Debug, Clone, Deserialize)]
pub struct LogConfig {
    /// tracing filter: `info`, `debug`, or directives such as `info,sign_http=debug`.
    /// `RUST_LOG` overrides it.
    pub level: String,
    pub format: LogFormat,
    /// Include file and line of each event.
    #[serde(default)]
    pub source_location: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    /// One JSON object per line, for log collectors.
    Json,
    /// Multi-line, colourful (development).
    Pretty,
    /// One line per event (development).
    Compact,
}

#[derive(Debug, Clone, Deserialize)]
pub struct OtlpConfig {
    pub enabled: bool,
    /// `http://collector:4317` (gRPC) or `http://collector:4318` (HTTP); empty = `OTEL_EXPORTER_OTLP_ENDPOINT` or the default.
    pub endpoint: String,
    pub protocol: OtlpProtocol,
    pub traces: bool,
    pub metrics: bool,
    pub logs: bool,
    /// Fraction of root traces kept (0.0–1.0); child spans follow their parent's decision.
    pub sample_ratio: f64,
    pub timeout_secs: u64,
    pub metrics_interval_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OtlpProtocol {
    Grpc,
    Http,
}

#[derive(Debug, thiserror::Error)]
pub enum TelemetryError {
    #[error("exportador OTLP de {signal}: {source}")]
    Exporter {
        signal: &'static str,
        source: opentelemetry_otlp::ExporterBuildError,
    },
    #[error("filtro de logs inválido '{0}': {1}")]
    Filter(String, String),
    #[error("ya hay un subscriber de tracing instalado")]
    AlreadyInstalled,
}

/// Keeps the providers alive; call [`Telemetry::shutdown`] before exiting to flush them.
#[must_use = "dropping it without shutdown() may lose the last spans"]
pub struct Telemetry {
    tracer: SdkTracerProvider,
    meter: Option<SdkMeterProvider>,
    logger: Option<SdkLoggerProvider>,
}

impl Telemetry {
    /// Flushes and stops the exporters (blocking; at most a few seconds).
    pub fn shutdown(self) {
        if let Some(logger) = self.logger
            && let Err(e) = logger.shutdown()
        {
            eprintln!("telemetría (logs): {e}");
        }
        if let Some(meter) = self.meter
            && let Err(e) = meter.shutdown()
        {
            eprintln!("telemetría (métricas): {e}");
        }
        if let Err(e) = self.tracer.shutdown() {
            eprintln!("telemetría (trazas): {e}");
        }
    }
}

fn resource(cfg: &TelemetryConfig, service_name: &str, version: &str) -> Resource {
    let mut attrs = vec![
        KeyValue::new(semconv::SERVICE_VERSION, version.to_string()),
        KeyValue::new(semconv::SERVICE_NAMESPACE, "unsch"),
        KeyValue::new(
            semconv::DEPLOYMENT_ENVIRONMENT_NAME,
            cfg.environment.clone(),
        ),
    ];
    if let Ok(host) = std::env::var("HOSTNAME").or_else(|_| std::env::var("COMPUTERNAME")) {
        attrs.push(KeyValue::new(semconv::HOST_NAME, host));
    }
    Resource::builder()
        .with_service_name(service_name.to_string())
        .with_attributes(attrs)
        .build()
}

fn exporter_err(
    signal: &'static str,
) -> impl Fn(opentelemetry_otlp::ExporterBuildError) -> TelemetryError {
    move |source| TelemetryError::Exporter { signal, source }
}

/// Applies endpoint, protocol and timeout to any OTLP exporter builder.
macro_rules! otlp_exporter {
    ($builder:expr, $otlp:expr, $signal:literal) => {{
        let otlp: &OtlpConfig = $otlp;
        let timeout = Duration::from_secs(otlp.timeout_secs.max(1));
        match otlp.protocol {
            OtlpProtocol::Grpc => {
                let mut b = $builder.with_tonic().with_timeout(timeout);
                if !otlp.endpoint.is_empty() {
                    b = b.with_endpoint(otlp.endpoint.clone());
                }
                b.build().map_err(exporter_err($signal))
            }
            OtlpProtocol::Http => {
                let mut b = $builder
                    .with_http()
                    .with_protocol(Protocol::HttpBinary)
                    .with_timeout(timeout);
                if !otlp.endpoint.is_empty() {
                    // OTLP/HTTP needs the per-signal path.
                    let base = otlp.endpoint.trim_end_matches('/');
                    b = b.with_endpoint(format!("{base}/v1/{}", $signal));
                }
                b.build().map_err(exporter_err($signal))
            }
        }
    }};
}

type BoxedLayer = Box<dyn Layer<Registry> + Send + Sync>;

fn filter(directives: &str) -> Result<EnvFilter, TelemetryError> {
    EnvFilter::try_new(directives)
        .map_err(|e| TelemetryError::Filter(directives.to_string(), e.to_string()))
}

fn fmt_layer(log: &LogConfig, only: EnvFilter) -> BoxedLayer {
    let fmt = tracing_subscriber::fmt::layer()
        .with_file(log.source_location)
        .with_line_number(log.source_location);
    match log.format {
        LogFormat::Json => fmt
            .json()
            .flatten_event(true)
            .with_current_span(true)
            // Parent spans too: inner events carry the request's trace_id and request_id.
            .with_span_list(true)
            .with_filter(only)
            .boxed(),
        LogFormat::Pretty => fmt.pretty().with_filter(only).boxed(),
        LogFormat::Compact => fmt.compact().with_filter(only).boxed(),
    }
}

/// Installs the global subscriber, tracer/meter/logger providers and the W3C propagator.
///
/// Must run inside a Tokio runtime when OTLP uses gRPC.
pub fn init(
    cfg: &TelemetryConfig,
    default_service: &str,
    version: &str,
) -> Result<Telemetry, TelemetryError> {
    let service = if cfg.service_name.is_empty() {
        default_service
    } else {
        &cfg.service_name
    };
    let resource = resource(cfg, service, version);
    let otlp = cfg.otlp.enabled.then_some(&cfg.otlp);

    // Traces: always a provider (ids for logs/audit); an exporter only with OTLP.
    let mut tracer_builder = SdkTracerProvider::builder()
        .with_resource(resource.clone())
        .with_sampler(Sampler::ParentBased(Box::new(Sampler::TraceIdRatioBased(
            cfg.otlp.sample_ratio.clamp(0.0, 1.0),
        ))));
    if let Some(o) = otlp.filter(|o| o.traces) {
        tracer_builder = tracer_builder.with_batch_exporter(otlp_exporter!(
            opentelemetry_otlp::SpanExporter::builder(),
            o,
            "traces"
        )?);
    }
    let tracer_provider = tracer_builder.build();
    global::set_tracer_provider(tracer_provider.clone());
    global::set_text_map_propagator(TraceContextPropagator::new());

    let meter_provider = match otlp.filter(|o| o.metrics) {
        Some(o) => {
            let exporter =
                otlp_exporter!(opentelemetry_otlp::MetricExporter::builder(), o, "metrics")?;
            let reader = PeriodicReader::builder(exporter)
                .with_interval(Duration::from_secs(o.metrics_interval_secs.max(1)))
                .build();
            let provider = SdkMeterProvider::builder()
                .with_resource(resource.clone())
                .with_reader(reader)
                .build();
            global::set_meter_provider(provider.clone());
            Some(provider)
        }
        None => None,
    };

    let logger_provider = match otlp.filter(|o| o.logs) {
        Some(o) => Some(
            SdkLoggerProvider::builder()
                .with_resource(resource)
                .with_batch_exporter(otlp_exporter!(
                    opentelemetry_otlp::LogExporter::builder(),
                    o,
                    "logs"
                )?)
                .build(),
        ),
        None => None,
    };

    let level = std::env::var("RUST_LOG")
        .ok()
        .filter(|v| !v.trim().is_empty())
        .unwrap_or_else(|| cfg.log.level.clone());
    let log_directives = format!("{QUIET},{level}");

    let mut layers: Vec<BoxedLayer> = vec![fmt_layer(&cfg.log, filter(&log_directives)?)];
    layers.push(
        tracing_opentelemetry::layer()
            .with_tracer(tracer_provider.tracer("stella-sign"))
            .with_error_records_to_exceptions(true)
            .with_location(cfg.log.source_location)
            .with_filter(filter(&format!("{QUIET},{}", cfg.trace_level))?)
            .boxed(),
    );
    if let Some(logger) = &logger_provider {
        layers.push(
            OpenTelemetryTracingBridge::new(logger)
                .with_filter(filter(&format!("{log_directives},{NOT_EXPORTED}"))?)
                .boxed(),
        );
    }
    tracing_subscriber::registry()
        .with(layers)
        .try_init()
        .map_err(|_| TelemetryError::AlreadyInstalled)?;

    Ok(Telemetry {
        tracer: tracer_provider,
        meter: meter_provider,
        logger: logger_provider,
    })
}

/// Hex trace id of the current span (empty when there is none).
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
