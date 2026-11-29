//! stella-sign agent: composition root. Device certificates (DNIe, Keychain, Windows store) behind
//! the same `/v1` API as the server, on loopback only.

pub mod settings;

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use sign_application::CertificateUseCases;
use sign_domain::ports::{AuditLog, CertificateStore, Clock, SignConfirmer, TrustList};
use sign_http::{Access, AppState, HttpOptions, Metrics};
use sign_os::SystemClock;
use sign_runtime::Fatal;
use tracing::info;

use crate::settings::Settings;

pub const SERVICE: &str = "stella-sign-agent";

/// Certificate sources for this OS, in lookup order.
fn stores(
    s: &Settings,
    trust: &Arc<dyn TrustList>,
    clock: &Arc<dyn Clock>,
) -> Vec<Arc<dyn CertificateStore>> {
    let mut out: Vec<Arc<dyn CertificateStore>> = Vec::new();
    #[cfg(windows)]
    if s.agent.os_store {
        out.push(Arc::new(sign_certstore_windows::WindowsStore::new(
            trust.clone(),
            clock.clone(),
        )));
    }
    #[cfg(not(windows))]
    let _ = trust;
    // On Windows the DNIe shows up in the MY store through the RENIEC minidriver.
    #[cfg(not(windows))]
    if s.agent.dnie {
        out.push(Arc::new(sign_dnie::DnieStore::pcsc(clock.clone())));
    }
    #[cfg(target_os = "macos")]
    if s.agent.os_store {
        out.push(Arc::new(sign_certstore_macos::KeychainStore::user(
            clock.clone(),
        )));
    }
    out
}

fn audit(s: &Settings) -> Option<Arc<dyn AuditLog>> {
    match s.audit.path.trim() {
        "none" => None,
        "" => Some(sign_runtime::audit_log(
            &settings::data_dir().join("audit/signatures.jsonl"),
        )),
        path => Some(sign_runtime::audit_log(&PathBuf::from(path))),
    }
}

pub fn build(s: &Settings) -> Result<axum::Router, Fatal> {
    let host: IpAddr = s
        .agent
        .host
        .parse()
        .map_err(|_| Fatal(format!("agent.host inválido: {}", s.agent.host)))?;
    if !host.is_loopback() {
        return Err(Fatal(
            "agent.host debe ser una dirección de loopback (127.0.0.1 o ::1)".into(),
        ));
    }
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let trust = sign_runtime::trust_list(&s.signing)?;
    let stores = stores(s, &trust, &clock);
    if stores.is_empty() {
        tracing::warn!("sin fuentes de certificados (agent.dnie y agent.os_store desactivados)");
    }
    let certificates = CertificateUseCases::new(stores, trust.clone());
    let validation = sign_runtime::validation(&s.signing, trust, clock.clone())?;
    let product = format!("{SERVICE} {}", env!("CARGO_PKG_VERSION"));
    let config = sign_runtime::signing_config(&product, &s.signing, &s.stamp, &s.watermark)?;
    let info = sign_runtime::service_info(SERVICE, "agent", &s.signing, &config);
    let confirmer: Option<Arc<dyn SignConfirmer>> = s
        .agent
        .confirm_signing
        .then(|| Arc::new(sign_os::OsConfirmer) as _);
    let signing = sign_runtime::signing(sign_runtime::Wiring {
        certificates: certificates.clone(),
        validation: validation.clone(),
        clock,
        confirmer,
        audit: audit(s),
        config,
        ltv: s.signing.ltv,
    });
    let state = AppState {
        signing,
        validation,
        certificates,
        access: Access::LocalOrigins(s.agent.allowed_origins.clone()),
        info,
        default_certificate: Some(s.signing.default_certificate.clone()).filter(|c| !c.is_empty()),
        metrics: Metrics::global(),
    };
    let opts = HttpOptions {
        batch_body_limit: sign_runtime::batch_body_limit(&s.signing),
        body_limit: sign_runtime::body_limit(&s.signing),
        cors_origins: s.agent.allowed_origins.clone(),
        // Public pages (https://…unsch.edu.pe) calling 127.0.0.1 need Private Network Access.
        private_network: true,
        request_timeout: Duration::from_secs(s.agent.request_timeout_secs.max(1)),
    };
    Ok(sign_http::router(state, &opts))
}

pub async fn serve(s: Settings) -> Result<(), Fatal> {
    let app = build(&s)?;
    let addr = format!("{}:{}", s.agent.host, s.agent.port);
    let listener = tokio::net::TcpListener::bind(&addr).await.map_err(|e| {
        Fatal(format!(
            "no se pudo escuchar en {addr}: {e} (¿ya hay otro agente abierto?)"
        ))
    })?;
    info!(
        %addr,
        origins = ?s.agent.allowed_origins,
        confirm = s.agent.confirm_signing,
        version = env!("CARGO_PKG_VERSION"),
        "stella-sign-agent escuchando"
    );
    sign_runtime::serve(listener, app, Duration::from_secs(5)).await
}
