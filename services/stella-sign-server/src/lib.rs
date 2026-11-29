//! stella-sign server: composition root. Builds the use cases from the settings and exposes `/v1`.

pub mod clients;
pub mod settings;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use sign_application::CertificateUseCases;
use sign_domain::ports::{AuditLog, Clock};
use sign_http::{Access, AppState, HttpOptions, Metrics};
use sign_os::SystemClock;
use sign_pkcs12::{Pkcs12Profile, Pkcs12Store};
use sign_runtime::Fatal;
use tracing::info;

use crate::clients::ConfigClients;
use crate::settings::Settings;

pub const SERVICE: &str = "stella-sign-server";

/// What startup loaded, for the log and `config check`.
#[derive(Debug)]
pub struct Summary {
    pub certificates: Vec<(String, String, i64)>,
    pub clients: usize,
}

/// Opens every `[[certificates]]` `.pfx` with the password from its environment variable.
pub fn open_profiles(settings: &Settings) -> Result<Vec<Pkcs12Profile>, Fatal> {
    let mut out: Vec<Pkcs12Profile> = Vec::new();
    for p in &settings.certificates {
        if out.iter().any(|o| o.id == p.id) {
            return Err(Fatal(format!("certificado '{}' repetido", p.id)));
        }
        let password = if let Some(file) = &p.password_file {
            std::fs::read_to_string(file)
                .map(|s| s.trim_end_matches(['\r', '\n']).to_string())
                .map_err(|e| Fatal(format!("certificado '{}': {}: {e}", p.id, file.display())))?
        } else if p.password_env.is_empty() {
            String::new()
        } else {
            std::env::var(&p.password_env).map_err(|_| {
                Fatal(format!(
                    "certificado '{}': falta la variable {} con la contraseña del PFX",
                    p.id, p.password_env
                ))
            })?
        };
        let data = std::fs::read(&p.pfx)
            .map_err(|e| Fatal(format!("certificado '{}': {}: {e}", p.id, p.pfx.display())))?;
        out.push(Pkcs12Profile::open(&p.id, &data, &password)?);
    }
    Ok(out)
}

pub fn build(settings: &Settings) -> Result<(axum::Router, Summary), Fatal> {
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let profiles = open_profiles(settings)?;
    let now = clock.now_unix();
    let mut summary = Summary {
        certificates: Vec::new(),
        clients: 0,
    };
    for p in &profiles {
        let leaf = p.leaf()?;
        if !leaf.is_valid_at(now) {
            tracing::warn!(certificate = %p.id, "el certificado está vencido o aún no es válido");
        }
        summary
            .certificates
            .push((p.id.clone(), leaf.common_name(), leaf.not_after()));
    }
    let ids: Vec<String> = profiles.iter().map(|p| p.id.clone()).collect();
    let clients = ConfigClients::new(&settings.clients, &ids).map_err(Fatal)?;
    summary.clients = clients.len();

    let trust = sign_runtime::trust_list(&settings.signing)?;
    let certificates = CertificateUseCases::new(
        vec![Arc::new(Pkcs12Store::new(profiles, clock.clone()))],
        trust.clone(),
    );
    let validation = sign_runtime::validation(&settings.signing, trust, clock.clone())?;
    let product = format!("{SERVICE} {}", env!("CARGO_PKG_VERSION"));
    let config = sign_runtime::signing_config(
        &product,
        &settings.signing,
        &settings.stamp,
        &settings.watermark,
    )?;
    let info = sign_runtime::service_info(SERVICE, "server", &settings.signing, &config);
    let audit: Option<Arc<dyn AuditLog>> = match settings.audit.path.trim() {
        "" => None,
        path => Some(sign_runtime::audit_log(&PathBuf::from(path))),
    };
    let signing = sign_runtime::signing(sign_runtime::Wiring {
        certificates: certificates.clone(),
        validation: validation.clone(),
        clock,
        confirmer: None,
        audit,
        config,
        ltv: settings.signing.ltv,
    });
    let state = AppState {
        signing,
        validation,
        certificates,
        access: Access::ApiKeys(Arc::new(clients)),
        info,
        default_certificate: Some(settings.signing.default_certificate.clone())
            .filter(|c| !c.is_empty()),
        metrics: Metrics::global(),
    };
    let opts = HttpOptions {
        batch_body_limit: sign_runtime::batch_body_limit(&settings.signing),
        body_limit: sign_runtime::body_limit(&settings.signing),
        cors_origins: settings.server.cors_origins.clone(),
        private_network: false,
        request_timeout: Duration::from_secs(settings.server.request_timeout_secs.max(1)),
    };
    Ok((sign_http::router(state, &opts), summary))
}

pub async fn serve(settings: Settings) -> Result<(), Fatal> {
    let (app, summary) = build(&settings)?;
    for (id, cn, not_after) in &summary.certificates {
        info!(certificate = %id, common_name = %cn, not_after, "certificado cargado");
    }
    if summary.certificates.is_empty() {
        tracing::warn!("sin [[certificates]]: el servidor solo podrá validar");
    }
    if summary.clients == 0 {
        tracing::warn!("sin [[clients]]: ninguna solicitud autenticada será aceptada");
    }
    let addr = format!("{}:{}", settings.server.host, settings.server.port);
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .map_err(|e| Fatal(format!("no se pudo escuchar en {addr}: {e}")))?;
    info!(%addr, clients = summary.clients, version = env!("CARGO_PKG_VERSION"), "stella-sign-server escuchando");
    sign_runtime::serve(
        listener,
        app,
        Duration::from_secs(settings.server.shutdown_grace_secs),
    )
    .await
}
