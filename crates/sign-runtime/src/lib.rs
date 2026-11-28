//! Shared composition-root pieces for `stella-sign-server` and `stella-sign-agent`.
//!
//! Wires outbound adapters (`sign-net`, `sign-os`) into the use cases from the shared settings
//! sections (`[signing]`, `[stamp]`, `[watermark]`, `[audit]`). Binaries add their own certificate stores,
//! access policy and listener.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use sign_application::{
    CertificateUseCases, Font, FontCatalog, FontFamily, PageRef, SigningConfig, SigningUseCases,
    ValidationUseCases, WatermarkConfig, WatermarkLayer,
};
use sign_domain::model::CertificateDer;
use sign_domain::ports::{AuditLog, Clock, SignConfirmer, TrustList};
use sign_http::{Features, ServiceInfo};
use tracing::{info, warn};

/// UNSCH images embedded in the binary (`assets/`).
pub const BUILTIN_LOGO: &[u8] = include_bytes!("../../../assets/logo.png");
pub const BUILTIN_WATERMARK: &[u8] = include_bytes!("../../../assets/watermark.png");

/// (id, regular face, bold face).
type BuiltinFont = (&'static str, &'static [u8], Option<&'static [u8]>);

/// Fonts embedded in the binary (`assets/fonts`, licenses in `assets/fonts/LICENSES.md`).
const BUILTIN_FONTS: &[BuiltinFont] = &[
    (
        "liberation-sans",
        include_bytes!("../../../assets/fonts/LiberationSans-Regular.ttf"),
        Some(include_bytes!(
            "../../../assets/fonts/LiberationSans-Bold.ttf"
        )),
    ),
    (
        "liberation-serif",
        include_bytes!("../../../assets/fonts/LiberationSerif-Regular.ttf"),
        None,
    ),
    (
        "dejavu-sans-condensed",
        include_bytes!("../../../assets/fonts/DejaVuSansCondensed.ttf"),
        Some(include_bytes!(
            "../../../assets/fonts/DejaVuSansCondensed-Bold.ttf"
        )),
    ),
    (
        "roboto",
        include_bytes!("../../../assets/fonts/Roboto-Regular.ttf"),
        None,
    ),
    (
        "agency-fb",
        include_bytes!("../../../assets/fonts/AgencyFB-Regular.ttf"),
        Some(include_bytes!("../../../assets/fonts/AgencyFB-Bold.ttf")),
    ),
];

#[derive(Debug, Clone, Deserialize)]
pub struct SigningSettings {
    pub organization: String,
    pub place: String,
    pub contact_info: String,
    pub tsa_url: String,
    pub ltv: bool,
    pub tsl_url: String,
    pub validation_online: bool,
    pub trust_anchors: Vec<PathBuf>,
    pub max_document_mb: usize,
    /// Most documents per `POST /v1/sign/batch`.
    pub max_batch_documents: usize,
    /// Largest batch request body (all PDFs together), in MB.
    pub max_batch_mb: usize,
    pub default_certificate: String,
}

/// `[stamp]`: how the visible signature looks and where it goes by default.
#[derive(Debug, Clone, Deserialize)]
pub struct StampSettings {
    /// `builtin`, `none` or a PNG path.
    pub logo: String,
    /// Default font id.
    pub font: String,
    pub font_size: f64,
    /// Stamp width in pt.
    pub width: f64,
    /// `first`, `last` or a page number: used when a request gives no placements.
    pub default_page: String,
    /// Extra `.ttf` fonts (`Name-Regular.ttf` / `Name.ttf` + optional `Name-Bold.ttf`); "" = none.
    pub fonts_dir: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct WatermarkSettings {
    pub enabled: bool,
    pub default: bool,
    pub image: String,
    pub opacity: f64,
    pub scale: f64,
    pub layer: LayerSetting,
}

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LayerSetting {
    Over,
    Behind,
}

#[derive(Debug, Clone, Deserialize)]
pub struct AuditSettings {
    pub path: String,
}

/// Startup errors: reported once and the process exits with code 1.
#[derive(Debug)]
pub struct Fatal(pub String);

impl std::fmt::Display for Fatal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Fatal {}

impl From<sign_domain::DomainError> for Fatal {
    fn from(e: sign_domain::DomainError) -> Self {
        Self(e.to_string())
    }
}

fn read(path: &Path, what: &str) -> Result<Vec<u8>, Fatal> {
    std::fs::read(path).map_err(|e| Fatal(format!("{what} {}: {e}", path.display())))
}

/// `builtin` → embedded bytes, `none`/empty → `None`, otherwise a PNG file.
pub fn image(setting: &str, builtin: &[u8], what: &str) -> Result<Option<Vec<u8>>, Fatal> {
    match setting.trim() {
        "builtin" => Ok(Some(builtin.to_vec())),
        "" | "none" => Ok(None),
        path => {
            let bytes = read(Path::new(path), what)?;
            if !bytes.starts_with(b"\x89PNG") {
                return Err(Fatal(format!("{what} {path}: no es un PNG")));
            }
            Ok(Some(bytes))
        }
    }
}

fn ttf(bytes: Vec<u8>, what: &str) -> Result<Font, Fatal> {
    Font::from_ttf(bytes).map_err(|e| Fatal(format!("{what}: {e}")))
}

/// Id of a font file: `Gotham-Bold.ttf` → (`gotham`, bold).
fn font_file_id(stem: &str) -> (String, bool) {
    let lower = stem.to_lowercase();
    for (suffix, bold) in [
        ("-bold", true),
        ("_bold", true),
        ("-regular", false),
        ("_regular", false),
    ] {
        if let Some(base) = lower.strip_suffix(suffix) {
            return (base.to_string(), bold);
        }
    }
    (lower, false)
}

/// Built-in fonts plus the `.ttf` files of `fonts_dir`.
pub fn font_catalog(s: &StampSettings) -> Result<FontCatalog, Fatal> {
    let mut families: Vec<FontFamily> = BUILTIN_FONTS
        .iter()
        .map(|(id, regular, bold)| {
            Ok(FontFamily {
                id: (*id).into(),
                regular: ttf(regular.to_vec(), id)?,
                bold: bold.map(|b| ttf(b.to_vec(), id)).transpose()?,
            })
        })
        .collect::<Result<_, Fatal>>()?;
    let dir = s.fonts_dir.trim();
    if !dir.is_empty() {
        let entries =
            std::fs::read_dir(dir).map_err(|e| Fatal(format!("stamp.fonts_dir {dir}: {e}")))?;
        let mut files: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("ttf")))
            .collect();
        files.sort();
        let mut found: Vec<(String, Option<Font>, Option<Font>)> = Vec::new();
        for path in files {
            let stem = path.file_stem().unwrap_or_default().to_string_lossy();
            let (id, bold) = font_file_id(&stem);
            let font = ttf(read(&path, "fuente")?, &path.display().to_string())?;
            let slot = match found.iter_mut().find(|f| f.0 == id) {
                Some(f) => f,
                None => {
                    found.push((id.clone(), None, None));
                    found.last_mut().expect("recién agregado")
                }
            };
            if bold {
                slot.2 = Some(font)
            } else {
                slot.1 = Some(font)
            }
        }
        for (id, regular, bold) in found {
            let regular = regular.ok_or_else(|| {
                Fatal(format!(
                    "fuente '{id}': falta el archivo regular ({id}.ttf o {id}-Regular.ttf)"
                ))
            })?;
            info!(font = %id, bold = bold.is_some(), "fuente propia cargada");
            families.retain(|f| f.id != id);
            families.push(FontFamily { id, regular, bold });
        }
    }
    Ok(FontCatalog::new(families, s.font.trim())?)
}

fn page_ref(value: &str) -> Result<PageRef, Fatal> {
    match value.trim() {
        "first" => Ok(PageRef::First),
        "last" => Ok(PageRef::Last),
        n => n
            .parse::<usize>()
            .ok()
            .filter(|n| *n > 0)
            .map(PageRef::Number)
            .ok_or_else(|| {
                Fatal(format!(
                    "stamp.default_page inválido: {n} (first, last o un número)"
                ))
            }),
    }
}

pub fn signing_config(
    product: &str,
    s: &SigningSettings,
    st: &StampSettings,
    w: &WatermarkSettings,
) -> Result<SigningConfig, Fatal> {
    let logo = image(&st.logo, BUILTIN_LOGO, "logo")?;
    if !(4.0..=16.0).contains(&st.font_size) || !(80.0..=400.0).contains(&st.width) {
        return Err(Fatal(
            "stamp: font_size debe estar entre 4 y 16 pt y width entre 80 y 400 pt".into(),
        ));
    }
    let watermark = if w.enabled {
        let png = image(&w.image, BUILTIN_WATERMARK, "marca de agua")?
            .ok_or_else(|| Fatal("watermark.image vacío con watermark.enabled = true".into()))?;
        if !(0.0..=1.0).contains(&w.opacity) || !(0.05..=1.0).contains(&w.scale) {
            return Err(Fatal(
                "watermark: opacity debe estar entre 0 y 1 y scale entre 0.05 y 1".into(),
            ));
        }
        Some(WatermarkConfig {
            png,
            opacity: w.opacity,
            scale: w.scale,
            layer: match w.layer {
                LayerSetting::Over => WatermarkLayer::Over,
                LayerSetting::Behind => WatermarkLayer::Behind,
            },
            default_on: w.default,
        })
    } else {
        None
    };
    Ok(SigningConfig {
        product: product.into(),
        place: s.place.clone(),
        contact_info: s.contact_info.clone(),
        tsa_url: s.tsa_url.trim().to_string(),
        logo,
        fonts: font_catalog(st)?,
        font_size: st.font_size,
        stamp_width: st.width,
        default_page: page_ref(&st.default_page)?,
        watermark,
        max_document_bytes: s.max_document_mb.max(1) * 1024 * 1024,
        max_batch_documents: s.max_batch_documents.max(1),
    })
}

fn trust_anchors(paths: &[PathBuf]) -> Result<Vec<CertificateDer>, Fatal> {
    let mut out = Vec::new();
    for path in paths {
        let certs = sign_pades::validate::certificates_from(&read(path, "trust_anchor")?);
        if certs.is_empty() {
            return Err(Fatal(format!(
                "trust_anchor {}: no contiene certificados",
                path.display()
            )));
        }
        out.extend(certs.into_iter().map(CertificateDer));
    }
    Ok(out)
}

/// Network-backed trust list (INDECOPI TSL, cached 24 h, fail-open).
pub fn trust_list(s: &SigningSettings) -> Result<Arc<dyn TrustList>, Fatal> {
    Ok(Arc::new(sign_net::tsl::TslClient::new(s.tsl_url.clone())?))
}

pub fn validation(
    s: &SigningSettings,
    trust: Arc<dyn TrustList>,
    clock: Arc<dyn Clock>,
) -> Result<ValidationUseCases, Fatal> {
    let network: Option<Arc<dyn sign_domain::ports::RevocationSource>> = if s.validation_online {
        Some(Arc::new(sign_net::revocation::HttpRevocation::new()?))
    } else {
        None
    };
    Ok(ValidationUseCases {
        trust,
        extra_anchors: trust_anchors(&s.trust_anchors)?,
        network,
        clock,
    })
}

pub struct Wiring {
    pub certificates: CertificateUseCases,
    pub validation: ValidationUseCases,
    pub clock: Arc<dyn Clock>,
    pub confirmer: Option<Arc<dyn SignConfirmer>>,
    pub audit: Option<Arc<dyn AuditLog>>,
    pub config: SigningConfig,
    pub ltv: bool,
}

pub fn signing(w: Wiring) -> SigningUseCases {
    SigningUseCases {
        certificates: w.certificates,
        timestampers: Arc::new(sign_net::tsa::HttpTimestampers),
        clock: w.clock,
        ltv: w.ltv.then(|| w.validation.clone()),
        confirmer: w.confirmer,
        audit: w.audit,
        config: w.config,
    }
}

pub fn audit_log(path: &Path) -> Arc<dyn AuditLog> {
    info!(path = %path.display(), "auditoría de firmas");
    Arc::new(sign_os::JsonlAuditLog::new(path))
}

pub fn service_info(
    name: &str,
    mode: &'static str,
    s: &SigningSettings,
    cfg: &SigningConfig,
) -> ServiceInfo {
    ServiceInfo {
        name: name.into(),
        version: env!("CARGO_PKG_VERSION").into(),
        mode,
        organization: s.organization.clone(),
        features: Features {
            watermark: cfg.watermark.is_some(),
            watermark_default: cfg.watermark.as_ref().is_some_and(|w| w.default_on),
            timestamp: !cfg.tsa_url.is_empty(),
            ltv: s.ltv && !cfg.tsa_url.is_empty(),
            max_document_mb: s.max_document_mb,
            max_batch_documents: s.max_batch_documents,
            max_batch_mb: s.max_batch_mb,
        },
    }
}

/// Resolves on Ctrl+C or SIGTERM.
pub async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let term = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut s) => {
                s.recv().await;
            }
            Err(e) => {
                warn!(error = %e, "no se pudo escuchar SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! {
        () = ctrl_c => {},
        () = term => {},
    }
    info!("señal de apagado recibida");
}

/// Serves `app` until a shutdown signal, then waits at most `grace` for in-flight requests.
pub async fn serve(
    listener: tokio::net::TcpListener,
    app: axum::Router,
    grace: Duration,
) -> Result<(), Fatal> {
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let server = axum::serve(listener, app).with_graceful_shutdown(async {
        shutdown_signal().await;
        let _ = tx.send(());
    });
    let forced = async {
        let _ = rx.await;
        tokio::time::sleep(grace).await;
        warn!(
            grace_secs = grace.as_secs(),
            "apagado forzado: quedaban solicitudes en curso"
        );
    };
    tokio::select! {
        r = server => r.map_err(|e| Fatal(format!("servidor HTTP: {e}"))),
        () = forced => Ok(()),
    }
}

/// Byte limit for HTTP bodies: the PDF plus room for the logo and multipart overhead.
pub fn body_limit(s: &SigningSettings) -> usize {
    (s.max_document_mb.max(1) + 5) * 1024 * 1024
}

/// Byte limit for batch bodies.
pub fn batch_body_limit(s: &SigningSettings) -> usize {
    (s.max_batch_mb.max(s.max_document_mb).max(1) + 5) * 1024 * 1024
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stamp(font: &str, dir: &str) -> StampSettings {
        StampSettings {
            logo: "builtin".into(),
            font: font.into(),
            font_size: 6.5,
            width: 190.0,
            default_page: "last".into(),
            fonts_dir: dir.into(),
        }
    }

    #[test]
    fn builtin_fonts_load_and_cover_spanish() {
        let c = font_catalog(&stamp("liberation-sans", "")).unwrap();
        assert_eq!(c.families().len(), BUILTIN_FONTS.len());
        assert!(font_catalog(&stamp("no-existe", "")).is_err());
    }

    #[test]
    fn fonts_dir_adds_families() {
        let dir = std::env::temp_dir().join(format!("stella-fonts-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("Institucional-Regular.ttf"), BUILTIN_FONTS[3].1).unwrap();
        std::fs::write(
            dir.join("Institucional-Bold.ttf"),
            BUILTIN_FONTS[0].2.unwrap(),
        )
        .unwrap();
        let c = font_catalog(&stamp("institucional", dir.to_str().unwrap())).unwrap();
        let f = c.get(None).unwrap();
        assert_eq!(f.id, "institucional");
        assert!(f.bold.is_some());
        std::fs::write(dir.join("SoloBold-Bold.ttf"), BUILTIN_FONTS[0].1).unwrap();
        assert!(font_catalog(&stamp("institucional", dir.to_str().unwrap())).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn file_ids() {
        assert_eq!(font_file_id("Gotham-Bold"), ("gotham".into(), true));
        assert_eq!(font_file_id("Gotham_Regular"), ("gotham".into(), false));
        assert_eq!(font_file_id("Arial"), ("arial".into(), false));
    }
}
