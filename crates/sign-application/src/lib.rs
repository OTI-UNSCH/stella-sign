//! stella-sign use cases. They only see `sign-domain` ports; inbound adapters (HTTP) pass typed data.
//!
//! - [`SigningUseCases`]: authorize the caller, watermark, place the stamps, sign (PAdES B-B/B-T/B-LT) and audit.
//! - [`ValidationUseCases`]: verify every signature of a PDF.
//! - [`CertificateUseCases`]: list certificates and obtain a `Signer` from the configured stores.

pub mod certificates;
pub mod signing;
pub mod validation;

pub use certificates::{CertificateList, CertificateUseCases};
pub use sign_pades::watermark::Layer as WatermarkLayer;
pub use sign_stamp::{Font, FontCatalog, FontFamily};
pub use signing::{
    BatchItem, BatchRequest, BatchResult, LogoChoice, PageRef, Placement, RequestContext,
    SignRequest, SignedDocument, SignerSummary, SigningConfig, SigningUseCases, StampOptions,
    WatermarkConfig,
};
pub use validation::{SignatureInfo, ValidatedSignature, ValidationUseCases};

/// Validation result types, re-exported so inbound adapters need not depend on the PAdES engine.
pub mod validation_types {
    pub use sign_pades::validate::{Coverage, Revocation, SignatureValidation};
}
