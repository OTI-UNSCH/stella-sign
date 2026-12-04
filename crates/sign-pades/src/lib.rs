//! I/O-free PAdES engine: incremental revision + CMS, crypto via `Signer`/`Timestamper`.

pub mod appearance;
pub mod cms;
/// DER encoder/reader (lives in `sign-x509`).
pub use sign_x509::der;
pub mod document;
pub mod ltv;
pub mod objects;
pub mod parse;
pub mod revision;
pub mod sign;
pub mod validate;
pub mod watermark;

pub use appearance::{Appearance, Blob, EmbeddedFont, Image, StandardFont};
pub use document::{PageGeometry, PdfDocument, SignatureField};
pub use sign::{SignatureSpec, SigningTime, sign_pdf};
