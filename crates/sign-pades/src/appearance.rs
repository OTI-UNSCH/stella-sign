//! Signature field appearance: a Form XObject with fonts and images.

use std::io::Write;
use std::sync::{Arc, OnceLock};

use sha2::{Digest, Sha256};

/// Bytes embedded as a `FlateDecode` stream. Compressed and hashed at most once, shared by every
/// clone: a font or logo reused across signatures, documents and requests is deflated only once.
#[derive(Clone)]
pub struct Blob(Arc<BlobInner>);

struct BlobInner {
    raw: Vec<u8>,
    deflated: OnceLock<Vec<u8>>,
    id: OnceLock<String>,
}

impl Blob {
    pub fn new(raw: Vec<u8>) -> Self {
        Self(Arc::new(BlobInner {
            raw,
            deflated: OnceLock::new(),
            id: OnceLock::new(),
        }))
    }

    pub fn raw(&self) -> &[u8] {
        &self.0.raw
    }

    pub fn len(&self) -> usize {
        self.0.raw.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.raw.is_empty()
    }

    /// zlib stream of the bytes.
    pub fn deflated(&self) -> &[u8] {
        self.0.deflated.get_or_init(|| deflate(&self.0.raw))
    }

    /// Stable id of the content (hex of the first 12 bytes of its SHA-256).
    pub fn id(&self) -> &str {
        self.0
            .id
            .get_or_init(|| hex_lower(&Sha256::digest(&self.0.raw)[..12]))
    }
}

impl From<Vec<u8>> for Blob {
    fn from(raw: Vec<u8>) -> Self {
        Self::new(raw)
    }
}

impl std::fmt::Debug for Blob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Blob({} bytes)", self.len())
    }
}

pub(crate) fn deflate(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).expect("compresión en memoria");
    e.finish().expect("compresión en memoria")
}

fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// RGB(A) image for the appearance (the logo) or the watermark.
#[derive(Debug, Clone)]
pub struct Image {
    pub width: u32,
    pub height: u32,
    /// RGB pixels, 8 bits, uncompressed.
    pub rgb: Blob,
    /// Alpha channel (1 byte per pixel), if any.
    pub alpha: Option<Blob>,
}

impl Image {
    /// Stable id of the pixels: the same image is embedded once per document.
    pub fn id(&self) -> String {
        format!(
            "{}x{}-{}-{}",
            self.width,
            self.height,
            self.rgb.id(),
            self.alpha.as_ref().map_or("opaque", |a| a.id())
        )
    }
}

/// Standard PDF font (not embedded): `Helvetica`, `Helvetica-Bold`.
#[derive(Debug, Clone)]
pub struct StandardFont {
    /// Resource name in the content stream (`F1`).
    pub resource: String,
    pub base_font: String,
}

/// TrueType font embedded in the PDF (`/FontFile2`), simple font with WinAnsiEncoding.
#[derive(Clone)]
pub struct EmbeddedFont {
    /// Resource name in the content stream (`F1`).
    pub resource: String,
    /// PostScript name (`LiberationSans-Bold`).
    pub base_font: String,
    /// Stable id of the font file (hex hash): reused across signatures of the same document.
    pub id: String,
    pub data: Blob,
    /// Advance widths (1/1000 em) for codes `first_char..=255`.
    pub first_char: u8,
    pub widths: Vec<u16>,
    /// Font descriptor values, in 1/1000 em.
    pub ascent: f64,
    pub descent: f64,
    pub cap_height: f64,
    pub bbox: [f64; 4],
    pub italic_angle: f64,
    /// `/Flags` (Nonsymbolic = 32).
    pub flags: i64,
}

impl std::fmt::Debug for EmbeddedFont {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EmbeddedFont")
            .field("resource", &self.resource)
            .field("base_font", &self.base_font)
            .field("id", &self.id)
            .field("bytes", &self.data.len())
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct Appearance {
    /// `/BBox [0 0 width height]` box, in unrotated page space.
    pub width: f64,
    pub height: f64,
    pub content: Vec<u8>,
    pub fonts: Vec<StandardFont>,
    pub embedded_fonts: Vec<EmbeddedFont>,
    /// (resource name, image).
    pub images: Vec<(String, Image)>,
}

impl Appearance {
    pub fn empty(width: f64, height: f64) -> Self {
        Self {
            width,
            height,
            content: Vec::new(),
            fonts: Vec::new(),
            embedded_fonts: Vec::new(),
            images: Vec::new(),
        }
    }
}
