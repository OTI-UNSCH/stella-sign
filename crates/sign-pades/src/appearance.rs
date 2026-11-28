//! Signature field appearance: a Form XObject with fonts and images.

/// RGB(A) image for the appearance (the logo).
#[derive(Debug, Clone)]
pub struct Image {
    pub width: u32,
    pub height: u32,
    /// RGB pixels, 8 bits, uncompressed.
    pub rgb: Vec<u8>,
    /// Alpha channel (1 byte per pixel), if any.
    pub alpha: Option<Vec<u8>>,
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
    pub data: std::sync::Arc<Vec<u8>>,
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
