//! TrueType fonts for the stamp: metrics for layout and everything needed to embed them.
//!
//! Text is encoded as WinAnsi (cp1252): covers Spanish (á, ñ, ü, °, ¿, ¡…).

use std::sync::Arc;

use sha2::{Digest, Sha256};
use sign_domain::{DomainError, Result};
use sign_pades::EmbeddedFont;
use skrifa::instance::{LocationRef, Size};
use skrifa::{FontRef, MetadataProvider, string::StringId};

const FIRST_CHAR: u8 = 32;

/// cp1252 code for `c`, if it has one.
pub fn cp1252(c: char) -> Option<u8> {
    let cp = c as u32;
    if cp < 0x80 || (0xa0..=0xff).contains(&cp) {
        return Some(cp as u8);
    }
    HIGH.iter().find(|(h, _)| *h == c).map(|(_, b)| *b)
}

/// Unicode for a cp1252 code (undefined codes → `None`).
fn unicode(code: u8) -> Option<char> {
    match code {
        0x80..=0x9f => HIGH.iter().find(|(_, b)| *b == code).map(|(c, _)| *c),
        _ => Some(code as char),
    }
}

const HIGH: [(char, u8); 27] = [
    ('€', 0x80),
    ('‚', 0x82),
    ('ƒ', 0x83),
    ('„', 0x84),
    ('…', 0x85),
    ('†', 0x86),
    ('‡', 0x87),
    ('ˆ', 0x88),
    ('‰', 0x89),
    ('Š', 0x8a),
    ('‹', 0x8b),
    ('Œ', 0x8c),
    ('Ž', 0x8e),
    ('‘', 0x91),
    ('’', 0x92),
    ('“', 0x93),
    ('”', 0x94),
    ('•', 0x95),
    ('–', 0x96),
    ('—', 0x97),
    ('˜', 0x98),
    ('™', 0x99),
    ('š', 0x9a),
    ('›', 0x9b),
    ('œ', 0x9c),
    ('ž', 0x9e),
    ('Ÿ', 0x9f),
];

/// One TrueType face, parsed once.
#[derive(Clone)]
pub struct Font {
    pub postscript_name: String,
    data: Arc<Vec<u8>>,
    id: String,
    /// 1/1000 em, codes 32..=255.
    widths: Vec<u16>,
    ascent: f64,
    descent: f64,
    cap_height: f64,
    bbox: [f64; 4],
    italic_angle: f64,
    flags: i64,
}

impl std::fmt::Debug for Font {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Font")
            .field("postscript_name", &self.postscript_name)
            .field("bytes", &self.data.len())
            .finish()
    }
}

impl Font {
    pub fn from_ttf(data: Vec<u8>) -> Result<Self> {
        let bad = |e: String| DomainError::invalid(format!("fuente TrueType inválida: {e}"));
        let font = FontRef::new(&data).map_err(|e| bad(e.to_string()))?;
        if font.table_data(skrifa::Tag::new(b"glyf")).is_none() {
            return Err(bad(
                "solo se admiten fuentes TrueType (.ttf con contornos glyf)".into(),
            ));
        }
        let m = font.metrics(Size::unscaled(), LocationRef::default());
        let upem = f64::from(m.units_per_em.max(1));
        let k = 1000.0 / upem;
        let glyphs = font.glyph_metrics(Size::unscaled(), LocationRef::default());
        let charmap = font.charmap();
        let advance = |c: char| {
            charmap
                .map(c)
                .and_then(|g| glyphs.advance_width(g))
                .map(|w| (f64::from(w) * k).round() as u16)
        };
        if ['a', 'á', 'ñ', 'Ñ']
            .iter()
            .any(|c| charmap.map(*c).is_none())
        {
            return Err(bad(
                "la fuente no tiene los caracteres del español (á, ñ…)".into()
            ));
        }
        let missing = advance(' ').unwrap_or(500);
        let widths = (FIRST_CHAR..=255)
            .map(|code| unicode(code).and_then(advance).unwrap_or(missing))
            .collect();
        let postscript_name = font
            .localized_strings(StringId::POSTSCRIPT_NAME)
            .english_or_first()
            .map(|s| s.to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "StellaFont".into())
            .chars()
            .filter(|c| c.is_ascii_graphic() && !"()<>[]{}/%#".contains(*c))
            .collect();
        let bbox = m
            .bounds
            .map(|b| [b.x_min, b.y_min, b.x_max, b.y_max].map(|v| (f64::from(v) * k).round()))
            .unwrap_or([0.0, -250.0, 1000.0, 900.0]);
        let italic_angle = f64::from(m.italic_angle);
        let mut flags = 32; // Nonsymbolic
        if m.is_monospace {
            flags |= 1;
        }
        if italic_angle != 0.0 {
            flags |= 64;
        }
        let ascent = (f64::from(m.ascent) * k).round();
        Ok(Self {
            postscript_name,
            id: hex::encode(&Sha256::digest(&data)[..12]),
            widths,
            ascent,
            descent: (f64::from(m.descent) * k).round(),
            cap_height: m
                .cap_height
                .map_or(ascent * 0.7, |c| (f64::from(c) * k).round()),
            bbox,
            italic_angle,
            flags,
            data: Arc::new(data),
        })
    }

    /// Width in pt of `text` at `size` pt (characters outside cp1252 count as `?`).
    pub fn width(&self, text: &str, size: f64) -> f64 {
        text.chars()
            .map(|c| {
                let code = cp1252(c).filter(|b| *b >= FIRST_CHAR).unwrap_or(b'?');
                f64::from(self.widths[(code - FIRST_CHAR) as usize])
            })
            .sum::<f64>()
            * size
            / 1000.0
    }

    /// Ascent in pt at `size`.
    pub fn ascent(&self, size: f64) -> f64 {
        self.ascent * size / 1000.0
    }

    pub fn embedded(&self, resource: &str) -> EmbeddedFont {
        EmbeddedFont {
            resource: resource.into(),
            base_font: self.postscript_name.clone(),
            id: self.id.clone(),
            data: self.data.clone(),
            first_char: FIRST_CHAR,
            widths: self.widths.clone(),
            ascent: self.ascent,
            descent: self.descent,
            cap_height: self.cap_height,
            bbox: self.bbox,
            italic_angle: self.italic_angle,
            flags: self.flags,
        }
    }
}

/// A selectable font: regular face and, optionally, bold (used for the signer's name).
#[derive(Debug, Clone)]
pub struct FontFamily {
    /// What clients send as `font` (`liberation-sans`).
    pub id: String,
    pub regular: Font,
    pub bold: Option<Font>,
}

impl FontFamily {
    pub fn bold_or_regular(&self) -> &Font {
        self.bold.as_ref().unwrap_or(&self.regular)
    }
}

/// Every font the signer offers, plus the default one.
#[derive(Debug, Clone)]
pub struct FontCatalog {
    families: Vec<FontFamily>,
    default: String,
}

impl FontCatalog {
    /// Fails if empty, ids repeat or `default` is not among them.
    pub fn new(families: Vec<FontFamily>, default: &str) -> Result<Self> {
        for (i, f) in families.iter().enumerate() {
            if families[..i].iter().any(|g| g.id == f.id) {
                return Err(DomainError::invalid(format!("fuente '{}' repetida", f.id)));
            }
        }
        if !families.iter().any(|f| f.id == default) {
            return Err(DomainError::invalid(format!(
                "la fuente por defecto '{default}' no existe"
            )));
        }
        Ok(Self {
            families,
            default: default.into(),
        })
    }

    pub fn families(&self) -> &[FontFamily] {
        &self.families
    }

    pub fn default_id(&self) -> &str {
        &self.default
    }

    /// `None`/empty = the default font.
    pub fn get(&self, id: Option<&str>) -> Result<&FontFamily> {
        let id = id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(&self.default);
        self.families.iter().find(|f| f.id == id).ok_or_else(|| {
            DomainError::invalid(format!(
                "fuente '{id}' no disponible (ver GET /v1/fonts: {})",
                self.families
                    .iter()
                    .map(|f| f.id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ))
        })
    }
}
