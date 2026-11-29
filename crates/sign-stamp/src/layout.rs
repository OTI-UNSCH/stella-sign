//! The signature stamp: logo on the left, text on the right, in the chosen font.
//!
//! ```text
//! ┌──────┬─────────────────────────────────┐
//! │      │ Firmado digitalmente por:       │
//! │ logo │ PEREZ QUISPE JUAN CARLOS        │  ← bold face when the font has one
//! │      │ Cargo: Jefe de Registro         │
//! │      │ Motivo: Constancia de estudios  │
//! │      │ Fecha: 28/11/2026 17:20:51 -05:00│
//! └──────┴─────────────────────────────────┘
//! ```

use sign_pades::{Appearance, SigningTime};

use crate::font::{Font, FontFamily, cp1252};
use crate::logo::Logo;

/// What the stamp says.
#[derive(Debug, Clone, Default)]
pub struct StampText {
    pub signer: String,
    pub role: String,
    pub reason: String,
    pub time: Option<SigningTime>,
}

/// How the stamp looks.
#[derive(Debug, Clone)]
pub struct StampStyle<'a> {
    pub font: &'a FontFamily,
    /// pt
    pub font_size: f64,
    /// Box width in pt.
    pub width: f64,
    pub logo: Option<&'a Logo>,
}

const PADDING: f64 = 2.0;
const LOGO_GAP: f64 = 4.0;
/// Logo column: at most this fraction of the box width.
const LOGO_MAX_FRACTION: f64 = 0.25;

/// `dd/mm/yyyy hh:mm:ss ±hh:mm`.
pub fn date_text(t: SigningTime) -> String {
    let (y, mo, d, h, mi, s) = sign_pades::der::civil(t.unix + t.utc_offset_minutes as i64 * 60);
    let off = t.utc_offset_minutes.abs();
    let sign = if t.utc_offset_minutes < 0 { '-' } else { '+' };
    format!(
        "{d:02}/{mo:02}/{y:04} {h:02}:{mi:02}:{s:02} {sign}{:02}:{:02}",
        off / 60,
        off % 60
    )
}

/// Greedy word wrap to `max` pt; words longer than a line are split by characters.
pub fn wrap(font: &Font, size: f64, text: &str, max: f64) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        let candidate = if line.is_empty() {
            word.to_string()
        } else {
            format!("{line} {word}")
        };
        if font.width(&candidate, size) <= max {
            line = candidate;
            continue;
        }
        if !line.is_empty() {
            lines.push(std::mem::take(&mut line));
        }
        if font.width(word, size) <= max {
            line = word.to_string();
        } else {
            for c in word.chars() {
                let next = format!("{line}{c}");
                if font.width(&next, size) > max && !line.is_empty() {
                    lines.push(std::mem::replace(&mut line, c.to_string()));
                } else {
                    line = next;
                }
            }
        }
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

/// One laid-out line: text and whether it uses the bold face.
#[derive(Debug, Clone, PartialEq)]
struct Line {
    text: String,
    bold: bool,
}

/// The stamp measured: box size (display space) and its lines.
#[derive(Debug, Clone)]
pub struct StampLayout {
    pub width: f64,
    pub height: f64,
    lines: Vec<Line>,
    logo_box: Option<(f64, f64, f64, f64)>,
    text_left: f64,
    leading: f64,
    font_size: f64,
}

impl StampLayout {
    pub fn new(text: &StampText, style: &StampStyle) -> Self {
        let size = style.font_size;
        let leading = (size * 1.2).max(size + 1.0);
        let logo_w = if style.logo.is_some() {
            style.width * LOGO_MAX_FRACTION
        } else {
            0.0
        };
        let text_left = PADDING + if logo_w > 0.0 { logo_w + LOGO_GAP } else { 0.0 };
        let text_w = (style.width - text_left - PADDING).max(size * 4.0);

        let regular = &style.font.regular;
        let bold = style.font.bold_or_regular();
        let mut lines = vec![Line {
            text: "Firmado digitalmente por:".into(),
            bold: false,
        }];
        let mut push = |font: &Font, bold_line: bool, s: &str| {
            for l in wrap(font, size, s, text_w) {
                lines.push(Line {
                    text: l,
                    bold: bold_line,
                });
            }
        };
        push(bold, true, &text.signer);
        if !text.role.trim().is_empty() {
            push(regular, false, &format!("Cargo: {}", text.role.trim()));
        }
        if !text.reason.trim().is_empty() {
            push(regular, false, &format!("Motivo: {}", text.reason.trim()));
        }
        if let Some(t) = text.time {
            push(regular, false, &format!("Fecha: {}", date_text(t)));
        }
        let height = 2.0 * PADDING + lines.len() as f64 * leading;

        let logo_box = style.logo.map(|logo| {
            let avail_h = height - 2.0 * PADDING;
            let ratio = logo.width.max(1) as f64 / logo.height.max(1) as f64;
            let (mut w, mut h) = (avail_h * ratio, avail_h);
            if w > logo_w {
                w = logo_w;
                h = w / ratio;
            }
            (PADDING + (logo_w - w) / 2.0, (height - h) / 2.0, w, h)
        });
        Self {
            width: style.width,
            height,
            lines,
            logo_box,
            text_left,
            leading,
            font_size: size,
        }
    }

    /// Form XObject for a page shown with `/Rotate rotate` (the content is counter-rotated).
    pub fn render(&self, style: &StampStyle, rotate: i32) -> Appearance {
        let mut ops = vec!["q".to_string()];
        let mut images = Vec::new();
        if let (Some(logo), Some((x, y, w, h))) = (style.logo, self.logo_box) {
            images.push(("Im1".to_string(), logo.to_image(w, h)));
            ops.push(format!(
                "q {} 0 0 {} {} {} cm /Im1 Do Q",
                n(w),
                n(h),
                n(x),
                n(y)
            ));
        }
        let regular = &style.font.regular;
        let bold = style.font.bold.as_ref();
        let mut fonts = vec![regular.embedded("F1")];
        if let Some(b) = bold {
            fonts.push(b.embedded("F2"));
        }
        ops.push("BT 0 0 0 rg".into());
        let top = self.height - PADDING - regular.ascent(self.font_size).min(self.leading);
        for (i, line) in self.lines.iter().enumerate() {
            let res = if line.bold && bold.is_some() {
                "F2"
            } else {
                "F1"
            };
            let y = top - i as f64 * self.leading;
            ops.push(format!(
                "/{res} {} Tf 1 0 0 1 {} {} Tm {} Tj",
                n(self.font_size),
                n(self.text_left),
                n(y),
                pdf_text(&line.text)
            ));
        }
        ops.push("ET Q".into());
        let mut content = ops.join("\n");
        let (bw, bh) = if rotate % 180 == 0 {
            (self.width, self.height)
        } else {
            (self.height, self.width)
        };
        let cm = rotation_cm(rotate, self.width, self.height);
        if !cm.is_empty() {
            content = format!("q {cm}\n{content}\nQ");
        }
        Appearance {
            width: bw,
            height: bh,
            content: content.into_bytes(),
            fonts: Vec::new(),
            embedded_fonts: fonts,
            images,
        }
    }
}

fn n(v: f64) -> String {
    sign_pades::objects::real(v)
}

/// cp1252 bytes as a PDF literal string.
fn pdf_text(s: &str) -> String {
    let mut out = String::from("(");
    for c in s.chars() {
        let b = cp1252(c).filter(|b| *b >= 0x20).unwrap_or(b'?');
        match b {
            b'(' | b')' | b'\\' => {
                out.push('\\');
                out.push(b as char);
            }
            0x20..=0x7e => out.push(b as char),
            _ => out.push_str(&format!("\\{b:03o}")),
        }
    }
    out.push(')');
    out
}

/// `cm` that counter-rotates content drawn in a `w`×`h` display box.
fn rotation_cm(rotate: i32, w: f64, h: f64) -> String {
    match rotate {
        90 => format!("0 1 -1 0 {} 0 cm", n(h)),
        180 => format!("-1 0 0 -1 {} {} cm", n(w), n(h)),
        270 => format!("0 -1 1 0 0 {} cm", n(w)),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_and_encodes_spanish() {
        assert_eq!(pdf_text("Año (1)\\"), "(A\\361o \\(1\\)\\\\)");
        assert_eq!(pdf_text("漢"), "(?)");
    }

    #[test]
    fn dates_in_peru_time() {
        let t = SigningTime {
            unix: 1_780_000_000,
            utc_offset_minutes: -300,
        };
        assert_eq!(date_text(t), "28/05/2026 15:26:40 -05:00");
    }
}
