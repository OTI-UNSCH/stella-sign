//! Stamp logo: decoded PNG, downscaled and split into RGB + alpha for embedding.

use sign_domain::{DomainError, Result};
use sign_pades::Image;

/// Embedded logo resolution: 6 px per point (like `_LOGO_HIRES`).
const LOGO_HIRES: f64 = 6.0;

/// Decoded logo (8-bit RGBA).
#[derive(Debug, Clone)]
pub struct Logo {
    pub width: u32,
    pub height: u32,
    pub rgba: Vec<u8>,
}

impl Logo {
    pub fn from_png(data: &[u8]) -> Result<Self> {
        let mut decoder = png::Decoder::new(std::io::Cursor::new(data));
        decoder.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16);
        let mut reader = decoder
            .read_info()
            .map_err(|e| DomainError::invalid(format!("logo PNG inválido: {e}")))?;
        let mut buf = vec![0; reader.output_buffer_size().unwrap_or(0)];
        let info = reader
            .next_frame(&mut buf)
            .map_err(|e| DomainError::invalid(format!("logo PNG inválido: {e}")))?;
        let px = &buf[..info.buffer_size()];
        let rgba: Vec<u8> = match info.color_type {
            png::ColorType::Rgba => px.to_vec(),
            png::ColorType::Rgb => px
                .as_chunks::<3>()
                .0
                .iter()
                .flat_map(|p| [p[0], p[1], p[2], 255])
                .collect(),
            png::ColorType::GrayscaleAlpha => px
                .as_chunks::<2>()
                .0
                .iter()
                .flat_map(|p| [p[0], p[0], p[0], p[1]])
                .collect(),
            png::ColorType::Grayscale => px.iter().flat_map(|g| [*g, *g, *g, 255]).collect(),
            png::ColorType::Indexed => {
                return Err(DomainError::invalid("logo PNG indexado sin expandir"));
            }
        };
        Ok(Self {
            width: info.width,
            height: info.height,
            rgba,
        })
    }

    /// Area-average resample to `w`×`h` (downscale only).
    fn resized(&self, w: u32, h: u32) -> Self {
        let (w, h) = (w.clamp(1, self.width), h.clamp(1, self.height));
        let mut out = vec![0u8; (w * h * 4) as usize];
        for y in 0..h {
            let (y0, y1) = (
                y * self.height / h,
                ((y + 1) * self.height / h).max(y * self.height / h + 1),
            );
            for x in 0..w {
                let (x0, x1) = (
                    x * self.width / w,
                    ((x + 1) * self.width / w).max(x * self.width / w + 1),
                );
                let mut acc = [0u32; 4];
                let mut n = 0u32;
                for sy in y0..y1.min(self.height) {
                    for sx in x0..x1.min(self.width) {
                        let i = ((sy * self.width + sx) * 4) as usize;
                        for (a, v) in acc.iter_mut().zip(&self.rgba[i..i + 4]) {
                            *a += *v as u32;
                        }
                        n += 1;
                    }
                }
                let o = ((y * w + x) * 4) as usize;
                for (dst, a) in out[o..o + 4].iter_mut().zip(acc) {
                    *dst = (a / n.max(1)) as u8;
                }
            }
        }
        Self {
            width: w,
            height: h,
            rgba: out,
        }
    }

    /// Image to embed at `disp_w`×`disp_h` pt.
    pub fn to_image(&self, disp_w: f64, disp_h: f64) -> Image {
        let img = self.resized((disp_w * LOGO_HIRES) as u32, (disp_h * LOGO_HIRES) as u32);
        let rgb = img
            .rgba
            .as_chunks::<4>()
            .0
            .iter()
            .flat_map(|p| [p[0], p[1], p[2]])
            .collect();
        let alpha: Vec<u8> = img.rgba.as_chunks::<4>().0.iter().map(|p| p[3]).collect();
        let alpha = alpha.iter().any(|a| *a != 255).then_some(alpha);
        Image {
            width: img.width,
            height: img.height,
            rgb,
            alpha,
        }
    }
}
