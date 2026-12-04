//! Watermark: an image centred on each page, added as an incremental revision *before* signing.
//!
//! Applying it after a signature would change pages covered by that signature, so callers must
//! only use it on unsigned documents ([`PdfDocument::signature_fields`] with no `value`).

use lopdf::{Dictionary, Object, ObjectId, Stream};
use sign_domain::{DomainError, Result};

use crate::appearance::{Image, deflate};
use crate::document::{PdfDocument, num};
use crate::objects::real;
use crate::revision::{self, Revision};
use crate::sign::xobject::{image_object, name};

/// Resource names; the prefix avoids clashing with the page's own resources.
const IMAGE_RES: &str = "StellaWm";
const GSTATE_RES: &str = "StellaWmGs";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Layer {
    /// On top of the page content (visible on scanned pages too).
    #[default]
    Over,
    /// Behind the page content.
    Behind,
}

#[derive(Debug, Clone)]
pub struct Watermark {
    pub image: Image,
    /// 0.0 (invisible) – 1.0 (opaque).
    pub opacity: f64,
    /// Width as a fraction of the displayed page width (0.05 – 1.0); the aspect ratio is kept.
    pub scale: f64,
    pub layer: Layer,
}

/// Displayed size (pt) of an image `px` pixels big on a page `page_w`×`page_h` (as shown).
pub fn display_size(px: (u32, u32), page_w: f64, page_h: f64, scale: f64) -> (f64, f64) {
    let ratio = px.1.max(1) as f64 / px.0.max(1) as f64;
    let mut w = page_w * scale.clamp(0.05, 1.0);
    let mut h = w * ratio;
    if h > page_h * 0.95 {
        h = page_h * 0.95;
        w = h / ratio;
    }
    (w, h)
}

/// `[llx lly urx ury]` of the page's MediaBox (inherited), or A4.
fn media_box(pdf: &PdfDocument, page: ObjectId) -> [f64; 4] {
    pdf.inherited(page, b"MediaBox")
        .and_then(|mb| mb.as_array().ok())
        .and_then(|a| {
            let v: Vec<f64> = a.iter().filter_map(|o| num(pdf.resolve(o))).collect();
            (v.len() == 4).then(|| [v[0], v[1], v[2], v[3]])
        })
        .unwrap_or([0.0, 0.0, 595.0, 842.0])
}

/// `cm` operands that draw the unit image square centred at (`cx`,`cy`), `w`×`h` as displayed,
/// upright for a page shown with `/Rotate rotate` (clockwise degrees).
pub fn placement(cx: f64, cy: f64, w: f64, h: f64, rotate: i32) -> [f64; 6] {
    // Counter-rotate so the image reads upright once the viewer applies /Rotate.
    let (sin, cos) = match rotate.rem_euclid(360) {
        90 => (1.0, 0.0),
        180 => (0.0, -1.0),
        270 => (-1.0, 0.0),
        _ => (0.0, 1.0),
    };
    // M = scale(w,h) · rotate · translate; the unit square's centre lands on (cx, cy).
    let (a, b, c, d) = (w * cos, w * sin, -h * sin, h * cos);
    let e = cx - (a + c) / 2.0;
    let f = cy - (b + d) / 2.0;
    [a, b, c, d, e, f]
}

/// Inline dictionary for `key` inside `resources`, resolving a reference so it can be extended.
fn sub_dict(pdf: &PdfDocument, resources: &Dictionary, key: &[u8]) -> Dictionary {
    resources
        .get(key)
        .ok()
        .map(|o| pdf.resolve(o))
        .and_then(|o| o.as_dict().ok())
        .cloned()
        .unwrap_or_default()
}

fn content_stream(rev: &mut Revision, body: Vec<u8>) -> ObjectId {
    let mut dict = Dictionary::new();
    dict.set("Filter", name("FlateDecode"));
    let id = rev.alloc();
    rev.put(id, &Object::Stream(Stream::new(dict, deflate(&body))));
    id
}

/// Existing `/Contents` as a list of references (a single stream or an array).
fn contents(pdf: &PdfDocument, page: &Dictionary) -> Result<Vec<Object>> {
    match page.get(b"Contents").ok() {
        None => Ok(Vec::new()),
        Some(Object::Reference(id)) => match pdf.doc.get_object(*id) {
            Ok(Object::Array(items)) => Ok(items.clone()),
            Ok(_) => Ok(vec![Object::Reference(*id)]),
            Err(e) => Err(DomainError::UnsupportedDocument(e.to_string())),
        },
        Some(Object::Array(items)) => Ok(items.clone()),
        Some(_) => Err(DomainError::UnsupportedDocument(
            "/Contents con un tipo inesperado".into(),
        )),
    }
}

/// Adds `wm` to `pages` (0-based; empty = all) and returns the PDF with the new revision.
pub fn apply(pdf_bytes: &[u8], wm: &Watermark, pages: &[usize]) -> Result<Vec<u8>> {
    let pdf = PdfDocument::parse(pdf_bytes)?;
    if pdf.signature_fields().iter().any(|f| f.value.is_some()) {
        return Err(DomainError::invalid(
            "El PDF ya está firmado: la marca de agua invalidaría las firmas existentes",
        ));
    }
    let page_ids = pdf.page_ids();
    let targets: Vec<usize> = if pages.is_empty() {
        (0..page_ids.len()).collect()
    } else {
        pages
            .iter()
            .copied()
            .filter(|p| *p < page_ids.len())
            .collect()
    };
    let mut rev = Revision::new(&pdf);
    let image_id = image_object(&mut rev, &pdf, &wm.image);
    let mut gs = Dictionary::new();
    gs.set("Type", name("ExtGState"));
    let alpha = Object::Real(wm.opacity.clamp(0.0, 1.0) as f32);
    gs.set("ca", alpha.clone());
    gs.set("CA", alpha);
    let gs_id = rev.alloc();
    rev.put(gs_id, &Object::Dictionary(gs));
    // Shared `q` stream: isolates the original graphics state when drawing on top.
    let open_id = (wm.layer == Layer::Over).then(|| content_stream(&mut rev, b"q\n".to_vec()));

    for index in targets {
        let page_id = page_ids[index];
        let mut page = pdf
            .doc
            .get_dictionary(page_id)
            .map_err(|e| DomainError::UnsupportedDocument(e.to_string()))?
            .clone();
        let [llx, lly, urx, ury] = media_box(&pdf, page_id);
        let rotate = pdf.geometry(index).rotate;
        let (page_w, page_h) = if rotate % 180 == 0 {
            (urx - llx, ury - lly)
        } else {
            (ury - lly, urx - llx)
        };
        let (w, h) = display_size((wm.image.width, wm.image.height), page_w, page_h, wm.scale);
        let m = placement((llx + urx) / 2.0, (lly + ury) / 2.0, w, h, rotate);
        let cm = m.iter().map(|v| real(*v)).collect::<Vec<_>>().join(" ");
        let draw = format!("q /{GSTATE_RES} gs {cm} cm /{IMAGE_RES} Do Q\n");

        // Resources: inherited ones copied inline so shared objects stay untouched.
        let mut resources = pdf
            .inherited(page_id, b"Resources")
            .and_then(|r| r.as_dict().ok())
            .cloned()
            .unwrap_or_default();
        let mut xobjects = sub_dict(&pdf, &resources, b"XObject");
        xobjects.set(IMAGE_RES, Object::Reference(image_id));
        let mut states = sub_dict(&pdf, &resources, b"ExtGState");
        states.set(GSTATE_RES, Object::Reference(gs_id));
        resources.set("XObject", Object::Dictionary(xobjects));
        resources.set("ExtGState", Object::Dictionary(states));
        page.set("Resources", Object::Dictionary(resources));

        let existing = contents(&pdf, &page)?;
        let new_contents = match (wm.layer, open_id) {
            (Layer::Over, Some(open)) => {
                let close = content_stream(&mut rev, format!("\nQ\n{draw}").into_bytes());
                [
                    vec![Object::Reference(open)],
                    existing,
                    vec![Object::Reference(close)],
                ]
                .concat()
            }
            _ => {
                let under = content_stream(&mut rev, draw.into_bytes());
                [vec![Object::Reference(under)], existing].concat()
            }
        };
        page.set("Contents", Object::Array(new_contents));
        rev.put(page_id, &Object::Dictionary(page));
    }
    Ok(revision::write(&pdf, &rev, b"stella-sign watermark").bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image() -> Image {
        Image {
            width: 2,
            height: 4,
            rgb: vec![0; 2 * 4 * 3].into(),
            alpha: Some(vec![128; 2 * 4].into()),
        }
    }

    #[test]
    fn size_keeps_aspect_and_fits_the_page() {
        let (w, h) = display_size((100, 100), 600.0, 800.0, 0.5);
        assert_eq!((w, h), (300.0, 300.0));
        // Very tall image: limited by height.
        let (w, h) = display_size((10, 100), 600.0, 800.0, 1.0);
        assert!((h - 760.0).abs() < 1e-9 && (w - 76.0).abs() < 1e-9);
    }

    #[test]
    fn placement_centres_the_image() {
        let [a, b, c, d, e, f] = placement(300.0, 400.0, 100.0, 50.0, 0);
        assert_eq!([a, b, c, d], [100.0, 0.0, 0.0, 50.0]);
        assert_eq!((e, f), (250.0, 375.0));
        // Rotated page: the unit square's centre still maps to the page centre.
        let [a, b, c, d, e, f] = placement(300.0, 400.0, 100.0, 50.0, 90);
        assert_eq!((e + (a + c) / 2.0, f + (b + d) / 2.0), (300.0, 400.0));
    }

    #[test]
    fn adds_a_revision_with_the_image_on_every_page() {
        let pdf = include_bytes!("../../../testdata/pdf/vertical.pdf");
        let wm = Watermark {
            image: image(),
            opacity: 0.2,
            scale: 0.5,
            layer: Layer::Over,
        };
        let out = apply(pdf, &wm, &[]).unwrap();
        assert!(
            out.starts_with(pdf),
            "incremental: original bytes untouched"
        );
        let doc = PdfDocument::parse(&out).unwrap();
        let page = doc.doc.get_dictionary(doc.page_ids()[0]).unwrap();
        let res = page.get(b"Resources").unwrap().as_dict().unwrap();
        assert!(
            res.get(b"XObject")
                .unwrap()
                .as_dict()
                .unwrap()
                .has(IMAGE_RES.as_bytes())
        );
        assert!(page.get(b"Contents").unwrap().as_array().unwrap().len() >= 3);
        // Behind: one stream in front of the original content.
        let behind = apply(
            pdf,
            &Watermark {
                layer: Layer::Behind,
                ..wm
            },
            &[0, 99],
        )
        .unwrap();
        PdfDocument::parse(&behind).unwrap();
    }
}
