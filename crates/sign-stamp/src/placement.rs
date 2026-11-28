//! Where each signature goes: explicit positions or the next free slot, never overlapping.
//!
//! Positions are fractions of the page **as displayed** (after `/Rotate`), measured from the
//! top-left corner to the top-left corner of the stamp.

use sign_pades::PdfDocument;

/// Gap between automatically placed stamps and from the page edge, in pt.
const GAP: f64 = 6.0;
const MARGIN: f64 = 28.0;

/// Display size (width, height) and rotation of page `index`.
pub fn display_size(pdf: &PdfDocument, index: usize) -> (f64, f64, i32) {
    let g = pdf.geometry(index);
    if g.rotate % 180 == 0 {
        (g.width, g.height, g.rotate)
    } else {
        (g.height, g.width, g.rotate)
    }
}

fn to_page(x: f64, y: f64, w: f64, h: f64, rotate: i32) -> (f64, f64) {
    match rotate {
        90 => (w - y, x),
        180 => (w - x, h - y),
        270 => (y, h - x),
        _ => (x, y),
    }
}

fn to_display(x: f64, y: f64, w: f64, h: f64, rotate: i32) -> (f64, f64) {
    match rotate {
        90 => (y, w - x),
        180 => (w - x, h - y),
        270 => (h - y, x),
        _ => (x, y),
    }
}

fn map_box(
    b: [f64; 4],
    w: f64,
    h: f64,
    rotate: i32,
    f: fn(f64, f64, f64, f64, i32) -> (f64, f64),
) -> [f64; 4] {
    let pts = [(b[0], b[1]), (b[2], b[1]), (b[0], b[3]), (b[2], b[3])]
        .map(|(x, y)| f(x, y, w, h, rotate));
    [
        pts.iter().map(|p| p.0).fold(f64::MAX, f64::min),
        pts.iter().map(|p| p.1).fold(f64::MAX, f64::min),
        pts.iter().map(|p| p.0).fold(f64::MIN, f64::max),
        pts.iter().map(|p| p.1).fold(f64::MIN, f64::max),
    ]
}

/// MediaBox width/height without rotation and its origin.
fn raw_box(pdf: &PdfDocument, index: usize) -> (f64, f64) {
    let g = pdf.geometry(index);
    (g.width, g.height)
}

/// `/Rect` in page space for a `bw`×`bh` stamp at fractions (`x`, `y`) of the displayed page.
pub fn rect_at(pdf: &PdfDocument, index: usize, x: f64, y: f64, bw: f64, bh: f64) -> [f64; 4] {
    let (dw, dh, rotate) = display_size(pdf, index);
    let left = (x.clamp(0.0, 1.0) * dw).min((dw - bw).max(0.0));
    let top = (y.clamp(0.0, 1.0) * dh).min((dh - bh).max(0.0));
    // Display space has y up from the bottom.
    let display = [left, dh - top - bh, left + bw, dh - top];
    let (rw, rh) = raw_box(pdf, index);
    map_box(display, rw, rh, rotate, to_page)
}

/// Existing signature boxes of the page, in display space.
fn occupied(pdf: &PdfDocument, index: usize) -> Vec<[f64; 4]> {
    let (_, _, rotate) = display_size(pdf, index);
    let (rw, rh) = raw_box(pdf, index);
    pdf.signature_rects(index)
        .into_iter()
        .map(|r| map_box(r, rw, rh, rotate, to_display))
        .collect()
}

fn overlaps(a: &[f64; 4], b: &[f64; 4]) -> bool {
    a[0] < b[2] && b[0] < a[2] && a[1] < b[3] && b[1] < a[3]
}

/// First free slot for a `bw`×`bh` stamp, as (x, y) fractions: bottom row first, right to left,
/// then upwards. `taken` are page-space rects already chosen in this request.
pub fn free_slot(
    pdf: &PdfDocument,
    index: usize,
    bw: f64,
    bh: f64,
    taken: &[[f64; 4]],
) -> (f64, f64) {
    let (dw, dh, rotate) = display_size(pdf, index);
    let (rw, rh) = raw_box(pdf, index);
    let mut busy = occupied(pdf, index);
    busy.extend(
        taken
            .iter()
            .map(|r| map_box(*r, rw, rh, rotate, to_display)),
    );
    let frac = |left: f64, bottom: f64| (left / dw, (dh - bottom - bh) / dh);

    // Grid of candidate slots: rows from the bottom margin up, columns from the right margin left.
    let rows = (((dh - 2.0 * MARGIN - bh) / (bh + GAP)).floor().max(0.0) as usize) + 1;
    let cols = (((dw - 2.0 * MARGIN - bw) / (bw + GAP)).floor().max(0.0) as usize) + 1;
    for row in 0..rows {
        let bottom = MARGIN + row as f64 * (bh + GAP);
        for col in 0..cols {
            let left = (dw - MARGIN - bw - col as f64 * (bw + GAP)).max(0.0);
            let candidate = [left, bottom, left + bw, bottom + bh];
            if !busy.iter().any(|b| overlaps(b, &candidate)) {
                return frac(left, bottom);
            }
        }
    }
    // Page full: bottom-right corner (it will overlap, but never fails).
    frac((dw - MARGIN - bw).max(0.0), MARGIN.min((dh - bh).max(0.0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_round_trip() {
        for rotate in [0, 90, 180, 270] {
            let b = [10.0, 20.0, 110.0, 60.0];
            let page = map_box(b, 595.0, 842.0, rotate, to_page);
            let back = map_box(page, 595.0, 842.0, rotate, to_display);
            for (x, y) in b.iter().zip(back) {
                assert!((x - y).abs() < 1e-9, "{rotate}: {b:?} → {back:?}");
            }
        }
    }

    /// Fills `n` automatic slots of a default-width stamp; returns their page-space rects.
    fn fill(pdf: &[u8], n: usize) -> Vec<[f64; 4]> {
        let pdf = PdfDocument::parse(pdf).unwrap();
        let (bw, bh) = (190.0, 43.0);
        let mut taken: Vec<[f64; 4]> = Vec::new();
        for _ in 0..n {
            let (x, y) = free_slot(&pdf, 0, bw, bh, &taken);
            let r = rect_at(&pdf, 0, x, y, bw, bh);
            assert!(!taken.iter().any(|t| overlaps(t, &r)), "solapa: {r:?}");
            taken.push(r);
        }
        // Fractions ↔ points round-trip: compare at 0.001 pt.
        taken
            .into_iter()
            .map(|b| b.map(|v| (v * 1000.0).round() / 1000.0))
            .collect()
    }

    /// Same slots the green guides of `testdata/pdf/*.pdf` show (scripts/make-test-pdfs.py).
    #[test]
    fn vertical_page_two_per_row_like_the_guides() {
        let r = fill(include_bytes!("../../../testdata/pdf/vertical.pdf"), 3);
        assert_eq!(r[0], [377.0, 28.0, 567.0, 71.0]);
        assert_eq!(r[1], [181.0, 28.0, 371.0, 71.0]);
        // Third: one row up, back on the right.
        assert_eq!(r[2], [377.0, 77.0, 567.0, 120.0]);
    }

    #[test]
    fn horizontal_page_four_per_row_like_the_guides() {
        let r = fill(include_bytes!("../../../testdata/pdf/horizontal.pdf"), 5);
        let lefts: Vec<f64> = r.iter().map(|b| b[0]).collect();
        assert_eq!(lefts, [624.0, 428.0, 232.0, 36.0, 624.0]);
        assert!(r[..4].iter().all(|b| b[1] == 28.0));
        assert_eq!(r[4][1], 77.0);
    }
}
