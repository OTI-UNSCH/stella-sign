//! Embedded validation data (`/DSS`) and `ByteRange` coverage checks.

use crate::document::PdfDocument;

use super::Coverage;

/// Embedded validation data (`/DSS`).
#[derive(Debug, Default, Clone)]
pub struct Dss {
    pub certs: Vec<Vec<u8>>,
    pub ocsps: Vec<Vec<u8>>,
    pub crls: Vec<Vec<u8>>,
}

pub fn read_dss(pdf: &PdfDocument) -> Option<Dss> {
    let (_, catalog) = pdf.catalog().ok()?;
    let dss = pdf.resolve(catalog.get(b"DSS").ok()?).as_dict().ok()?;
    let streams = |key: &[u8]| -> Vec<Vec<u8>> {
        dss.get(key)
            .ok()
            .map(|o| pdf.resolve(o))
            .and_then(|o| o.as_array().ok())
            .map(|a| {
                a.iter()
                    .filter_map(|r| pdf.resolve(r).as_stream().ok())
                    .filter_map(|s| {
                        s.decompressed_content()
                            .ok()
                            .or_else(|| Some(s.content.clone()))
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    Some(Dss {
        certs: streams(b"Certs"),
        ocsps: streams(b"OCSPs"),
        crls: streams(b"CRLs"),
    })
}

/// Does `bytes[..end]` end with `%%EOF` (end of a revision)?
fn ends_revision(bytes: &[u8], end: usize) -> bool {
    let head = &bytes[..end.min(bytes.len())];
    let trimmed = head
        .iter()
        .rposition(|b| !b" \r\n\t\0".contains(b))
        .map(|i| &head[..=i])
        .unwrap_or(head);
    trimmed.ends_with(b"%%EOF")
}

pub(super) fn coverage(bytes: &[u8], br: &[i64]) -> Coverage {
    if br.len() != 4 || br[0] != 0 || br[1] < 0 || br[2] < br[1] || br[3] < 0 {
        return Coverage::Partial;
    }
    let (a, b, end) = (br[1] as usize, br[2] as usize, (br[2] + br[3]) as usize);
    // The unsigned gap must be exactly the `/Contents <…>`.
    if bytes.get(a) != Some(&b'<') || bytes.get(b.wrapping_sub(1)) != Some(&b'>') {
        return Coverage::Partial;
    }
    if end == bytes.len() {
        Coverage::EntireFile
    } else if end < bytes.len() && ends_revision(bytes, end) {
        Coverage::EntireRevision
    } else {
        Coverage::Partial
    }
}
