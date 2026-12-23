//! Reads what the signer needs from the PDF.

use lopdf::{Dictionary, Document, Object, ObjectId};
use sign_domain::{DomainError, Result};

use crate::objects::decode_text;

pub struct PdfDocument {
    pub doc: Document,
    pub bytes: Vec<u8>,
}

/// Existing signature field.
#[derive(Debug, Clone, PartialEq)]
pub struct SignatureField {
    pub name: String,
    /// `[llx, lly, urx, ury]` in unrotated page space.
    pub rect: Option<[f64; 4]>,
    /// `/V` dictionary (the signature), if the field is signed.
    pub value: Option<Dictionary>,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PageGeometry {
    pub width: f64,
    pub height: f64,
    pub rotate: i32,
}

/// Value of the file's last `startxref`.
fn last_startxref(bytes: &[u8]) -> Option<usize> {
    let tail = &bytes[bytes.len().saturating_sub(2048)..];
    let pos = tail.windows(9).rposition(|w| w == b"startxref")?;
    String::from_utf8_lossy(&tail[pos + 9..])
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// Checks xref tables point at real objects: lopdf repairs in memory but `/Prev` still hits the broken one.
fn check_xref_chain(bytes: &[u8], mut offset: usize) -> Result<()> {
    let broken = |detail: String| {
        DomainError::UnsupportedDocument(format!(
            "No se pudo leer el PDF: tabla xref dañada ({detail})"
        ))
    };
    for _ in 0..64 {
        let Some(section) = bytes.get(offset..) else {
            return Err(broken(format!("startxref {offset} fuera del archivo")));
        };
        if !section.starts_with(b"xref") {
            // xref stream: lopdf validates it while reading.
            return Ok(());
        }
        // Only the table and its trailer: what follows is the next revision (images, signatures),
        // and decoding it for every section made parsing quadratic in the number of revisions.
        let section = &section[..section.len().min(1 << 20)];
        let end = section
            .windows(9)
            .position(|w| w == b"startxref")
            .map_or(section.len(), |p| p + 9);
        let text = String::from_utf8_lossy(&section[..end]);
        let mut lines = text.lines().skip(1).filter(|l| !l.trim().is_empty());
        let mut trailer_at = None;
        while let Some(line) = lines.next() {
            let line = line.trim();
            if line.starts_with("trailer") {
                trailer_at = text.find("trailer");
                break;
            }
            let mut parts = line.split_whitespace();
            let (Some(start), Some(count)) = (
                parts.next().and_then(|v| v.parse::<u32>().ok()),
                parts.next().and_then(|v| v.parse::<u32>().ok()),
            ) else {
                return Err(broken(format!("subsección inválida: {line:?}")));
            };
            for id in start..start + count {
                let entry = lines
                    .next()
                    .ok_or_else(|| broken("tabla incompleta".into()))?;
                let fields: Vec<&str> = entry.split_whitespace().collect();
                if fields.len() < 3 || fields[2] != "n" {
                    continue;
                }
                let off: usize = fields[0]
                    .parse()
                    .map_err(|_| broken(format!("offset inválido: {entry:?}")))?;
                let generation: u32 = fields[1].parse().unwrap_or(0);
                let header = format!("{id} {generation} obj");
                let ok = bytes.get(off..).is_some_and(|b| {
                    let b = &b[..b.len().min(header.len() + 4)];
                    String::from_utf8_lossy(b)
                        .split_whitespace()
                        .take(3)
                        .collect::<Vec<_>>()
                        .join(" ")
                        == header
                });
                if !ok {
                    return Err(broken(format!("el objeto {id} no está en el offset {off}")));
                }
            }
        }
        let Some(t) = trailer_at else {
            return Err(broken("sin trailer".into()));
        };
        let trailer = &text[t..];
        match trailer.find("/Prev").and_then(|p| {
            trailer[p + 5..]
                .split_whitespace()
                .next()?
                .trim_end_matches(">>")
                .parse::<usize>()
                .ok()
        }) {
            Some(prev)
                if trailer
                    .find("/Prev")
                    .is_some_and(|p| p < trailer.find("startxref").unwrap_or(usize::MAX)) =>
            {
                offset = prev
            }
            _ => return Ok(()),
        }
    }
    Err(broken("cadena /Prev demasiado larga".into()))
}

pub fn num(o: &Object) -> Option<f64> {
    match o {
        Object::Integer(i) => Some(*i as f64),
        // lopdf stores reals as f32: convert via the shortest decimal repr (126.3, not 126.30000305) to avoid drift.
        Object::Real(r) => r.to_string().parse().ok(),
        _ => None,
    }
}

impl PdfDocument {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let doc = Document::load_mem(bytes).map_err(|e| {
            DomainError::UnsupportedDocument(format!("No se pudo leer el PDF: {e}"))
        })?;
        if doc.is_encrypted() {
            return Err(DomainError::UnsupportedDocument(
                "El PDF está cifrado".into(),
            ));
        }
        // lopdf reports `xref_start = 0` when it had to rebuild the xref.
        let startxref = last_startxref(bytes);
        if startxref != Some(doc.xref_start) {
            return Err(DomainError::UnsupportedDocument(
                "No se pudo leer el PDF: tabla xref dañada (se requeriría reparar el archivo)"
                    .into(),
            ));
        }
        check_xref_chain(bytes, doc.xref_start)?;
        Ok(Self {
            doc,
            bytes: bytes.to_vec(),
        })
    }

    pub fn resolve<'a>(&'a self, o: &'a Object) -> &'a Object {
        self.doc.dereference(o).map(|(_, o)| o).unwrap_or(o)
    }

    pub fn page_ids(&self) -> Vec<ObjectId> {
        self.doc.get_pages().into_values().collect()
    }

    pub fn page_count(&self) -> usize {
        self.doc.get_pages().len()
    }

    /// Inheritable page attribute (looks up `/Parent`).
    pub fn inherited(&self, page: ObjectId, key: &[u8]) -> Option<&Object> {
        let mut current = self.doc.get_dictionary(page).ok()?;
        for _ in 0..32 {
            if let Ok(v) = current.get(key) {
                return Some(self.resolve(v));
            }
            let parent = current.get(b"Parent").ok()?.as_reference().ok()?;
            current = self.doc.get_dictionary(parent).ok()?;
        }
        None
    }

    /// Size and rotation of page `index` (0-based); A4 if unreadable.
    pub fn geometry(&self, index: usize) -> PageGeometry {
        let Some(&page) = self.page_ids().get(index) else {
            return PageGeometry {
                width: 595.0,
                height: 842.0,
                rotate: 0,
            };
        };
        let (width, height) = self
            .inherited(page, b"MediaBox")
            .and_then(|mb| mb.as_array().ok())
            .and_then(|a| {
                let v: Vec<f64> = a.iter().filter_map(|o| num(self.resolve(o))).collect();
                (v.len() == 4).then(|| (v[2] - v[0], v[3] - v[1]))
            })
            .unwrap_or((595.0, 842.0));
        let rotate = self
            .inherited(page, b"Rotate")
            .and_then(num)
            .map(|r| (r as i32).rem_euclid(360))
            .unwrap_or(0);
        let rotate = if [0, 90, 180, 270].contains(&rotate) {
            rotate
        } else {
            0
        };
        PageGeometry {
            width,
            height,
            rotate,
        }
    }

    pub fn catalog(&self) -> Result<(ObjectId, &Dictionary)> {
        let id = self
            .doc
            .trailer
            .get(b"Root")
            .and_then(|r| r.as_reference())
            .map_err(|_| DomainError::UnsupportedDocument("El PDF no tiene catálogo".into()))?;
        Ok((
            id,
            self.doc
                .get_dictionary(id)
                .map_err(|e| DomainError::UnsupportedDocument(e.to_string()))?,
        ))
    }

    /// `/Rect` (normalized `[llx lly urx ury]`, unrotated page space) of the signature widgets on
    /// page `index` (0-based), signed or not.
    pub fn signature_rects(&self, index: usize) -> Vec<[f64; 4]> {
        let Some(&page) = self.page_ids().get(index) else {
            return Vec::new();
        };
        let Some(annots) = self
            .doc
            .get_dictionary(page)
            .ok()
            .and_then(|p| p.get(b"Annots").ok())
            .map(|o| self.resolve(o))
            .and_then(|o| o.as_array().ok())
        else {
            return Vec::new();
        };
        let is_sig = |d: &Dictionary| {
            let ft = |d: &Dictionary| {
                d.get(b"FT").ok().and_then(|o| o.as_name().ok()) == Some(b"Sig".as_slice())
            };
            ft(d)
                || d.get(b"Parent")
                    .ok()
                    .and_then(|o| self.resolve(o).as_dict().ok())
                    .is_some_and(ft)
        };
        annots
            .iter()
            .filter_map(|a| self.resolve(a).as_dict().ok())
            .filter(|d| is_sig(d))
            .filter_map(|d| {
                let a = self.resolve(d.get(b"Rect").ok()?).as_array().ok()?;
                let v: Vec<f64> = a.iter().filter_map(|o| num(self.resolve(o))).collect();
                (v.len() == 4).then(|| {
                    [
                        v[0].min(v[2]),
                        v[1].min(v[3]),
                        v[0].max(v[2]),
                        v[1].max(v[3]),
                    ]
                })
            })
            .filter(|r| r[2] - r[0] > 0.5 && r[3] - r[1] > 0.5)
            .collect()
    }

    /// Top-level signature fields (`/FT /Sig`) of `/AcroForm /Fields`.
    pub fn signature_fields(&self) -> Vec<SignatureField> {
        let Ok((_, catalog)) = self.catalog() else {
            return Vec::new();
        };
        let Some(acro) = catalog
            .get(b"AcroForm")
            .ok()
            .map(|o| self.resolve(o))
            .and_then(|o| o.as_dict().ok())
        else {
            return Vec::new();
        };
        let Some(fields) = acro
            .get(b"Fields")
            .ok()
            .map(|o| self.resolve(o))
            .and_then(|o| o.as_array().ok())
        else {
            return Vec::new();
        };
        fields
            .iter()
            .filter_map(|f| self.resolve(f).as_dict().ok())
            .filter(|f| f.get(b"FT").ok().and_then(|o| o.as_name().ok()) == Some(b"Sig".as_slice()))
            .map(|f| SignatureField {
                name: f
                    .get(b"T")
                    .ok()
                    .and_then(|o| self.resolve(o).as_str().ok())
                    .map(decode_text)
                    .unwrap_or_default(),
                rect: f
                    .get(b"Rect")
                    .ok()
                    .and_then(|o| self.resolve(o).as_array().ok())
                    .and_then(|a| {
                        let v: Vec<f64> = a.iter().filter_map(|o| num(self.resolve(o))).collect();
                        (v.len() == 4).then(|| [v[0], v[1], v[2], v[3]])
                    }),
                value: f
                    .get(b"V")
                    .ok()
                    .and_then(|o| self.resolve(o).as_dict().ok())
                    .cloned(),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::check_xref_chain;

    #[test]
    fn xref_table_tolerates_blank_line_before_trailer() {
        let obj = b"1 0 obj\n<<>>\nendobj\n";
        let mut pdf = b"%PDF-1.6\n".to_vec();
        let off = pdf.len();
        pdf.extend_from_slice(obj);
        let xref = pdf.len();
        pdf.extend_from_slice(
            format!("xref\n0 2\n0000000000 65535 f \n{off:010} 00000 n \n\ntrailer\n<</Size 2>>\nstartxref\n{xref}\n%%EOF\n")
                .as_bytes(),
        );
        assert!(check_xref_chain(&pdf, xref).is_ok());
    }
}
