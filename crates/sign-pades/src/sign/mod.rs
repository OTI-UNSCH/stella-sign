//! Incremental PAdES signing with a classic `/Prev` xref (as 1.x: Firma ONPE broke on chained xref streams).

pub(crate) mod xobject;

use lopdf::{Dictionary, Object, ObjectId, StringFormat};
use sha2::{Digest, Sha256};
use sign_domain::model::DigestAlgorithm;
use sign_domain::ports::{Signer, Timestamper};
use sign_domain::{DomainError, Result};

use crate::appearance::Appearance;
use crate::cms::PreparedCms;
use crate::der::civil;
use crate::document::PdfDocument;
use crate::objects::{self, text_string};
use crate::revision::{self, Revision};
use xobject::{appearance_object, name};

/// Signing time with its UTC offset (Peru: -300 minutes).
#[derive(Debug, Clone, Copy)]
pub struct SigningTime {
    pub unix: i64,
    pub utc_offset_minutes: i32,
}

impl SigningTime {
    /// `D:YYYYMMDDHHmmss-05'00'`
    pub fn pdf_date(&self) -> String {
        let (y, mo, d, h, mi, s) = civil(self.unix + self.utc_offset_minutes as i64 * 60);
        let off = self.utc_offset_minutes.abs();
        let sign = if self.utc_offset_minutes < 0 {
            '-'
        } else {
            '+'
        };
        format!(
            "D:{y:04}{mo:02}{d:02}{h:02}{mi:02}{s:02}{sign}{:02}'{:02}'",
            off / 60,
            off % 60
        )
    }
}

pub struct SignatureSpec {
    pub field_name: String,
    /// Page (0-based).
    pub page_index: usize,
    /// `[llx, lly, urx, ury]` in unrotated page space.
    pub rect: [f64; 4],
    pub appearance: Appearance,
    pub reason: String,
    pub location: String,
    pub contact_info: String,
    pub time: SigningTime,
}

const BYTE_RANGE_PLACEHOLDER: &str = "[0 0000000000 0000000000 0000000000]";

/// Bytes reserved for the CMS: chain + signature + timestamp, with slack.
fn reserved_bytes(chain_len: usize, with_timestamp: bool) -> usize {
    8192 + chain_len + if with_timestamp { 12_288 } else { 0 }
}

/// Appends `field` to an array: returns it if inline, rewrites it in the revision if indirect.
fn append_ref(
    pdf: &PdfDocument,
    rev: &mut Revision,
    value: Option<&Object>,
    field: ObjectId,
) -> Result<Option<Object>> {
    match value {
        None => Ok(Some(Object::Array(vec![Object::Reference(field)]))),
        Some(Object::Reference(id)) => {
            let arr = pdf
                .doc
                .get_object(*id)
                .and_then(|o| o.as_array())
                .map_err(|e| DomainError::UnsupportedDocument(e.to_string()))?;
            let mut arr = arr.clone();
            arr.push(Object::Reference(field));
            rev.put(*id, &Object::Array(arr));
            Ok(None)
        }
        Some(Object::Array(arr)) => {
            let mut arr = arr.clone();
            arr.push(Object::Reference(field));
            Ok(Some(Object::Array(arr)))
        }
        Some(_) => Err(DomainError::UnsupportedDocument(
            "/Annots o /Fields con un tipo inesperado".into(),
        )),
    }
}

/// Signs `pdf` and returns the PDF with the new revision.
pub async fn sign_pdf(
    pdf_bytes: &[u8],
    spec: &SignatureSpec,
    signer: &dyn Signer,
    timestamper: Option<&dyn Timestamper>,
) -> Result<Vec<u8>> {
    let pdf = PdfDocument::parse(pdf_bytes)?;
    let page_id = *pdf.page_ids().get(spec.page_index).ok_or_else(|| {
        DomainError::invalid(format!("El PDF no tiene la página {}", spec.page_index + 1))
    })?;
    let chain = signer.certificate_chain().to_vec();
    let chain_len: usize = chain.iter().map(|c| c.0.len()).sum();
    let reserved = reserved_bytes(chain_len, timestamper.is_some());

    let mut rev = Revision::new(&pdf);

    // Appearance, signature and field.
    let ap_id = appearance_object(&mut rev, &pdf, &spec.appearance);
    let sig_id = rev.alloc();
    let field_id = rev.alloc();

    let mut sig_dict = Dictionary::new();
    sig_dict.set("Type", name("Sig"));
    sig_dict.set("Filter", name("Adobe.PPKLite"));
    sig_dict.set("SubFilter", name("ETSI.CAdES.detached"));
    sig_dict.set(
        "M",
        Object::String(spec.time.pdf_date().into_bytes(), StringFormat::Literal),
    );
    sig_dict.set("Reason", text_string(&spec.reason));
    sig_dict.set("Location", text_string(&spec.location));
    if !spec.contact_info.is_empty() {
        sig_dict.set("ContactInfo", text_string(&spec.contact_info));
    }
    // ByteRange and Contents are written by hand to know their offsets.
    let mut sig_body = b"<</ByteRange ".to_vec();
    sig_body.extend_from_slice(BYTE_RANGE_PLACEHOLDER.as_bytes());
    sig_body.extend_from_slice(b"/Contents <");
    let contents_rel = sig_body.len() - 1;
    sig_body.extend(std::iter::repeat_n(b'0', reserved * 2));
    sig_body.push(b'>');
    let mut rest = Vec::new();
    objects::dict(&sig_dict, &mut rest);
    sig_body.extend_from_slice(&rest[2..]); // without the leading `<<`
    rev.put_raw(sig_id, sig_body);

    let [llx, lly, urx, ury] = spec.rect;
    let mut ap = Dictionary::new();
    ap.set("N", Object::Reference(ap_id));
    let mut field = Dictionary::new();
    field.set("Type", name("Annot"));
    field.set("Subtype", name("Widget"));
    field.set("FT", name("Sig"));
    field.set("T", text_string(&spec.field_name));
    field.set("V", Object::Reference(sig_id));
    field.set(
        "Rect",
        Object::Array(
            [llx, lly, urx, ury]
                .iter()
                .map(|v| Object::Real(*v as f32))
                .collect(),
        ),
    );
    field.set("F", Object::Integer(132)); // print + locked
    field.set("P", Object::Reference(page_id));
    field.set("AP", Object::Dictionary(ap));
    rev.put(field_id, &Object::Dictionary(field));

    // Page: /Annots += field.
    let mut page = pdf
        .doc
        .get_dictionary(page_id)
        .map_err(|e| DomainError::UnsupportedDocument(e.to_string()))?
        .clone();
    if let Some(inline) = append_ref(&pdf, &mut rev, page.get(b"Annots").ok(), field_id)? {
        page.set("Annots", inline);
    }
    rev.put(page_id, &Object::Dictionary(page));

    // AcroForm: /Fields += field, /SigFlags 3.
    let (catalog_id, catalog) = pdf.catalog()?;
    let mut catalog = catalog.clone();
    match catalog.get(b"AcroForm").ok().cloned() {
        Some(Object::Reference(acro_id)) => {
            let mut acro = pdf
                .doc
                .get_dictionary(acro_id)
                .map_err(|e| DomainError::UnsupportedDocument(e.to_string()))?
                .clone();
            if let Some(inline) = append_ref(&pdf, &mut rev, acro.get(b"Fields").ok(), field_id)? {
                acro.set("Fields", inline);
            }
            acro.set("SigFlags", Object::Integer(3));
            rev.put(acro_id, &Object::Dictionary(acro));
        }
        Some(Object::Dictionary(mut acro)) => {
            if let Some(inline) = append_ref(&pdf, &mut rev, acro.get(b"Fields").ok(), field_id)? {
                acro.set("Fields", inline);
            }
            acro.set("SigFlags", Object::Integer(3));
            catalog.set("AcroForm", Object::Dictionary(acro));
            rev.put(catalog_id, &Object::Dictionary(catalog));
        }
        _ => {
            let acro_id = rev.alloc();
            let mut acro = Dictionary::new();
            acro.set("Fields", Object::Array(vec![Object::Reference(field_id)]));
            acro.set("SigFlags", Object::Integer(3));
            rev.put(acro_id, &Object::Dictionary(acro));
            catalog.set("AcroForm", Object::Reference(acro_id));
            rev.put(catalog_id, &Object::Dictionary(catalog));
        }
    }

    // Write the revision
    let seed = [spec.field_name.as_bytes(), &spec.time.unix.to_be_bytes()].concat();
    let written = revision::write(&pdf, &rev, &seed);
    let mut out = written.bytes;
    let body = written.body_offsets[&sig_id];
    let contents_at = body + contents_rel;
    let byte_range_at = body + b"<</ByteRange ".len();

    // ByteRange and digest
    let contents_end = contents_at + reserved * 2 + 2; // `<` + hex + `>`
    let byte_range = format!(
        "[0 {contents_at} {contents_end} {}",
        out.len() - contents_end
    );
    if byte_range.len() + 1 > BYTE_RANGE_PLACEHOLDER.len() {
        return Err(DomainError::internal("ByteRange no cabe en el marcador"));
    }
    let padded = format!(
        "{byte_range}{}]",
        " ".repeat(BYTE_RANGE_PLACEHOLDER.len() - byte_range.len() - 1)
    );
    out[byte_range_at..byte_range_at + padded.len()].copy_from_slice(padded.as_bytes());

    let mut hasher = Sha256::new();
    hasher.update(&out[..contents_at]);
    hasher.update(&out[contents_end..]);
    let content_digest = hasher.finalize();

    // CMS
    let cms = PreparedCms::new(&chain, &content_digest)?;
    let (alg, to_sign) = cms.digest_to_sign();
    let signature = signer.sign_digest(alg, &to_sign).await?;
    let token = match timestamper {
        Some(tsa) => Some(
            tsa.timestamp(DigestAlgorithm::Sha256, &Sha256::digest(&signature))
                .await?,
        ),
        None => None,
    };
    let der = cms.finish(&signature, token.as_deref())?;
    if der.len() > reserved {
        return Err(DomainError::internal(format!(
            "La firma ({} bytes) no cabe en el espacio reservado ({reserved})",
            der.len()
        )));
    }
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let slot = &mut out[contents_at + 1..contents_at + 1 + der.len() * 2];
    for (pair, b) in slot.as_chunks_mut::<2>().0.iter_mut().zip(&der) {
        pair[0] = HEX[(b >> 4) as usize];
        pair[1] = HEX[(b & 0x0f) as usize];
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pdf_date_peru() {
        let t = SigningTime {
            unix: 1_778_100_837,
            utc_offset_minutes: -300,
        };
        assert_eq!(t.pdf_date(), "D:20260506155357-05'00'");
    }
}
