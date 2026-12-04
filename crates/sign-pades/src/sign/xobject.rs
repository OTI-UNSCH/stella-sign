//! Form XObject for the signature appearance, with its fonts and images.

use lopdf::{Dictionary, Object, ObjectId, Stream};

use crate::appearance::{Appearance, EmbeddedFont, Image};
use crate::document::PdfDocument;
use crate::revision::Revision;

pub(crate) fn name(n: &str) -> Object {
    Object::Name(n.as_bytes().to_vec())
}

/// Key in our image dictionaries that identifies the pixels (viewers ignore unknown keys).
const IMAGE_ID_KEY: &[u8] = b"StellaImageId";

/// Image XObject, reusing the one an earlier revision of the document already embedded.
pub(crate) fn image_object(rev: &mut Revision, pdf: &PdfDocument, img: &Image) -> ObjectId {
    let key = img.id();
    if let Some(id) = existing_object(pdf, IMAGE_ID_KEY, &key) {
        return id;
    }
    let mut dict = Dictionary::new();
    dict.set("Type", name("XObject"));
    dict.set("Subtype", name("Image"));
    dict.set("Width", Object::Integer(img.width as i64));
    dict.set("Height", Object::Integer(img.height as i64));
    dict.set("ColorSpace", name("DeviceRGB"));
    dict.set("BitsPerComponent", Object::Integer(8));
    dict.set("Filter", name("FlateDecode"));
    if let Some(alpha) = &img.alpha {
        let mut sm = Dictionary::new();
        sm.set("Type", name("XObject"));
        sm.set("Subtype", name("Image"));
        sm.set("Width", Object::Integer(img.width as i64));
        sm.set("Height", Object::Integer(img.height as i64));
        sm.set("ColorSpace", name("DeviceGray"));
        sm.set("BitsPerComponent", Object::Integer(8));
        sm.set("Filter", name("FlateDecode"));
        let smask = rev.alloc();
        rev.put(
            smask,
            &Object::Stream(Stream::new(sm, alpha.deflated().to_vec())),
        );
        dict.set("SMask", Object::Reference(smask));
    }
    dict.set(
        "StellaImageId",
        Object::String(key.into_bytes(), lopdf::StringFormat::Literal),
    );
    let id = rev.alloc();
    rev.put(
        id,
        &Object::Stream(Stream::new(dict, img.rgb.deflated().to_vec())),
    );
    id
}

/// Key in our font dictionaries that identifies the embedded file (viewers ignore unknown keys).
const FONT_ID_KEY: &[u8] = b"StellaFontId";

/// An object this tool already embedded in an earlier revision of the document, by its id key.
fn existing_object(pdf: &PdfDocument, key: &[u8], id: &str) -> Option<ObjectId> {
    pdf.doc.objects.iter().find_map(|(oid, obj)| {
        let d = match obj {
            Object::Dictionary(d) => d,
            Object::Stream(s) => &s.dict,
            _ => return None,
        };
        let v = d.get(key).ok()?.as_str().ok()?;
        (v == id.as_bytes()).then_some(*oid)
    })
}

fn real(v: f64) -> Object {
    Object::Real(v as f32)
}

fn embedded_font_object(rev: &mut Revision, pdf: &PdfDocument, f: &EmbeddedFont) -> ObjectId {
    if let Some(id) = existing_object(pdf, FONT_ID_KEY, &f.id) {
        return id;
    }
    let mut file = Dictionary::new();
    file.set("Length1", Object::Integer(f.data.len() as i64));
    file.set("Filter", name("FlateDecode"));
    let file_id = rev.alloc();
    rev.put(
        file_id,
        &Object::Stream(Stream::new(file, f.data.deflated().to_vec())),
    );

    let mut desc = Dictionary::new();
    desc.set("Type", name("FontDescriptor"));
    desc.set("FontName", name(&f.base_font));
    desc.set("Flags", Object::Integer(f.flags));
    desc.set(
        "FontBBox",
        Object::Array(f.bbox.iter().map(|v| real(*v)).collect()),
    );
    desc.set("ItalicAngle", real(f.italic_angle));
    desc.set("Ascent", real(f.ascent));
    desc.set("Descent", real(f.descent));
    desc.set("CapHeight", real(f.cap_height));
    desc.set("StemV", Object::Integer(80));
    desc.set("FontFile2", Object::Reference(file_id));
    let desc_id = rev.alloc();
    rev.put(desc_id, &Object::Dictionary(desc));

    let mut font = Dictionary::new();
    font.set("Type", name("Font"));
    font.set("Subtype", name("TrueType"));
    font.set("BaseFont", name(&f.base_font));
    font.set("Encoding", name("WinAnsiEncoding"));
    font.set("FirstChar", Object::Integer(f.first_char as i64));
    font.set(
        "LastChar",
        Object::Integer(f.first_char as i64 + f.widths.len() as i64 - 1),
    );
    font.set(
        "Widths",
        Object::Array(
            f.widths
                .iter()
                .map(|w| Object::Integer(*w as i64))
                .collect(),
        ),
    );
    font.set("FontDescriptor", Object::Reference(desc_id));
    font.set(
        "StellaFontId",
        Object::String(f.id.as_bytes().to_vec(), lopdf::StringFormat::Literal),
    );
    let font_id = rev.alloc();
    rev.put(font_id, &Object::Dictionary(font));
    font_id
}

pub(super) fn appearance_object(
    rev: &mut Revision,
    pdf: &PdfDocument,
    ap: &Appearance,
) -> ObjectId {
    let mut fonts = Dictionary::new();
    for f in &ap.fonts {
        let mut fd = Dictionary::new();
        fd.set("Type", name("Font"));
        fd.set("Subtype", name("Type1"));
        fd.set("BaseFont", name(&f.base_font));
        fd.set("Encoding", name("WinAnsiEncoding"));
        let id = rev.alloc();
        rev.put(id, &Object::Dictionary(fd));
        fonts.set(f.resource.as_str(), Object::Reference(id));
    }
    for f in &ap.embedded_fonts {
        let id = embedded_font_object(rev, pdf, f);
        fonts.set(f.resource.as_str(), Object::Reference(id));
    }
    let mut xobjects = Dictionary::new();
    for (res, img) in &ap.images {
        let id = image_object(rev, pdf, img);
        xobjects.set(res.as_str(), Object::Reference(id));
    }
    let mut resources = Dictionary::new();
    if !ap.fonts.is_empty() || !ap.embedded_fonts.is_empty() {
        resources.set("Font", Object::Dictionary(fonts));
    }
    if !ap.images.is_empty() {
        resources.set("XObject", Object::Dictionary(xobjects));
    }
    let mut dict = Dictionary::new();
    dict.set("Type", name("XObject"));
    dict.set("Subtype", name("Form"));
    dict.set(
        "BBox",
        Object::Array(vec![
            0.into(),
            0.into(),
            Object::Real(ap.width as f32),
            Object::Real(ap.height as f32),
        ]),
    );
    dict.set("Resources", Object::Dictionary(resources));
    let id = rev.alloc();
    rev.put(id, &Object::Stream(Stream::new(dict, ap.content.clone())));
    id
}
