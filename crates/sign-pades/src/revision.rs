//! Writes an incremental revision: new or modified objects, classic xref table with `/Prev`, and trailer.

use std::collections::BTreeMap;

use lopdf::{Dictionary, Object, ObjectId, StringFormat};
use sha2::{Digest, Sha256};

use crate::document::PdfDocument;
use crate::objects;

pub struct Revision {
    pub objects: BTreeMap<ObjectId, Vec<u8>>,
    pub next_id: u32,
}

impl Revision {
    pub fn new(pdf: &PdfDocument) -> Self {
        Self {
            objects: BTreeMap::new(),
            next_id: pdf.doc.max_id + 1,
        }
    }

    pub fn alloc(&mut self) -> ObjectId {
        let id = (self.next_id, 0);
        self.next_id += 1;
        id
    }

    pub fn put(&mut self, id: ObjectId, obj: &Object) {
        let mut body = Vec::new();
        objects::write(obj, &mut body);
        self.objects.insert(id, body);
    }

    pub fn put_raw(&mut self, id: ObjectId, body: Vec<u8>) {
        self.objects.insert(id, body);
    }
}

pub struct Written {
    pub bytes: Vec<u8>,
    /// Body offset of each object (after `N G obj\n`).
    pub body_offsets: BTreeMap<ObjectId, usize>,
}

/// Appends `rev` to `pdf`; `id_seed` derives the second `/ID`.
pub fn write(pdf: &PdfDocument, rev: &Revision, id_seed: &[u8]) -> Written {
    let mut out = pdf.bytes.clone();
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    let mut offsets: BTreeMap<u32, (usize, u16)> = BTreeMap::new();
    let mut body_offsets = BTreeMap::new();
    for (&(id, generation), body) in &rev.objects {
        offsets.insert(id, (out.len(), generation));
        out.extend_from_slice(format!("{id} {generation} obj\n").as_bytes());
        body_offsets.insert((id, generation), out.len());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\nendobj\n");
    }

    let xref_at = out.len();
    out.extend_from_slice(b"xref\n");
    let ids: Vec<u32> = offsets.keys().copied().collect();
    let mut i = 0;
    while i < ids.len() {
        let mut j = i;
        while j + 1 < ids.len() && ids[j + 1] == ids[j] + 1 {
            j += 1;
        }
        out.extend_from_slice(format!("{} {}\n", ids[i], j - i + 1).as_bytes());
        for id in &ids[i..=j] {
            let (off, generation) = offsets[id];
            out.extend_from_slice(format!("{off:010} {generation:05} n \n").as_bytes());
        }
        i = j + 1;
    }

    let mut trailer = Dictionary::new();
    trailer.set("Size", Object::Integer(rev.next_id as i64));
    if let Ok(root) = pdf.doc.trailer.get(b"Root") {
        trailer.set("Root", root.clone());
    }
    if let Ok(info) = pdf.doc.trailer.get(b"Info") {
        trailer.set("Info", info.clone());
    }
    let mut id_hash = Sha256::new();
    id_hash.update(&pdf.bytes);
    id_hash.update(id_seed);
    let new_id = id_hash.finalize()[..16].to_vec();
    let first_id = pdf
        .doc
        .trailer
        .get(b"ID")
        .ok()
        .and_then(|o| o.as_array().ok())
        .and_then(|a| a.first().cloned())
        .unwrap_or_else(|| Object::String(new_id.clone(), StringFormat::Hexadecimal));
    trailer.set(
        "ID",
        Object::Array(vec![
            first_id,
            Object::String(new_id, StringFormat::Hexadecimal),
        ]),
    );
    trailer.set("Prev", Object::Integer(pdf.doc.xref_start as i64));
    out.extend_from_slice(b"trailer\n");
    objects::dict(&trailer, &mut out);
    out.extend_from_slice(format!("\nstartxref\n{xref_at}\n%%EOF\n").as_bytes());
    Written {
        bytes: out,
        body_offsets,
    }
}
