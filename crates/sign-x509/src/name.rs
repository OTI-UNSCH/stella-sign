//! X.509 names as text, formatted like `cryptography`.

use x509_cert::der::asn1::ObjectIdentifier;
use x509_cert::der::{Tag, Tagged};
use x509_cert::name::Name;

/// Short names known to `cryptography` (`_NAMEOID_TO_NAME`); others print as numeric OID (e.g. `2.5.4.5=` for serialNumber).
fn short_name(oid: &ObjectIdentifier) -> Option<&'static str> {
    Some(match oid.to_string().as_str() {
        "2.5.4.3" => "CN",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.6" => "C",
        "2.5.4.9" => "STREET",
        "0.9.2342.19200300.100.1.25" => "DC",
        "0.9.2342.19200300.100.1.1" => "UID",
        _ => return None,
    })
}

/// Text value of an attribute; `None` if it is not a string.
pub fn attr_text(value: &x509_cert::der::Any) -> Option<String> {
    let bytes = value.value();
    match value.tag() {
        Tag::Utf8String
        | Tag::PrintableString
        | Tag::Ia5String
        | Tag::VisibleString
        | Tag::NumericString => Some(String::from_utf8_lossy(bytes).into_owned()),
        // T61String: Latin-1 in practice.
        Tag::TeletexString => Some(bytes.iter().map(|b| *b as char).collect()),
        Tag::BmpString => {
            let units: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_be_bytes(*c))
                .collect();
            Some(String::from_utf16_lossy(&units))
        }
        Tag::Application { .. } | Tag::ContextSpecific { .. } | Tag::Private { .. } => None,
        _ if value.tag().octet() == 0x1c => {
            // UniversalString (UTF-32BE)
            Some(
                bytes
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .filter_map(|c| char::from_u32(u32::from_be_bytes(*c)))
                    .collect(),
            )
        }
        _ => None,
    }
}

/// `cryptography`'s `_escape_dn_value`.
pub fn escape_value(val: &str) -> String {
    if val.is_empty() {
        return String::new();
    }
    let mut out = val
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('+', "\\+")
        .replace(',', "\\,")
        .replace(';', "\\;")
        .replace('<', "\\<")
        .replace('>', "\\>")
        .replace('\0', "\\00");
    if out.starts_with('#') || out.starts_with(' ') {
        out.insert(0, '\\');
    }
    if out.ends_with(' ') {
        out.pop();
        out.push_str("\\ ");
    }
    out
}

/// `Name.rfc4514_string()`: RDNs in reverse order joined by `,`; attributes of one RDN joined by `+`.
pub fn rfc4514(name: &Name) -> String {
    name.0
        .iter()
        .rev()
        .map(|rdn| {
            rdn.0
                .iter()
                .map(|atv| {
                    let key = short_name(&atv.oid)
                        .map(str::to_string)
                        .unwrap_or_else(|| atv.oid.to_string());
                    let value = match attr_text(&atv.value) {
                        Some(text) => escape_value(&text),
                        // Binary values: `#` + hex of the content (like `cryptography`).
                        None => format!("#{}", hex(atv.value.value())),
                    };
                    format!("{key}={value}")
                })
                .collect::<Vec<_>>()
                .join("+")
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// First text value of attribute `oid`, in encoding order (i.e. `get_attributes_for_oid(oid)[0].value`).
pub fn first_attr(name: &Name, oid: &str) -> Option<String> {
    name.0
        .iter()
        .flat_map(|rdn| rdn.0.iter())
        .find(|atv| atv.oid.to_string() == oid)
        .and_then(|atv| attr_text(&atv.value))
}

/// All text values of attribute `oid`.
pub fn all_attrs(name: &Name, oid: &str) -> Vec<String> {
    name.0
        .iter()
        .flat_map(|rdn| rdn.0.iter())
        .filter(|atv| atv.oid.to_string() == oid)
        .filter_map(|atv| attr_text(&atv.value))
        .collect()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub const OID_CN: &str = "2.5.4.3";
pub const OID_SERIAL_NUMBER: &str = "2.5.4.5";
pub const OID_O: &str = "2.5.4.10";

// asn1crypto's `Name.human_friendly` (what list_document_signatures returns)

const HUMAN: &[(&str, &str)] = &[
    ("2.5.4.3", "Common Name"),
    ("2.5.4.4", "Surname"),
    ("2.5.4.5", "Serial Number"),
    ("2.5.4.6", "Country"),
    ("2.5.4.7", "Locality"),
    ("2.5.4.8", "State/Province"),
    ("2.5.4.9", "Street Address"),
    ("2.5.4.10", "Organization"),
    ("2.5.4.11", "Organizational Unit"),
    ("2.5.4.12", "Title"),
    ("2.5.4.15", "Business Category"),
    ("2.5.4.17", "Postal Code"),
    ("2.5.4.20", "Telephone Number"),
    ("2.5.4.41", "Name"),
    ("2.5.4.42", "Given Name"),
    ("2.5.4.43", "Initials"),
    ("2.5.4.44", "Generation Qualifier"),
    ("2.5.4.45", "Unique Identifier"),
    ("2.5.4.46", "DN Qualifier"),
    ("2.5.4.65", "Pseudonym"),
    ("2.5.4.97", "Organization Identifier"),
    ("2.23.133.2.1", "TPM Manufacturer"),
    ("2.23.133.2.2", "TPM Model"),
    ("2.23.133.2.3", "TPM Version"),
    ("2.23.133.2.4", "Platform Manufacturer"),
    ("2.23.133.2.5", "Platform Model"),
    ("2.23.133.2.6", "Platform Version"),
    ("1.2.840.113549.1.9.1", "Email Address"),
    ("1.3.6.1.4.1.311.60.2.1.1", "Incorporation Locality"),
    ("1.3.6.1.4.1.311.60.2.1.2", "Incorporation State/Province"),
    ("1.3.6.1.4.1.311.60.2.1.3", "Incorporation Country"),
    ("0.9.2342.19200300.100.1.1", "User ID"),
    ("0.9.2342.19200300.100.1.25", "Domain Component"),
    ("0.2.262.1.10.7.20", "Name Distinguisher"),
];

/// Field value: asn1crypto nests lists when an attribute repeats.
enum Humanized {
    One(String),
    Many(Vec<Humanized>),
}

impl Humanized {
    fn text(&self) -> String {
        match self {
            Self::One(s) => s.clone(),
            // `_recursive_humanize`: list in reverse order, joined by ", ".
            Self::Many(v) => v
                .iter()
                .rev()
                .map(Self::text)
                .collect::<Vec<_>>()
                .join(", "),
        }
    }
}

/// asn1crypto's `Name.human_friendly`.
pub fn human_friendly(name: &Name) -> String {
    let mut data: Vec<(String, Humanized)> = Vec::new();
    let mut last_field = String::new();
    for atv in name.0.iter().flat_map(|rdn| rdn.0.iter()) {
        let oid = atv.oid.to_string();
        let field = HUMAN
            .iter()
            .find(|(o, _)| *o == oid)
            .map(|(_, f)| f.to_string())
            .unwrap_or(oid);
        let value = attr_text(&atv.value).unwrap_or_else(|| hex(atv.value.value()));
        last_field = field.clone();
        match data.iter_mut().find(|(k, _)| *k == field) {
            // `data[f] = [data[f]]; data[f].append(v)`
            Some((_, existing)) => {
                let prev = std::mem::replace(existing, Humanized::Many(Vec::new()));
                *existing = Humanized::Many(vec![prev, Humanized::One(value)]);
            }
            None => data.push((field, Humanized::One(value))),
        }
    }
    let mut parts: Vec<String> = data
        .iter()
        .map(|(k, v)| format!("{k}: {}", v.text()))
        .collect();
    if last_field == "Country" {
        parts.reverse();
    }
    let sep = if parts.iter().any(|p| p.contains(',')) {
        "; "
    } else {
        ", "
    };
    parts.reverse();
    parts.join(sep)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escape_like_cryptography() {
        assert_eq!(escape_value("a,b+c"), "a\\,b\\+c");
        assert_eq!(escape_value("#x"), "\\#x");
        assert_eq!(escape_value(" x "), "\\ x\\ ");
        assert_eq!(escape_value("a=b"), "a=b");
        assert_eq!(escape_value("q\"<>;\\"), "q\\\"\\<\\>\\;\\\\");
    }
}
