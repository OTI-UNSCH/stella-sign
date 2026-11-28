//! Parsed certificate with the accessors the stores use.

mod chain;

use sha1::{Digest, Sha1};
use sign_domain::{DomainError, Result};
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};
use x509_cert::ext::pkix::{BasicConstraints, ExtendedKeyUsage, KeyUsage, KeyUsages};

use crate::der_util::trim_to_valid_der;
use crate::name::{self, OID_CN};

const OID_BASIC_CONSTRAINTS: &str = "2.5.29.19";
const OID_KEY_USAGE: &str = "2.5.29.15";
const OID_EXT_KEY_USAGE: &str = "2.5.29.37";
const OID_EKU_CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";
const OID_RSA: &str = "1.2.840.113549.1.1.1";
const OID_EC: &str = "1.2.840.10045.2.1";
const OID_P256: &str = "1.2.840.10045.3.1.7";
const OID_P384: &str = "1.3.132.0.34";

/// Certificate public key type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    Rsa,
    EcP256,
    EcP384,
    Other,
}

#[derive(Debug, Clone)]
pub struct ParsedCert {
    pub cert: Certificate,
    /// Exact certificate DER (already trimmed if it had padding).
    pub der: Vec<u8>,
}

impl ParsedCert {
    /// Parses DER; on failure retries after trimming trailing padding (DNIe APDU reads).
    pub fn from_der(data: &[u8]) -> Result<Self> {
        if let Ok(cert) = Certificate::from_der(data) {
            return Ok(Self {
                cert,
                der: data.to_vec(),
            });
        }
        let trimmed = trim_to_valid_der(data);
        Certificate::from_der(trimmed)
            .map(|cert| Self {
                cert,
                der: trimmed.to_vec(),
            })
            .map_err(|e| DomainError::internal(format!("certificado X.509 inválido: {e}")))
    }

    pub fn subject_rfc4514(&self) -> String {
        name::rfc4514(&self.cert.tbs_certificate.subject)
    }

    pub fn issuer_rfc4514(&self) -> String {
        name::rfc4514(&self.cert.tbs_certificate.issuer)
    }

    pub fn subject_human(&self) -> String {
        name::human_friendly(&self.cert.tbs_certificate.subject)
    }

    pub fn issuer_human(&self) -> String {
        name::human_friendly(&self.cert.tbs_certificate.issuer)
    }

    pub fn issuer_der(&self) -> Vec<u8> {
        self.cert
            .tbs_certificate
            .issuer
            .to_der()
            .unwrap_or_default()
    }

    pub fn subject_der(&self) -> Vec<u8> {
        self.cert
            .tbs_certificate
            .subject
            .to_der()
            .unwrap_or_default()
    }

    pub fn subject_attr(&self, oid: &str) -> Option<String> {
        name::first_attr(&self.cert.tbs_certificate.subject, oid)
    }

    pub fn issuer_attrs(&self, oid: &str) -> Vec<String> {
        name::all_attrs(&self.cert.tbs_certificate.issuer, oid)
    }

    /// CN, or the RFC 4514 subject if there is no CN (like 1.x).
    pub fn common_name(&self) -> String {
        self.subject_attr(OID_CN)
            .unwrap_or_else(|| self.subject_rfc4514())
    }

    fn serial_bytes(&self) -> &[u8] {
        self.cert.tbs_certificate.serial_number.as_bytes()
    }

    /// `format(serial, "x")`.
    pub fn serial_hex(&self) -> String {
        let hex = name::hex(self.serial_bytes());
        let trimmed = hex.trim_start_matches('0');
        if trimmed.is_empty() {
            "0".into()
        } else {
            trimmed.into()
        }
    }

    /// `str(serial)`.
    pub fn serial_decimal(&self) -> String {
        to_decimal(self.serial_bytes())
    }

    pub fn not_before(&self) -> i64 {
        self.cert
            .tbs_certificate
            .validity
            .not_before
            .to_unix_duration()
            .as_secs() as i64
    }

    pub fn not_after(&self) -> i64 {
        self.cert
            .tbs_certificate
            .validity
            .not_after
            .to_unix_duration()
            .as_secs() as i64
    }

    pub fn is_valid_at(&self, unix: i64) -> bool {
        self.not_before() <= unix && unix <= self.not_after()
    }

    fn extension<T: for<'a> Decode<'a>>(&self, oid: &str) -> Option<T> {
        self.cert
            .tbs_certificate
            .extensions
            .as_ref()?
            .iter()
            .find(|e| e.extn_id.to_string() == oid)
            .and_then(|e| T::from_der(e.extn_value.as_bytes()).ok())
    }

    pub fn is_ca(&self) -> bool {
        self.extension::<BasicConstraints>(OID_BASIC_CONSTRAINTS)
            .is_some_and(|bc| bc.ca)
    }

    /// `None` if there is no Key Usage extension.
    pub fn key_usage_allows_signing(&self) -> Option<bool> {
        self.extension::<KeyUsage>(OID_KEY_USAGE).map(|ku| {
            ku.0.contains(KeyUsages::DigitalSignature) || ku.0.contains(KeyUsages::NonRepudiation)
        })
    }

    pub fn has_code_signing_eku(&self) -> bool {
        self.extension::<ExtendedKeyUsage>(OID_EXT_KEY_USAGE)
            .is_some_and(|eku| {
                eku.0
                    .iter()
                    .any(|oid| oid.to_string() == OID_EKU_CODE_SIGNING)
            })
    }

    pub fn sha1_hex(&self) -> String {
        name::hex(&Sha1::digest(&self.der))
    }

    pub fn key_kind(&self) -> KeyKind {
        let alg = &self.cert.tbs_certificate.subject_public_key_info.algorithm;
        match alg.oid.to_string().as_str() {
            OID_RSA => KeyKind::Rsa,
            OID_EC => match alg
                .parameters
                .as_ref()
                .and_then(|p| p.decode_as::<x509_cert::der::asn1::ObjectIdentifier>().ok())
            {
                Some(curve) if curve.to_string() == OID_P256 => KeyKind::EcP256,
                Some(curve) if curve.to_string() == OID_P384 => KeyKind::EcP384,
                _ => KeyKind::Other,
            },
            _ => KeyKind::Other,
        }
    }

    /// `subjectPublicKeyInfo` in DER.
    pub fn spki_der(&self) -> Vec<u8> {
        self.cert
            .tbs_certificate
            .subject_public_key_info
            .to_der()
            .unwrap_or_default()
    }

    /// `cryptography`'s `cert.signature_hash_algorithm.name`, or "unknown".
    pub fn signature_hash_name(&self) -> String {
        let alg = &self.cert.signature_algorithm;
        let name = match alg.oid.to_string().as_str() {
            "1.2.840.113549.1.1.4" => "md5",
            "1.2.840.113549.1.1.5" | "1.2.840.10045.4.1" | "1.3.14.3.2.29" => "sha1",
            "1.2.840.113549.1.1.14" | "1.2.840.10045.4.3.1" => "sha224",
            "1.2.840.113549.1.1.11" | "1.2.840.10045.4.3.2" => "sha256",
            "1.2.840.113549.1.1.12" | "1.2.840.10045.4.3.3" => "sha384",
            "1.2.840.113549.1.1.13" | "1.2.840.10045.4.3.4" => "sha512",
            "1.2.840.113549.1.1.10" => return pss_hash(alg.parameters.as_ref()),
            _ => "unknown",
        };
        name.into()
    }
}

/// RSASSA-PSS: hash from the parameters (SHA-1 by default, RFC 4055).
fn pss_hash(params: Option<&x509_cert::der::Any>) -> String {
    // RSASSA-PSS-params ::= SEQUENCE { hashAlgorithm [0] AlgorithmIdentifier DEFAULT sha1, ... }
    let Some(bytes) = params.and_then(|p| p.to_der().ok()) else {
        return "sha1".into();
    };
    for (oid, name) in [
        (
            [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01],
            "sha256",
        ),
        (
            [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02],
            "sha384",
        ),
        (
            [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03],
            "sha512",
        ),
    ] {
        if bytes.windows(oid.len()).any(|w| w == oid) {
            return name.into();
        }
    }
    "sha1".into()
}

/// Unsigned big-endian integer → decimal (serials can be 20 bytes).
pub fn to_decimal(be: &[u8]) -> String {
    let mut digits: Vec<u8> = vec![0];
    for &byte in be {
        let mut carry = byte as u32;
        for d in digits.iter_mut() {
            let v = *d as u32 * 256 + carry;
            *d = (v % 10) as u8;
            carry = v / 10;
        }
        while carry > 0 {
            digits.push((carry % 10) as u8);
            carry /= 10;
        }
    }
    while digits.len() > 1 && *digits.last().unwrap() == 0 {
        digits.pop();
    }
    digits.iter().rev().map(|d| (b'0' + d) as char).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal() {
        assert_eq!(to_decimal(&[0x10, 0x01]), "4097");
        assert_eq!(to_decimal(&[0x00]), "0");
        assert_eq!(to_decimal(&[0x00, 0xff]), "255");
        assert_eq!(
            to_decimal(&[0x05, 0x7d, 0x6f, 0x2d, 0x4f, 0x0c, 0x7b, 0x8f, 0x27, 0x96]),
            "25925686569789113182102"
        );
    }
}
