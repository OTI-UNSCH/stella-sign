//! Reads CMS `SignedData` (PDF signatures and timestamp tokens).

use sign_x509::verify::{self, Hash};

use crate::der::{Tlv, children, read};

const OID_MESSAGE_DIGEST: &[u8] = &[
    0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04,
];
const OID_TIMESTAMP_TOKEN: &[u8] = &[
    0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x0e,
];

/// DER OID (`06 len ...`) → dotted text.
pub fn oid_text(tlv: &Tlv<'_>) -> String {
    let b = tlv.content;
    if b.is_empty() {
        return String::new();
    }
    let mut arcs = vec![(b[0] / 40) as u64, (b[0] % 40) as u64];
    let mut acc = 0u64;
    for &x in &b[1..] {
        acc = (acc << 7) | (x & 0x7f) as u64;
        if x & 0x80 == 0 {
            arcs.push(acc);
            acc = 0;
        }
    }
    arcs.iter()
        .map(u64::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

#[derive(Debug, Clone)]
pub struct SignerData {
    pub digest: Option<Hash>,
    /// `SignedAttributes` re-encoded as a SET (what was signed).
    pub signed_attrs: Option<Vec<u8>>,
    pub message_digest: Option<Vec<u8>>,
    pub signature_alg: String,
    pub signature: Vec<u8>,
    /// `issuerAndSerialNumber` in DER.
    pub sid: Vec<u8>,
    pub timestamp_token: Option<Vec<u8>>,
}

#[derive(Debug, Clone)]
pub struct SignedData {
    pub certificates: Vec<Vec<u8>>,
    /// eContent (for timestamp tokens).
    pub content: Option<Vec<u8>>,
    pub signer: SignerData,
}

fn attr_value<'a>(attrs: &'a [Tlv<'a>], oid: &[u8]) -> Option<Tlv<'a>> {
    attrs.iter().find_map(|a| {
        let parts = children(a.content)?;
        (parts.first()?.raw == oid)
            .then(|| children(parts.get(1)?.content).and_then(|v| v.into_iter().next()))
            .flatten()
    })
}

pub fn parse_signed_data(contents: &[u8]) -> Option<SignedData> {
    let (ci, _) = read(contents)?;
    let ci = children(ci.content)?;
    let sd = read(ci.get(1)?.content)?.0;
    let sd = children(sd.content)?;
    // SEQ { version, digestAlgorithms, encapContentInfo, [0] certs?, [1] crls?, signerInfos }
    let encap = children(sd.get(2)?.content)?;
    let content = encap
        .get(1)
        .and_then(|e| read(e.content))
        .map(|(o, _)| o.content.to_vec());
    let certificates = sd
        .iter()
        .find(|t| t.tag == 0xa0)
        .and_then(|t| children(t.content))
        .map(|c| c.iter().map(|t| t.raw.to_vec()).collect())
        .unwrap_or_default();
    let infos = sd.last().filter(|t| t.tag == 0x31)?;
    let si = children(children(infos.content)?.first()?.content)?;
    // SignerInfo: version, sid, digestAlg, [0] signedAttrs?, sigAlg, signature, [1] unsignedAttrs?
    let mut i = 2;
    let digest = children(si.get(i)?.content)
        .and_then(|a| a.first().map(oid_text))
        .and_then(|o| Hash::from_digest_oid(&o));
    i += 1;
    let (signed_attrs, message_digest) = match si.get(i) {
        Some(t) if t.tag == 0xa0 => {
            i += 1;
            let attrs = children(t.content)?;
            let md = attr_value(&attrs, OID_MESSAGE_DIGEST).map(|v| v.content.to_vec());
            (Some(crate::der::tlv(0x31, t.content)), md)
        }
        _ => (None, None),
    };
    let signature_alg = children(si.get(i)?.content)
        .and_then(|a| a.first().map(oid_text))
        .unwrap_or_default();
    let signature = si.get(i + 1)?.content.to_vec();
    let timestamp_token = si
        .get(i + 2)
        .filter(|t| t.tag == 0xa1)
        .and_then(|t| children(t.content))
        .and_then(|attrs| attr_value(&attrs, OID_TIMESTAMP_TOKEN).map(|v| v.raw.to_vec()));
    Some(SignedData {
        certificates,
        content,
        signer: SignerData {
            digest,
            signed_attrs,
            message_digest,
            signature_alg,
            signature,
            sid: si.get(1)?.raw.to_vec(),
            timestamp_token,
        },
    })
}

impl SignedData {
    /// Signer certificate (the one matching `sid`, else the first).
    pub fn signer_certificate(&self) -> Option<&Vec<u8>> {
        let parts = read(&self.signer.sid).and_then(|(t, _)| children(t.content));
        let matches = |c: &Vec<u8>| {
            parts.as_ref().is_some_and(|p| {
                p.len() == 2 && p.iter().all(|x| c.windows(x.raw.len()).any(|w| w == x.raw))
            })
        };
        self.certificates
            .iter()
            .find(|c| matches(c))
            .or(self.certificates.first())
    }

    /// Verifies the `SignerInfo` signature; with signed attrs, `messageDigest` must equal `content_digest`.
    pub fn verify(&self, spki: &[u8], content_digest: &[u8]) -> (bool, bool) {
        let s = &self.signer;
        let Some(hash) = s.digest else {
            return (false, false);
        };
        let (intact, signed_bytes) = match (&s.signed_attrs, &s.message_digest) {
            (Some(attrs), Some(md)) => (md.as_slice() == content_digest, attrs.clone()),
            (None, _) => {
                return (
                    true,
                    verify::verify_digest(spki, hash, content_digest, &s.signature),
                );
            }
            _ => return (false, false),
        };
        // rsaEncryption/ecPublicKey use the SignerInfo hash; combined algorithms use their own.
        let sig_hash = Hash::from_signature_oid(&s.signature_alg).unwrap_or(hash);
        (
            intact,
            verify::verify_digest(
                spki,
                sig_hash,
                &sig_hash.digest(&signed_bytes),
                &s.signature,
            ),
        )
    }
}

/// Verified data of a `TimeStampToken`.
#[derive(Debug, Clone)]
pub struct TimestampInfo {
    /// `genTime` in Unix seconds (UTC).
    pub time: i64,
    pub tsa_certificate: Option<Vec<u8>>,
    pub certificates: Vec<Vec<u8>>,
}

/// Verifies an RFC 3161 token: its signature (with the embedded cert) and that `messageImprint` hashes `signature_value`.
pub fn verify_timestamp(token: &[u8], signature_value: &[u8]) -> Result<TimestampInfo, String> {
    let sd = parse_signed_data(token).ok_or("token de sello de tiempo ilegible")?;
    let tst = sd.content.clone().ok_or("token sin TSTInfo")?;
    let info =
        children(read(&tst).ok_or("TSTInfo ilegible")?.0.content).ok_or("TSTInfo ilegible")?;
    // TSTInfo: version, policy, messageImprint, serialNumber, genTime, ...
    let imprint = children(info.get(2).ok_or("sin messageImprint")?.content)
        .ok_or("messageImprint ilegible")?;
    let alg = children(imprint[0].content)
        .and_then(|a| a.first().map(oid_text))
        .and_then(|o| Hash::from_digest_oid(&o))
        .ok_or("hash del sello no soportado")?;
    if imprint.get(1).map(|t| t.content) != Some(alg.digest(signature_value).as_slice()) {
        return Err("el sello de tiempo no corresponde a esta firma".into());
    }
    let time =
        generalized_time(info.get(4).ok_or("sin genTime")?.content).ok_or("genTime inválido")?;
    let tsa = sd.signer_certificate().cloned();
    let cert = tsa
        .as_ref()
        .and_then(|c| sign_x509::ParsedCert::from_der(c).ok())
        .ok_or("el token no trae el certificado de la TSA")?;
    let hash = sd.signer.digest.ok_or("hash del token no soportado")?;
    let (intact, valid) = sd.verify(&cert.spki_der(), &hash.digest(&tst));
    if !(intact && valid) {
        return Err("la firma del sello de tiempo no es válida".into());
    }
    Ok(TimestampInfo {
        time,
        tsa_certificate: tsa,
        certificates: sd.certificates,
    })
}

/// `YYYYMMDDHHMMSS[.fff]Z` → Unix seconds.
pub fn generalized_time(b: &[u8]) -> Option<i64> {
    crate::der::time_value(&Tlv {
        tag: 0x18,
        content: b,
        raw: b,
    })
}
