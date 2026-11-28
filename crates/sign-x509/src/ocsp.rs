//! OCSP (RFC 6960) and CRL (RFC 5280): request, parsing and verification.

use sha1::{Digest, Sha1};

use crate::ParsedCert;
use crate::der::{Tlv, children, null, octets, oid, read, seq, time_value as time, uint};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Good,
    /// Revoked at this instant (Unix seconds).
    Revoked(i64),
    Unknown,
}

fn oid_of(t: &Tlv<'_>) -> String {
    let b = t.content;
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

/// `CertID` with SHA-1 (the one every responder accepts).
fn cert_id(cert: &ParsedCert, issuer: &ParsedCert) -> Vec<u8> {
    seq(&[
        seq(&[oid("1.3.14.3.2.26"), null()]),
        octets(&Sha1::digest(issuer.subject_der())),
        octets(&Sha1::digest(issuer.public_key_bits())),
        uint(cert.serial_bytes_raw()),
    ])
}

/// `OCSPRequest` for a certificate.
pub fn request(cert: &ParsedCert, issuer: &ParsedCert) -> Vec<u8> {
    seq(&[seq(&[seq(&[seq(&[cert_id(cert, issuer)])])])])
}

/// Parses an `OCSPResponse` and returns `cert`'s status if signed by its issuer or a responder it authorized.
pub fn parse_response(
    resp: &[u8],
    cert: &ParsedCert,
    issuer: &ParsedCert,
) -> Result<(Status, Vec<u8>), String> {
    let top = children(read(resp).ok_or("respuesta OCSP ilegible")?.0.content)
        .ok_or("respuesta OCSP ilegible")?;
    if top.first().map(|t| t.content) != Some(&[0][..]) {
        return Err(format!(
            "el respondedor OCSP devolvió el estado {:?}",
            top.first().map(|t| t.content)
        ));
    }
    let bytes = children(top.get(1).ok_or("OCSP sin responseBytes")?.content)
        .and_then(|c| c.into_iter().next())
        .ok_or("OCSP sin responseBytes")?;
    let rb = children(bytes.content).ok_or("responseBytes ilegible")?;
    let basic_der = rb
        .get(1)
        .ok_or("OCSP sin BasicOCSPResponse")?
        .content
        .to_vec();
    let basic = children(
        read(&basic_der)
            .ok_or("BasicOCSPResponse ilegible")?
            .0
            .content,
    )
    .ok_or("BasicOCSPResponse ilegible")?;
    let (tbs, sig_alg, sig) = (
        basic.first().ok_or("sin tbsResponseData")?,
        basic.get(1).ok_or("sin algoritmo")?,
        basic.get(2).ok_or("sin firma")?,
    );
    let sig_oid = children(sig_alg.content)
        .and_then(|a| a.first().map(oid_of))
        .unwrap_or_default();
    let sig_bytes = sig.content.get(1..).unwrap_or_default(); // BIT STRING: without the unused-bits byte

    // Signer: the issuer, or an included cert it issued with the OCSPSigning EKU.
    let mut signers = vec![issuer.clone()];
    if let Some(certs) = basic
        .get(3)
        .filter(|t| t.tag == 0xa0)
        .and_then(|t| children(t.content))
        .and_then(|c| c.into_iter().next())
        .and_then(|s| children(s.content))
    {
        signers.extend(
            certs
                .iter()
                .filter_map(|c| ParsedCert::from_der(c.raw).ok())
                .filter(|c| c.has_ocsp_signing_eku() && c.is_issued_by(issuer)),
        );
    }
    if !signers
        .iter()
        .any(|s| crate::verify::verify_data(&s.spki_der(), &sig_oid, tbs.raw, sig_bytes))
    {
        return Err("la firma de la respuesta OCSP no es válida".into());
    }

    // ResponseData: [0] version?, responderID, producedAt, responses, ...
    let rd = children(tbs.content).ok_or("ResponseData ilegible")?;
    let responses = rd
        .iter()
        .find(|t| {
            t.tag == 0x30
                && children(t.content).is_some_and(|c| c.first().is_some_and(|x| x.tag == 0x30))
        })
        .ok_or("OCSP sin respuestas")?;
    let serial = uint(cert.serial_bytes_raw());
    for single in children(responses.content).unwrap_or_default() {
        let parts = children(single.content).unwrap_or_default();
        let Some(id) = parts.first() else { continue };
        if !children(id.content)
            .is_some_and(|f| f.get(3).is_some_and(|s| s.raw == serial.as_slice()))
        {
            continue;
        }
        let status = match parts.get(1).map(|t| t.tag) {
            Some(0x80) => Status::Good,
            Some(0xa1) => Status::Revoked(
                children(parts[1].content)
                    .and_then(|r| r.first().and_then(time))
                    .unwrap_or(0),
            ),
            _ => Status::Unknown,
        };
        return Ok((status, resp.to_vec()));
    }
    Err("la respuesta OCSP no incluye este certificado".into())
}

/// Parses a CRL signed by `issuer` and returns `cert`'s status.
pub fn crl_status(crl: &[u8], cert: &ParsedCert, issuer: &ParsedCert) -> Result<Status, String> {
    let list = children(read(crl).ok_or("CRL ilegible")?.0.content).ok_or("CRL ilegible")?;
    let (tbs, sig_alg, sig) = (
        list.first().ok_or("CRL sin tbsCertList")?,
        list.get(1).ok_or("CRL sin algoritmo")?,
        list.get(2).ok_or("CRL sin firma")?,
    );
    let sig_oid = children(sig_alg.content)
        .and_then(|a| a.first().map(oid_of))
        .unwrap_or_default();
    if !crate::verify::verify_data(
        &issuer.spki_der(),
        &sig_oid,
        tbs.raw,
        sig.content.get(1..).unwrap_or_default(),
    ) {
        return Err("la firma de la CRL no es válida".into());
    }
    let fields = children(tbs.content).ok_or("tbsCertList ilegible")?;
    // version?, signature, issuer, thisUpdate, nextUpdate?, revokedCertificates?, [0] ext?
    let serial = uint(cert.serial_bytes_raw());
    for f in fields.iter().filter(|t| t.tag == 0x30) {
        let Some(entries) = children(f.content) else {
            continue;
        };
        for e in entries.iter().filter(|e| e.tag == 0x30) {
            let parts = children(e.content).unwrap_or_default();
            if parts.first().is_some_and(|s| s.raw == serial.as_slice()) {
                return Ok(Status::Revoked(parts.get(1).and_then(time).unwrap_or(0)));
            }
        }
    }
    Ok(Status::Good)
}
