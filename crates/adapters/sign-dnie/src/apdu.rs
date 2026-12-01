//! DNIe APDU commands (version, certificate read and signing).

use sign_domain::model::DigestAlgorithm;
use sign_domain::{DomainError, Result};
use tracing::{debug, info, warn};

/// Channel to the card; `transmit` returns (data, SW).
pub trait CardTransport {
    fn atr(&self) -> Vec<u8>;
    fn transmit(&mut self, apdu: &[u8]) -> Result<(Vec<u8>, u16)>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnieVersion {
    Unknown,
    V1,
    V2,
    V3,
}

pub const ATR_V1: &[u8] = &[
    0x3b, 0xdd, 0x18, 0x00, 0x81, 0x31, 0xfe, 0x45, 0x80, 0xf9, 0xa0, 0x00, 0x00, 0x00, 0x77, 0x01,
    0x00, 0x70, 0x0a, 0x90, 0x00, 0x8b,
];
pub const ATR_V2: &[u8] = &[
    0x3b, 0xdc, 0x18, 0xff, 0x81, 0x91, 0xfe, 0x1f, 0xc3, 0x80, 0x73, 0xc8, 0x21, 0x13, 0x66, 0x05,
    0x03, 0x63, 0x51, 0x00, 0x02, 0x50,
];
const ATR_V2B: &[u8] = &[0x3b, 0x80, 0x80, 0x01, 0x01];
pub const ATR_V3: &[u8] = &[
    0x3b, 0xdf, 0x96, 0x00, 0x81, 0x31, 0xfe, 0x45, 0x80, 0x73, 0x84, 0x21, 0xe0, 0x55, 0x69, 0x78,
    0x54, 0x00, 0x01, 0x83, 0x0f, 0x90, 0x00, 0xf9,
];
const AID_GENERIC: &[u8] = &[
    0xe8, 0x28, 0xbd, 0x08, 0x0f, 0xd2, 0x50, 0x47, 0x65, 0x6e, 0x65, 0x72, 0x69, 0x63,
];

/// DNIe 3.0 (IDEMIA IAS applet), from RENIEC's "Manual Comandos APDUs" for the new card.
const AID_IAS: &[u8] = &[
    0xa0, 0x00, 0x00, 0x00, 0x77, 0x03, 0x0c, 0x60, 0x00, 0x00, 0x00, 0xfe, 0x00, 0x00, 0x05, 0x00,
];
/// Signing certificate file (CE81 authentication, CE83 encryption).
const V3_SIGNING_CERT: [u8; 2] = [0xce, 0x82];
/// The PIN ("PIN Auth") protecting the three private keys.
const V3_PIN_REF: u8 = 0x03;
/// MSE SET DST: signing private key 0x82, algorithm 0x42 (RSA PKCS#1 v1.5 with SHA-256; the
/// card builds the DigestInfo).
const V3_MSE_SIGN: &[u8] = &[0x84, 0x01, 0x82, 0x80, 0x01, 0x42];

/// Shown to the user (`/v1/certificates` notice) when a DNIe 3.0 refuses the commands without a
/// secure channel (PACE with the CAN), which this agent does not open.
pub const DNIE_V3_UNSUPPORTED: &str = "Este DNIe 3.0 pide un canal seguro que este agente todavía \
     no puede abrir en macOS ni Linux. Firme en Windows con el controlador de RENIEC, o con un \
     certificado digital instalado en el equipo.";

pub fn detect_version(atr: &[u8]) -> DnieVersion {
    match atr {
        a if a == ATR_V1 => DnieVersion::V1,
        a if a == ATR_V2 || a == ATR_V2B => DnieVersion::V2,
        a if a == ATR_V3 => DnieVersion::V3,
        a if a.len() >= 21 && a[20] == 0x03 => DnieVersion::V3,
        _ => DnieVersion::Unknown,
    }
}

fn check(card: &mut dyn CardTransport, apdu: &[u8], label: &str) -> Result<()> {
    let (_, sw) = card.transmit(apdu)?;
    if sw != 0x9000 {
        return Err(DomainError::internal(format!("{label} falló: SW={sw:04X}")));
    }
    Ok(())
}

/// SW of "security status not satisfied" and secure-messaging errors: the card wants PACE.
fn needs_secure_channel(sw: u16) -> bool {
    matches!(sw, 0x6982 | 0x6987 | 0x6988)
}

/// Like `check`, but a secure-channel refusal becomes `UnsupportedCard` (shown to the user).
fn check_v3(card: &mut dyn CardTransport, apdu: &[u8], label: &str) -> Result<()> {
    let (_, sw) = card.transmit(apdu)?;
    match sw {
        0x9000 => Ok(()),
        sw if needs_secure_channel(sw) => {
            warn!("DNIe 3.0: {label} rechazado ({sw:04X}), pide canal seguro");
            Err(DomainError::unsupported_card(DNIE_V3_UNSUPPORTED))
        }
        sw => Err(DomainError::internal(format!("{label} falló: SW={sw:04X}"))),
    }
}

/// Selects the IAS applet and the PKI application inside it.
fn select_v3_pki(card: &mut dyn CardTransport) -> Result<()> {
    let ias = [&[0x00, 0xa4, 0x04, 0x0c, AID_IAS.len() as u8][..], AID_IAS].concat();
    check_v3(card, &ias, "SELECT IAS")?;
    let pki = [
        &[0x00, 0xa4, 0x04, 0x0c, AID_GENERIC.len() as u8][..],
        AID_GENERIC,
    ]
    .concat();
    check_v3(card, &pki, "SELECT PKI")
}

/// Total length of a DER element from its header (`None` if it is not complete yet).
fn der_len(b: &[u8]) -> Option<usize> {
    let first = *b.get(1)? as usize;
    if first < 0x80 {
        return Some(2 + first);
    }
    let n = first & 0x7f;
    if n == 0 || n > 3 || b.len() < 2 + n {
        return None;
    }
    Some(
        2 + n
            + b[2..2 + n]
                .iter()
                .fold(0, |acc, &x| (acc << 8) | x as usize),
    )
}

/// READ BINARY in 255-byte blocks until the certificate's DER length or "end of file" (6282,
/// which still carries the last block).
fn read_binary_v3(card: &mut dyn CardTransport) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let off = out.len();
        if off > 0x7fff {
            return Err(DomainError::internal("Certificado demasiado grande"));
        }
        let (data, sw) = card.transmit(&[0x00, 0xb0, (off >> 8) as u8, off as u8, 0xff])?;
        match sw {
            0x9000 | 0x6282 => out.extend(&data),
            sw if needs_secure_channel(sw) => {
                return Err(DomainError::unsupported_card(DNIE_V3_UNSUPPORTED));
            }
            // Reading past the end of the file.
            0x6b00 if off > 0 => break,
            sw => {
                return Err(DomainError::internal(format!(
                    "READ BINARY falló: SW={sw:04X}"
                )));
            }
        }
        let complete = der_len(&out).is_some_and(|n| out.len() >= n);
        if sw == 0x6282 || data.is_empty() || complete {
            break;
        }
    }
    Ok(out)
}

fn select_aid_apdu() -> Vec<u8> {
    [
        &[0x00, 0xa4, 0x04, 0x00, AID_GENERIC.len() as u8][..],
        AID_GENERIC,
    ]
    .concat()
}

/// READ BINARY in 255-byte blocks (DNIe V1).
fn read_binary(card: &mut dyn CardTransport) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let off = out.len();
        let (data, sw) = card.transmit(&[0x00, 0xb0, (off >> 8) as u8, off as u8, 0xff])?;
        if sw != 0x9000 {
            break;
        }
        let n = data.len();
        out.extend(data);
        if n < 255 {
            break;
        }
    }
    Ok(out)
}

/// READ RECORD with the offset in TLV 0x54 (DNIe V2); each response wraps the block with a 3-byte header and 1-byte trailer.
fn read_records(card: &mut dyn CardTransport) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let off = out.len();
        let apdu = [
            0x00,
            0xb1,
            0x00,
            0x00,
            0x04,
            0x54,
            0x02,
            (off >> 8) as u8,
            off as u8,
            0xff,
        ];
        let (data, sw) = card.transmit(&apdu)?;
        if sw == 0x6b00 || data.len() < 5 {
            break;
        }
        out.extend_from_slice(&data[3..data.len() - 1]);
        if sw == 0x6282 {
            break;
        }
    }
    Ok(out)
}

pub fn read_certificate(card: &mut dyn CardTransport, version: DnieVersion) -> Result<Vec<u8>> {
    match version {
        DnieVersion::V1 => {
            check(
                card,
                &[0x00, 0xa4, 0x00, 0x00, 0x02, 0x3f, 0x00],
                "SELECT MF",
            )?;
            check(
                card,
                &[0x00, 0xa4, 0x00, 0x00, 0x02, 0x50, 0x15],
                "SELECT DF",
            )?;
            check(
                card,
                &[0x00, 0xa4, 0x00, 0x00, 0x02, 0x34, 0x02],
                "SELECT EF",
            )?;
            read_binary(card)
        }
        DnieVersion::V2 => {
            check(card, &select_aid_apdu(), "SELECT AID Generic")?;
            check(
                card,
                &[0x00, 0xa4, 0x02, 0x04, 0x02, 0x00, 0x1d],
                "SELECT EF 001D",
            )?;
            read_records(card)
        }
        DnieVersion::V3 => {
            select_v3_pki(card)?;
            let ef = [&[0x00, 0xa4, 0x02, 0x04, 0x02][..], &V3_SIGNING_CERT].concat();
            check_v3(card, &ef, "SELECT EF CE82")?;
            read_binary_v3(card)
        }
        DnieVersion::Unknown => Err(DomainError::unavailable(
            "Tarjeta no reconocida como DNIe peruano",
        )),
    }
}

fn verify_pin(card: &mut dyn CardTransport, pin: &str, p2: u8) -> Result<()> {
    let padded = |len: usize| {
        let mut b = vec![0xffu8; len];
        for (dst, src) in b.iter_mut().zip(pin.bytes()) {
            *dst = src;
        }
        b
    };
    let pin_bytes: Vec<u8> = if p2 == 0x04 {
        // V1: 8 bytes, padded with 0xFF.
        padded(8)
    } else if p2 == V3_PIN_REF {
        // V3: 12 bytes, padded with 0xFF.
        if pin.len() > 12 {
            return Err(DomainError::InvalidPin(
                "El PIN del DNIe tiene como máximo 12 caracteres".into(),
            ));
        }
        padded(12)
    } else {
        pin.as_bytes().to_vec()
    };
    let apdu = [
        &[0x00, 0x20, 0x00, p2, pin_bytes.len() as u8][..],
        &pin_bytes,
    ]
    .concat();
    let (_, sw) = card.transmit(&apdu)?;
    match sw {
        0x9000 => Ok(()),
        0x6983 => Err(DomainError::InvalidPin("Tarjeta bloqueada".into())),
        sw if p2 == V3_PIN_REF && needs_secure_channel(sw) => {
            Err(DomainError::unsupported_card(DNIE_V3_UNSUPPORTED))
        }
        // 1.x used `sw >= 0x63C0`, which also caught non-PIN errors.
        sw if sw & 0xfff0 == 0x63c0 => Err(DomainError::InvalidPin(format!(
            "PIN incorrecto, intentos restantes: {}",
            sw & 0x000f
        ))),
        sw => Err(DomainError::internal(format!("PIN VERIFY falló: {sw:04X}"))),
    }
}

/// MSE SET: DST template (0xB6, ISO 7816-8), falling back to AT (0xA4) since some RENIEC batches only accept AT.
fn mse_set(card: &mut dyn CardTransport, data: &[u8], label: &str) -> Result<()> {
    let mut last = 0;
    for p2 in [0xb6u8, 0xa4] {
        let apdu = [&[0x00, 0x22, 0x41, p2, data.len() as u8][..], data].concat();
        let (_, sw) = card.transmit(&apdu)?;
        if sw == 0x9000 {
            if p2 == 0xa4 {
                info!(
                    "MSE SET {label}: la tarjeta requirió plantilla AT (0xA4) en vez de DST (0xB6)"
                );
            }
            return Ok(());
        }
        last = sw;
    }
    Err(DomainError::internal(format!(
        "MSE SET {label} falló: {last:04X}"
    )))
}

fn compute_signature(
    card: &mut dyn CardTransport,
    algorithm: DigestAlgorithm,
    digest: &[u8],
) -> Result<Vec<u8>> {
    let info = algorithm.digest_info(digest);
    // No Le, like 1.x (the transport resolves 61xx with GET RESPONSE).
    let apdu = [&[0x00, 0x2a, 0x9e, 0x9a, info.len() as u8][..], &info[..]].concat();
    let (sig, sw) = card
        .transmit(&apdu)
        .map_err(|e| DomainError::internal(format!("Token desconectado durante la firma: {e}")))?;
    if sw != 0x9000 {
        return Err(DomainError::internal(format!("PSO:CDS falló: {sw:04X}")));
    }
    Ok(sig)
}

/// DNIe 3.0: the card takes the bare SHA-256 hash and adds the DigestInfo itself.
fn sign_v3(
    card: &mut dyn CardTransport,
    pin: &str,
    algorithm: DigestAlgorithm,
    digest: &[u8],
) -> Result<Vec<u8>> {
    if algorithm != DigestAlgorithm::Sha256 || digest.len() != 32 {
        return Err(DomainError::InvalidParams(
            "El DNIe 3.0 solo firma con SHA-256".into(),
        ));
    }
    select_v3_pki(card)?;
    verify_pin(card, pin, V3_PIN_REF)?;
    let mse = [
        &[0x00, 0x22, 0x41, 0xb6, V3_MSE_SIGN.len() as u8][..],
        V3_MSE_SIGN,
    ]
    .concat();
    check_v3(card, &mse, "MSE SET V3")?;
    let apdu = [&[0x00, 0x2a, 0x9e, 0x9a, 0x20][..], digest].concat();
    let (sig, sw) = card
        .transmit(&apdu)
        .map_err(|e| DomainError::internal(format!("Token desconectado durante la firma: {e}")))?;
    match sw {
        0x9000 => Ok(sig),
        sw if needs_secure_channel(sw) => Err(DomainError::unsupported_card(DNIE_V3_UNSUPPORTED)),
        sw => Err(DomainError::internal(format!("PSO:CDS falló: {sw:04X}"))),
    }
}

/// Signs `digest` (PKCS#1 v1.5 with `DigestInfo`) with the DNIe signing key.
pub fn sign(
    card: &mut dyn CardTransport,
    version: DnieVersion,
    pin: &str,
    algorithm: DigestAlgorithm,
    digest: &[u8],
) -> Result<Vec<u8>> {
    match version {
        DnieVersion::V1 => {
            let _ = card.transmit(&[0x00, 0xa4, 0x00, 0x00, 0x02, 0x3f, 0x00])?;
            verify_pin(card, pin, 0x04)?;
            mse_set(card, &[0x80, 0x01, 0x11, 0x84, 0x01, 0x02], "V1")?;
        }
        DnieVersion::V2 => {
            let (_, sw) = card.transmit(&select_aid_apdu())?;
            if sw != 0x9000 {
                debug!("Selección de AID falló: {sw:04X}");
            }
            verify_pin(card, pin, 0x81)?;
            mse_set(card, &[0x80, 0x01, 0x8a, 0x84, 0x01, 0x81], "V2")?;
        }
        DnieVersion::V3 => return sign_v3(card, pin, algorithm, digest),
        DnieVersion::Unknown => {
            return Err(DomainError::unavailable(
                "Versión DNIe no soportada para firma: UNKNOWN",
            ));
        }
    }
    compute_signature(card, algorithm, digest)
}
