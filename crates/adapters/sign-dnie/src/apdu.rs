//! DNIe APDU commands (version, certificate read and signing).

use sign_domain::model::DigestAlgorithm;
use sign_domain::{DomainError, Result};
use tracing::{debug, info};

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
const ATR_V3: &[u8] = &[
    0x3b, 0xdf, 0x96, 0x00, 0x81, 0x31, 0xfe, 0x45, 0x80, 0x73, 0x84, 0x21, 0xe0, 0x55, 0x69, 0x78,
    0x54, 0x00, 0x01, 0x83, 0x0f, 0x90, 0x00, 0xf9,
];
const AID_GENERIC: &[u8] = &[
    0xe8, 0x28, 0xbd, 0x08, 0x0f, 0xd2, 0x50, 0x47, 0x65, 0x6e, 0x65, 0x72, 0x69, 0x63,
];

/// Shown to the user (`/v1/certificates` notice): the card was found but cannot be used here.
pub const DNIE_V3_UNSUPPORTED: &str = "Se detectó un DNIe 3.0, que este agente todavía no puede usar \
     en macOS ni Linux. Firme en Windows con el controlador de RENIEC, o con un certificado \
     digital instalado en el equipo.";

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
        DnieVersion::V3 => Err(DomainError::unsupported_card(DNIE_V3_UNSUPPORTED)),
        DnieVersion::Unknown => Err(DomainError::unavailable(
            "Tarjeta no reconocida como DNIe peruano",
        )),
    }
}

fn verify_pin(card: &mut dyn CardTransport, pin: &str, p2: u8) -> Result<()> {
    let pin_bytes: Vec<u8> = if p2 == 0x04 {
        // V1: 8 bytes, padded with 0xFF.
        let mut b = [0xffu8; 8];
        for (dst, src) in b.iter_mut().zip(pin.bytes()) {
            *dst = src;
        }
        b.to_vec()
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
        DnieVersion::V2 | DnieVersion::V3 => {
            let (_, sw) = card.transmit(&select_aid_apdu())?;
            if sw != 0x9000 {
                debug!("Selección de AID falló: {sw:04X}");
            }
            verify_pin(card, pin, 0x81)?;
            let label = if version == DnieVersion::V2 {
                "V2"
            } else {
                "V3"
            };
            mse_set(card, &[0x80, 0x01, 0x8a, 0x84, 0x01, 0x81], label)?;
        }
        DnieVersion::Unknown => {
            return Err(DomainError::unavailable(
                "Versión DNIe no soportada para firma: UNKNOWN",
            ));
        }
    }
    compute_signature(card, algorithm, digest)
}
