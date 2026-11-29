//! DER helpers for imperfect card reads (`derutil.py`).

/// BER length at `data[pos..]`: (length, bytes consumed); (0, 0) if invalid.
pub fn decode_ber_length(data: &[u8], pos: usize) -> (usize, usize) {
    let Some(&first) = data.get(pos) else {
        return (0, 0);
    };
    if first & 0x80 == 0 {
        return (first as usize, 1);
    }
    let n = (first & 0x7f) as usize;
    if n == 0 || n > 8 || pos + 1 + n > data.len() {
        return (0, 0);
    }
    let len = data[pos + 1..pos + 1 + n]
        .iter()
        .fold(0usize, |acc, b| (acc << 8) | *b as usize);
    (len, 1 + n)
}

/// Trims `data` to the exact length of its outer DER SEQUENCE (APDU reads carry trailing padding).
pub fn trim_to_valid_der(data: &[u8]) -> &[u8] {
    if data.len() < 4 || data[0] != 0x30 {
        return data;
    }
    let (len, read) = decode_ber_length(data, 1);
    if read == 0 {
        return data;
    }
    let end = 1 + read + len;
    if end > data.len() { data } else { &data[..end] }
}

const OID_CN_TLV: [u8; 5] = [0x06, 0x03, 0x55, 0x04, 0x03];
const STRING_TAGS: [u8; 5] = [0x0c, 0x13, 0x14, 0x16, 0x1e];

/// Looks for a CN with " FIR " or " AUT " in raw ASN.1 bytes.
pub fn extract_cn_from_asn1(data: &[u8]) -> String {
    for i in 0..data.len().saturating_sub(OID_CN_TLV.len()) {
        if data[i..i + OID_CN_TLV.len()] != OID_CN_TLV {
            continue;
        }
        let mut pos = i + OID_CN_TLV.len();
        if pos >= data.len() || !STRING_TAGS.contains(&data[pos]) {
            continue;
        }
        pos += 1;
        let (len, read) = decode_ber_length(data, pos);
        if read == 0 || len == 0 {
            continue;
        }
        pos += read;
        if pos + len > data.len() {
            continue;
        }
        let cn: String = data[pos..pos + len].iter().map(|b| *b as char).collect();
        if cn.contains(" FIR ") || cn.contains(" AUT ") {
            return cn;
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trims_trailing_bytes() {
        let der = [0x30, 0x03, 0x02, 0x01, 0x05];
        let padded = [&der[..], &[0x90, 0x00, 0xff][..]].concat();
        assert_eq!(trim_to_valid_der(&padded), &der);
        assert_eq!(trim_to_valid_der(&[0x31, 0, 0, 0]), &[0x31, 0, 0, 0]);
    }
}
