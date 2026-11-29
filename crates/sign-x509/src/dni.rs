//! Signer DNI and name from the certificate (`derutil.py`).

/// "APELLIDOS NOMBRES FIR 12345678 hard" → "12345678" (also " AUT ").
pub fn from_cn(cn: &str) -> String {
    for marker in [" FIR ", " AUT "] {
        let Some(idx) = cn.find(marker) else { continue };
        if let Some(first) = cn[idx + marker.len()..].split_whitespace().next()
            && first.len() == 8
            && first.chars().all(|c| c.is_ascii_digit())
        {
            return first.to_string();
        }
    }
    String::new()
}

/// Subject serialNumber matching `^(?:PNOPE|PNOJ|DNI)[-:\s]*(\d{8})$`, case-insensitive.
pub fn from_serial(serial_number: &str) -> String {
    let s = serial_number.trim();
    let upper = s.to_ascii_uppercase();
    let Some(rest) = ["PNOPE", "PNOJ", "DNI"]
        .iter()
        .find_map(|p| upper.strip_prefix(p).map(|_| &s[p.len()..]))
    else {
        return String::new();
    };
    let digits = rest.trim_start_matches(['-', ':', ' ', '\t', '\n', '\r', '\x0b', '\x0c']);
    if digits.len() == 8 && digits.chars().all(|c| c.is_ascii_digit()) {
        digits.to_string()
    } else {
        String::new()
    }
}

/// Looks for the DNI in the DER's printable bytes.
pub fn from_raw(data: &[u8]) -> String {
    let printable: String = data
        .iter()
        .map(|b| {
            if (0x20..=0x7e).contains(b) {
                *b as char
            } else {
                ' '
            }
        })
        .collect();
    from_cn(&printable)
}

/// Strips the " FIR ..." / " AUT ..." suffix from the CN.
pub fn clean_cn(cn: &str) -> String {
    for marker in [" FIR ", " AUT "] {
        if let Some(idx) = cn.find(marker) {
            return cn[..idx].trim().to_string();
        }
    }
    cn.trim().to_string()
}

/// `_extract_name_and_dni` (`handlers/signatures.py`): name without " FIR …"/" AUT …"/" FAU …", DNI from CN or serialNumber.
pub fn signer_name_and_dni(cn: &str, serial_number: &str) -> (String, String) {
    let mut dni = from_cn(cn);
    if dni.is_empty() && !serial_number.is_empty() {
        dni = from_serial(serial_number);
    }
    let name = [" FIR ", " AUT ", " FAU "]
        .iter()
        .find_map(|m| cn.find(m).map(|i| cn[..i].trim().to_string()))
        .unwrap_or_else(|| cn.to_string());
    (name, dni)
}

/// DNI of a certificate: from the CN, else from the subject serialNumber (2.5.4.5).
pub fn of_cert(cert: &crate::ParsedCert) -> String {
    let serial = cert.subject_attr("2.5.4.5").unwrap_or_default();
    signer_name_and_dni(&cert.common_name(), &serial).1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dni_rules() {
        assert_eq!(from_cn("PEREZ JUAN FIR 12345678 hard"), "12345678");
        assert_eq!(from_cn("PEREZ JUAN AUT 12345678"), "12345678");
        assert_eq!(from_cn("PEREZ JUAN FIR 1234567 hard"), "");
        assert_eq!(from_cn("TESTER FAU 20123456789 soft"), "");
        assert_eq!(from_serial("PNOPE-87654321"), "87654321");
        assert_eq!(from_serial("dni:11223344"), "11223344");
        assert_eq!(from_serial("PNOJ 11223344"), "11223344");
        assert_eq!(from_serial("PNOPE-123456789"), "");
        assert_eq!(from_serial("20123456789"), "");
        assert_eq!(clean_cn("PEREZ JUAN FIR 12345678 hard"), "PEREZ JUAN");
    }
}
