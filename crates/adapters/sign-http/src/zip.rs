//! Minimal ZIP writer for batch responses: stored entries (PDFs are already compressed),
//! UTF-8 names, CRC-32. No ZIP64: batches are capped well below 4 GB.

/// DOS date/time of `unix` (UTC), as ZIP wants it.
fn dos_time(unix: i64) -> (u16, u16) {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    // Civil date (Howard Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = (yoe + era * 400 + i64::from(m <= 2)).clamp(1980, 2107);
    let date = (((y - 1980) << 9) | (m << 5) | d) as u16;
    let time = (((secs / 3600) << 11) | ((secs % 3600 / 60) << 5) | (secs % 60 / 2)) as u16;
    (time, date)
}

pub struct ZipWriter {
    out: Vec<u8>,
    central: Vec<u8>,
    entries: u16,
    names: Vec<String>,
    time: (u16, u16),
}

impl ZipWriter {
    pub fn new(unix: i64) -> Self {
        Self {
            out: Vec::new(),
            central: Vec::new(),
            entries: 0,
            names: Vec::new(),
            time: dos_time(unix),
        }
    }

    /// Adds `data` as `name`; a repeated name gets ` (2)`, ` (3)`… before the extension.
    pub fn add(&mut self, name: &str, data: &[u8]) -> String {
        let name = self.unique(name);
        let crc = crc32fast::hash(data);
        let offset = self.out.len() as u32;
        let (time, date) = self.time;
        let header = |sig: u32, central: bool| {
            let mut h = Vec::new();
            h.extend_from_slice(&sig.to_le_bytes());
            if central {
                h.extend_from_slice(&20u16.to_le_bytes()); // made by
            }
            h.extend_from_slice(&20u16.to_le_bytes()); // version needed
            h.extend_from_slice(&0x0800u16.to_le_bytes()); // flags: UTF-8 names
            h.extend_from_slice(&0u16.to_le_bytes()); // stored
            h.extend_from_slice(&time.to_le_bytes());
            h.extend_from_slice(&date.to_le_bytes());
            h.extend_from_slice(&crc.to_le_bytes());
            h.extend_from_slice(&(data.len() as u32).to_le_bytes());
            h.extend_from_slice(&(data.len() as u32).to_le_bytes());
            h.extend_from_slice(&(name.len() as u16).to_le_bytes());
            h.extend_from_slice(&0u16.to_le_bytes()); // extra
            if central {
                h.extend_from_slice(&0u16.to_le_bytes()); // comment
                h.extend_from_slice(&0u16.to_le_bytes()); // disk
                h.extend_from_slice(&0u16.to_le_bytes()); // internal attrs
                h.extend_from_slice(&0u32.to_le_bytes()); // external attrs
                h.extend_from_slice(&offset.to_le_bytes());
            }
            h.extend_from_slice(name.as_bytes());
            h
        };
        self.out.extend(header(0x0403_4b50, false));
        self.out.extend_from_slice(data);
        self.central.extend(header(0x0201_4b50, true));
        self.entries += 1;
        name
    }

    fn unique(&mut self, name: &str) -> String {
        let clean: String = name
            .chars()
            .map(|c| {
                if matches!(c, '/' | '\\' | ':' | '\0') {
                    '_'
                } else {
                    c
                }
            })
            .collect();
        let (stem, ext) = match clean.rfind('.') {
            Some(i) if i > 0 => (&clean[..i], &clean[i..]),
            _ => (clean.as_str(), ""),
        };
        let mut candidate = clean.clone();
        let mut n = 2;
        while self.names.contains(&candidate) {
            candidate = format!("{stem} ({n}){ext}");
            n += 1;
        }
        self.names.push(candidate.clone());
        candidate
    }

    pub fn finish(mut self) -> Vec<u8> {
        let cd_offset = self.out.len() as u32;
        let cd_size = self.central.len() as u32;
        self.out.extend_from_slice(&self.central);
        self.out.extend_from_slice(&0x0605_4b50u32.to_le_bytes());
        self.out.extend_from_slice(&[0; 4]); // disks
        self.out.extend_from_slice(&self.entries.to_le_bytes());
        self.out.extend_from_slice(&self.entries.to_le_bytes());
        self.out.extend_from_slice(&cd_size.to_le_bytes());
        self.out.extend_from_slice(&cd_offset.to_le_bytes());
        self.out.extend_from_slice(&0u16.to_le_bytes());
        self.out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dos_dates() {
        // 2026-11-28 17:20:50 UTC
        let (time, date) = dos_time(1_795_886_450);
        assert_eq!(date >> 9, 46);
        assert_eq!((date >> 5) & 0xf, 11);
        assert_eq!(date & 0x1f, 28);
        assert_eq!(time >> 11, 17);
    }

    #[test]
    fn unique_names() {
        let mut z = ZipWriter::new(0);
        assert_eq!(z.add("a[F].pdf", b"1"), "a[F].pdf");
        assert_eq!(z.add("a[F].pdf", b"2"), "a[F] (2).pdf");
        assert_eq!(z.add("../x/y.pdf", b"3"), ".._x_y.pdf");
        let bytes = z.finish();
        assert!(bytes.starts_with(b"PK\x03\x04"));
    }
}
