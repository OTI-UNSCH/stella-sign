//! Simulated V1/V2 DNIe (`test-util`): padded cert, PIN `1234`, optional DST rejection, real RSA signing.

use std::sync::{Arc, Mutex};

use sign_domain::Result;

use crate::apdu::{ATR_V1, ATR_V2, CardTransport};

pub struct SimulatedCard {
    pub v1: bool,
    /// Certificate file contents (may include padding).
    pub cert: Vec<u8>,
    pub key: rsa::RsaPrivateKey,
    pub reject_dst: bool,
    pub pin: String,
    /// Every APDU received.
    pub apdus: Arc<Mutex<Vec<Vec<u8>>>>,
    verified: bool,
    env_set: bool,
}

impl SimulatedCard {
    pub fn v2(cert: Vec<u8>, key: rsa::RsaPrivateKey) -> Self {
        Self {
            v1: false,
            cert,
            key,
            reject_dst: false,
            pin: "1234".into(),
            apdus: Default::default(),
            verified: false,
            env_set: false,
        }
    }
}

impl CardTransport for SimulatedCard {
    fn atr(&self) -> Vec<u8> {
        if self.v1 {
            ATR_V1.to_vec()
        } else {
            ATR_V2.to_vec()
        }
    }

    fn transmit(&mut self, apdu: &[u8]) -> Result<(Vec<u8>, u16)> {
        self.apdus.lock().unwrap().push(apdu.to_vec());
        let ok = |d: Vec<u8>| Ok((d, 0x9000));
        match (apdu[1], apdu[2], apdu[3]) {
            (0xa4, _, _) => ok(vec![]),
            (0xb0, hi, lo) => {
                let off = ((hi as usize) << 8) | lo as usize;
                ok(self.cert[off.min(self.cert.len())..(off + 255).min(self.cert.len())].to_vec())
            }
            (0xb1, _, _) => {
                let off = ((apdu[7] as usize) << 8) | apdu[8] as usize;
                if off >= self.cert.len() {
                    return Ok((vec![], 0x6b00));
                }
                let end = (off + 200).min(self.cert.len());
                let data = [
                    &[0x53, 0x00, (end - off) as u8][..],
                    &self.cert[off..end],
                    &[0x00],
                ]
                .concat();
                Ok((
                    data,
                    if end == self.cert.len() {
                        0x6282
                    } else {
                        0x9000
                    },
                ))
            }
            (0x20, _, p2) => {
                let mut want = self.pin.as_bytes().to_vec();
                if p2 == 0x04 {
                    want.resize(8, 0xff);
                }
                self.verified = apdu[5..] == want[..];
                Ok((vec![], if self.verified { 0x9000 } else { 0x63c2 }))
            }
            (0x22, 0x41, 0xb6) if self.reject_dst => Ok((vec![], 0x6f00)),
            (0x22, 0x41, _) => {
                self.env_set = self.verified;
                Ok((vec![], if self.verified { 0x9000 } else { 0x6982 }))
            }
            (0x2a, 0x9e, 0x9a) if self.env_set => {
                let digest_info = &apdu[5..5 + apdu[4] as usize];
                ok(self
                    .key
                    .sign(rsa::Pkcs1v15Sign::new_unprefixed(), digest_info)
                    .expect("firma RSA"))
            }
            _ => Ok((vec![], 0x6d00)),
        }
    }
}
