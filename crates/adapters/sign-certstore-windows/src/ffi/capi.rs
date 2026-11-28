//! Legacy CryptoAPI (CAPI) signing for keys whose spec is `AT_KEYEXCHANGE` or `AT_SIGNATURE`.

use std::ptr::{null, null_mut};

use sign_domain::model::DigestAlgorithm;
use sign_domain::{DomainError, Result};
use windows_sys::Win32::Security::Cryptography as wc;

use super::AT_SIGNATURE;

const HP_HASHVAL: u32 = 2;
const PP_KEYEXCHANGE_PIN: u32 = 32;
const PP_SIGNATURE_PIN: u32 = 33;

pub(super) fn sign_capi(
    prov: usize,
    spec: u32,
    pin: &str,
    algorithm: DigestAlgorithm,
    digest: &[u8],
) -> Result<Vec<u8>> {
    if !pin.is_empty() {
        let mut bytes = pin.as_bytes().to_vec();
        bytes.push(0);
        let param = if spec == AT_SIGNATURE {
            PP_SIGNATURE_PIN
        } else {
            PP_KEYEXCHANGE_PIN
        };
        // SAFETY: NUL-terminated ASCII PIN.
        unsafe { wc::CryptSetProvParam(prov, param, bytes.as_ptr(), 0) };
    }
    let alg_id = match algorithm {
        DigestAlgorithm::Sha256 => wc::CALG_SHA_256,
        DigestAlgorithm::Sha384 => wc::CALG_SHA_384,
        DigestAlgorithm::Sha512 => wc::CALG_SHA_512,
    };
    let mut hash: usize = 0;
    // SAFETY: `hash` is a local variable.
    if unsafe { wc::CryptCreateHash(prov, alg_id, 0, 0, &mut hash) } == 0 {
        // 1.x fell back to SHA-1/MD5 with a SHA-256 digest, which never worked.
        return Err(DomainError::unavailable(format!(
            "El proveedor CAPI de este certificado no soporta {algorithm:?}"
        )));
    }
    let result = (|| {
        // SAFETY: `digest` has the length of `hash`'s algorithm.
        if unsafe { wc::CryptSetHashParam(hash, HP_HASHVAL, digest.as_ptr(), 0) } == 0 {
            return Err(DomainError::internal("CryptSetHashParam falló"));
        }
        let mut len: u32 = 0;
        // SAFETY: size query.
        unsafe { wc::CryptSignHashW(hash, spec, null(), 0, null_mut(), &mut len) };
        let mut sig = vec![0u8; len as usize];
        // SAFETY: `sig` has `len` bytes.
        if unsafe { wc::CryptSignHashW(hash, spec, null(), 0, sig.as_mut_ptr(), &mut len) } == 0 {
            return Err(DomainError::internal("CryptSignHash falló"));
        }
        sig.truncate(len as usize);
        // CAPI returns the signature little-endian; PKCS#1 expects big-endian.
        sig.reverse();
        Ok(sig)
    })();
    // SAFETY: handle created by CryptCreateHash.
    unsafe { wc::CryptDestroyHash(hash) };
    result
}
