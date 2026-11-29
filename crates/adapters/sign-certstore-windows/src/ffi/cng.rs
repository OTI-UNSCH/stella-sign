//! CNG (NCrypt) signing for keys whose spec is `CERT_NCRYPT_KEY_SPEC`.

use std::ffi::c_void;
use std::ptr::{null, null_mut};

use sign_domain::model::DigestAlgorithm;
use sign_domain::{DomainError, Result};
use windows_sys::Win32::Security::Cryptography as wc;

use super::wide;

const NCRYPT_PAD_PKCS1_FLAG: u32 = 0x2;

pub(super) fn sign_cng(
    key: usize,
    pin: &str,
    algorithm: DigestAlgorithm,
    digest: &[u8],
    is_ec: bool,
) -> Result<Vec<u8>> {
    if !pin.is_empty() {
        let prop = wide("SmartCardPin");
        let value = wide(pin);
        // SAFETY: NUL-terminated UTF-16 buffers; the size includes the NUL.
        unsafe {
            wc::NCryptSetProperty(
                key,
                prop.as_ptr(),
                value.as_ptr().cast(),
                (value.len() * 2) as u32,
                0,
            )
        };
    }
    let alg_name = wide(match algorithm {
        DigestAlgorithm::Sha256 => "SHA256",
        DigestAlgorithm::Sha384 => "SHA384",
        DigestAlgorithm::Sha512 => "SHA512",
    });
    let padding = wc::BCRYPT_PKCS1_PADDING_INFO {
        pszAlgId: alg_name.as_ptr(),
    };
    let (pad_ptr, flags): (*const c_void, u32) = if is_ec {
        (null(), 0)
    } else {
        (
            (&padding as *const wc::BCRYPT_PKCS1_PADDING_INFO).cast(),
            NCRYPT_PAD_PKCS1_FLAG,
        )
    };

    let mut len: u32 = 0;
    // SAFETY: first call only queries the size (null output).
    let rc = unsafe {
        wc::NCryptSignHash(
            key,
            pad_ptr,
            digest.as_ptr(),
            digest.len() as u32,
            null_mut(),
            0,
            &mut len,
            flags,
        )
    };
    if rc != 0 {
        return Err(DomainError::internal(format!(
            "NCryptSignHash falló: 0x{:08X}",
            rc as u32
        )));
    }
    let mut sig = vec![0u8; len as usize];
    // SAFETY: `sig` has `len` bytes; `padding` and `alg_name` live for the whole call.
    let rc = unsafe {
        wc::NCryptSignHash(
            key,
            pad_ptr,
            digest.as_ptr(),
            digest.len() as u32,
            sig.as_mut_ptr(),
            len,
            &mut len,
            flags,
        )
    };
    if rc != 0 {
        return Err(DomainError::internal(format!(
            "NCryptSignHash falló: 0x{:08X}",
            rc as u32
        )));
    }
    sig.truncate(len as usize);
    Ok(sig)
}
