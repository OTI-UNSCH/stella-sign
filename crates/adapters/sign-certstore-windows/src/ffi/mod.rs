//! CryptoAPI / CNG calls; the only place in this crate with `unsafe`.
#![allow(unsafe_code)]

mod capi;
mod cng;
mod focus;

use std::ptr::null;

use sign_domain::model::DigestAlgorithm;
use sign_domain::{DomainError, Result};
use windows_sys::Win32::Security::Cryptography as wc;
use windows_sys::core::BOOL;

use capi::sign_capi;
use cng::sign_cng;
pub use focus::pump_foreground;

const CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG: u32 = 0x0004_0000;
const CRYPT_ACQUIRE_PREFER_NCRYPT_KEY_FLAG: u32 = 0x0001_0000;
const CRYPT_ACQUIRE_SILENT_FLAG: u32 = 0x0000_0040;
const CERT_NCRYPT_KEY_SPEC: u32 = 0xFFFF_FFFF;
const AT_KEYEXCHANGE: u32 = 1;
const AT_SIGNATURE: u32 = 2;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The user's "MY" store; closed on drop.
pub struct Store(wc::HCERTSTORE);

impl Store {
    pub fn open_my() -> Result<Self> {
        let name = wide("MY");
        // SAFETY: `name` is NUL-terminated and lives for the whole call.
        let h = unsafe { wc::CertOpenSystemStoreW(0, name.as_ptr()) };
        if h.is_null() {
            return Err(DomainError::internal(
                "No se pudo abrir el almacén de certificados MY",
            ));
        }
        Ok(Self(h))
    }

    /// The machine's "MY" store ("Equipo local"), read-only: the agent does not sign with it.
    pub fn open_machine_my() -> Result<Self> {
        let name = wide("MY");
        // SAFETY: `name` is NUL-terminated and lives for the whole call.
        let h = unsafe {
            wc::CertOpenStore(
                wc::CERT_STORE_PROV_SYSTEM_W,
                0,
                0,
                wc::CERT_SYSTEM_STORE_LOCAL_MACHINE
                    | wc::CERT_STORE_READONLY_FLAG
                    | wc::CERT_STORE_OPEN_EXISTING_FLAG,
                name.as_ptr().cast(),
            )
        };
        if h.is_null() {
            return Err(DomainError::internal(
                "No se pudo abrir el almacén de certificados MY del equipo",
            ));
        }
        Ok(Self(h))
    }

    /// DER of every certificate in the store.
    pub fn certificates(&self) -> Vec<Vec<u8>> {
        self.collect(|_| true)
    }

    /// DER of the certificates that have a private key associated.
    pub fn certificates_with_key(&self) -> Vec<Vec<u8>> {
        self.collect(|ctx| {
            let mut size = 0u32;
            // SAFETY: `ctx` is a live context; a null buffer only queries the property's size.
            unsafe {
                wc::CertGetCertificateContextProperty(
                    ctx,
                    wc::CERT_KEY_PROV_INFO_PROP_ID,
                    std::ptr::null_mut(),
                    &mut size,
                ) != 0
            }
        })
    }

    fn collect(&self, keep: impl Fn(*const wc::CERT_CONTEXT) -> bool) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut prev: *const wc::CERT_CONTEXT = null();
        loop {
            // SAFETY: `prev` is null or the context from the previous call (CertEnumCertificatesInStore frees it).
            let ctx = unsafe { wc::CertEnumCertificatesInStore(self.0, prev) };
            if ctx.is_null() {
                break;
            }
            // SAFETY: context valid until the next enumeration.
            let c = unsafe { &*ctx };
            if !c.pbCertEncoded.is_null() && c.cbCertEncoded > 0 && keep(ctx) {
                // SAFETY: the buffer has `cbCertEncoded` bytes.
                out.push(
                    unsafe {
                        std::slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize)
                    }
                    .to_vec(),
                );
            }
            prev = ctx;
        }
        out
    }

    /// Duplicated context of the first certificate matching `pred`.
    pub fn find(&self, mut pred: impl FnMut(&[u8]) -> bool) -> Option<CertContext> {
        let mut prev: *const wc::CERT_CONTEXT = null();
        loop {
            // SAFETY: see `certificates`.
            let ctx = unsafe { wc::CertEnumCertificatesInStore(self.0, prev) };
            if ctx.is_null() {
                return None;
            }
            // SAFETY: see `certificates`.
            let c = unsafe { &*ctx };
            if !c.pbCertEncoded.is_null() && c.cbCertEncoded > 0 {
                // SAFETY: see `certificates`.
                let der = unsafe {
                    std::slice::from_raw_parts(c.pbCertEncoded, c.cbCertEncoded as usize)
                };
                if pred(der) {
                    // SAFETY: duplicated to outlive the enumeration (freed in `CertContext::drop`); the original is freed too.
                    let dup = unsafe { wc::CertDuplicateCertificateContext(ctx) };
                    unsafe { wc::CertFreeCertificateContext(ctx) };
                    return Some(CertContext(dup));
                }
            }
            prev = ctx;
        }
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // SAFETY: handle opened by CertOpenSystemStoreW.
        unsafe { wc::CertCloseStore(self.0, 0) };
    }
}

pub struct CertContext(*const wc::CERT_CONTEXT);

impl Drop for CertContext {
    fn drop(&mut self) {
        // SAFETY: context obtained with CertDuplicateCertificateContext.
        unsafe { wc::CertFreeCertificateContext(self.0) };
    }
}

pub enum Engine {
    Cng,
    Capi,
}

/// Signs `digest` with the certificate's private key; returns the raw signature (RSA PKCS#1 v1.5, ECDSA `r || s`) and engine.
pub fn sign(
    ctx: &CertContext,
    pin: &str,
    algorithm: DigestAlgorithm,
    digest: &[u8],
    is_ec: bool,
) -> Result<(Vec<u8>, Engine)> {
    let mut key: usize = 0;
    let mut spec: u32 = 0;
    let mut caller_free: BOOL = 0;
    let acquired = [
        CRYPT_ACQUIRE_ONLY_NCRYPT_KEY_FLAG,
        CRYPT_ACQUIRE_PREFER_NCRYPT_KEY_FLAG,
        CRYPT_ACQUIRE_PREFER_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG,
    ]
    .iter()
    .any(|flags| {
        // SAFETY: pointers to local variables; `ctx` is a valid context.
        unsafe {
            wc::CryptAcquireCertificatePrivateKey(
                ctx.0,
                *flags,
                null(),
                &mut key,
                &mut spec,
                &mut caller_free,
            ) != 0
        }
    });
    if !acquired {
        return Err(DomainError::internal("No se pudo obtener la llave privada"));
    }

    let result = match spec {
        CERT_NCRYPT_KEY_SPEC => {
            sign_cng(key, pin, algorithm, digest, is_ec).map(|s| (s, Engine::Cng))
        }
        AT_KEYEXCHANGE | AT_SIGNATURE => {
            sign_capi(key, spec, pin, algorithm, digest).map(|s| (s, Engine::Capi))
        }
        other => Err(DomainError::internal(format!(
            "keySpec no soportado: {other}"
        ))),
    };

    if caller_free != 0 {
        // SAFETY: the handle is freed with the function matching its type.
        unsafe {
            if spec == CERT_NCRYPT_KEY_SPEC {
                wc::NCryptFreeObject(key);
            } else {
                wc::CryptReleaseContext(key, 0);
            }
        }
    }
    result
}
