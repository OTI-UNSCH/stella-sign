//! Data used for chain building and revocation: TBS, signature, AIA and CRL URIs.

use x509_cert::der::Encode;

use super::ParsedCert;

impl ParsedCert {
    /// `tbsCertificate` in DER (what the issuer signed).
    pub fn tbs_der(&self) -> Vec<u8> {
        self.cert.tbs_certificate.to_der().unwrap_or_default()
    }

    pub fn signature_oid(&self) -> String {
        self.cert.signature_algorithm.oid.to_string()
    }

    pub fn signature_bytes(&self) -> &[u8] {
        self.cert.signature.raw_bytes()
    }

    /// Public key BIT STRING contents (for OCSP `issuerKeyHash`).
    pub fn public_key_bits(&self) -> &[u8] {
        self.cert
            .tbs_certificate
            .subject_public_key_info
            .subject_public_key
            .raw_bytes()
    }

    pub fn serial_bytes_raw(&self) -> &[u8] {
        self.cert.tbs_certificate.serial_number.as_bytes()
    }

    /// Did `issuer` issue this certificate? (name and signature).
    pub fn is_issued_by(&self, issuer: &ParsedCert) -> bool {
        self.issuer_der() == issuer.subject_der()
            && crate::verify::verify_data(
                &issuer.spki_der(),
                &self.signature_oid(),
                &self.tbs_der(),
                self.signature_bytes(),
            )
    }

    pub fn is_self_signed(&self) -> bool {
        self.is_issued_by(self)
    }

    /// AIA URIs by method: `1.3.6.1.5.5.7.48.1` (OCSP) or `.48.2` (caIssuers).
    pub fn aia_uris(&self, method: &str) -> Vec<String> {
        use x509_cert::ext::pkix::AuthorityInfoAccessSyntax;
        use x509_cert::ext::pkix::name::GeneralName;
        self.extension::<AuthorityInfoAccessSyntax>("1.3.6.1.5.5.7.1.1")
            .map(|aia| {
                aia.0
                    .iter()
                    .filter(|ad| ad.access_method.to_string() == method)
                    .filter_map(|ad| match &ad.access_location {
                        GeneralName::UniformResourceIdentifier(u) => Some(u.to_string()),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn ocsp_uris(&self) -> Vec<String> {
        self.aia_uris("1.3.6.1.5.5.7.48.1")
    }

    pub fn ca_issuer_uris(&self) -> Vec<String> {
        self.aia_uris("1.3.6.1.5.5.7.48.2")
    }

    /// CRL distribution point URIs.
    pub fn crl_uris(&self) -> Vec<String> {
        use x509_cert::ext::pkix::CrlDistributionPoints;
        use x509_cert::ext::pkix::name::{DistributionPointName, GeneralName};
        self.extension::<CrlDistributionPoints>("2.5.29.31")
            .map(|dps| {
                dps.0
                    .iter()
                    .filter_map(|dp| match &dp.distribution_point {
                        Some(DistributionPointName::FullName(names)) => Some(names),
                        _ => None,
                    })
                    .flatten()
                    .filter_map(|n| match n {
                        GeneralName::UniformResourceIdentifier(u) => Some(u.to_string()),
                        _ => None,
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn has_ocsp_signing_eku(&self) -> bool {
        use x509_cert::ext::pkix::ExtendedKeyUsage;
        self.extension::<ExtendedKeyUsage>("2.5.29.37")
            .is_some_and(|e| e.0.iter().any(|o| o.to_string() == "1.3.6.1.5.5.7.3.9"))
    }
}
