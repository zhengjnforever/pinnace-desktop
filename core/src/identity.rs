//! Section 1: a device's key is the lowercase hex SHA-256 of its P-256 public key as the 65-byte uncompressed point.

use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use ring::digest::{SHA256, digest};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use x509_parser::oid_registry::{OID_EC_P256, OID_KEY_TYPE_EC_PUBLIC_KEY};
use x509_parser::prelude::{FromDer, X509Certificate};

pub const POINT_LEN: usize = 65;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("a P-256 public key is a 65-byte uncompressed point starting with 04")]
    NotUncompressedPoint,
    #[error("certificate does not parse: {0}")]
    BadCertificate(String),
    #[error("certificate key is not P-256")]
    NotP256,
    #[error("could not make a certificate: {0}")]
    Generate(String),
}

/// The key of the device whose public key is `point` (`04 ‖ X ‖ Y`).
pub fn key_for_point(point: &[u8]) -> Result<String, Error> {
    if point.len() != POINT_LEN || point[0] != 0x04 {
        return Err(Error::NotUncompressedPoint);
    }
    Ok(hex(digest(&SHA256, point).as_ref()))
}

/// The key of the device that holds `certificate`'s P-256 key. Names, dates and chains don't matter.
pub fn key_for_certificate(certificate: &[u8]) -> Result<String, Error> {
    key_for_point(&certificate_point(certificate)?)
}

fn certificate_point(certificate: &[u8]) -> Result<Vec<u8>, Error> {
    let (_, parsed) = X509Certificate::from_der(certificate).map_err(|error| Error::BadCertificate(error.to_string()))?;
    let spki = parsed.public_key();
    let curve = spki.algorithm.parameters.as_ref().and_then(|parameters| parameters.as_oid().ok());
    if spki.algorithm.algorithm != OID_KEY_TYPE_EC_PUBLIC_KEY || curve != Some(OID_EC_P256) {
        return Err(Error::NotP256);
    }
    Ok(spki.subject_public_key.data.to_vec())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// This device's key pair and the self-signed certificate it presents in every handshake.
#[derive(Debug)]
pub struct Identity {
    key: String,
    certificate: CertificateDer<'static>,
    private_key: PrivatePkcs8KeyDer<'static>,
}

impl Identity {
    /// A fresh P-256 key pair and certificate. Keeping them across launches is the app's job (`from_der`).
    pub fn generate() -> Result<Self, Error> {
        let key_pair = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).map_err(|error| Error::Generate(error.to_string()))?;
        let certificate = CertificateParams::new(vec!["pinnace".to_string()])
            .and_then(|params| params.self_signed(&key_pair))
            .map_err(|error| Error::Generate(error.to_string()))?;
        Ok(Identity {
            key: key_for_point(key_pair.public_key_raw())?,
            certificate: certificate.der().clone(),
            private_key: key_pair.serialize_der().into(),
        })
    }

    /// An identity kept from before: its certificate and its PKCS #8 private key, both DER.
    pub fn from_der(certificate: Vec<u8>, private_key: Vec<u8>) -> Result<Self, Error> {
        Ok(Identity {
            key: key_for_certificate(&certificate)?,
            certificate: CertificateDer::from(certificate),
            private_key: private_key.into(),
        })
    }

    pub fn key(&self) -> &str {
        &self.key
    }

    pub fn certificate(&self) -> &CertificateDer<'static> {
        &self.certificate
    }

    pub fn private_key_der(&self) -> &[u8] {
        self.private_key.secret_pkcs8_der()
    }

    pub(crate) fn rustls_key(&self) -> PrivateKeyDer<'static> {
        PrivateKeyDer::Pkcs8(self.private_key.clone_key())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_of_known_point() {
        // The generator of P-256.
        let point = [
            &[0x04][..],
            &[
                0x6B, 0x17, 0xD1, 0xF2, 0xE1, 0x2C, 0x42, 0x47, 0xF8, 0xBC, 0xE6, 0xE5, 0x63, 0xA4, 0x40, 0xF2, 0x77, 0x03, 0x7D, 0x81,
                0x2D, 0xEB, 0x33, 0xA0, 0xF4, 0xA1, 0x39, 0x45, 0xD8, 0x98, 0xC2, 0x96,
            ],
            &[
                0x4F, 0xE3, 0x42, 0xE2, 0xFE, 0x1A, 0x7F, 0x9B, 0x8E, 0xE7, 0xEB, 0x4A, 0x7C, 0x0F, 0x9E, 0x16, 0x2B, 0xCE, 0x33, 0x57,
                0x6B, 0x31, 0x5E, 0xCE, 0xCB, 0xB6, 0x40, 0x68, 0x37, 0xBF, 0x51, 0xF5,
            ],
        ]
        .concat();
        let key = key_for_point(&point).unwrap();
        assert_eq!(key, hex(digest(&SHA256, &point).as_ref()));
        assert_eq!(key.len(), 64);
        assert!(key.chars().all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)));
    }

    #[test]
    fn sha256_hex_is_lowercase() {
        // SHA-256("abc"), a FIPS 180-2 vector.
        assert_eq!(hex(digest(&SHA256, b"abc").as_ref()), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    }

    #[test]
    fn rejects_other_points() {
        assert_eq!(key_for_point(&[0x04; 64]), Err(Error::NotUncompressedPoint));
        assert_eq!(key_for_point(&[0x02; 65]), Err(Error::NotUncompressedPoint));
    }

    #[test]
    fn certificate_key_matches_generated_key() {
        let identity = Identity::generate().unwrap();
        assert_eq!(key_for_certificate(identity.certificate()).unwrap(), identity.key());
        let again = Identity::from_der(identity.certificate().to_vec(), identity.private_key_der().to_vec()).unwrap();
        assert_eq!(again.key(), identity.key());
        assert_ne!(Identity::generate().unwrap().key(), identity.key());
    }

    #[test]
    fn rejects_garbage_and_other_curves() {
        assert!(matches!(key_for_certificate(b"not a certificate"), Err(Error::BadCertificate(_))));
        let key_pair = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let certificate = CertificateParams::new(vec![]).unwrap().self_signed(&key_pair).unwrap();
        assert_eq!(key_for_certificate(certificate.der()), Err(Error::NotP256));
    }
}
