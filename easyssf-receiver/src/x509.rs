//! As much of X.509 as naming a certificate in a client assertion takes: its DER encoding, for
//! the thumbprint, and its public key, to tell that it is the certificate of a private key.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use jsonwebtoken::DecodingKey;

/// A certificate (RFC 5280, section 4.1) as far as it is read here.
pub(crate) struct Certificate {
    /// The DER encoding of the certificate.
    pub(crate) der: Vec<u8>,
    /// The content of the object identifier of the algorithm of its public key.
    algorithm: Vec<u8>,
    /// The public key: the content of the bit string of the `subjectPublicKeyInfo`.
    public_key: Vec<u8>,
}

/// `rsaEncryption`, 1.2.840.113549.1.1.1 (RFC 8017, appendix C).
const RSA: [u8; 9] = [0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
/// `id-ecPublicKey`, 1.2.840.10045.2.1 (RFC 5480, section 2.1.1).
const EC: [u8; 7] = [0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
/// `id-Ed25519`, 1.3.101.112 (RFC 8410, section 3).
const ED25519: [u8; 3] = [0x2B, 0x65, 0x70];

const SEQUENCE: u8 = 0x30;
const BIT_STRING: u8 = 0x03;
const OBJECT_IDENTIFIER: u8 = 0x06;
/// The explicit tag of the version of a certificate.
const VERSION: u8 = 0xA0;

impl Certificate {
    /// Reads a certificate in PEM format (RFC 7468, section 5: `-----BEGIN CERTIFICATE-----`),
    /// the first of the text, or in DER.
    pub(crate) fn read(pem_or_der: &[u8]) -> Result<Self, String> {
        const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
        const END: &str = "-----END CERTIFICATE-----";
        let der = match std::str::from_utf8(pem_or_der).ok().and_then(|text| {
            let body = text.split_once(BEGIN)?.1.split_once(END)?.0;
            Some(body.split_whitespace().collect::<String>())
        }) {
            Some(base64) => STANDARD
                .decode(base64)
                .map_err(|e| format!("The certificate is not PEM (RFC 7468): {e}"))?,
            None => pem_or_der.to_vec(),
        };
        let not_x509 = || "The certificate is not an X.509 certificate in PEM or DER format".to_owned();
        // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
        let (certificate, rest) = element(&der, SEQUENCE).ok_or_else(not_x509)?;
        if !rest.is_empty() {
            return Err(not_x509());
        }
        let (mut tbs, _) = element(certificate, SEQUENCE).ok_or_else(not_x509)?;
        if tbs.first() == Some(&VERSION) {
            tbs = any(tbs).ok_or_else(not_x509)?.1;
        }
        // serialNumber, signature, issuer, validity, subject
        for _ in 0..5 {
            tbs = any(tbs).ok_or_else(not_x509)?.1;
        }
        // SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
        let (public_key_info, _) = element(tbs, SEQUENCE).ok_or_else(not_x509)?;
        let (algorithm, key) = element(public_key_info, SEQUENCE).ok_or_else(not_x509)?;
        let (algorithm, _) = element(algorithm, OBJECT_IDENTIFIER).ok_or_else(not_x509)?;
        let (key, _) = element(key, BIT_STRING).ok_or_else(not_x509)?;
        // the first byte says how many bits of the last are unused: none, for a key
        let (unused, key) = key.split_first().ok_or_else(not_x509)?;
        if *unused != 0 {
            return Err(not_x509());
        }
        Ok(Self {
            algorithm: algorithm.to_vec(),
            public_key: key.to_vec(),
            der,
        })
    }

    /// The public key of the certificate as a key that verifies a signature, `None` for a key of
    /// a type no client assertion is signed with.
    pub(crate) fn decoding_key(&self) -> Option<DecodingKey> {
        if self.algorithm == RSA {
            Some(DecodingKey::from_rsa_der(&self.public_key))
        } else if self.algorithm == EC {
            Some(DecodingKey::from_ec_der(&self.public_key))
        } else if self.algorithm == ED25519 {
            Some(DecodingKey::from_ed_der(&self.public_key))
        } else {
            None
        }
    }
}

/// The content of the element with the given tag at the start of the bytes, and what follows it.
fn element(der: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    (der.first() == Some(&tag)).then(|| any(der)).flatten()
}

/// The content of the element at the start of the bytes, whatever its tag, and what follows it
/// (X.690, section 8.1: identifier, length in the short or the long form, content).
fn any(der: &[u8]) -> Option<(&[u8], &[u8])> {
    let first = *der.get(1)?;
    let (length, header) = if first < 0x80 {
        (usize::from(first), 2)
    } else {
        let bytes = usize::from(first & 0x7F);
        if bytes == 0 || bytes > 4 {
            return None;
        }
        let mut length = 0usize;
        for byte in der.get(2..2 + bytes)? {
            length = (length << 8) | usize::from(*byte);
        }
        (length, 2 + bytes)
    };
    let content = der.get(header..header.checked_add(length)?)?;
    Some((content, &der[header + length..]))
}
