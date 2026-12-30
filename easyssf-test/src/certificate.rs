//! A self-signed X.509 certificate for a key of the tests (RFC 5280), written by hand: enough
//! for an authorization server that finds the key of a client by the thumbprint of its
//! certificate.

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, EncodingKey};

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const INTEGER: u8 = 0x02;
const BIT_STRING: u8 = 0x03;
const NULL: u8 = 0x05;
const OBJECT_IDENTIFIER: u8 = 0x06;
const UTF8_STRING: u8 = 0x0C;
const UTC_TIME: u8 = 0x17;

/// `rsaEncryption`, 1.2.840.113549.1.1.1.
const RSA_ENCRYPTION: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01];
/// `sha256WithRSAEncryption`, 1.2.840.113549.1.1.11.
const SHA256_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
/// `id-ecPublicKey`, 1.2.840.10045.2.1.
const EC_PUBLIC_KEY: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
/// `secp256r1`, 1.2.840.10045.3.1.7, and `secp384r1`, 1.3.132.0.34.
const P256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07];
const P384: &[u8] = &[0x2B, 0x81, 0x04, 0x00, 0x22];
/// `ecdsa-with-SHA256`, 1.2.840.10045.4.3.2, and `ecdsa-with-SHA384`, 1.2.840.10045.4.3.3.
const ECDSA_WITH_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const ECDSA_WITH_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
/// `id-at-commonName`, 2.5.4.3.
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

/// The public key a certificate is for.
pub(crate) enum PublicKey<'a> {
    /// An RSA key: modulus and exponent, big endian.
    Rsa { n: &'a [u8], e: &'a [u8] },
    /// An EC key: the uncompressed point, and whether its curve is P-384 and not P-256.
    Ec { point: &'a [u8], p384: bool },
}

fn element(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut der = vec![tag];
    match content.len() {
        length if length < 0x80 => der.push(length as u8),
        length if length <= 0xFF => der.extend([0x81, length as u8]),
        length => der.extend([0x82, (length >> 8) as u8, length as u8]),
    }
    der.extend(content);
    der
}

fn sequence(elements: &[Vec<u8>]) -> Vec<u8> {
    element(SEQUENCE, &elements.concat())
}

/// A non-negative integer from its bytes, big endian.
fn integer(bytes: &[u8]) -> Vec<u8> {
    let zeros = bytes.iter().take_while(|byte| **byte == 0).count();
    let mut content = bytes[zeros.min(bytes.len().saturating_sub(1))..].to_vec();
    if content.first().is_none_or(|first| first & 0x80 != 0) {
        content.insert(0, 0);
    }
    element(INTEGER, &content)
}

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    element(BIT_STRING, &[&[0u8][..], bytes].concat())
}

fn name(common_name: &str) -> Vec<u8> {
    sequence(&[element(
        SET,
        &sequence(&[
            element(OBJECT_IDENTIFIER, COMMON_NAME),
            element(UTF8_STRING, common_name.as_bytes()),
        ]),
    )])
}

/// The DER encoding of a certificate the key signed for itself, with the given common name.
pub(crate) fn self_signed(
    common_name: &str,
    public_key: &PublicKey<'_>,
    key: &EncodingKey,
    algorithm: Algorithm,
) -> Vec<u8> {
    let (public_key_info, signature_algorithm) = match public_key {
        PublicKey::Rsa { n, e } => (
            sequence(&[
                sequence(&[element(OBJECT_IDENTIFIER, RSA_ENCRYPTION), element(NULL, &[])]),
                bit_string(&sequence(&[integer(n), integer(e)])),
            ]),
            sequence(&[element(OBJECT_IDENTIFIER, SHA256_WITH_RSA), element(NULL, &[])]),
        ),
        PublicKey::Ec { point, p384 } => (
            sequence(&[
                sequence(&[
                    element(OBJECT_IDENTIFIER, EC_PUBLIC_KEY),
                    element(OBJECT_IDENTIFIER, if *p384 { P384 } else { P256 }),
                ]),
                bit_string(point),
            ]),
            sequence(&[element(
                OBJECT_IDENTIFIER,
                if *p384 { ECDSA_WITH_SHA384 } else { ECDSA_WITH_SHA256 },
            )]),
        ),
    };
    let tbs = sequence(&[
        // version 3
        element(0xA0, &integer(&[2])),
        integer(&[1]),
        signature_algorithm.clone(),
        name(common_name),
        sequence(&[element(UTC_TIME, b"250101000000Z"), element(UTC_TIME, b"491231235959Z")]),
        name(common_name),
        public_key_info,
    ]);
    // the signature of a JWS with RS256, ES256 or ES384 is the one of these algorithms, for
    // ECDSA as r and s side by side where a certificate has them as two integers (RFC 5480)
    let signature = jsonwebtoken::crypto::sign(&tbs, key, algorithm).expect("signature");
    let mut signature = URL_SAFE_NO_PAD.decode(signature).expect("base64url");
    if matches!(public_key, PublicKey::Ec { .. }) {
        let (r, s) = signature.split_at(signature.len() / 2);
        signature = sequence(&[integer(r), integer(s)]);
    }
    sequence(&[tbs, signature_algorithm, bit_string(&signature)])
}

/// The certificate in PEM format (RFC 7468, section 5).
pub(crate) fn pem(der: &[u8]) -> String {
    let base64 = STANDARD.encode(der);
    let lines: Vec<&str> = base64
        .as_bytes()
        .chunks(64)
        .map(|line| std::str::from_utf8(line).expect("ASCII"))
        .collect();
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        lines.join("\n")
    )
}
