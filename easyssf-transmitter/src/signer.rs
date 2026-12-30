//! Signs SETs and publishes the keys.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use easyssf_core::{BoxError, protocol};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use p384::elliptic_curve::Generate;
use p384::elliptic_curve::sec1::ToSec1Point;
use p384::pkcs8::EncodePrivateKey;
use serde_json::{Map, Value, json};

/// Signs the SETs of a transmitter and says which keys verify them. Implement it to sign in a
/// KMS or an HSM.
pub trait SsfSetSigner: Send + Sync + 'static {
    /// Signs the claims of a SET as a JWS in compact serialization, explicitly typed
    /// `secevent+jwt` (RFC 8417, section 2.3).
    fn sign(&self, claims: &Map<String, Value>) -> Result<String, BoxError>;

    /// The JWK Set with the public keys a receiver verifies the SETs with (RFC 7517, section 5).
    fn jwk_set(&self) -> Value;
}

/// [`SsfSetSigner`] with one key in memory.
pub struct JwtSsfSetSigner {
    key: EncodingKey,
    algorithm: Algorithm,
    key_id: String,
    public_jwk: Value,
}

impl JwtSsfSetSigner {
    /// The members of a JWK that are the private part of a key (RFC 7518, sections 6.2.2 and
    /// 6.3.2), which is never published.
    const PRIVATE_MEMBERS: [&'static str; 7] = ["d", "p", "q", "dp", "dq", "qi", "oth"];

    /// A signer with a key that is loaded already. `jwk` is the key as a JWK (RFC 7517), which
    /// is published with the `kid`, `use` and `alg` of the signer and without its private part.
    ///
    /// A key may say what it is for with `key_ops` (RFC 7517, section 4.3), and what a private
    /// key is for, its public part is not: a key that signs is published as one that verifies.
    /// A receiver that goes by them, Web Crypto for instance, refuses to verify with a key that
    /// says `sign`.
    ///
    /// # Errors
    ///
    /// If the key is no RSA or EC key, says that it is for encryption (`use`, RFC 7517, section
    /// 4.2), or lists operations (`key_ops`) that have neither `sign` nor `verify`: what
    /// `key_ops` lists is all the key is for.
    pub fn new(
        key: EncodingKey,
        algorithm: Algorithm,
        key_id: &str,
        mut jwk: Map<String, Value>,
    ) -> Result<Self, String> {
        match jwk.get("kty").and_then(Value::as_str) {
            Some("RSA" | "EC") => {}
            other => {
                return Err(format!(
                    "A SET is signed with an RSA or an EC key, not with one of the type {}",
                    other.unwrap_or("that is not said")
                ));
            }
        }
        match jwk.get("use") {
            None | Some(Value::Null) => {}
            Some(Value::String(key_use)) if key_use == "sig" => {}
            Some(other) => {
                return Err(format!(
                    "A SET is signed with a key whose use is sig or not said, not {other}"
                ));
            }
        }
        match jwk.get("key_ops") {
            None | Some(Value::Null) => {}
            Some(Value::Array(operations))
                if operations
                    .iter()
                    .any(|operation| matches!(operation.as_str(), Some("sign" | "verify"))) =>
            {
                // of what the key is for, what its public part is for
                let mut published: Vec<&str> = Vec::new();
                for operation in operations.iter().filter_map(Value::as_str) {
                    let public = match operation {
                        "sign" | "verify" => "verify",
                        "decrypt" | "encrypt" => "encrypt",
                        "unwrapKey" | "wrapKey" => "wrapKey",
                        // what is derived with both parts of a key is nothing its public
                        // part does
                        _ => continue,
                    };
                    if !published.contains(&public) {
                        published.push(public);
                    }
                }
                jwk.insert("key_ops".to_owned(), json!(published));
            }
            Some(other) => {
                return Err(format!(
                    "A SET is signed with a key whose key_ops have sign or are not said, not {other}"
                ));
            }
        }
        for private in Self::PRIVATE_MEMBERS {
            jwk.remove(private);
        }
        jwk.insert("kid".to_owned(), key_id.into());
        jwk.insert("use".to_owned(), "sig".into());
        jwk.insert("alg".to_owned(), json!(algorithm));
        Ok(Self {
            key,
            algorithm,
            key_id: key_id.to_owned(),
            public_jwk: Value::Object(jwk),
        })
    }

    /// A signer with a new key of the curve P-384, which signs with `ES384`: an algorithm a
    /// receiver of easyssf accepts by default. The key is gone with the process.
    pub fn generate() -> Self {
        let key = p384::SecretKey::try_generate_from_rng(&mut getrandom::SysRng).expect("an EC key");
        let pem = key.to_pkcs8_pem(Default::default()).expect("PEM");
        // the uncompressed point: 0x04, then x and y of the same length (SEC 1, section 2.3.3)
        let point = key.public_key().to_sec1_point(false).as_bytes().to_vec();
        let coordinate = (point.len() - 1) / 2;
        let jwk = json!({
            "kty": "EC", "crv": "P-384",
            "x": URL_SAFE_NO_PAD.encode(&point[1..=coordinate]),
            "y": URL_SAFE_NO_PAD.encode(&point[1 + coordinate..]),
        });
        Self::new(
            EncodingKey::from_ec_pem(pem.as_bytes()).expect("the key that was generated"),
            Algorithm::ES384,
            &uuid::Uuid::new_v4().to_string(),
            jwk.as_object().cloned().unwrap_or_default(),
        )
        .expect("an EC key without a use")
    }

    /// The `kid` of the key.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }
}

impl SsfSetSigner for JwtSsfSetSigner {
    fn sign(&self, claims: &Map<String, Value>) -> Result<String, BoxError> {
        let mut header = Header::new(self.algorithm);
        header.typ = Some(protocol::SET_JWT_TYPE.to_owned());
        header.kid = Some(self.key_id.clone());
        Ok(jsonwebtoken::encode(&header, claims, &self.key)?)
    }

    fn jwk_set(&self) -> Value {
        json!({ "keys": [self.public_jwk] })
    }
}

impl std::fmt::Debug for JwtSsfSetSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtSsfSetSigner")
            .field("algorithm", &self.algorithm)
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer(change: impl FnOnce(&mut Map<String, Value>)) -> Result<JwtSsfSetSigner, String> {
        let generated = JwtSsfSetSigner::generate();
        let mut jwk = generated.public_jwk.as_object().cloned().unwrap();
        for member in ["kid", "use", "alg"] {
            jwk.remove(member);
        }
        change(&mut jwk);
        JwtSsfSetSigner::new(generated.key, Algorithm::ES384, "key-1", jwk)
    }

    fn published(signer: &JwtSsfSetSigner) -> Value {
        signer.jwk_set()["keys"][0].clone()
    }

    #[test]
    fn key_that_is_for_encryption_or_for_other_operations_does_not_sign() {
        // RFC 7517, section 4.2
        let error = signer(|jwk| {
            jwk.insert("use".into(), json!("enc"));
        })
        .unwrap_err();
        assert!(error.contains("enc"), "{error}");
        // section 4.3: what key_ops lists is all the key is for, also where it has no use
        for operations in [
            json!(["deriveKey"]),
            json!(["encrypt", "wrapKey"]),
            json!([]),
            json!("sign"),
        ] {
            let error = signer(|jwk| {
                jwk.insert("key_ops".into(), operations.clone());
            })
            .unwrap_err();
            assert!(error.contains("key_ops"), "{operations}: {error}");
        }
        // and a key that is neither an RSA nor an EC key
        assert!(
            signer(|jwk| {
                jwk.insert("kty".into(), json!("oct"));
            })
            .is_err()
        );
        assert!(
            signer(|jwk| {
                jwk.remove("kty");
            })
            .is_err()
        );
    }

    #[test]
    fn key_that_signs_is_published_as_a_key_that_verifies() {
        let plain = signer(|_| {}).unwrap();
        let key = published(&plain);
        assert_eq!(
            (&key["kid"], &key["use"], &key["alg"]),
            (&json!("key-1"), &json!("sig"), &json!("ES384"))
        );
        // without key_ops it says nothing of them
        assert!(key.get("key_ops").is_none());

        let signing = signer(|jwk| {
            jwk.insert("use".into(), json!("sig"));
            jwk.insert("key_ops".into(), json!(["sign", "verify", "deriveBits", "sign"]));
            // the private part has no place in what is published
            jwk.insert("d".into(), json!("AAAA"));
        })
        .unwrap();
        let key = published(&signing);
        assert_eq!(key["key_ops"], json!(["verify"]));
        assert!(key.get("d").is_none());
        // and it signs
        let set = signing.sign(&Map::new()).unwrap();
        assert_eq!(set.split('.').count(), 3);
    }
}
