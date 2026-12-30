//! Signs SETs and publishes the keys.

use std::sync::RwLock;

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

/// [`SsfSetSigner`] with its keys in memory: the one that signs, and the ones that are published
/// besides, a key that signed until lately or one that is going to. The key that signs can be
/// [changed](Self::rotate) while SETs are on their way.
pub struct JwtSsfSetSigner {
    keys: RwLock<Keys>,
}

/// A published key by its `kid`.
type PublishedKey = (String, Map<String, Value>);

#[derive(Clone)]
struct Keys {
    key: EncodingKey,
    algorithm: Algorithm,
    key_id: String,
    public_jwk: Map<String, Value>,
    /// The other published keys, each by its `kid`, in the order they were given.
    others: Vec<PublishedKey>,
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
    pub fn new(key: EncodingKey, algorithm: Algorithm, key_id: &str, jwk: Map<String, Value>) -> Result<Self, String> {
        Ok(Self {
            keys: RwLock::new(Keys {
                public_jwk: Self::signing_key(algorithm, key_id, jwk)?,
                key,
                algorithm,
                key_id: key_id.to_owned(),
                others: Vec::new(),
            }),
        })
    }

    /// The key that signs as it is published.
    fn signing_key(algorithm: Algorithm, key_id: &str, jwk: Map<String, Value>) -> Result<Map<String, Value>, String> {
        if key_id.trim().is_empty() {
            return Err("A key that signs has a key id".to_owned());
        }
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
                    .any(|operation| matches!(operation.as_str(), Some("sign" | "verify"))) => {}
            Some(other) => {
                return Err(format!(
                    "A SET is signed with a key whose key_ops have sign or are not said, not {other}"
                ));
            }
        }
        let mut jwk = Self::public_part(jwk);
        jwk.insert("kid".to_owned(), key_id.into());
        jwk.insert("use".to_owned(), "sig".into());
        jwk.insert("alg".to_owned(), json!(algorithm));
        Ok(jwk)
    }

    /// The public part of a key as it is published: without its private members, and with the
    /// operations its public part has of the ones the key lists. A key whose operations its
    /// public part has none of is published with an empty list, and not without one, which
    /// would say that it is for anything.
    fn public_part(mut jwk: Map<String, Value>) -> Map<String, Value> {
        for private in Self::PRIVATE_MEMBERS {
            jwk.remove(private);
        }
        if let Some(Value::Array(operations)) = jwk.get("key_ops") {
            let mut published: Vec<&str> = Vec::new();
            for operation in operations.iter().filter_map(Value::as_str) {
                let public = match operation {
                    "sign" | "verify" => "verify",
                    "decrypt" | "encrypt" => "encrypt",
                    "unwrapKey" | "wrapKey" => "wrapKey",
                    // what is derived with both parts of a key is nothing its public part
                    // does
                    _ => continue,
                };
                if !published.contains(&public) {
                    published.push(public);
                }
            }
            let published = json!(published);
            jwk.insert("key_ops".to_owned(), published);
        }
        jwk
    }

    /// The other keys as they are published, by their `kid`: a receiver finds the key of a SET
    /// by it, so it has to name one key.
    fn other_keys(
        signing: &str,
        others: impl IntoIterator<Item = Map<String, Value>>,
    ) -> Result<Vec<PublishedKey>, String> {
        let mut published: Vec<PublishedKey> = Vec::new();
        for other in others {
            let Some(key_id) = other
                .get("kid")
                .and_then(Value::as_str)
                .filter(|kid| !kid.trim().is_empty())
                .map(str::to_owned)
            else {
                return Err("A published key must have a key id".to_owned());
            };
            if key_id == signing || published.iter().any(|(known, _)| *known == key_id) {
                return Err(format!("The key id {key_id} names two of the published keys"));
            }
            if other.get("kty").and_then(Value::as_str) == Some("oct") {
                return Err(format!("The published key {key_id} must have a public part"));
            }
            published.push((key_id, Self::public_part(other)));
        }
        Ok(published)
    }

    /// The signer with keys that are published besides the one that signs: a key that signed
    /// until lately, so that the SETs it signed are still verified, or one that is going to
    /// sign, so that receivers know it before it does. Each is a JWK with a `kid`; its private
    /// part, if it is given with one, is left out.
    ///
    /// # Errors
    ///
    /// If a key has no `kid`, the `kid` of another published key, or no public part.
    pub fn with_published_keys(self, others: impl IntoIterator<Item = Map<String, Value>>) -> Result<Self, String> {
        {
            let mut keys = self.write();
            keys.others = Self::other_keys(&keys.key_id, others)?;
        }
        Ok(self)
    }

    /// Signs with another key from now on. The key that signed until now stays published, so
    /// that the SETs it signed, which may still be on their way, are verified; so does every
    /// other published key, but the new one itself, should it have been published ahead.
    /// [`retire`](Self::retire) takes a key out once nothing it signed is on its way.
    ///
    /// # Errors
    ///
    /// As [`new`](Self::new); the signer keeps the key it has.
    pub fn rotate(
        &self,
        key: EncodingKey,
        algorithm: Algorithm,
        key_id: &str,
        jwk: Map<String, Value>,
    ) -> Result<(), String> {
        let public_jwk = Self::signing_key(algorithm, key_id, jwk)?;
        let mut keys = self.write();
        let mut others = vec![(keys.key_id.clone(), keys.public_jwk.clone())];
        others.extend(keys.others.iter().filter(|(known, _)| known != key_id).cloned());
        if keys.key_id == key_id {
            others.remove(0);
        }
        *keys = Keys {
            key,
            algorithm,
            key_id: key_id.to_owned(),
            public_jwk,
            others,
        };
        Ok(())
    }

    /// Stops publishing a key that does not sign, and says whether there was one of that `kid`.
    pub fn retire(&self, key_id: &str) -> bool {
        let mut keys = self.write();
        let before = keys.others.len();
        keys.others.retain(|(known, _)| known != key_id);
        keys.others.len() < before
    }

    /// The `kid` of the published keys: the one that signs first.
    pub fn published_key_ids(&self) -> Vec<String> {
        let keys = self.read();
        std::iter::once(keys.key_id.clone())
            .chain(keys.others.iter().map(|(key_id, _)| key_id.clone()))
            .collect()
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Keys> {
        self.keys.read().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Keys> {
        self.keys.write().unwrap_or_else(|poisoned| poisoned.into_inner())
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

    /// The `kid` of the key that signs.
    pub fn key_id(&self) -> String {
        self.read().key_id.clone()
    }
}

impl SsfSetSigner for JwtSsfSetSigner {
    fn sign(&self, claims: &Map<String, Value>) -> Result<String, BoxError> {
        // the key as it is now: one that is changed while this signs is the next one's
        let keys = self.read().clone();
        let mut header = Header::new(keys.algorithm);
        header.typ = Some(protocol::SET_JWT_TYPE.to_owned());
        header.kid = Some(keys.key_id);
        Ok(jsonwebtoken::encode(&header, claims, &keys.key)?)
    }

    fn jwk_set(&self) -> Value {
        let keys = self.read();
        let published: Vec<&Map<String, Value>> = std::iter::once(&keys.public_jwk)
            .chain(keys.others.iter().map(|(_, jwk)| jwk))
            .collect();
        json!({ "keys": published })
    }
}

impl std::fmt::Debug for JwtSsfSetSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JwtSsfSetSigner")
            .field("key_ids", &self.published_key_ids())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signer(change: impl FnOnce(&mut Map<String, Value>)) -> Result<JwtSsfSetSigner, String> {
        let (key, mut jwk) = key();
        change(&mut jwk);
        JwtSsfSetSigner::new(key, Algorithm::ES384, "key-1", jwk)
    }

    /// A new key and its JWK, without what a signer adds.
    fn key() -> (EncodingKey, Map<String, Value>) {
        let keys = JwtSsfSetSigner::generate().read().clone();
        let mut jwk = keys.public_jwk;
        for member in ["kid", "use", "alg"] {
            jwk.remove(member);
        }
        (keys.key, jwk)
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

    fn kid_of(set: &str) -> String {
        jsonwebtoken::decode_header(set).unwrap().kid.unwrap()
    }

    #[test]
    fn keys_without_a_key_id_or_with_the_same_one_are_refused() {
        let other = |kid: Option<&str>| {
            let (_, mut jwk) = key();
            if let Some(kid) = kid {
                jwk.insert("kid".into(), json!(kid));
            }
            jwk
        };
        let with = |others: Vec<Map<String, Value>>| signer(|_| {}).unwrap().with_published_keys(others);
        assert!(with(vec![other(None)]).is_err());
        assert!(with(vec![other(Some(" "))]).is_err());
        // the one of the key that signs, and of another published key
        assert!(with(vec![other(Some("key-1"))]).is_err());
        assert!(with(vec![other(Some("old")), other(Some("old"))]).is_err());
        // a key without a public part
        let mut secret = Map::new();
        secret.insert("kty".into(), json!("oct"));
        secret.insert("kid".into(), json!("secret"));
        assert!(with(vec![secret]).is_err());
        let (key, jwk) = key();
        assert!(JwtSsfSetSigner::new(key, Algorithm::ES384, " ", jwk).is_err());
        assert_eq!(
            with(vec![other(Some("old")), other(Some("next"))])
                .unwrap()
                .published_key_ids(),
            ["key-1", "old", "next"]
        );
    }

    #[test]
    fn private_keys_are_never_published_and_a_key_for_nothing_is_published_as_one() {
        let (_, mut other) = key();
        other.insert("kid".into(), json!("derives"));
        other.insert("d".into(), json!("AAAA"));
        other.insert("key_ops".into(), json!(["deriveKey", "deriveBits"]));
        let signer = signer(|_| {}).unwrap().with_published_keys([other]).unwrap();
        let derived = &signer.jwk_set()["keys"][1];
        assert_eq!(derived["kid"], "derives");
        assert!(derived.get("d").is_none());
        // an empty list, and not none: a key without key_ops is one for anything
        assert_eq!(derived["key_ops"], json!([]));
    }

    #[test]
    fn set_signed_before_the_key_changed_is_still_verified() {
        let signer = signer(|_| {}).unwrap();
        let before = signer.sign(&Map::new()).unwrap();
        assert_eq!(kid_of(&before), "key-1");

        // a key that does not sign is refused, and the signer keeps the key it has
        let (encryption, mut jwk) = key();
        jwk.insert("use".into(), json!("enc"));
        assert!(signer.rotate(encryption, Algorithm::ES384, "key-2", jwk).is_err());
        assert_eq!(signer.published_key_ids(), ["key-1"]);

        let (next, jwk) = key();
        signer.rotate(next, Algorithm::ES384, "key-2", jwk).unwrap();
        assert_eq!(signer.key_id(), "key-2");
        assert_eq!(kid_of(&signer.sign(&Map::new()).unwrap()), "key-2");
        // the key that signed until now stays published
        assert_eq!(signer.published_key_ids(), ["key-2", "key-1"]);
        let published = signer.jwk_set();
        let old = &published["keys"][1];
        assert_eq!((&old["kid"], &old["use"]), (&json!("key-1"), &json!("sig")));

        // until it is retired
        assert!(signer.retire("key-1"));
        assert!(!signer.retire("key-1"));
        // the key that signs is not retired
        assert!(!signer.retire("key-2"));
        assert_eq!(signer.published_key_ids(), ["key-2"]);
    }

    #[test]
    fn key_is_published_before_it_signs() {
        let (next, next_jwk) = key();
        let mut ahead = next_jwk.clone();
        ahead.insert("kid".into(), json!("key-2"));
        let signer = signer(|_| {}).unwrap().with_published_keys([ahead]).unwrap();
        assert_eq!(signer.published_key_ids(), ["key-1", "key-2"]);
        signer.rotate(next, Algorithm::ES384, "key-2", next_jwk).unwrap();
        // once, as the key that signs
        assert_eq!(signer.published_key_ids(), ["key-2", "key-1"]);
    }
}
