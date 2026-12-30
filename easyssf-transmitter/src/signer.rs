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
    /// A signer with a key that is loaded already. `public_jwk` is the public key as a JWK (RFC
    /// 7517), which is published with the `kid`, `use` and `alg` of the signer.
    pub fn new(key: EncodingKey, algorithm: Algorithm, key_id: &str, mut public_jwk: Map<String, Value>) -> Self {
        public_jwk.insert("kid".to_owned(), key_id.into());
        public_jwk.insert("use".to_owned(), "sig".into());
        public_jwk.insert("alg".to_owned(), json!(algorithm));
        Self {
            key,
            algorithm,
            key_id: key_id.to_owned(),
            public_jwk: Value::Object(public_jwk),
        }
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
