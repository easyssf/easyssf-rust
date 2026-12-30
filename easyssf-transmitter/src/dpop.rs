//! The proof a request has for a token that is bound to a key (DPoP, RFC 9449).

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::jwk::Jwk;
use jsonwebtoken::{Algorithm, DecodingKey};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use url::Url;

use crate::settings::Clock;

/// A proof that was verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfDpopProof {
    /// The public key in its header, the one it is signed with.
    pub jwk: Map<String, Value>,
    /// Its claims.
    pub claims: Map<String, Value>,
}

/// Verifies the DPoP proof of a request (RFC 9449, section 4.3): that it is a proof at all,
/// signed with the key it names, made for the method and the URL of the request, not too old
/// and not seen before. Whether that key is the one the access token is bound to, and whether
/// the proof is for this token, is checked by
/// [`JwtSsfReceiverAuthenticator`](crate::JwtSsfReceiverAuthenticator) from what this returns.
///
/// An authenticator that has none refuses every token that is bound to a key.
pub trait SsfDpopProofVerifier: Send + Sync + 'static {
    /// The proof, `None` if it is not a good one. `proof` is the value of the `DPoP` header,
    /// `target_uri` the URL of the request without query and fragment (RFC 9449, section 4.2),
    /// `bound_to` the thumbprint of the key the access token of the request is bound to
    /// (`cnf.jkt`), if it names one.
    fn verify(&self, proof: &str, method: &str, target_uri: &str, bound_to: Option<&str>) -> Option<SsfDpopProof>;
}

impl<T: SsfDpopProofVerifier> SsfDpopProofVerifier for Arc<T> {
    fn verify(&self, proof: &str, method: &str, target_uri: &str, bound_to: Option<&str>) -> Option<SsfDpopProof> {
        (**self).verify(proof, method, target_uri, bound_to)
    }
}

impl SsfDpopProofVerifier for Arc<dyn SsfDpopProofVerifier> {
    fn verify(&self, proof: &str, method: &str, target_uri: &str, bound_to: Option<&str>) -> Option<SsfDpopProof> {
        (**self).verify(proof, method, target_uri, bound_to)
    }
}

/// Remembers the proofs that were used, so that each is good once (RFC 9449, section 11.1).
pub trait SsfDpopProofStore: Send + Sync + 'static {
    /// Whether the proof was not used before; it is used from now on. `until` is when it is too
    /// old to be accepted anyway and may be forgotten.
    fn first_use(&self, proof_id: &str, until: SystemTime) -> bool;
}

impl<T: SsfDpopProofStore> SsfDpopProofStore for Arc<T> {
    fn first_use(&self, proof_id: &str, until: SystemTime) -> bool {
        (**self).first_use(proof_id, until)
    }
}

/// [`SsfDpopProofStore`] in memory, for one instance of an application. It holds a bounded number
/// of proofs and refuses rather than forgets when it is full: a proof it forgot could be used
/// again.
pub struct InMemorySsfDpopProofStore {
    used: Mutex<(HashMap<String, SystemTime>, Option<SystemTime>)>,
    clock: Clock,
    max_proofs: usize,
}

impl InMemorySsfDpopProofStore {
    /// How many proofs are remembered at most, by default.
    pub const DEFAULT_MAX_PROOFS: usize = 100_000;

    /// A store for [`DEFAULT_MAX_PROOFS`](Self::DEFAULT_MAX_PROOFS) proofs.
    pub fn new() -> Self {
        Self::with(Arc::new(SystemTime::now), Self::DEFAULT_MAX_PROOFS)
    }

    /// A store with a clock, for `max_proofs` proofs.
    ///
    /// # Panics
    ///
    /// If `max_proofs` is zero.
    pub fn with(clock: Clock, max_proofs: usize) -> Self {
        assert!(max_proofs > 0, "max_proofs must be positive");
        Self {
            used: Mutex::new((HashMap::new(), None)),
            clock,
            max_proofs,
        }
    }

    /// How many proofs are remembered.
    pub fn size(&self) -> usize {
        self.used
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .0
            .len()
    }
}

impl Default for InMemorySsfDpopProofStore {
    fn default() -> Self {
        Self::new()
    }
}

impl SsfDpopProofStore for InMemorySsfDpopProofStore {
    fn first_use(&self, proof_id: &str, until: SystemTime) -> bool {
        let now = (self.clock)();
        let mut guard = self.used.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let (used, tidied) = &mut *guard;
        // once a second at most, and whenever there is no room
        let due = tidied.is_none_or(|last| last + Duration::from_secs(1) < now || last > now);
        if used.len() >= self.max_proofs || due {
            used.retain(|_, expiry| *expiry > now);
            *tidied = Some(now);
        }
        if used.len() >= self.max_proofs || used.contains_key(proof_id) {
            return false;
        }
        used.insert(proof_id.to_owned(), until);
        true
    }
}

/// The thumbprint of a public key as a JWK (RFC 7638): the SHA-256 of its required members in
/// base64url, which is what `cnf.jkt` of a token names (RFC 9449, section 6.1). `None` for a key
/// that is no RSA, EC or OKP key with its members.
pub fn jwk_thumbprint(jwk: &Map<String, Value>) -> Option<String> {
    let member = |name: &str| jwk.get(name).and_then(Value::as_str);
    // RFC 7638, section 3.2: the required members, in the order of their names
    let canonical = match member("kty")? {
        "EC" => json!({ "crv": member("crv")?, "kty": "EC", "x": member("x")?, "y": member("y")? }),
        "RSA" => json!({ "e": member("e")?, "kty": "RSA", "n": member("n")? }),
        "OKP" => json!({ "crv": member("crv")?, "kty": "OKP", "x": member("x")? }),
        _ => return None,
    };
    // serde_json keeps the order the members were written in, and writes no whitespace
    Some(URL_SAFE_NO_PAD.encode(Sha256::digest(canonical.to_string())))
}

/// Verifies a DPoP proof by the rules of RFC 9449, section 4.3. A proof is accepted if
///
/// - it is a signed JWT of the type `dpop+jwt`;
/// - its algorithm is an RSA or EC signature (`RS256` to `PS512`, `ES256`, `ES384`), and no
///   symmetric one or none;
/// - its header has the public key as `jwk`, an RSA key of 2048 bits or more or an EC key on the
///   curve of the algorithm, without the private part, and its signature verifies with that key;
/// - it has `jti`, `htm`, `htu` and `iat`;
/// - `htm` is the method of the request and `htu` its URL without query and fragment, compared
///   as RFC 3986, section 6.2 normalizes them: scheme and host whatever their case, the default
///   port named or not;
/// - it was made in the last minute, or as long as is set, and not in the future by more than
///   that;
/// - it was not used before, as the [`SsfDpopProofStore`] remembers.
///
/// Whether the key is the one the access token is bound to (`cnf.jkt`) and whether the proof is
/// for that token (`ath`) is checked by the authenticator from what this returns. The
/// transmitter gives out no nonce (RFC 9449, section 8), so a `nonce` in a proof is not looked
/// at.
pub struct JwtSsfDpopProofVerifier {
    proofs: Arc<dyn SsfDpopProofStore>,
    clock: Clock,
    max_age: Duration,
}

impl JwtSsfDpopProofVerifier {
    /// For how long a proof is accepted after it was made, by default.
    pub const DEFAULT_MAX_AGE: Duration = Duration::from_secs(60);
    /// A proof is a small JWT with a key in its header; what is larger is none.
    const MAX_PROOF_LENGTH: usize = 16 * 1024;
    /// NIST SP 800-131A: an RSA key of less than 2048 bits signs nothing any more.
    const MIN_RSA_KEY_BYTES: usize = 256;

    /// A verifier that remembers the proofs it has seen in memory.
    pub fn new() -> Self {
        Self::with(
            InMemorySsfDpopProofStore::new(),
            Arc::new(SystemTime::now),
            Self::DEFAULT_MAX_AGE,
        )
    }

    /// A verifier with what remembers the proofs that were used, a clock, and for how long a
    /// proof is accepted after it was made, which is also how far in the future its `iat` may
    /// be, as clocks differ.
    ///
    /// # Panics
    ///
    /// If `max_age` is zero.
    pub fn with(proofs: impl SsfDpopProofStore, clock: Clock, max_age: Duration) -> Self {
        assert!(!max_age.is_zero(), "max_age must be positive");
        Self {
            proofs: Arc::new(proofs),
            clock,
            max_age,
        }
    }

    /// RFC 9449, section 4.3, check 5 and 7: an asymmetric key, which an RSA or an EC key is,
    /// and the algorithm it signs with.
    fn algorithm(header: &Map<String, Value>, jwk: &Map<String, Value>) -> Option<Algorithm> {
        let member = |name: &str| jwk.get(name).and_then(Value::as_str);
        let algorithm = match header.get("alg")?.as_str()? {
            "RS256" => Algorithm::RS256,
            "RS384" => Algorithm::RS384,
            "RS512" => Algorithm::RS512,
            "PS256" => Algorithm::PS256,
            "PS384" => Algorithm::PS384,
            "PS512" => Algorithm::PS512,
            "ES256" => Algorithm::ES256,
            "ES384" => Algorithm::ES384,
            _ => return None,
        };
        let fits = match (member("kty")?, algorithm) {
            ("EC", Algorithm::ES256) => member("crv") == Some("P-256"),
            ("EC", Algorithm::ES384) => member("crv") == Some("P-384"),
            ("RSA", Algorithm::ES256 | Algorithm::ES384) | ("EC", _) => false,
            ("RSA", _) => {
                let modulus = URL_SAFE_NO_PAD.decode(member("n")?).ok()?;
                modulus.iter().skip_while(|byte| **byte == 0).count() >= Self::MIN_RSA_KEY_BYTES
            }
            _ => false,
        };
        fits.then_some(algorithm)
    }

    /// RFC 9449, section 4.3, check 9, with the normalization of RFC 3986, section 6.2.2 and
    /// 6.2.3: the query and the fragment are left out, scheme and host are compared whatever
    /// their case, and the default port may be named or not.
    fn is_same_uri(htu: &str, target_uri: &str) -> bool {
        fn normalized(uri: &str) -> Option<(String, String, Option<u16>, String)> {
            let url = Url::parse(uri).ok()?;
            Some((
                url.scheme().to_owned(),
                url.host_str()?.to_ascii_lowercase(),
                url.port_or_known_default(),
                url.path().to_owned(),
            ))
        }
        match (normalized(htu), normalized(target_uri)) {
            (Some(one), Some(other)) => one == other,
            _ => false,
        }
    }

    /// What a proof is remembered by: its `jti` with the key that signed it, as two clients may
    /// come to the same `jti`. As a hash, which also keeps the store from holding what a client
    /// sent as it is.
    fn proof_id(jti: &str, key_thumbprint: &str) -> String {
        let mut digest = Sha256::new();
        for part in [key_thumbprint, jti] {
            // with its length, so that no two lists of parts make the same input
            digest.update(format!("{}:", part.len()));
            digest.update(part);
        }
        digest.finalize().iter().map(|byte| format!("{byte:02x}")).collect()
    }
}

impl Default for JwtSsfDpopProofVerifier {
    fn default() -> Self {
        Self::new()
    }
}

fn json_object(segment: &str) -> Option<Map<String, Value>> {
    match serde_json::from_slice(&URL_SAFE_NO_PAD.decode(segment).ok()?).ok()? {
        Value::Object(object) => Some(object),
        _ => None,
    }
}

impl SsfDpopProofVerifier for JwtSsfDpopProofVerifier {
    fn verify(&self, proof: &str, method: &str, target_uri: &str, bound_to: Option<&str>) -> Option<SsfDpopProof> {
        let proof = proof.trim();
        if proof.len() > Self::MAX_PROOF_LENGTH {
            return None;
        }
        let mut segments = proof.split('.');
        let (header, payload, signature) = (segments.next()?, segments.next()?, segments.next()?);
        if segments.next().is_some() || signature.is_empty() {
            return None;
        }
        let signed = &proof[..header.len() + 1 + payload.len()];
        let header = json_object(header)?;
        // check 4
        if header.get("typ").and_then(Value::as_str) != Some("dpop+jwt") {
            return None;
        }
        let jwk = header.get("jwk")?.as_object()?;
        // check 7: the private key has no place in a proof, though its signature is good
        if ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]
            .iter()
            .any(|private| jwk.contains_key(*private))
        {
            return None;
        }
        let algorithm = Self::algorithm(&header, jwk)?;
        let key = DecodingKey::from_jwk(&serde_json::from_value::<Jwk>(Value::Object(jwk.clone())).ok()?).ok()?;
        if !jsonwebtoken::crypto::verify(signature, signed.as_bytes(), &key, algorithm).unwrap_or(false) {
            return None;
        }
        let claims = json_object(payload)?;
        let text = |name: &str| claims.get(name).and_then(Value::as_str);
        // check 3, 8 and 9
        let jti = text("jti").filter(|jti| !jti.trim().is_empty())?;
        if text("htm") != Some(method) || !Self::is_same_uri(text("htu")?, target_uri) {
            return None;
        }
        // check 11
        let issued_at = claims
            .get("iat")?
            .as_f64()
            .filter(|iat| iat.is_finite() && *iat >= 0.0)?;
        let made = SystemTime::UNIX_EPOCH.checked_add(Duration::try_from_secs_f64(issued_at).ok()?)?;
        let now = (self.clock)();
        if made + self.max_age < now || made > now + self.max_age {
            return None;
        }
        // the key of the token, where the token names one: checked by the authenticator as
        // well, and here so that nobody fills the memory of proofs with proofs of keys of
        // their own
        let thumbprint = jwk_thumbprint(jwk)?;
        if bound_to.is_some_and(|bound_to| bound_to != thumbprint) {
            return None;
        }
        // last, so that only a proof that is good otherwise is remembered; until it is too old
        // to be accepted anyway
        let until = made + self.max_age + Duration::from_secs(1);
        if !self.proofs.first_use(&Self::proof_id(jti, &thumbprint), until) {
            return None;
        }
        Some(SsfDpopProof {
            jwk: jwk.clone(),
            claims,
        })
    }
}
