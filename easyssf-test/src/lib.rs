//! `TestTransmitter`: a minimal SSF transmitter / identity provider for the tests of a receiver.
//! It publishes transmitter metadata and a JWK Set, signs SETs and access tokens, issues access
//! tokens for the client credentials grant and offers stream management and a poll endpoint that
//! behave like the ones of Keycloak. Everything is served in-process through the receiver's
//! [`SsfHttpClient`] trait: give the receiver under test the transmitter as its HTTP client, no
//! socket is involved.
//!
//! The client authenticates at the token endpoint with [its secret](TestTransmitter::CLIENT_SECRET)
//! (`client_secret_basic` or `client_secret_post`) unless the transmitter is told to require a
//! signed assertion ([`TestTransmitter::require_private_key_jwt`]) or an assertion of the platform
//! ([`TestTransmitter::require_client_assertion`]). As no socket is involved, there is no TLS
//! handshake and no client certificate to require.
//!
//! ```
//! # use easyssf_test::{TestTransmitter, subjects::{complex, iss_sub, opaque}};
//! let transmitter = TestTransmitter::new();
//! let mut claims = transmitter.set_claims("CaepSessionRevoked", Some(complex(Some(iss_sub(transmitter.issuer(), "alice")), Some(opaque("session-1")))));
//! claims.insert("aud".to_owned(), "https://my-app.example".into());
//! let encoded_set = transmitter.sign_set(&claims);
//! // POST encoded_set to /ssf/push, or transmitter.queue_set(&encoded_set) for a polling receiver
//! ```

mod certificate;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use easyssf_receiver::BoxError;
use easyssf_receiver::http::{SsfHttpClient, SsfHttpRequest, SsfHttpResponse};
use jsonwebtoken::jwk::{Jwk, JwkSet};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, Header, Validation};
use p256::elliptic_curve::Generate;
use p256::elliptic_curve::sec1::ToSec1Point;
use p256::pkcs8::EncodePrivateKey;
use rsa::pkcs1::EncodeRsaPrivateKey;
use rsa::traits::PublicKeyParts;
use serde_json::{Map, Value, json};
use tokio::sync::Notify;

pub use easyssf_core::event::subjects;

/// The elliptic curve of a [`TestSigningKey`], see [`TestSigningKey::generate_ec`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TestCurve {
    /// P-256, for `ES256`.
    P256,
    /// P-384, for `ES384`.
    P384,
}

impl TestCurve {
    /// The name of the curve in a JWK (RFC 7518, section 6.2.1.1): `P-256` or `P-384`.
    pub fn name(self) -> &'static str {
        match self {
            Self::P256 => "P-256",
            Self::P384 => "P-384",
        }
    }
}

/// A key pair a [`TestTransmitter`] signs with, together with its `kid`: an RSA key of any size,
/// so that tests can sign with keys a receiver has to reject, or an EC key, for a transmitter
/// that does not sign with RSA.
#[derive(Clone)]
pub struct TestSigningKey {
    kid: String,
    bits: usize,
    curve: Option<TestCurve>,
    algorithm: Algorithm,
    encoding_key: EncodingKey,
    private_key_pem: String,
    jwk: Value,
    certificate_der: Vec<u8>,
}

impl TestSigningKey {
    /// Generates an RSA key pair; `TestSigningKey::generate(1024, "weak")` is one a receiver
    /// refuses.
    pub fn generate(bits: usize, kid: &str) -> Self {
        let key = rsa::PrivateKey::new(&mut getrandom::SysRng, bits).expect("RSA key");
        let pem = key.to_pkcs1_pem(Default::default()).expect("PEM");
        let jwk = json!({
            "kty": "RSA", "use": "sig", "kid": kid,
            "n": URL_SAFE_NO_PAD.encode(key.n_bytes()),
            "e": URL_SAFE_NO_PAD.encode(key.e_bytes()),
        });
        let encoding_key = EncodingKey::from_rsa_pem(pem.as_bytes()).expect("key");
        let public_key = certificate::PublicKey::Rsa {
            n: &key.n_bytes(),
            e: &key.e_bytes(),
        };
        Self {
            kid: kid.to_owned(),
            bits,
            curve: None,
            algorithm: Algorithm::RS256,
            certificate_der: certificate::self_signed(kid, &public_key, &encoding_key, Algorithm::RS256),
            encoding_key,
            private_key_pem: pem.to_string(),
            jwk,
        }
    }

    /// Generates an EC key pair on the given curve, which signs with `ES256` (P-256) or `ES384`
    /// (P-384).
    pub fn generate_ec(curve: TestCurve, kid: &str) -> Self {
        // the uncompressed point: 0x04, then x and y of the same length (SEC 1, section 2.3.3)
        let (pem, point, algorithm) = match curve {
            TestCurve::P256 => {
                let key = p256::SecretKey::try_generate_from_rng(&mut getrandom::SysRng).expect("EC key");
                (
                    key.to_pkcs8_pem(Default::default()).expect("PEM"),
                    key.public_key().to_sec1_point(false).as_bytes().to_vec(),
                    Algorithm::ES256,
                )
            }
            TestCurve::P384 => {
                let key = p384::SecretKey::try_generate_from_rng(&mut getrandom::SysRng).expect("EC key");
                (
                    key.to_pkcs8_pem(Default::default()).expect("PEM"),
                    key.public_key().to_sec1_point(false).as_bytes().to_vec(),
                    Algorithm::ES384,
                )
            }
        };
        let coordinate = (point.len() - 1) / 2;
        let jwk = json!({
            "kty": "EC", "use": "sig", "kid": kid, "crv": curve.name(),
            "x": URL_SAFE_NO_PAD.encode(&point[1..=coordinate]),
            "y": URL_SAFE_NO_PAD.encode(&point[1 + coordinate..]),
        });
        let encoding_key = EncodingKey::from_ec_pem(pem.as_bytes()).expect("key");
        let public_key = certificate::PublicKey::Ec {
            point: &point,
            p384: curve == TestCurve::P384,
        };
        Self {
            kid: kid.to_owned(),
            bits: coordinate * 8,
            curve: Some(curve),
            algorithm,
            certificate_der: certificate::self_signed(kid, &public_key, &encoding_key, algorithm),
            encoding_key,
            private_key_pem: pem.to_string(),
            jwk,
        }
    }

    /// A certificate of the key, signed by the key itself, in DER: for a client that names its
    /// key by the certificate, see [`TestTransmitter::require_private_key_jwt_with_certificates`].
    pub fn certificate_der(&self) -> &[u8] {
        &self.certificate_der
    }

    /// The [certificate](Self::certificate_der) in PEM format.
    pub fn certificate_pem(&self) -> String {
        certificate::pem(&self.certificate_der)
    }

    /// The SHA-256 thumbprint of the DER encoding of the [certificate](Self::certificate_der),
    /// as an `x5t#S256` header names it (RFC 7515, section 4.1.8).
    pub fn certificate_thumbprint(&self) -> String {
        use sha2::Digest;
        URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(&self.certificate_der))
    }

    /// The `kid` of the key, in the JWK Set and in the header of every token signed with it.
    pub fn key_id(&self) -> &str {
        &self.kid
    }

    /// The size of the key in bits: of the modulus of an RSA key, of the field of an EC key.
    pub fn key_size(&self) -> usize {
        self.bits
    }

    /// The curve of an EC key, `None` for an RSA key.
    pub fn curve(&self) -> Option<TestCurve> {
        self.curve
    }

    /// The algorithm the key signs with unless another one is asked for: `RS256` for an RSA key,
    /// `ES256` or `ES384` by the curve of an EC key (RFC 7518, section 3.4).
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The private key in PEM format, PKCS #1 for an RSA key and PKCS #8 for an EC key: for a
    /// client that authenticates with `private_key_jwt`.
    pub fn private_key_pem(&self) -> &str {
        &self.private_key_pem
    }

    /// The public key as a JWK (RFC 7517): `kty`, `use`, `kid`, and `n` and `e` of an RSA key or
    /// `crv`, `x` and `y` of an EC key.
    pub fn public_jwk(&self) -> Value {
        self.jwk.clone()
    }

    /// The same key under another `kid`, for a SET that names a key the receiver does not know.
    pub fn with_key_id(&self, kid: &str) -> Self {
        let mut jwk = self.jwk.clone();
        jwk["kid"] = Value::String(kid.to_owned());
        Self {
            kid: kid.to_owned(),
            jwk,
            ..self.clone()
        }
    }
}

/// Where the transmitter publishes its metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataLocation {
    /// SSF 1.0, section 7.2: `/.well-known/ssf-configuration` followed by the path of the
    /// issuer.
    Ssf,
    /// `/.well-known/ssf-configuration` under the path of the issuer, as OpenID Connect Discovery
    /// places its document and some transmitters do.
    OidcStyle,
    /// No metadata is published.
    None,
}

const REALM: &str = "/realms/test";

struct Inner {
    issuer: String,
    key: TestSigningKey,
    documents: Mutex<HashMap<String, String>>,
    streams: Mutex<Vec<Map<String, Value>>>,
    queued_sets: Mutex<Vec<(String, String)>>,
    set_queued: Notify,
    acknowledged_sets: Mutex<Vec<String>>,
    reported_errors: Mutex<Vec<(String, Value)>>,
    verification_requests: Mutex<Vec<String>>,
    added_subjects: Mutex<Vec<Map<String, Value>>>,
    removed_subjects: Mutex<Vec<Map<String, Value>>>,
    requests: AtomicUsize,
    token_requests: AtomicUsize,
    poll_requests: AtomicUsize,
    last_poll_request: Mutex<Map<String, Value>>,
    long_poll_hold: Mutex<Duration>,
    available: AtomicBool,
    valid_access_token: Mutex<String>,
    stream_issuer: Mutex<Option<String>>,
    last_user_agent: Mutex<Option<String>>,
    push_authorization_headers: Mutex<HashMap<String, String>>,
    client_authentication: Mutex<ClientAuthentication>,
    used_assertion_ids: Mutex<Vec<String>>,
    client_authentication_failures: Mutex<Vec<String>>,
    last_client_assertion: Mutex<Option<String>>,
}

/// How the token endpoint authenticates the client.
#[derive(Clone)]
enum ClientAuthentication {
    ClientSecret,
    PrivateKeyJwt {
        client_keys: Vec<Value>,
    },
    /// By the thumbprint of a certificate, each with the key of the certificate
    PrivateKeyJwtByCertificate {
        certificates: Vec<(String, Value)>,
    },
    ClientAssertion {
        issuer: String,
        subject: String,
        issuer_keys: Vec<Value>,
    },
}

/// A minimal SSF transmitter for tests, see the [crate documentation](crate). Cheap to clone;
/// clones share the state. Use it as the [`SsfHttpClient`] of the receiver under test.
#[derive(Clone)]
pub struct TestTransmitter {
    inner: Arc<Inner>,
}

impl Default for TestTransmitter {
    fn default() -> Self {
        Self::new()
    }
}

/// The 2048 bit key every default transmitter of the process signs with: generating one takes a
/// while, and the tests do not depend on the keys of two transmitters differing.
fn shared_key() -> &'static TestSigningKey {
    static KEY: OnceLock<TestSigningKey> = OnceLock::new();
    KEY.get_or_init(|| TestSigningKey::generate(2048, "test-key"))
}

impl TestTransmitter {
    /// The audience of the SETs the transmitter signs by default.
    pub const AUDIENCE: &'static str = "https://receiver.example";
    /// The client id the token endpoint accepts.
    pub const CLIENT_ID: &'static str = "receiver";
    /// The client secret the token endpoint accepts.
    pub const CLIENT_SECRET: &'static str = "receiver-secret";
    /// The access token the token endpoint issues until [`expire_access_tokens`](Self::expire_access_tokens).
    pub const ACCESS_TOKEN: &'static str = "transmitter-access-token";
    /// The `typ` header of a SET (RFC 8417, section 2.3).
    pub const SECEVENT_JWT_TYPE: &'static str = "secevent+jwt";
    /// The `typ` header of a plain JWT such as an access token.
    pub const JWT_TYPE: &'static str = "JWT";

    /// A transmitter at `https://transmitter.example/realms/test` with its metadata at the SSF
    /// location.
    pub fn new() -> Self {
        Self::with_metadata(MetadataLocation::Ssf, None)
    }

    /// A transmitter that publishes its metadata at the given location, or not at all. `host` is
    /// the host of the issuer, `transmitter.example` if `None`; give every transmitter of a test
    /// its own, as a receiver tells transmitters apart by issuer.
    pub fn with_metadata(location: MetadataLocation, host: Option<&str>) -> Self {
        let transmitter = Self {
            inner: Arc::new(Inner {
                issuer: format!("https://{}{REALM}", host.unwrap_or("transmitter.example")),
                key: shared_key().clone(),
                documents: Mutex::new(HashMap::new()),
                streams: Mutex::new(Vec::new()),
                queued_sets: Mutex::new(Vec::new()),
                set_queued: Notify::new(),
                acknowledged_sets: Mutex::new(Vec::new()),
                reported_errors: Mutex::new(Vec::new()),
                verification_requests: Mutex::new(Vec::new()),
                added_subjects: Mutex::new(Vec::new()),
                removed_subjects: Mutex::new(Vec::new()),
                requests: AtomicUsize::new(0),
                token_requests: AtomicUsize::new(0),
                poll_requests: AtomicUsize::new(0),
                last_poll_request: Mutex::new(Map::new()),
                long_poll_hold: Mutex::new(Duration::ZERO),
                available: AtomicBool::new(true),
                valid_access_token: Mutex::new(Self::ACCESS_TOKEN.to_owned()),
                stream_issuer: Mutex::new(None),
                last_user_agent: Mutex::new(None),
                push_authorization_headers: Mutex::new(HashMap::new()),
                client_authentication: Mutex::new(ClientAuthentication::ClientSecret),
                used_assertion_ids: Mutex::new(Vec::new()),
                client_authentication_failures: Mutex::new(Vec::new()),
                last_client_assertion: Mutex::new(None),
            }),
        };
        transmitter.publish_jwks(&[&transmitter.inner.key]);
        transmitter.publish_metadata(location);
        transmitter
    }

    /// The issuer of the transmitter: the `iss` of every SET and the base of its endpoints.
    pub fn issuer(&self) -> &str {
        &self.inner.issuer
    }

    /// The key the transmitter signs with.
    pub fn key(&self) -> &TestSigningKey {
        &self.inner.key
    }

    /// The JWK Set a receiver verifies the SETs with, as published.
    pub fn jwk_set(&self) -> JwkSet {
        let document = self
            .inner
            .documents
            .lock()
            .unwrap()
            .get(&format!("{REALM}/jwks"))
            .cloned()
            .unwrap_or_default();
        serde_json::from_str(&document).expect("the published JWK Set")
    }

    /// Where the JWK Set is published.
    pub fn jwks_uri(&self) -> String {
        format!("{}/jwks", self.inner.issuer)
    }

    /// The token endpoint.
    pub fn token_uri(&self) -> String {
        format!("{}/token", self.inner.issuer)
    }

    /// The poll endpoint.
    pub fn poll_uri(&self) -> String {
        format!("{}/poll", self.inner.issuer)
    }

    /// Makes the token, stream management and poll endpoints answer with 503. Published documents
    /// (the JWK Set, the metadata) are served regardless.
    pub fn set_available(&self, available: bool) {
        self.inner.available.store(available, Ordering::SeqCst);
    }

    /// Makes the transmitter create streams with the given issuer instead of its own.
    pub fn set_stream_issuer(&self, issuer: Option<&str>) {
        *self.inner.stream_issuer.lock().unwrap() = issuer.map(str::to_owned);
    }

    /// How long a poll request without `returnImmediately: true` is held while no SET is queued.
    /// Zero by default: the transmitter then answers at once, as if it did not support long
    /// polling.
    pub fn set_long_poll_hold(&self, hold: Duration) {
        *self.inner.long_poll_hold.lock().unwrap() = hold;
    }

    /// Makes the access tokens issued so far invalid: requests with them are answered with 401
    /// and the token endpoint issues another token.
    pub fn expire_access_tokens(&self) {
        *self.inner.valid_access_token.lock().unwrap() = format!("{}-{}", Self::ACCESS_TOKEN, uuid::Uuid::new_v4());
    }

    /// Makes the token endpoint authenticate the client with `private_key_jwt` (RFC 7523) instead
    /// of its secret: the token request has to carry a JWT signed with one of the given keys,
    /// with the client id as `iss` and `sub`, the token endpoint or the issuer as `aud`, an `exp`
    /// in the future and a `jti` that was not used before.
    pub fn require_private_key_jwt(&self, client_keys: &[&TestSigningKey]) {
        *self.inner.client_authentication.lock().unwrap() = ClientAuthentication::PrivateKeyJwt {
            client_keys: client_keys.iter().map(|key| key.public_jwk()).collect(),
        };
    }

    /// Makes the token endpoint authenticate the client with `private_key_jwt` like an
    /// authorization server that finds the key of a client by its certificate, Microsoft Entra
    /// ID for instance: the assertion has to name the [certificate](TestSigningKey::certificate_der)
    /// of one of the given keys in its `x5t#S256` header (RFC 7515, section 4.1.8) and to be
    /// signed with that key. A `kid` does not find a certificate. The claims are held to what
    /// [`require_private_key_jwt`](Self::require_private_key_jwt) demands.
    pub fn require_private_key_jwt_with_certificates(&self, client_keys: &[&TestSigningKey]) {
        *self.inner.client_authentication.lock().unwrap() = ClientAuthentication::PrivateKeyJwtByCertificate {
            certificates: client_keys
                .iter()
                .map(|key| {
                    // without the kid: the certificate names the key
                    let mut jwk = key.public_jwk();
                    if let Some(jwk) = jwk.as_object_mut() {
                        jwk.remove("kid");
                    }
                    (key.certificate_thumbprint(), jwk)
                })
                .collect(),
        };
    }

    /// Makes the token endpoint authenticate the client by a JWT the platform it runs on issued
    /// for it (RFC 7523, section 2.2), such as the projected service account token of a
    /// Kubernetes pod, instead of its secret: the transmitter federates with the issuer of the
    /// platform. The token request has to carry a JWT signed with one of the given keys, with the
    /// given `iss` and `sub`, the token endpoint or the issuer of the transmitter as `aud` and an
    /// `exp` in the future. The same JWT is accepted again until it expires, as the platform
    /// replaces it only then. `issuer` is the issuer of the platform, for Kubernetes the one of
    /// the cluster; `subject` the name of the client at the platform, for Kubernetes
    /// `system:serviceaccount:<namespace>:<name>`. See
    /// [`sign_client_assertion`](Self::sign_client_assertion).
    pub fn require_client_assertion(&self, issuer: &str, subject: &str, issuer_keys: &[&TestSigningKey]) {
        *self.inner.client_authentication.lock().unwrap() = ClientAuthentication::ClientAssertion {
            issuer: issuer.to_owned(),
            subject: subject.to_owned(),
            issuer_keys: issuer_keys.iter().map(|key| key.public_jwk()).collect(),
        };
    }

    /// Makes the token endpoint authenticate the client by its secret again, the default.
    pub fn require_client_secret(&self) {
        *self.inner.client_authentication.lock().unwrap() = ClientAuthentication::ClientSecret;
    }

    /// Signs a JWT as a platform does for a workload, to authenticate with where
    /// [a client assertion is required](Self::require_client_assertion): with the token endpoint
    /// as `aud`, a `jti` and an `iat` of its own. `issuer_key` is the key of the platform,
    /// `issuer` its issuer, `subject` the name of the client at the platform.
    pub fn sign_client_assertion(
        &self,
        issuer_key: &TestSigningKey,
        issuer: &str,
        subject: &str,
        expires_at: SystemTime,
    ) -> String {
        let claims = json!({
            "iss": issuer,
            "sub": subject,
            "aud": self.token_uri(),
            "jti": uuid::Uuid::new_v4().to_string(),
            "iat": now_seconds(),
            "exp": expires_at.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
        });
        Self::sign(issuer_key, Some(Self::JWT_TYPE), claims.as_object().unwrap())
    }

    /// Why the transmitter refused clients at the token endpoint, in the order of the requests.
    pub fn client_authentication_failures(&self) -> Vec<String> {
        self.inner.client_authentication_failures.lock().unwrap().clone()
    }

    /// The client assertion of the most recent token request, `None` if it carried none.
    pub fn last_client_assertion(&self) -> Option<String> {
        self.inner.last_client_assertion.lock().unwrap().clone()
    }

    /// The `Authorization` header the receiver last asked the transmitter to send with a push on
    /// the stream; the stream configurations the transmitter returns do not contain it. `None`
    /// if none was set.
    pub fn push_authorization_header(&self, stream_id: &str) -> Option<String> {
        self.inner
            .push_authorization_headers
            .lock()
            .unwrap()
            .get(stream_id)
            .cloned()
    }

    /// The number of HTTP requests received so far.
    pub fn requests(&self) -> usize {
        self.inner.requests.load(Ordering::SeqCst)
    }

    /// The number of token requests answered with a token.
    pub fn token_requests(&self) -> usize {
        self.inner.token_requests.load(Ordering::SeqCst)
    }

    /// The number of poll requests received.
    pub fn poll_requests(&self) -> usize {
        self.inner.poll_requests.load(Ordering::SeqCst)
    }

    /// The body of the last poll request, empty if none was received.
    pub fn last_poll_request(&self) -> Map<String, Value> {
        self.inner.last_poll_request.lock().unwrap().clone()
    }

    /// The `User-Agent` header of the most recent request.
    pub fn last_user_agent(&self) -> Option<String> {
        self.inner.last_user_agent.lock().unwrap().clone()
    }

    /// The streams registered at the transmitter, a snapshot.
    pub fn streams(&self) -> Vec<Map<String, Value>> {
        self.inner.streams.lock().unwrap().clone()
    }

    /// The `jti`s of the SETs a polling receiver acknowledged, a snapshot.
    pub fn acknowledged_sets(&self) -> Vec<String> {
        self.inner.acknowledged_sets.lock().unwrap().clone()
    }

    /// The errors a polling receiver reported, by `jti`, a snapshot.
    pub fn reported_errors(&self) -> Vec<(String, Value)> {
        self.inner.reported_errors.lock().unwrap().clone()
    }

    /// The `state`s of the verification requests received, a snapshot.
    pub fn verification_requests(&self) -> Vec<String> {
        self.inner.verification_requests.lock().unwrap().clone()
    }

    /// The subjects added to streams, a snapshot.
    pub fn added_subjects(&self) -> Vec<Map<String, Value>> {
        self.inner.added_subjects.lock().unwrap().clone()
    }

    /// The subjects removed from streams, a snapshot.
    pub fn removed_subjects(&self) -> Vec<Map<String, Value>> {
        self.inner.removed_subjects.lock().unwrap().clone()
    }

    /// The number of SETs queued and not yet acknowledged.
    pub fn queued_set_count(&self) -> usize {
        self.inner.queued_sets.lock().unwrap().len()
    }

    /// Makes the given SET available at the poll endpoint, under its `jti`.
    pub fn queue_set(&self, set: &str) {
        let jti = Self::claims_of(set)["jti"].as_str().expect("a jti").to_owned();
        self.queue_set_with_jti(&jti, set);
    }

    /// Makes the given SET available at the poll endpoint.
    pub fn queue_set_with_jti(&self, jti: &str, set: &str) {
        let mut queued = self.inner.queued_sets.lock().unwrap();
        match queued.iter_mut().find(|(queued_jti, _)| queued_jti == jti) {
            Some(entry) => entry.1 = set.to_owned(),
            None => queued.push((jti.to_owned(), set.to_owned())),
        }
        // wakes up held poll requests
        self.inner.set_queued.notify_waiters();
    }

    /// Forgets streams, queued SETs and what the receiver reported. How the client authenticates
    /// stays as it was set.
    pub fn reset(&self) {
        self.inner.push_authorization_headers.lock().unwrap().clear();
        self.inner.client_authentication_failures.lock().unwrap().clear();
        self.inner.streams.lock().unwrap().clear();
        self.inner.queued_sets.lock().unwrap().clear();
        self.inner.acknowledged_sets.lock().unwrap().clear();
        self.inner.reported_errors.lock().unwrap().clear();
        self.inner.verification_requests.lock().unwrap().clear();
        self.inner.added_subjects.lock().unwrap().clear();
        self.inner.removed_subjects.lock().unwrap().clear();
        self.inner.poll_requests.store(0, Ordering::SeqCst);
        *self.inner.last_poll_request.lock().unwrap() = Map::new();
        *self.inner.long_poll_hold.lock().unwrap() = Duration::ZERO;
        self.inner.available.store(true, Ordering::SeqCst);
        *self.inner.valid_access_token.lock().unwrap() = Self::ACCESS_TOKEN.to_owned();
        *self.inner.stream_issuer.lock().unwrap() = None;
        self.inner.set_queued.notify_waiters();
    }

    /// Publishes a document at a path of the transmitter's host, for example a JWK Set.
    pub fn publish_document(&self, path: &str, json: &str) {
        self.inner
            .documents
            .lock()
            .unwrap()
            .insert(path.to_owned(), json.to_owned());
    }

    /// Removes a published document, so that requests for it are answered with 404.
    pub fn remove_document(&self, path: &str) {
        self.inner.documents.lock().unwrap().remove(path);
    }

    /// Publishes the public keys as the JWK Set of the transmitter, keys of any type: for a
    /// transmitter that does not sign with RSA, publish its EC key and sign with it.
    pub fn publish_jwks(&self, keys: &[&TestSigningKey]) {
        let jwks: Vec<Value> = keys.iter().map(|key| key.public_jwk()).collect();
        self.publish_document(&format!("{REALM}/jwks"), &json!({ "keys": jwks }).to_string());
    }

    /// Publishes the metadata at the given location.
    pub fn publish_metadata(&self, location: MetadataLocation) {
        let issuer = &self.inner.issuer;
        let metadata = json!({
            "issuer": issuer,
            "jwks_uri": self.jwks_uri(),
            "configuration_endpoint": format!("{issuer}/streams"),
            "status_endpoint": format!("{issuer}/streams/status"),
            "verification_endpoint": format!("{issuer}/verify"),
            "add_subject_endpoint": format!("{issuer}/subjects/add"),
            "remove_subject_endpoint": format!("{issuer}/subjects/remove"),
        })
        .to_string();
        match location {
            MetadataLocation::Ssf => {
                self.publish_document(&format!("/.well-known/ssf-configuration{REALM}"), &metadata)
            }
            MetadataLocation::OidcStyle => {
                self.publish_document(&format!("{REALM}/.well-known/ssf-configuration"), &metadata)
            }
            MetadataLocation::None => {}
        }
    }

    /// Registers a stream the way the transmitter does for a create request: assigns the
    /// identifier, the audience and, for POLL delivery, the poll endpoint.
    pub fn add_stream(&self, request: &Map<String, Value>) -> Map<String, Value> {
        let mut stream = request.clone();
        if !stream.get("stream_id").is_some_and(Value::is_string) {
            stream.insert("stream_id".to_owned(), Value::String(uuid::Uuid::new_v4().to_string()));
        }
        let stream_id = stream["stream_id"].as_str().unwrap().to_owned();
        let issuer = self
            .inner
            .stream_issuer
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| self.inner.issuer.clone());
        stream.insert("iss".to_owned(), Value::String(issuer));
        stream.insert("aud".to_owned(), json!([format!("{}/{stream_id}", Self::CLIENT_ID)]));
        let delivered = stream.get("events_requested").cloned().unwrap_or_else(|| json!([]));
        stream.insert("events_delivered".to_owned(), delivered);
        let mut delivery = stream
            .get("delivery")
            .and_then(Value::as_object)
            .cloned()
            .unwrap_or_default();
        // kept to itself, as transmitters do with the secret of the receiver
        if let Some(Value::String(header)) = delivery.remove("authorization_header") {
            self.inner
                .push_authorization_headers
                .lock()
                .unwrap()
                .insert(stream_id.clone(), header);
        }
        if delivery.get("method").and_then(Value::as_str) == Some("urn:ietf:rfc:8936") {
            delivery.insert("endpoint_url".to_owned(), Value::String(self.poll_uri()));
        }
        stream.insert("delivery".to_owned(), Value::Object(delivery));
        self.inner.streams.lock().unwrap().push(stream.clone());
        stream
    }

    /// Claims of a valid SET with a single event whose payload has an `event_timestamp`.
    /// `event_type` is an alias such as `CaepSessionRevoked` or an event type URI, `subject_id`
    /// the `sub_id` claim, left out if `None`.
    pub fn set_claims(&self, event_type: &str, subject_id: Option<Map<String, Value>>) -> Map<String, Value> {
        let mut payload = Map::new();
        payload.insert("event_timestamp".to_owned(), json!(now_seconds()));
        self.set_claims_with_payload(event_type, subject_id, payload)
    }

    /// Claims of a valid SET with a single event and the given payload.
    pub fn set_claims_with_payload(
        &self,
        event_type: &str,
        subject_id: Option<Map<String, Value>>,
        payload: Map<String, Value>,
    ) -> Map<String, Value> {
        let mut events = Map::new();
        events.insert(easyssf_core::event_types::resolve(event_type), Value::Object(payload));
        let mut claims = Map::new();
        claims.insert("iss".to_owned(), Value::String(self.inner.issuer.clone()));
        claims.insert("jti".to_owned(), Value::String(uuid::Uuid::new_v4().to_string()));
        claims.insert("iat".to_owned(), json!(now_seconds()));
        claims.insert("aud".to_owned(), Value::String(Self::AUDIENCE.to_owned()));
        claims.insert("events".to_owned(), Value::Object(events));
        if let Some(subject_id) = subject_id {
            claims.insert("sub_id".to_owned(), Value::Object(subject_id));
        }
        claims
    }

    /// A valid, signed SET with a single event.
    pub fn set(&self, event_type: &str, subject_id: Option<Map<String, Value>>) -> String {
        self.sign_set(&self.set_claims(event_type, subject_id))
    }

    /// Signs the claims as a SET: typed `secevent+jwt`, with the transmitter's key.
    pub fn sign_set(&self, claims: &Map<String, Value>) -> String {
        Self::sign(&self.inner.key, Some(Self::SECEVENT_JWT_TYPE), claims)
    }

    /// Signs the claims of a SET given as JSON text as they are, typed `secevent+jwt`, with the
    /// transmitter's key: for a SET no JSON writer produces, one with an escaped surrogate
    /// without its pair (`"\\uD800"`, RFC 8259, section 8.2) for instance, which a
    /// [`Value`] cannot hold.
    pub fn sign_set_json(&self, claims_json: &str) -> String {
        let key = &self.inner.key;
        let header = json!({ "typ": Self::SECEVENT_JWT_TYPE, "alg": key.algorithm(), "kid": key.kid });
        Self::sign_json(key, &header.to_string(), claims_json)
    }

    /// Signs a header and claims given as JSON text as they are, with the
    /// [algorithm of the key](TestSigningKey::algorithm), whatever the header says: for a JWS no
    /// JWT library produces.
    pub fn sign_json(key: &TestSigningKey, header_json: &str, claims_json: &str) -> String {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header_json),
            URL_SAFE_NO_PAD.encode(claims_json)
        );
        let signature =
            jsonwebtoken::crypto::sign(input.as_bytes(), &key.encoding_key, key.algorithm()).expect("signed JWS");
        format!("{input}.{signature}")
    }

    /// An access token of the identity provider, as an OAuth client would present it.
    pub fn access_token(&self, subject: &str, session_id: &str, issued_at: SystemTime) -> String {
        let claims = json!({
            "iss": self.inner.issuer,
            "sub": subject,
            "sid": session_id,
            "iat": issued_at.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),
            "exp": now_seconds() + 300,
        });
        Self::sign(&self.inner.key, Some(Self::JWT_TYPE), claims.as_object().unwrap())
    }

    /// Signs the claims with the [algorithm of the key](TestSigningKey::algorithm): `RS256` for
    /// an RSA key, `ES256` or `ES384` for an EC key; `typ` is the `typ` header, left out if
    /// `None`.
    pub fn sign(key: &TestSigningKey, typ: Option<&str>, claims: &Map<String, Value>) -> String {
        Self::sign_with(key, key.algorithm(), typ, claims)
    }

    /// Signs the claims as a JWS in compact serialization with an algorithm of RFC 7518 that fits
    /// the key: `RS256`, `RS384`, `RS512`, `PS256`, `PS384` or `PS512` for an RSA key, `ES256` or
    /// `ES384` for an EC key of that curve. No minimum key size: tests need to sign with keys the
    /// receiver has to reject.
    pub fn sign_with(
        key: &TestSigningKey,
        algorithm: Algorithm,
        typ: Option<&str>,
        claims: &Map<String, Value>,
    ) -> String {
        let mut header = Header::new(algorithm);
        header.typ = typ.map(str::to_owned);
        header.kid = Some(key.kid.clone());
        jsonwebtoken::encode(&header, claims, &key.encoding_key).expect("signed JWT")
    }

    /// The claims as an unsecured JWT (RFC 7519, section 6): `alg` of `none`, no signature.
    pub fn unsigned(claims: &Map<String, Value>) -> String {
        let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none"}"#);
        let payload = URL_SAFE_NO_PAD.encode(Value::Object(claims.clone()).to_string());
        format!("{header}.{payload}.")
    }

    /// The claims of a JWS in compact serialization, without any verification.
    ///
    /// # Panics
    ///
    /// If `jws` is not a JWS whose payload is a JSON object.
    pub fn claims_of(jws: &str) -> Map<String, Value> {
        let parts: Vec<&str> = jws.split('.').collect();
        assert_eq!(parts.len(), 3, "Not a JWS in compact serialization");
        let payload = URL_SAFE_NO_PAD.decode(parts[1]).expect("base64url payload");
        match serde_json::from_slice(&payload).expect("JSON payload") {
            Value::Object(claims) => claims,
            _ => panic!("The payload is not a JSON object"),
        }
    }

    async fn handle(&self, request: SsfHttpRequest) -> SsfHttpResponse {
        let inner = &self.inner;
        inner.requests.fetch_add(1, Ordering::SeqCst);
        *inner.last_user_agent.lock().unwrap() = request.header("User-Agent").map(str::to_owned);
        let path = request.url.path().to_owned();
        if let Some(document) = inner.documents.lock().unwrap().get(&path).cloned() {
            return respond(200, Some(document));
        }
        let Some(endpoint) = path.strip_prefix(&format!("{REALM}/")).map(str::to_owned) else {
            return respond(404, None);
        };
        if !inner.available.load(Ordering::SeqCst) {
            return respond(503, None);
        }
        let body = request.body.clone().unwrap_or_default();
        if endpoint == "token" {
            return self.handle_token(&request, &body);
        }
        let valid = inner.valid_access_token.lock().unwrap().clone();
        if request.header("Authorization") != Some(format!("Bearer {valid}").as_str()) {
            return respond(401, None);
        }
        let request_body: Map<String, Value> = if body.trim().is_empty() {
            Map::new()
        } else {
            match serde_json::from_str::<Value>(&body) {
                Ok(Value::Object(object)) => object,
                _ => Map::new(),
            }
        };
        let stream_id = request
            .url
            .query_pairs()
            .find(|(name, _)| name == "stream_id")
            .map(|(_, value)| value.into_owned())
            .or_else(|| request_body.get("stream_id").and_then(Value::as_str).map(str::to_owned));
        match endpoint.as_str() {
            "streams" => self.handle_streams(&request.method, stream_id.as_deref(), &request_body),
            "streams/status" => {
                let found = stream_id.as_deref().is_some_and(|id| self.find_stream(id).is_some());
                respond(
                    if found { 200 } else { 404 },
                    Some(
                        json!({
                            "stream_id": stream_id.unwrap_or_else(|| "null".to_owned()),
                            "status": request_body.get("status").and_then(Value::as_str).unwrap_or("enabled"),
                        })
                        .to_string(),
                    ),
                )
            }
            "verify" => {
                let state = match request_body.get("state") {
                    Some(Value::String(state)) => state.clone(),
                    Some(other) => other.to_string(),
                    None => "null".to_owned(),
                };
                inner.verification_requests.lock().unwrap().push(state);
                respond(204, None)
            }
            "poll" => respond(200, Some(Value::Object(self.poll(&request_body).await).to_string())),
            "subjects/add" => {
                inner.added_subjects.lock().unwrap().push(subject(&request_body));
                respond(200, None)
            }
            "subjects/remove" => {
                inner.removed_subjects.lock().unwrap().push(subject(&request_body));
                respond(204, None)
            }
            _ => respond(404, None),
        }
    }

    fn handle_token(&self, request: &SsfHttpRequest, form: &str) -> SsfHttpResponse {
        let form: HashMap<String, String> = url::form_urlencoded::parse(form.as_bytes())
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect();
        *self.inner.last_client_assertion.lock().unwrap() = form.get("client_assertion").cloned();
        if let Err(failure) = self.authenticate_client(request, &form) {
            self.inner
                .client_authentication_failures
                .lock()
                .unwrap()
                .push(failure.clone());
            return respond(
                401,
                Some(json!({ "error": "invalid_client", "error_description": failure }).to_string()),
            );
        }
        if form.get("grant_type").map(String::as_str) != Some("client_credentials") {
            return respond(400, Some(json!({ "error": "unsupported_grant_type" }).to_string()));
        }
        self.inner.token_requests.fetch_add(1, Ordering::SeqCst);
        let token = self.inner.valid_access_token.lock().unwrap().clone();
        respond(
            200,
            Some(json!({ "access_token": token, "token_type": "Bearer", "expires_in": 300 }).to_string()),
        )
    }

    /// Authenticates the client of a token request; the error tells why the client is refused.
    fn authenticate_client(&self, request: &SsfHttpRequest, form: &HashMap<String, String>) -> Result<(), String> {
        let authentication = self.inner.client_authentication.lock().unwrap().clone();
        match authentication {
            ClientAuthentication::ClientSecret => {
                let posted = form.get("client_id").map(String::as_str) == Some(Self::CLIENT_ID)
                    && form.get("client_secret").map(String::as_str) == Some(Self::CLIENT_SECRET);
                if posted || basic_credentials(request) == Some((Self::CLIENT_ID.into(), Self::CLIENT_SECRET.into())) {
                    Ok(())
                } else {
                    Err("The client secret is missing or wrong".to_owned())
                }
            }
            ClientAuthentication::PrivateKeyJwt { client_keys } => {
                self.verify_client_assertion(form, Self::CLIENT_ID, Self::CLIENT_ID, &client_keys, true)
            }
            ClientAuthentication::PrivateKeyJwtByCertificate { certificates } => {
                let named = form
                    .get("client_assertion")
                    .and_then(|assertion| jsonwebtoken::decode_header(assertion).ok())
                    .and_then(|header| header.x5t_s256);
                let Some(named) = named else {
                    return Err("The client assertion names no certificate (x5t#S256)".to_owned());
                };
                let keys: Vec<Value> = certificates
                    .into_iter()
                    .filter(|(thumbprint, _)| *thumbprint == named)
                    .map(|(_, key)| key)
                    .collect();
                if keys.is_empty() {
                    return Err("The client assertion names a certificate that is not one of the client".to_owned());
                }
                self.verify_client_assertion(form, Self::CLIENT_ID, Self::CLIENT_ID, &keys, true)
            }
            ClientAuthentication::ClientAssertion {
                issuer,
                subject,
                issuer_keys,
            } => self.verify_client_assertion(form, &issuer, &subject, &issuer_keys, false),
        }
    }

    /// Verifies the assertion of a client that authenticates with a JWT (RFC 7523, section 3):
    /// one it signed itself, `private_key_jwt` (OpenID Connect Core, section 9), or one the
    /// platform it runs on issued for it. `issuer` and `subject` are the expected `iss` and
    /// `sub`: the client, or the platform and the name of the client there. `once` tells whether
    /// an assertion is taken only once, by its `jti`; the token of a platform is presented until
    /// the platform replaces it.
    fn verify_client_assertion(
        &self,
        form: &HashMap<String, String>,
        issuer: &str,
        subject: &str,
        keys: &[Value],
        once: bool,
    ) -> Result<(), String> {
        const JWT_BEARER: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
        let assertion = match (form.get("client_assertion_type"), form.get("client_assertion")) {
            (Some(assertion_type), Some(assertion)) if assertion_type == JWT_BEARER => assertion,
            _ => return Err("client_assertion_type and client_assertion are required".to_owned()),
        };
        if form
            .get("client_id")
            .is_some_and(|client_id| client_id != Self::CLIENT_ID)
        {
            return Err("client_id is wrong".to_owned());
        }
        let header =
            jsonwebtoken::decode_header(assertion).map_err(|e| format!("The client assertion cannot be read: {e}"))?;
        // the signature only, the claims are checked below
        let mut validation = Validation::new(header.alg);
        validation.required_spec_claims.clear();
        validation.validate_exp = false;
        validation.validate_aud = false;
        let claims = keys
            .iter()
            .filter(|key| match (&header.kid, key.get("kid").and_then(Value::as_str)) {
                (Some(kid), Some(key_id)) => kid == key_id,
                _ => true,
            })
            .filter_map(|key| serde_json::from_value::<Jwk>(key.clone()).ok())
            .filter_map(|key| DecodingKey::from_jwk(&key).ok())
            // a key of another type than the algorithm of the assertion does not verify either
            .find_map(|key| jsonwebtoken::decode::<Map<String, Value>>(assertion, &key, &validation).ok())
            .map(|token| token.claims)
            .ok_or_else(|| {
                format!(
                    "The client assertion is not signed with a key of {}",
                    if once { "the client" } else { issuer }
                )
            })?;
        let claim = |name: &str| claims.get(name).and_then(Value::as_str);
        if claim("iss") != Some(issuer) || claim("sub") != Some(subject) {
            return Err(if once {
                "iss and sub of the client assertion must be the client id".to_owned()
            } else {
                format!("iss and sub of the client assertion must be {issuer} and {subject}")
            });
        }
        let audiences: Vec<&str> = match claims.get("aud") {
            Some(Value::String(audience)) => vec![audience],
            Some(Value::Array(audiences)) => audiences.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        if !audiences.contains(&self.token_uri().as_str()) && !audiences.contains(&self.issuer()) {
            return Err("aud of the client assertion must be the token endpoint or the issuer".to_owned());
        }
        if claims
            .get("exp")
            .and_then(Value::as_u64)
            .is_none_or(|expires_at| expires_at <= now_seconds())
        {
            return Err("The client assertion is expired".to_owned());
        }
        if once {
            let mut used = self.inner.used_assertion_ids.lock().unwrap();
            match claim("jti") {
                Some(jti) if !used.iter().any(|known| known == jti) => used.push(jti.to_owned()),
                _ => return Err("The client assertion has no jti or was used before".to_owned()),
            }
        }
        Ok(())
    }

    fn handle_streams(&self, method: &str, stream_id: Option<&str>, request: &Map<String, Value>) -> SsfHttpResponse {
        let stream = stream_id.and_then(|id| self.find_stream(id));
        match method {
            "GET" => match stream_id {
                None => respond(
                    200,
                    Some(Value::Array(self.streams().into_iter().map(Value::Object).collect()).to_string()),
                ),
                Some(_) => match stream {
                    Some(stream) => respond(200, Some(Value::Object(stream).to_string())),
                    None => respond(404, None),
                },
            },
            "POST" => {
                if !self.inner.streams.lock().unwrap().is_empty() {
                    return respond(
                        409,
                        Some(json!({ "error": "stream_error", "error_description": "Only one stream per receiver is allowed" }).to_string()),
                    );
                }
                respond(201, Some(Value::Object(self.add_stream(request)).to_string()))
            }
            "PATCH" | "PUT" => {
                let Some(mut updated) = stream else {
                    return respond(404, None);
                };
                for (name, value) in request {
                    updated.insert(name.clone(), value.clone());
                }
                self.inner
                    .streams
                    .lock()
                    .unwrap()
                    .retain(|s| s.get("stream_id") != updated.get("stream_id"));
                respond(200, Some(Value::Object(self.add_stream(&updated)).to_string()))
            }
            "DELETE" => match stream {
                Some(stream) => {
                    self.inner
                        .streams
                        .lock()
                        .unwrap()
                        .retain(|s| s.get("stream_id") != stream.get("stream_id"));
                    respond(204, None)
                }
                None => respond(404, None),
            },
            _ => respond(405, None),
        }
    }

    async fn poll(&self, request: &Map<String, Value>) -> Map<String, Value> {
        let inner = &self.inner;
        inner.poll_requests.fetch_add(1, Ordering::SeqCst);
        *inner.last_poll_request.lock().unwrap() = request.clone();
        let max_events = request.get("maxEvents").and_then(Value::as_u64).unwrap_or(10) as usize;
        let return_immediately = request
            .get("returnImmediately")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let hold = *inner.long_poll_hold.lock().unwrap();
        {
            let mut queued = inner.queued_sets.lock().unwrap();
            if let Some(Value::Array(acks)) = request.get("ack") {
                for jti in acks.iter().filter_map(Value::as_str) {
                    if queued.iter().any(|(queued_jti, _)| queued_jti == jti) {
                        queued.retain(|(queued_jti, _)| queued_jti != jti);
                        inner.acknowledged_sets.lock().unwrap().push(jti.to_owned());
                    }
                }
            }
            if let Some(Value::Object(errors)) = request.get("setErrs") {
                for (jti, error) in errors {
                    queued.retain(|(queued_jti, _)| queued_jti != jti);
                    inner.reported_errors.lock().unwrap().push((jti.clone(), error.clone()));
                }
            }
        }
        // a long poll (returnImmediately false or absent, RFC 8936 section 2.5) is held until a
        // SET is queued or the hold time elapses
        if !return_immediately && max_events > 0 && !hold.is_zero() {
            let deadline = tokio::time::Instant::now() + hold;
            loop {
                let notified = inner.set_queued.notified();
                tokio::pin!(notified);
                if !inner.queued_sets.lock().unwrap().is_empty() {
                    break;
                }
                tokio::select! {
                    _ = &mut notified => {}
                    _ = tokio::time::sleep_until(deadline) => break,
                }
            }
        }
        let queued = inner.queued_sets.lock().unwrap();
        let mut sets = Map::new();
        for (jti, set) in queued.iter().take(max_events) {
            sets.insert(jti.clone(), Value::String(set.clone()));
        }
        let more = queued.len() > sets.len();
        let mut response = Map::new();
        response.insert("sets".to_owned(), Value::Object(sets));
        response.insert("moreAvailable".to_owned(), Value::Bool(more));
        response
    }

    fn find_stream(&self, stream_id: &str) -> Option<Map<String, Value>> {
        self.inner
            .streams
            .lock()
            .unwrap()
            .iter()
            .find(|stream| stream.get("stream_id").and_then(Value::as_str) == Some(stream_id))
            .cloned()
    }
}

#[async_trait]
impl SsfHttpClient for TestTransmitter {
    async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        Ok(self.handle(request).await)
    }
}

/// The client id and secret of `client_secret_basic`, decoded as an authorization server does:
/// Base64, then each of the two form-urlencoded (RFC 6749, section 2.3.1).
fn basic_credentials(request: &SsfHttpRequest) -> Option<(String, String)> {
    let encoded = request.header("Authorization")?.strip_prefix("Basic ")?;
    let decoded = base64::engine::general_purpose::STANDARD.decode(encoded).ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    let (client_id, client_secret) = decoded.split_once(':')?;
    let decode = |value: &str| {
        url::form_urlencoded::parse(value.as_bytes())
            .next()
            .map(|(name, _)| name.into_owned())
            .unwrap_or_default()
    };
    Some((decode(client_id), decode(client_secret)))
}

fn subject(request: &Map<String, Value>) -> Map<String, Value> {
    request
        .get("subject")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default()
}

fn respond(status: u16, json: Option<String>) -> SsfHttpResponse {
    let mut response = SsfHttpResponse::new(status, json.unwrap_or_default());
    response = response.with_header("Content-Type", "application/json");
    response
}

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Waits until `condition` holds, polling it every 10 milliseconds for at most `timeout`; the
/// `Eventually` of the Java and .NET tests. Panics with `what` if it does not hold in time.
pub async fn eventually(timeout: Duration, what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + timeout;
    while !condition() {
        assert!(tokio::time::Instant::now() < deadline, "Timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Checks that `condition` keeps holding for `duration`, polling it every 10 milliseconds.
pub async fn during(duration: Duration, what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + duration;
    while tokio::time::Instant::now() < deadline {
        assert!(condition(), "Stopped holding: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
