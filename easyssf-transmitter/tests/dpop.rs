//! The proof of a request with a token that is bound to a key (DPoP, RFC 9449), and tokens that
//! are bound to a key or a certificate (RFC 8705). After `NimbusSsfDpopProofVerifierTests` of
//! the Java library.

mod common;

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use easyssf_test::{TestCurve, TestSigningKey, TestTransmitter};
use easyssf_transmitter::{
    InMemorySsfDpopProofStore, JwtSsfDpopProofVerifier, JwtSsfReceiverAuthenticator, SsfAuthentication,
    SsfAuthenticationRequest, SsfDpopProofVerifier, SsfReceiverAuthenticator, jwk_thumbprint,
};
use jsonwebtoken::jwk::JwkSet;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use url::Url;

const URL: &str = "https://transmitter.example/streams";
const AUTHORIZATION_SERVER: &str = "https://login.example/realms/demo";

struct Fixture {
    clock: TestClock,
    store: Arc<InMemorySsfDpopProofStore>,
    verifier: JwtSsfDpopProofVerifier,
    key: TestSigningKey,
    other_key: TestSigningKey,
}

impl Fixture {
    fn new() -> Self {
        Self::holding(3)
    }

    fn holding(max_proofs: usize) -> Self {
        let clock = TestClock::new();
        let store = Arc::new(InMemorySsfDpopProofStore::with(clock.clock(), max_proofs));
        Self {
            verifier: JwtSsfDpopProofVerifier::with(store.clone(), clock.clock(), Duration::from_secs(60)),
            clock,
            store,
            key: TestSigningKey::generate_ec(TestCurve::P256, "dpop"),
            other_key: TestSigningKey::generate_ec(TestCurve::P256, "dpop"),
        }
    }

    fn now(&self) -> u64 {
        (self.clock.clock())().duration_since(UNIX_EPOCH).unwrap().as_secs()
    }

    /// The claims of a proof for a POST to [`URL`], made now.
    fn claims(&self, change: impl FnOnce(&mut Map<String, Value>)) -> Map<String, Value> {
        let mut claims = object(json!({
            "jti": uuid(), "htm": "POST", "htu": URL, "iat": self.now(),
        }));
        change(&mut claims);
        claims.retain(|_, value| !value.is_null());
        claims
    }

    fn proof(&self, key: &TestSigningKey, change: impl FnOnce(&mut Map<String, Value>)) -> String {
        signed(key, "dpop+jwt", &public_jwk(key), &self.claims(change))
    }

    fn accepted(&self, proof: &str) -> bool {
        self.verifier.verify(proof, "POST", URL, None).is_some()
    }
}

fn uuid() -> String {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    format!("proof-{}", NEXT.fetch_add(1, std::sync::atomic::Ordering::SeqCst))
}

/// The public key as a proof names it: without the `kid` and `use` of a key of a JWK Set.
fn public_jwk(key: &TestSigningKey) -> Value {
    let mut jwk = key.public_jwk();
    let members = jwk.as_object_mut().unwrap();
    members.remove("kid");
    members.remove("use");
    jwk
}

fn thumbprint(key: &TestSigningKey) -> String {
    jwk_thumbprint(public_jwk(key).as_object().unwrap()).unwrap()
}

fn signed(key: &TestSigningKey, typ: &str, jwk: &Value, claims: &Map<String, Value>) -> String {
    let header = json!({ "typ": typ, "alg": key.algorithm(), "jwk": jwk });
    TestTransmitter::sign_json(key, &header.to_string(), &Value::Object(claims.clone()).to_string())
}

#[test]
fn what_is_no_proof_is_refused() {
    let fixture = Fixture::new();
    for none in ["", "not-a-jwt", "a.b.c", &"x".repeat(20_000)] {
        assert!(!fixture.accepted(none), "{}", &none[..none.len().min(20)]);
    }
    // RFC 9449, section 4.3, check 4: another kind of JWT
    let key = &fixture.key;
    assert!(!fixture.accepted(&signed(key, "JWT", &public_jwk(key), &fixture.claims(|_| {}))));
    let untyped = json!({ "alg": key.algorithm(), "jwk": public_jwk(key) });
    let claims = Value::Object(fixture.claims(|_| {})).to_string();
    assert!(!fixture.accepted(&TestTransmitter::sign_json(key, &untyped.to_string(), &claims)));
    assert_eq!(fixture.store.size(), 0);
}

#[test]
fn proof_that_is_not_signed_with_the_key_it_names_is_refused() {
    let fixture = Fixture::new();
    let named = public_jwk(&fixture.key);
    assert!(!fixture.accepted(&signed(&fixture.other_key, "dpop+jwt", &named, &fixture.claims(|_| {}))));
    // the claims of another proof under this signature
    let good = fixture.proof(&fixture.key, |_| {});
    let other = fixture.proof(&fixture.key, |claims| {
        claims.insert("htm".into(), json!("DELETE"));
    });
    let (good, other): (Vec<&str>, Vec<&str>) = (good.split('.').collect(), other.split('.').collect());
    assert!(!fixture.accepted(&format!("{}.{}.{}", good[0], other[1], good[2])));
    assert_eq!(fixture.store.size(), 0);
}

#[test]
fn proof_without_a_public_asymmetric_key_is_refused() {
    let fixture = Fixture::new();
    let key = &fixture.key;
    let claims = fixture.claims(|_| {});
    let payload = URL_SAFE_NO_PAD.encode(Value::Object(claims.clone()).to_string());
    // check 5: no symmetric algorithm, and none
    let symmetric = json!({ "alg": "HS256", "typ": "dpop+jwt", "jwk": { "kty": "oct", "k": "AAAA" } });
    let symmetric = URL_SAFE_NO_PAD.encode(symmetric.to_string());
    assert!(!fixture.accepted(&format!("{symmetric}.{payload}.AAAA")));
    let none = URL_SAFE_NO_PAD.encode(r#"{"alg":"none","typ":"dpop+jwt"}"#);
    assert!(!fixture.accepted(&format!("{none}.{payload}.")));
    // check 7: the private key has no place in a proof, though its signature is good
    let mut with_private_key = public_jwk(key);
    with_private_key["d"] = json!("AAAA");
    assert!(!fixture.accepted(&signed(key, "dpop+jwt", &with_private_key, &claims)));
    // no key at all
    let without_key = json!({ "typ": "dpop+jwt", "alg": key.algorithm() });
    assert!(!fixture.accepted(&TestTransmitter::sign_json(
        key,
        &without_key.to_string(),
        &Value::Object(claims.clone()).to_string()
    )));
    // an RSA key that is too short to sign anything today
    let weak = TestSigningKey::generate(1024, "weak");
    assert!(!fixture.accepted(&signed(&weak, "dpop+jwt", &public_jwk(&weak), &claims)));
    // a key on another curve than the algorithm signs with
    let p384 = TestSigningKey::generate_ec(TestCurve::P384, "p384");
    let mismatched = json!({ "typ": "dpop+jwt", "alg": "ES256", "jwk": public_jwk(&p384) });
    assert!(!fixture.accepted(&TestTransmitter::sign_json(
        &p384,
        &mismatched.to_string(),
        &Value::Object(claims).to_string()
    )));
    assert_eq!(fixture.store.size(), 0);
}

#[test]
fn proof_for_another_request_is_refused() {
    let fixture = Fixture::new();
    // check 8 and 9
    for (claim, value) in [
        ("htm", "GET"),
        ("htm", "post"),
        ("htu", "https://transmitter.example/status"),
        ("htu", "https://other.example/streams"),
        ("htu", "http://transmitter.example/streams"),
        ("htu", "/streams"),
    ] {
        let proof = fixture.proof(&fixture.key, |claims| {
            claims.insert(claim.into(), json!(value));
        });
        assert!(!fixture.accepted(&proof), "{claim} {value}");
    }
    // check 3: what a proof has to have
    for claim in ["jti", "htm", "htu", "iat"] {
        let proof = fixture.proof(&fixture.key, |claims| {
            claims.insert(claim.into(), Value::Null);
        });
        assert!(!fixture.accepted(&proof), "{claim}");
    }
    assert_eq!(fixture.store.size(), 0);
}

#[test]
fn proof_that_is_too_old_or_from_the_future_is_refused() {
    let fixture = Fixture::new();
    let now = fixture.now();
    // check 11
    for (iat, accepted) in [(now - 62, false), (now + 62, false), (now - 58, true), (now + 58, true)] {
        let proof = fixture.proof(&fixture.key, |claims| {
            claims.insert("iat".into(), json!(iat));
        });
        assert_eq!(fixture.accepted(&proof), accepted, "{}", iat as i64 - now as i64);
    }
}

#[test]
fn proof_is_good_once() {
    let fixture = Fixture::new();
    let proof = fixture.proof(&fixture.key, |_| {});
    assert!(fixture.accepted(&proof));
    // RFC 9449, section 11.1
    assert!(!fixture.accepted(&proof));
    // also when it is too old to be remembered: it is too old to be accepted then
    fixture.clock.advance(Duration::from_secs(120));
    assert!(!fixture.accepted(&proof));
    // the same jti of another key is another proof
    let jti = |claims: &mut Map<String, Value>| {
        claims.insert("jti".into(), json!("the-same"));
    };
    assert!(fixture.accepted(&fixture.proof(&fixture.key, jti)));
    assert!(fixture.accepted(&fixture.proof(&fixture.other_key, jti)));
    assert!(!fixture.accepted(&fixture.proof(&fixture.key, jti)));
}

#[test]
fn store_that_is_full_refuses_rather_than_forgets() {
    let fixture = Fixture::new();
    for _ in 0..3 {
        assert!(fixture.accepted(&fixture.proof(&fixture.key, |_| {})));
    }
    assert!(!fixture.accepted(&fixture.proof(&fixture.key, |_| {})));
    // room again once the proofs before are too old to be used
    fixture.clock.advance(Duration::from_secs(62));
    assert!(fixture.accepted(&fixture.proof(&fixture.key, |_| {})));
    assert_eq!(fixture.store.size(), 1);
}

/// Anybody can make a proof of a key of their own. Where the token says which key it is bound
/// to, such a proof is not even remembered, so that the memory of proofs is filled by the
/// holders of tokens only.
#[test]
fn proof_of_a_key_the_token_is_not_bound_to_is_not_remembered() {
    let fixture = Fixture::new();
    let bound_to = thumbprint(&fixture.key);
    for _ in 0..5 {
        let proof = fixture.proof(&fixture.other_key, |_| {});
        assert!(fixture.verifier.verify(&proof, "POST", URL, Some(&bound_to)).is_none());
    }
    assert_eq!(fixture.store.size(), 0);
    let proof = fixture.proof(&fixture.key, |_| {});
    assert!(fixture.verifier.verify(&proof, "POST", URL, Some(&bound_to)).is_some());
}

#[test]
fn url_is_compared_as_it_is_normalized() {
    let fixture = Fixture::new();
    let htu = |htu: &'static str| {
        fixture.proof(&fixture.key, move |claims| {
            claims.insert("htu".into(), json!(htu));
        })
    };
    // RFC 3986, section 6.2: scheme and host whatever their case, the default port
    assert!(fixture.accepted(&htu("HTTPS://Transmitter.Example:443/streams")));
    // RFC 9449, section 4.2: without query and fragment
    assert!(fixture.accepted(&htu("https://transmitter.example/streams?a=b")));
    // the path is case-sensitive
    assert!(!fixture.accepted(&htu("https://transmitter.example/Streams")));
}

#[test]
fn proof_of_an_rsa_key_is_accepted_and_returned_with_its_key_and_claims() {
    let fixture = Fixture::new();
    let rsa = TestSigningKey::generate(2048, "rsa");
    let proof = fixture.proof(&rsa, |claims| {
        claims.insert("ath".into(), json!("hash"));
    });
    let verified = fixture.verifier.verify(&proof, "POST", URL, None).expect("a proof");
    assert_eq!(jwk_thumbprint(&verified.jwk), Some(thumbprint(&rsa)));
    assert_eq!(verified.claims["ath"], "hash");
    assert_eq!(verified.claims["htm"], "POST");
}

/// RFC 7638, section 3.1: the thumbprint of the key of its example.
#[test]
fn thumbprint_of_a_key_is_the_one_of_rfc_7638() {
    let jwk = json!({
        "kty": "RSA",
        "n": "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw",
        "e": "AQAB",
        "alg": "RS256",
        "kid": "2011-04-29"
    });
    assert_eq!(
        jwk_thumbprint(jwk.as_object().unwrap()).as_deref(),
        Some("NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs")
    );
    assert_eq!(
        jwk_thumbprint(json!({ "kty": "oct", "k": "AAAA" }).as_object().unwrap()),
        None
    );
}

// ---- tokens that are bound

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

/// An access token of the authorization server with the given `cnf` claim.
fn access_token(authorization_server: &TestSigningKey, confirmation: Value) -> String {
    let mut claims = object(json!({
        "iss": AUTHORIZATION_SERVER, "sub": "ssf-client", "client_id": "ssf-client",
        "aud": "https://transmitter.example", "iat": now(), "exp": now() + 300, "scope": "ssf.manage"
    }));
    if !confirmation.is_null() {
        claims.insert("cnf".into(), confirmation);
    }
    TestTransmitter::sign(authorization_server, Some("at+jwt"), &claims)
}

fn token_hash(token: &str) -> Value {
    json!(URL_SAFE_NO_PAD.encode(Sha256::digest(token)))
}

struct Bound {
    fixture: Fixture,
    authorization_server: TestSigningKey,
    authenticator: JwtSsfReceiverAuthenticator,
}

impl Bound {
    fn new() -> Self {
        // every proof that is good by itself is remembered: more than the three of the other tests
        let fixture = Fixture::holding(100);
        let authorization_server = TestSigningKey::generate_ec(TestCurve::P384, "as-key");
        let keys: JwkSet = serde_json::from_value(json!({ "keys": [authorization_server.public_jwk()] })).unwrap();
        let store = fixture.store.clone();
        let verifier = JwtSsfDpopProofVerifier::with(store, fixture.clock.clock(), Duration::from_secs(60));
        Self {
            authenticator: JwtSsfReceiverAuthenticator::new(AUTHORIZATION_SERVER, keys)
                .with_dpop_proof_verifier(verifier),
            authorization_server,
            fixture,
        }
    }

    fn token(&self, confirmation: Value) -> String {
        access_token(&self.authorization_server, confirmation)
    }

    /// A proof of the key for the token and a POST to [`URL`].
    fn proof_for(&self, key: &TestSigningKey, token: &str) -> String {
        let ath = token_hash(token);
        self.fixture.proof(key, |claims| {
            claims.insert("ath".into(), ath);
        })
    }

    async fn is_authenticated(&self, authorization: &str, proof: Option<&str>, certificate: Option<&[u8]>) -> bool {
        self.is_authenticated_at(URL, authorization, proof, certificate).await
    }

    async fn is_authenticated_at(
        &self,
        url: &str,
        authorization: &str,
        proof: Option<&str>,
        certificate: Option<&[u8]>,
    ) -> bool {
        let url = Url::parse(url).unwrap();
        let request = SsfAuthenticationRequest {
            dpop: proof,
            client_certificate: certificate,
            ..SsfAuthenticationRequest::new("https://transmitter.example", "POST", &url, Some(authorization))
        };
        matches!(
            self.authenticator.authenticate(request).await,
            SsfAuthentication::Authenticated { receiver, .. } if receiver == "ssf-client"
        )
    }
}

/// The whole of it: a token that is bound to a key is accepted with a proof of that key for this
/// token and this request, and with nothing less (RFC 9449, section 7.1).
#[tokio::test]
async fn token_bound_to_a_key_is_accepted_with_a_proof_of_that_key_for_that_token() {
    let bound = Bound::new();
    let key = &bound.fixture.key;
    let token = bound.token(json!({ "jkt": thumbprint(key) }));
    let (bearer, dpop) = (format!("Bearer {token}"), format!("DPoP {token}"));

    // as a bearer token, without a proof, with a proof of another key, for another token, for
    // none, and with two proofs
    let good = bound.proof_for(key, &token);
    assert!(!bound.is_authenticated(&bearer, Some(&good), None).await);
    assert!(!bound.is_authenticated(&dpop, None, None).await);
    let of_another_key = bound.proof_for(&bound.fixture.other_key, &token);
    assert!(!bound.is_authenticated(&dpop, Some(&of_another_key), None).await);
    let for_another_token = bound.proof_for(key, "another-token");
    assert!(!bound.is_authenticated(&dpop, Some(&for_another_token), None).await);
    let for_no_token = bound.fixture.proof(key, |_| {});
    assert!(!bound.is_authenticated(&dpop, Some(&for_no_token), None).await);
    let two = format!("{}, {}", bound.proof_for(key, &token), bound.proof_for(key, &token));
    assert!(!bound.is_authenticated(&dpop, Some(&two), None).await);

    let proof = bound.proof_for(key, &token);
    assert!(bound.is_authenticated(&dpop, Some(&proof), None).await);
    // and once
    assert!(!bound.is_authenticated(&dpop, Some(&proof), None).await);

    // RFC 9449, section 7.1: the DPoP scheme is for tokens that are bound
    let unbound = bound.token(Value::Null);
    assert!(bound.is_authenticated(&format!("Bearer {unbound}"), None, None).await);
    let proof = bound.proof_for(key, &unbound);
    assert!(
        !bound
            .is_authenticated(&format!("DPoP {unbound}"), Some(&proof), None)
            .await
    );
}

#[tokio::test]
async fn token_bound_to_a_key_is_refused_where_nothing_verifies_its_proof() {
    let bound = Bound::new();
    let key = &bound.fixture.key;
    let keys: JwkSet = serde_json::from_value(json!({ "keys": [bound.authorization_server.public_jwk()] })).unwrap();
    let without_verifier = JwtSsfReceiverAuthenticator::new(AUTHORIZATION_SERVER, keys);
    let token = bound.token(json!({ "jkt": thumbprint(key) }));
    let proof = bound.proof_for(key, &token);
    let url = Url::parse(URL).unwrap();
    for scheme in ["DPoP", "Bearer"] {
        let authorization = format!("{scheme} {token}");
        let request = SsfAuthenticationRequest {
            dpop: Some(&proof),
            ..SsfAuthenticationRequest::new("https://transmitter.example", "POST", &url, Some(&authorization))
        };
        assert_eq!(
            without_verifier.authenticate(request).await,
            SsfAuthentication::Rejected,
            "{scheme}"
        );
    }
}

/// The URL of a request is compared as it was sent: a tenant whose path has an escaped slash is
/// called at a URL with `%2F`, and the proof names that URL.
#[tokio::test]
async fn proof_for_a_url_with_an_escape_in_its_path_fits() {
    let bound = Bound::new();
    let key = &bound.fixture.key;
    let token = bound.token(json!({ "jkt": thumbprint(key) }));
    let dpop = format!("DPoP {token}");
    let url = "https://transmitter.example/tenants/a%2Fb/streams";
    let called = format!("{url}?a=b");
    let proof_for = |htu: &'static str| {
        let ath = token_hash(&token);
        bound.fixture.proof(key, move |claims| {
            claims.insert("ath".into(), ath);
            claims.insert("htu".into(), json!(htu));
        })
    };
    // not for the URL with the slash, which is another path
    let other = proof_for("https://transmitter.example/tenants/a/b/streams");
    assert!(!bound.is_authenticated_at(&called, &dpop, Some(&other), None).await);
    let fitting = proof_for("https://transmitter.example/tenants/a%2Fb/streams");
    assert!(bound.is_authenticated_at(&called, &dpop, Some(&fitting), None).await);
}

/// What else a `cnf` claim holds next to the thumbprint of the key: a member that is no
/// confirmation method is left aside, as Keycloak adds one that names what the thumbprint is
/// for; another confirmation method is a binding that is not checked here, and a claim with no
/// method that is known is one as well.
#[tokio::test]
async fn members_of_the_confirmation_that_are_no_method_are_left_aside_and_other_methods_refused() {
    let bound = Bound::new();
    let key = &bound.fixture.key;
    let jkt = thumbprint(key);

    // bound by another method as well, which nothing checks here (RFC 7800)
    for method in ["jwk", "jwe", "kid", "jku", "osc"] {
        let token = bound.token(json!({ "jkt": jkt, method: "something" }));
        let proof = bound.proof_for(key, &token);
        assert!(
            !bound
                .is_authenticated(&format!("DPoP {token}"), Some(&proof), None)
                .await,
            "{method}"
        );
    }
    // bound by nothing that is known, and by what is no object or an empty one
    for unknown in [
        json!({ "kc-jkt-type": "DPoP" }),
        json!({}),
        json!("jkt"),
        json!({ "jkt": 1 }),
    ] {
        let token = bound.token(unknown.clone());
        let proof = bound.proof_for(key, &token);
        assert!(
            !bound
                .is_authenticated(&format!("DPoP {token}"), Some(&proof), None)
                .await,
            "{unknown}"
        );
        assert!(
            !bound.is_authenticated(&format!("Bearer {token}"), None, None).await,
            "{unknown}"
        );
    }

    // as Keycloak issues it, held to its proof as any other
    let token = bound.token(json!({ "jkt": jkt, "kc-jkt-type": "DPoP" }));
    let dpop = format!("DPoP {token}");
    assert!(!bound.is_authenticated(&format!("Bearer {token}"), None, None).await);
    assert!(!bound.is_authenticated(&dpop, None, None).await);
    let of_another_key = bound.proof_for(&bound.fixture.other_key, &token);
    assert!(!bound.is_authenticated(&dpop, Some(&of_another_key), None).await);
    let proof = bound.proof_for(key, &token);
    assert!(bound.is_authenticated(&dpop, Some(&proof), None).await);
}

/// RFC 8705, section 3: a token that is bound to a certificate is one for the client that
/// presented that certificate in the TLS handshake.
#[tokio::test]
async fn token_bound_to_a_certificate_is_accepted_from_the_client_with_that_certificate() {
    let bound = Bound::new();
    let client = TestSigningKey::generate_ec(TestCurve::P256, "client");
    let another = TestSigningKey::generate_ec(TestCurve::P256, "another");
    let token = bound.token(json!({ "x5t#S256": client.certificate_thumbprint() }));
    let bearer = format!("Bearer {token}");

    assert!(!bound.is_authenticated(&bearer, None, None).await);
    assert!(
        !bound
            .is_authenticated(&bearer, None, Some(another.certificate_der()))
            .await
    );
    // the DPoP scheme is for a token that is bound to a key
    let proof = bound.proof_for(&bound.fixture.key, &token);
    let certificate = Some(client.certificate_der());
    assert!(
        !bound
            .is_authenticated(&format!("DPoP {token}"), Some(&proof), certificate)
            .await
    );
    let no_text = bound.token(json!({ "x5t#S256": 1 }));
    assert!(
        !bound
            .is_authenticated(&format!("Bearer {no_text}"), None, certificate)
            .await
    );

    assert!(bound.is_authenticated(&bearer, None, certificate).await);

    // bound to both: the certificate and a proof of the key
    let key = &bound.fixture.key;
    let both = bound.token(json!({ "x5t#S256": client.certificate_thumbprint(), "jkt": thumbprint(key) }));
    let dpop = format!("DPoP {both}");
    let proof = bound.proof_for(key, &both);
    assert!(!bound.is_authenticated(&dpop, Some(&proof), None).await);
    assert!(
        !bound
            .is_authenticated(&format!("Bearer {both}"), None, certificate)
            .await
    );
    let proof = bound.proof_for(key, &both);
    assert!(bound.is_authenticated(&dpop, Some(&proof), certificate).await);
}
