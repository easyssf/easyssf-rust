//! `NimbusSsfSetVerifierTests` of the Java library.

mod common;

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use common::{Scripted, TestClock, options, verifier, verifier_with};
use easyssf_core::SubjectCompatibilityMode;
use easyssf_receiver::set::{
    DEFAULT_ACCEPTED_ALGORITHMS, HttpSsfJwkSetSource, JwtSsfSetVerifier, MAX_JTI_LENGTH, SsfErrorCode,
    SsfSetVerificationError, SsfSetVerifier, SsfSetVerifierOptions,
};
use easyssf_test::subjects::{email, iss_sub};
use easyssf_test::{TestCurve, TestSigningKey, TestTransmitter};
use jsonwebtoken::Algorithm;
use serde_json::json;
use url::Url;

fn code(error: SsfSetVerificationError) -> SsfErrorCode {
    match error {
        SsfSetVerificationError::Rejected { code, .. } => code,
        other => panic!("not a rejection: {other}"),
    }
}

#[tokio::test]
async fn verifies_set() {
    let transmitter = TestTransmitter::new();
    let set = transmitter.set("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    let token = verifier(&transmitter).verify(&set).await.unwrap();
    assert_eq!(token.issuer(), transmitter.issuer());
    assert_eq!(token.audience(), [TestTransmitter::AUDIENCE]);
    assert!(
        token
            .events()
            .contains_key(easyssf_core::event_types::CAEP_SESSION_REVOKED)
    );
    assert_eq!(token.subject_id().unwrap()["sub"], "alice");
}

#[tokio::test]
async fn rejects_malformed_set() {
    let transmitter = TestTransmitter::new();
    let verifier = verifier(&transmitter);
    for malformed in ["", "   ", "not.a.jwt", "a.b", "a.b.c.d", "eyJ.eyJ.sig"] {
        assert_eq!(
            code(verifier.verify(malformed).await.unwrap_err()),
            SsfErrorCode::InvalidRequest,
            "{malformed:?}"
        );
    }
}

#[tokio::test]
async fn rejects_set_signed_with_unknown_key() {
    let transmitter = TestTransmitter::new();
    let other = TestSigningKey::generate(2048, "other-key");
    let claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    let set = TestTransmitter::sign(&other, Some(TestTransmitter::SECEVENT_JWT_TYPE), &claims);
    assert_eq!(
        code(verifier(&transmitter).verify(&set).await.unwrap_err()),
        SsfErrorCode::InvalidKey
    );
    // the same kid as the transmitter's key, another key: the signature does not verify
    let forged = TestSigningKey::generate(2048, "test-key");
    let set = TestTransmitter::sign(&forged, Some(TestTransmitter::SECEVENT_JWT_TYPE), &claims);
    assert_eq!(
        code(verifier(&transmitter).verify(&set).await.unwrap_err()),
        SsfErrorCode::InvalidKey
    );
}

#[tokio::test]
async fn rejects_unsigned_set() {
    let transmitter = TestTransmitter::new();
    let claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    let set = TestTransmitter::unsigned(&claims);
    assert_eq!(
        code(verifier(&transmitter).verify(&set).await.unwrap_err()),
        SsfErrorCode::InvalidRequest
    );
}

#[tokio::test]
async fn rejects_algorithm_that_is_not_accepted() {
    let transmitter = TestTransmitter::new();
    let claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    let set = TestTransmitter::sign_with(
        transmitter.key(),
        Algorithm::RS512,
        Some(TestTransmitter::SECEVENT_JWT_TYPE),
        &claims,
    );
    let mut rs256_only = options();
    rs256_only.accepted_algorithms = vec![Algorithm::RS256];
    assert_eq!(
        code(verifier_with(&transmitter, rs256_only).verify(&set).await.unwrap_err()),
        SsfErrorCode::InvalidKey
    );
    let mut accepting = options();
    accepting.accepted_algorithms = vec![Algorithm::RS256, Algorithm::RS512];
    assert!(verifier_with(&transmitter, accepting).verify(&set).await.is_ok());
    let ps = TestTransmitter::sign_with(
        transmitter.key(),
        Algorithm::PS256,
        Some(TestTransmitter::SECEVENT_JWT_TYPE),
        &claims,
    );
    let mut ps_only = options();
    ps_only.accepted_algorithms = vec![Algorithm::PS256];
    assert!(verifier_with(&transmitter, ps_only).verify(&ps).await.is_ok());
}

#[tokio::test]
async fn rejects_signing_key_below_minimum_size() {
    let transmitter = TestTransmitter::new();
    let weak = TestSigningKey::generate(1024, "weak");
    transmitter.publish_jwks(&[transmitter.key(), &weak]);
    let claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    let set = TestTransmitter::sign(&weak, Some(TestTransmitter::SECEVENT_JWT_TYPE), &claims);
    assert_eq!(
        code(verifier(&transmitter).verify(&set).await.unwrap_err()),
        SsfErrorCode::InvalidKey
    );
    let mut any_size = options();
    any_size.min_rsa_key_size = 0;
    assert!(verifier_with(&transmitter, any_size).verify(&set).await.is_ok());
}

#[tokio::test]
async fn rejects_set_that_is_not_typed_as_security_event() {
    let transmitter = TestTransmitter::new();
    let claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    let untyped = TestTransmitter::sign(transmitter.key(), None, &claims);
    assert_eq!(
        code(verifier(&transmitter).verify(&untyped).await.unwrap_err()),
        SsfErrorCode::InvalidRequest
    );
    let mut lenient = options();
    lenient.require_type_header = false;
    assert!(verifier_with(&transmitter, lenient).verify(&untyped).await.is_ok());
    // the type is compared ignoring case
    let upper = TestTransmitter::sign(transmitter.key(), Some("SECEVENT+JWT"), &claims);
    assert!(verifier(&transmitter).verify(&upper).await.is_ok());
}

#[tokio::test]
async fn rejects_access_token_presented_as_set() {
    let transmitter = TestTransmitter::new();
    let access_token = transmitter.access_token("alice", "session-1", SystemTime::now());
    assert_eq!(
        code(verifier(&transmitter).verify(&access_token).await.unwrap_err()),
        SsfErrorCode::InvalidRequest
    );
}

#[tokio::test]
async fn rejects_set_of_another_issuer() {
    let transmitter = TestTransmitter::new();
    let mut claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    claims.insert("iss".to_owned(), json!("https://evil.example"));
    let set = transmitter.sign_set(&claims);
    assert_eq!(
        code(verifier(&transmitter).verify(&set).await.unwrap_err()),
        SsfErrorCode::InvalidIssuer
    );
}

#[tokio::test]
async fn rejects_set_for_another_audience() {
    let transmitter = TestTransmitter::new();
    let mut claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    claims.insert("aud".to_owned(), json!(["https://other.example"]));
    let set = transmitter.sign_set(&claims);
    assert_eq!(
        code(verifier(&transmitter).verify(&set).await.unwrap_err()),
        SsfErrorCode::InvalidAudience
    );
    // one of several audiences is enough
    claims.insert(
        "aud".to_owned(),
        json!(["https://other.example", TestTransmitter::AUDIENCE]),
    );
    assert!(
        verifier(&transmitter)
            .verify(&transmitter.sign_set(&claims))
            .await
            .is_ok()
    );
    // a provider decides per SET
    let mut provided = options();
    provided.expected_audiences = Vec::new();
    provided.expected_audiences_provider = Some(Arc::new(|| Ok(vec!["https://other.example".to_owned()])));
    claims.insert("aud".to_owned(), json!(TestTransmitter::AUDIENCE));
    assert_eq!(
        code(
            verifier_with(&transmitter, provided)
                .verify(&transmitter.sign_set(&claims))
                .await
                .unwrap_err()
        ),
        SsfErrorCode::InvalidAudience
    );
}

#[tokio::test]
async fn accepts_any_audience_when_none_is_expected() {
    let transmitter = TestTransmitter::new();
    let mut claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    claims.insert("aud".to_owned(), json!("https://other.example"));
    let mut any = options();
    any.expected_audiences = Vec::new();
    assert!(
        verifier_with(&transmitter, any.clone())
            .verify(&transmitter.sign_set(&claims))
            .await
            .is_ok()
    );
    claims.remove("aud");
    assert!(
        verifier_with(&transmitter, any)
            .verify(&transmitter.sign_set(&claims))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn rejects_set_without_required_claims() {
    let transmitter = TestTransmitter::new();
    let verifier = verifier(&transmitter);
    for claim in ["jti", "iat", "events"] {
        let mut claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
        claims.remove(claim);
        assert_eq!(
            code(verifier.verify(&transmitter.sign_set(&claims)).await.unwrap_err()),
            SsfErrorCode::InvalidRequest,
            "{claim}"
        );
    }
    let mut claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    claims.insert("events".to_owned(), json!({}));
    assert_eq!(
        code(verifier.verify(&transmitter.sign_set(&claims)).await.unwrap_err()),
        SsfErrorCode::InvalidRequest
    );
    claims.insert("events".to_owned(), json!({ "e": {} }));
    claims.insert("aud".to_owned(), json!(42));
    assert_eq!(
        code(verifier.verify(&transmitter.sign_set(&claims)).await.unwrap_err()),
        SsfErrorCode::InvalidRequest
    );
}

#[tokio::test]
async fn rejects_set_without_top_level_subject_unless_allowed() {
    let transmitter = TestTransmitter::new();
    let mut payload = serde_json::Map::new();
    payload.insert(
        "subject".to_owned(),
        serde_json::Value::Object(email("alice@example.com")),
    );
    let claims = transmitter.set_claims_with_payload("CaepSessionRevoked", None, payload);
    let set = transmitter.sign_set(&claims);
    assert_eq!(
        code(verifier(&transmitter).verify(&set).await.unwrap_err()),
        SsfErrorCode::InvalidRequest
    );
    let mut legacy = options();
    legacy.subject_compatibility = SubjectCompatibilityMode::Legacy;
    let token = verifier_with(&transmitter, legacy).verify(&set).await.unwrap();
    assert!(token.subject_id().is_none());
}

#[tokio::test]
async fn rejects_set_issued_in_the_future() {
    let transmitter = TestTransmitter::new();
    let mut claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    claims.insert("iat".to_owned(), json!(now + 120));
    let set = transmitter.sign_set(&claims);
    assert_eq!(
        code(verifier(&transmitter).verify(&set).await.unwrap_err()),
        SsfErrorCode::InvalidRequest
    );
    // within the clock skew
    claims.insert("iat".to_owned(), json!(now + 30));
    assert!(
        verifier(&transmitter)
            .verify(&transmitter.sign_set(&claims))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn unreachable_jwk_set_is_reported_as_unavailable() {
    let transmitter = TestTransmitter::new();
    transmitter.remove_document("/realms/test/jwks");
    let set = transmitter.set("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    let verifier = verifier(&transmitter);
    assert!(matches!(
        verifier.verify(&set).await.unwrap_err(),
        SsfSetVerificationError::TransmitterUnavailable(_)
    ));
    // not cached: the next SET fetches again
    transmitter.publish_jwks(&[transmitter.key()]);
    assert!(verifier.verify(&set).await.is_ok());
}

#[tokio::test]
async fn fetches_the_jwk_set_again_for_an_unknown_key_but_rate_limited() {
    let transmitter = TestTransmitter::new();
    let clock = TestClock::new();
    let keys = HttpSsfJwkSetSource::new(transmitter.clone(), Url::parse(&transmitter.jwks_uri()).unwrap())
        .with_refresh_rate_limit(Duration::from_secs(30))
        .with_clock(clock.clock());
    let verifier = JwtSsfSetVerifier::new(transmitter.issuer(), keys, options());
    let set = transmitter.set("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    verifier.verify(&set).await.unwrap();
    let fetches = transmitter.requests();

    // the transmitter rotates its key: the first SET with the new kid triggers a fetch
    let rotated = TestSigningKey::generate(2048, "rotated");
    transmitter.publish_jwks(&[&rotated]);
    let claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    let signed_with_rotated = TestTransmitter::sign(&rotated, Some(TestTransmitter::SECEVENT_JWT_TYPE), &claims);
    assert_eq!(
        code(verifier.verify(&signed_with_rotated).await.unwrap_err()),
        SsfErrorCode::InvalidKey
    );
    assert_eq!(
        transmitter.requests(),
        fetches,
        "within the rate limit no fetch happens"
    );
    clock.advance(Duration::from_secs(31));
    verifier.verify(&signed_with_rotated).await.unwrap();
    assert_eq!(transmitter.requests(), fetches + 1);
    // and the old key is gone
    assert_eq!(code(verifier.verify(&set).await.unwrap_err()), SsfErrorCode::InvalidKey);
}

#[tokio::test]
async fn jwk_set_location_is_resolved_from_the_metadata_on_first_use() {
    let transmitter = TestTransmitter::new();
    let resolver = common::metadata_resolver(&transmitter);
    let keys = HttpSsfJwkSetSource::resolved(
        transmitter.clone(),
        Arc::new(move || {
            let resolver = resolver.clone();
            Box::pin(async move {
                let metadata = resolver.resolve().await?;
                Ok(metadata.jwks_uri().cloned().expect("jwks_uri"))
            })
        }),
    );
    let verifier = JwtSsfSetVerifier::new(transmitter.issuer(), keys, options());
    assert_eq!(transmitter.requests(), 0, "nothing is fetched before the first SET");
    let set = transmitter.set("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    verifier.verify(&set).await.unwrap();
    assert_eq!(transmitter.requests(), 2, "metadata and JWK Set");
    verifier.verify(&set).await.unwrap();
    assert_eq!(transmitter.requests(), 2, "both are cached");
}

fn signed_with(transmitter: &TestTransmitter, key: &TestSigningKey, algorithm: Algorithm) -> String {
    let claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    TestTransmitter::sign_with(key, algorithm, Some(TestTransmitter::SECEVENT_JWT_TYPE), &claims)
}

#[tokio::test]
async fn rejects_algorithm_on_256_bit_curve_unless_it_is_asked_for() {
    // draft-jones-jose-update-alg-recommendations-00, section 3.1: ES256 is deprecated
    let transmitter = TestTransmitter::new();
    let key = TestSigningKey::generate_ec(TestCurve::P256, "p-256");
    transmitter.publish_jwks(&[&key]);
    let set = signed_with(&transmitter, &key, Algorithm::ES256);
    assert_eq!(
        code(verifier(&transmitter).verify(&set).await.unwrap_err()),
        SsfErrorCode::InvalidKey
    );
    let mut accepting = options();
    accepting.accepted_algorithms = vec![Algorithm::ES256];
    assert!(verifier_with(&transmitter, accepting).verify(&set).await.is_ok());
}

#[test]
fn rejects_symmetric_and_unknown_algorithms() {
    use easyssf_receiver::set::supported_algorithm;
    assert_eq!(supported_algorithm("HS256"), None);
    assert_eq!(supported_algorithm("none"), None);
    // jsonwebtoken implements neither, so the receiver cannot accept them
    assert_eq!(supported_algorithm("ES512"), None);
    assert_eq!(supported_algorithm("ES256K"), None);
    for algorithms in [vec![Algorithm::HS256], Vec::new()] {
        let transmitter = TestTransmitter::new();
        let result = std::panic::catch_unwind(move || {
            verifier_with(
                &transmitter,
                SsfSetVerifierOptions {
                    accepted_algorithms: algorithms,
                    ..options()
                },
            )
        });
        assert!(result.is_err());
    }
}

#[tokio::test]
async fn accepts_rsa_and_the_larger_curve_by_default() {
    assert_eq!(
        DEFAULT_ACCEPTED_ALGORITHMS,
        [
            Algorithm::RS256,
            Algorithm::RS384,
            Algorithm::RS512,
            Algorithm::PS256,
            Algorithm::PS384,
            Algorithm::PS512,
            Algorithm::ES384
        ]
    );
    assert_eq!(
        SsfSetVerifierOptions::default().accepted_algorithms,
        DEFAULT_ACCEPTED_ALGORITHMS
    );
    let transmitter = TestTransmitter::new();
    for algorithm in &DEFAULT_ACCEPTED_ALGORITHMS[..6] {
        let set = signed_with(&transmitter, transmitter.key(), *algorithm);
        assert!(verifier(&transmitter).verify(&set).await.is_ok(), "{algorithm:?}");
    }
    let p384 = TestSigningKey::generate_ec(TestCurve::P384, "p-384");
    transmitter.publish_jwks(&[&p384]);
    let set = signed_with(&transmitter, &p384, Algorithm::ES384);
    assert!(verifier(&transmitter).verify(&set).await.is_ok());
}

/// RFC 7518, section 3.4: an ECDSA algorithm goes with its curve. A key on another curve is no
/// key for the SET.
#[tokio::test]
async fn ecdsa_algorithm_is_only_verified_with_a_key_on_its_curve() {
    let transmitter = TestTransmitter::new();
    let p256 = TestSigningKey::generate_ec(TestCurve::P256, "ec");
    let p384 = TestSigningKey::generate_ec(TestCurve::P384, "ec");
    // the transmitter publishes the P-256 key under the kid the SET names
    transmitter.publish_jwks(&[&p256]);
    let set = signed_with(&transmitter, &p384, Algorithm::ES384);
    assert_eq!(
        code(verifier(&transmitter).verify(&set).await.unwrap_err()),
        SsfErrorCode::InvalidKey
    );
}

#[tokio::test]
async fn rejects_set_with_a_jti_the_stores_cannot_keep() {
    let transmitter = TestTransmitter::new();
    let mut claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    claims.insert("jti".to_owned(), json!("j".repeat(MAX_JTI_LENGTH + 1)));
    assert_eq!(
        code(
            verifier(&transmitter)
                .verify(&transmitter.sign_set(&claims))
                .await
                .unwrap_err()
        ),
        SsfErrorCode::InvalidRequest
    );
    claims.insert("jti".to_owned(), json!("j".repeat(MAX_JTI_LENGTH)));
    assert!(
        verifier(&transmitter)
            .verify(&transmitter.sign_set(&claims))
            .await
            .is_ok()
    );
}

#[test]
fn knows_its_issuer_only() {
    let transmitter = TestTransmitter::new();
    let verifier = verifier(&transmitter);
    assert!(verifier.knows_issuer(transmitter.issuer()));
    assert!(!verifier.knows_issuer("https://made-up.example"));
    assert!(!verifier.knows_issuer(""));
    // a handle passes it on
    assert!(Arc::new(verifier).knows_issuer(transmitter.issuer()));
}

/// Java's fix for SETs rejected with `invalid_key` during an outage of the JWK Set needs no
/// counterpart: a fetch that fails is never taken for a missing key. This pins it.
#[tokio::test]
async fn sets_are_not_rejected_while_the_jwk_set_cannot_be_retrieved() {
    let transmitter = TestTransmitter::new();
    let unavailable = Scripted::default().respond(503, "");
    let keys = HttpSsfJwkSetSource::new(unavailable.clone(), Url::parse(&transmitter.jwks_uri()).unwrap());
    let verifier = JwtSsfSetVerifier::new(transmitter.issuer(), keys, options());
    let set = transmitter.set("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    for _ in 0..5 {
        assert!(matches!(
            verifier.verify(&set).await.unwrap_err(),
            SsfSetVerificationError::TransmitterUnavailable(_)
        ));
    }
}

/// A transmitter changes its key while its JWK Set cannot be read. A SET of the new key cannot be
/// verified for now, which says nothing about the SET. A SET of the key that is still kept is
/// verified meanwhile, and that says nothing about the JWK Set either: the SET of the new key is
/// not refused for good when it comes again. The Java library noted that the keys could be had
/// with every SET it verified; here it is the fetch alone that says so, and this pins it.
#[tokio::test]
async fn set_of_a_kept_key_does_not_end_an_outage_of_the_jwk_set() {
    struct Away(TestTransmitter, std::sync::atomic::AtomicBool);
    #[async_trait::async_trait]
    impl easyssf_receiver::http::SsfHttpClient for Away {
        async fn execute(
            &self,
            request: easyssf_receiver::http::SsfHttpRequest,
        ) -> Result<easyssf_receiver::http::SsfHttpResponse, easyssf_receiver::BoxError> {
            if self.1.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(format!("GET failed for {}?key=receiver-secret", request.url).into());
            }
            self.0.execute(request).await
        }
    }
    let transmitter = TestTransmitter::new();
    let clock = TestClock::new();
    let http = Arc::new(Away(transmitter.clone(), false.into()));
    let keys = HttpSsfJwkSetSource::new(http.clone(), Url::parse(&transmitter.jwks_uri()).unwrap())
        .with_refresh_rate_limit(Duration::from_secs(30))
        .with_clock(clock.clock());
    let verifier = JwtSsfSetVerifier::new(transmitter.issuer(), keys, options());
    let of_kept_key = transmitter.set("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    let rotated = TestSigningKey::generate(2048, "rotated");
    let claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    let of_new_key = TestTransmitter::sign(&rotated, Some(TestTransmitter::SECEVENT_JWT_TYPE), &claims);

    verifier.verify(&of_kept_key).await.unwrap();
    http.1.store(true, std::sync::atomic::Ordering::SeqCst);
    clock.advance(Duration::from_secs(31));
    for _ in 0..2 {
        let unavailable = verifier.verify(&of_new_key).await.unwrap_err();
        let SsfSetVerificationError::TransmitterUnavailable(unavailable) = unavailable else {
            panic!("{unavailable}");
        };
        // and what the HTTP client said of the URL it called is not in the message
        assert_eq!(
            unavailable.to_string(),
            "Could not retrieve the keys to verify the SET: The request failed"
        );
        verifier.verify(&of_kept_key).await.unwrap();
    }
}

/// The counterpart: here the rate limit means the key is not in a JWK Set that was fetched a
/// moment ago.
#[tokio::test]
async fn set_signed_with_unknown_key_is_still_rejected_once_the_jwk_set_was_refetched() {
    let transmitter = TestTransmitter::new();
    let verifier = verifier(&transmitter);
    for i in 0..5 {
        let other = transmitter.key().with_key_id(&format!("unknown-{i}"));
        let set = signed_with(&transmitter, &other, Algorithm::RS256);
        assert_eq!(code(verifier.verify(&set).await.unwrap_err()), SsfErrorCode::InvalidKey);
    }
}

/// The claims as JSON text in which the placeholder is an escaped surrogate without its pair,
/// which no JSON writer produces (RFC 8259, section 8.2).
fn not_unicode(claims: &serde_json::Map<String, serde_json::Value>) -> String {
    serde_json::Value::Object(claims.clone())
        .to_string()
        .replace("PLACEHOLDER", "\\uD800")
}

async fn assert_rejected(transmitter: &TestTransmitter, set: &str, expected: SsfErrorCode) {
    assert_eq!(code(verifier(transmitter).verify(set).await.unwrap_err()), expected);
}

#[tokio::test]
async fn rejects_text_that_is_not_unicode_wherever_it_is() {
    let transmitter = TestTransmitter::new();
    let subject = || Some(iss_sub(transmitter.issuer(), "alice"));
    let mut claims = transmitter.set_claims("CaepSessionRevoked", subject());
    claims.insert("jti".to_owned(), json!("PLACEHOLDER"));
    assert_rejected(
        &transmitter,
        &transmitter.sign_set_json(&not_unicode(&claims)),
        SsfErrorCode::InvalidRequest,
    )
    .await;
    // in a claim the verifier does not read
    let mut claims = transmitter.set_claims("CaepSessionRevoked", subject());
    claims.insert("txn".to_owned(), json!("txn-PLACEHOLDER"));
    let error = verifier(&transmitter)
        .verify(&transmitter.sign_set_json(&not_unicode(&claims)))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("not Unicode"), "{error}");
    assert_eq!(code(error), SsfErrorCode::InvalidRequest);
    // inside an event, as a value and as the name of a member
    for payload in [
        json!({ "reason_admin": { "en": ["PLACEHOLDER"] } }),
        json!({ "PLACEHOLDER": 1 }),
    ] {
        let claims =
            transmitter.set_claims_with_payload("CaepSessionRevoked", subject(), payload.as_object().unwrap().clone());
        assert_rejected(
            &transmitter,
            &transmitter.sign_set_json(&not_unicode(&claims)),
            SsfErrorCode::InvalidRequest,
        )
        .await;
    }
    // the second half of a pair alone, and a first half followed by something else
    for lone in ["\\uDC00", "\\uD800x", "\\uD800\\u0041"] {
        let mut claims = transmitter.set_claims("CaepSessionRevoked", subject());
        claims.insert("txn".to_owned(), json!("PLACEHOLDER"));
        let text = serde_json::Value::Object(claims)
            .to_string()
            .replace("PLACEHOLDER", lone);
        assert_rejected(
            &transmitter,
            &transmitter.sign_set_json(&text),
            SsfErrorCode::InvalidRequest,
        )
        .await;
    }
}

/// Also in a member of the header that neither the verifier nor the JWT library has a use for.
#[tokio::test]
async fn rejects_text_that_is_not_unicode_in_any_member_of_the_header() {
    let transmitter = TestTransmitter::new();
    let claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    let claims = serde_json::Value::Object(claims).to_string();
    let key = transmitter.key();
    let header = |extra: &str| {
        format!(
            r#"{{"typ":"secevent+jwt","alg":"RS256","kid":"{}"{extra}}}"#,
            key.key_id()
        )
    };
    // the header as it is signs a SET that is accepted
    assert!(
        verifier(&transmitter)
            .verify(&TestTransmitter::sign_json(key, &header(""), &claims))
            .await
            .is_ok()
    );
    for extra in [r#","x":"\uD800""#, r#","\uD800":1"#, r#","crit":["\uDC00"]"#] {
        let error = verifier(&transmitter)
            .verify(&TestTransmitter::sign_json(key, &header(extra), &claims))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("not Unicode"), "{extra}: {error}");
        assert_eq!(code(error), SsfErrorCode::InvalidRequest, "{extra}");
    }
}

#[tokio::test]
async fn rejects_jti_that_holds_nul() {
    let transmitter = TestTransmitter::new();
    // Unicode and valid in JSON as \u0000, but PostgreSQL keeps it in no text column
    let mut claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    claims.insert("jti".to_owned(), json!("order-\u{0}-1"));
    assert_rejected(
        &transmitter,
        &transmitter.sign_set(&claims),
        SsfErrorCode::InvalidRequest,
    )
    .await;
}

/// The limit is in UTF-16 code units, as in the Java library: a character outside of the Basic
/// Multilingual Plane counts as two.
#[tokio::test]
async fn rejects_jti_that_is_too_long_in_utf16_code_units() {
    let transmitter = TestTransmitter::new();
    let mut claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    claims.insert("jti".to_owned(), json!("\u{1F600}".repeat(MAX_JTI_LENGTH / 2 + 1)));
    assert_rejected(
        &transmitter,
        &transmitter.sign_set(&claims),
        SsfErrorCode::InvalidRequest,
    )
    .await;
    claims.insert("jti".to_owned(), json!("\u{1F600}".repeat(MAX_JTI_LENGTH / 2)));
    assert!(
        verifier(&transmitter)
            .verify(&transmitter.sign_set(&claims))
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn rejects_set_with_an_event_that_has_no_type() {
    let transmitter = TestTransmitter::new();
    // RFC 8417, section 2.2: the name of a member of events is a URI. An empty one next to a
    // real event must not get as far as the handlers
    for name in ["", "  "] {
        let mut claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
        claims["events"]
            .as_object_mut()
            .unwrap()
            .insert(name.to_owned(), json!({}));
        assert_rejected(
            &transmitter,
            &transmitter.sign_set(&claims),
            SsfErrorCode::InvalidRequest,
        )
        .await;
    }
}

#[tokio::test]
async fn accepts_escaped_surrogates_that_are_a_pair() {
    let transmitter = TestTransmitter::new();
    let mut claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    claims.insert("txn".to_owned(), json!("PLACEHOLDER"));
    let text = serde_json::Value::Object(claims)
        .to_string()
        .replace("PLACEHOLDER", "\\uD83D\\uDE00");
    let token = verifier(&transmitter)
        .verify(&transmitter.sign_set_json(&text))
        .await
        .unwrap();
    assert_eq!(token.txn(), Some("\u{1F600}"));
}

#[test]
fn error_codes_of_rfc_8935_have_names() {
    assert_eq!(SsfErrorCode::InvalidRequest.as_str(), "invalid_request");
    assert_eq!(SsfErrorCode::InvalidKey.as_str(), "invalid_key");
    assert_eq!(SsfErrorCode::InvalidIssuer.as_str(), "invalid_issuer");
    assert_eq!(SsfErrorCode::InvalidAudience.as_str(), "invalid_audience");
    assert_eq!(SsfErrorCode::AuthenticationFailed.as_str(), "authentication_failed");
    assert_eq!(SsfErrorCode::AccessDenied.as_str(), "access_denied");
}
