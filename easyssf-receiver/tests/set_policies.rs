//! `SsfSetPoliciesTests` and the policy tests of `NimbusSsfSetVerifierTests` of the Java library.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use common::{TestClock, verifier};
use easyssf_core::SsfEventToken;
use easyssf_core::event_types::{self, SsfEventFamily};
use easyssf_receiver::set::{
    SsfErrorCode, SsfSetMaxAgePolicy, SsfSetPolicy, SsfSetVerificationError, SsfSetVerifier, apply_policies,
    with_policies,
};
use easyssf_test::TestTransmitter;
use easyssf_test::subjects::iss_sub;
use serde_json::json;

const MINUTE: Duration = Duration::from_secs(60);
const HOUR: Duration = Duration::from_secs(3600);

fn token(issued_at: SystemTime, event_types: &[&str]) -> SsfEventToken {
    let mut events = serde_json::Map::new();
    for event_type in event_types {
        events.insert(event_types::resolve(event_type), json!({}));
    }
    let iat = issued_at.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs();
    let claims = json!({ "iss": "https://transmitter.example", "jti": "jti-1", "iat": iat, "aud": "receiver", "events": events });
    SsfEventToken::from_claims(claims.as_object().unwrap().clone()).unwrap()
}

fn refusal(policy: &dyn SsfSetPolicy, token: &SsfEventToken) -> (SsfErrorCode, String) {
    match policy.check(token).unwrap_err() {
        SsfSetVerificationError::Rejected { code, description } => (code, description),
        other => panic!("not a rejection: {other}"),
    }
}

fn assert_refused(policy: &dyn SsfSetPolicy, token: &SsfEventToken, strictest: &str) {
    let (code, description) = refusal(policy, token);
    assert_eq!(code, SsfErrorCode::InvalidRequest);
    assert!(description.contains(strictest), "{description}");
}

/// A verifier of another kind: it takes the encoded SET for the event type.
struct Other;

#[async_trait]
impl SsfSetVerifier for Other {
    async fn verify(&self, encoded_set: &str) -> Result<SsfEventToken, SsfSetVerificationError> {
        Ok(token(SystemTime::now(), &[encoded_set]))
    }

    fn knows_issuer(&self, issuer: &str) -> bool {
        issuer == "https://transmitter.example"
    }
}

fn refusing(code: SsfErrorCode, description: &'static str) -> Arc<dyn SsfSetPolicy> {
    Arc::new(move |_: &SsfEventToken| Err(SsfSetVerificationError::rejected(code, description)))
}

fn counting(asked: &Arc<AtomicUsize>) -> Arc<dyn SsfSetPolicy> {
    let asked = asked.clone();
    Arc::new(move |_: &SsfEventToken| {
        asked.fetch_add(1, Ordering::SeqCst);
        Ok(())
    })
}

#[tokio::test]
async fn policy_that_refuses_is_asked_around_a_verifier_of_another_kind() {
    let applied = apply_policies(Arc::new(Other), &[refusing(SsfErrorCode::AccessDenied, "refused")]);
    let error = applied.verify("CaepSessionRevoked").await.unwrap_err();
    assert_eq!(error.code(), Some(SsfErrorCode::AccessDenied));
    assert!(error.to_string().contains("refused"));
}

#[tokio::test]
async fn rejects_set_that_is_older_than_it_may_be() {
    let transmitter = TestTransmitter::new();
    let verifier = verifier(&transmitter);
    let mut claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    let hour_ago = SystemTime::now() - HOUR;
    claims.insert(
        "iat".to_owned(),
        json!(hour_ago.duration_since(SystemTime::UNIX_EPOCH).unwrap().as_secs()),
    );
    let hour_old = transmitter.sign_set(&claims);
    // any age unless a policy says otherwise
    assert!(verifier.verify(&hour_old).await.is_ok());

    verifier.add_policy(Arc::new(SsfSetMaxAgePolicy::of(30 * MINUTE).unwrap()));
    let error = verifier.verify(&hour_old).await.unwrap_err();
    assert_eq!(error.code(), Some(SsfErrorCode::InvalidRequest));
    assert!(error.to_string().contains("30m"), "{error}");
    let fresh = transmitter.set("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    assert!(verifier.verify(&fresh).await.is_ok());
}

#[test]
fn age_limit_for_a_name_that_is_no_event_type_is_refused() {
    // a name that is no event type would be a limit for nothing
    let error = SsfSetMaxAgePolicy::builder()
        .max_age_of("CaepSesionRevoked", 5 * MINUTE)
        .build()
        .unwrap_err();
    assert!(error.to_string().contains("CaepSesionRevoked"), "{error}");
    assert!(error.to_string().contains("caep"), "{error}");
    assert!(
        SsfSetMaxAgePolicy::builder()
            .max_age_of_event_type("NoSuchAlias", 5 * MINUTE)
            .build()
            .is_err()
    );
    // nor is what ends like a namespace and is the start of no URI
    for no_namespace in ["foo/", "/", ":", "caep events:", "1abc:"] {
        let error = SsfSetMaxAgePolicy::builder()
            .max_age_of(no_namespace, 5 * MINUTE)
            .build()
            .expect_err(no_namespace);
        assert!(error.to_string().contains(no_namespace), "{error}");
        assert!(
            SsfSetMaxAgePolicy::builder()
                .max_age_of_namespace(no_namespace, 5 * MINUTE)
                .build()
                .is_err(),
            "{no_namespace}"
        );
    }
    assert!(
        SsfSetMaxAgePolicy::builder()
            .max_age_of_namespace("schemas.openid.net/secevent/", 5 * MINUTE)
            .build()
            .is_err()
    );
    // what URIs start with is taken, of a URL or of a URN
    for namespace in [
        "https://schemas.openid.net/secevent/wise/event-type/",
        "urn:acme:",
        "a+b.c-d:",
    ] {
        assert!(
            SsfSetMaxAgePolicy::builder()
                .max_age_of(namespace, 5 * MINUTE)
                .build()
                .is_ok(),
            "{namespace}"
        );
    }
    // the first refusal is told, whatever is said afterwards
    assert!(
        SsfSetMaxAgePolicy::builder()
            .max_age_of("nope", MINUTE)
            .max_age(HOUR)
            .build()
            .is_err()
    );
    assert!(SsfSetMaxAgePolicy::of(Duration::ZERO).is_err());
    assert!(
        SsfSetMaxAgePolicy::builder()
            .max_age_of("caep", Duration::ZERO)
            .build()
            .is_err()
    );
    assert!(SsfSetMaxAgePolicy::builder().build().unwrap().is_empty());
}

#[test]
fn set_is_held_to_the_age_of_its_event_type_then_of_its_family_then_of_all() {
    let clock = TestClock::new();
    let now = clock.now();
    let ago = |seconds: u64| now - Duration::from_secs(seconds);
    let policy = SsfSetMaxAgePolicy::builder()
        .max_age(6 * HOUR)
        .max_age_of_family(SsfEventFamily::CAEP, HOUR)
        .max_age_of_event_type("CaepSessionRevoked", 5 * MINUTE)
        .clock(clock.clock())
        .build()
        .unwrap();
    assert_eq!(policy.max_age_of(event_types::CAEP_SESSION_REVOKED), Some(5 * MINUTE));
    assert_eq!(policy.max_age_of("CaepCredentialChange"), Some(HOUR));
    assert_eq!(policy.max_age_of("RiscAccountDisabled"), Some(6 * HOUR));
    assert_eq!(policy.max_age_of("https://events.example/custom"), Some(6 * HOUR));

    assert!(policy.check(&token(ago(299), &["CaepSessionRevoked"])).is_ok());
    assert_refused(&policy, &token(ago(301), &["CaepSessionRevoked"]), "CaepSessionRevoked");
    assert!(policy.check(&token(ago(3599), &["CaepCredentialChange"])).is_ok());
    assert_refused(
        &policy,
        &token(ago(3601), &["CaepCredentialChange"]),
        "CaepCredentialChange",
    );
    assert!(policy.check(&token(ago(3601), &["RiscAccountDisabled"])).is_ok());
    assert_refused(
        &policy,
        &token(ago(7 * 3600), &["RiscAccountDisabled"]),
        "RiscAccountDisabled",
    );
    // a SET with several events is held to the shortest of their ages
    assert_refused(
        &policy,
        &token(ago(301), &["RiscAccountDisabled", "CaepSessionRevoked"]),
        "CaepSessionRevoked",
    );

    // nothing said of an event: any age
    let caep_only = SsfSetMaxAgePolicy::builder()
        .max_age_of_family(SsfEventFamily::CAEP, HOUR)
        .clock(clock.clock())
        .build()
        .unwrap();
    assert_eq!(caep_only.max_age_of("RiscAccountDisabled"), None);
    assert!(
        caep_only
            .check(&token(ago(30 * 24 * 3600), &["RiscAccountDisabled"]))
            .is_ok()
    );
    assert!(!caep_only.is_empty());

    // the event types of a profile the library has no family for, by what their URIs start
    // with: the longest start counts, and an event type comes before it
    let wise = "https://schemas.openid.net/secevent/wise/event-type/";
    let by_namespace = SsfSetMaxAgePolicy::builder()
        .max_age(6 * HOUR)
        .max_age_of_namespace("https://schemas.openid.net/secevent/", 2 * HOUR)
        .max_age_of_namespace(wise, 10 * MINUTE)
        .max_age_of_event_type(&format!("{wise}credential-compromised"), MINUTE)
        .clock(clock.clock())
        .build()
        .unwrap();
    assert_eq!(
        by_namespace.max_age_of(&format!("{wise}workload-disabled")),
        Some(10 * MINUTE)
    );
    assert_eq!(
        by_namespace.max_age_of(&format!("{wise}credential-compromised")),
        Some(MINUTE)
    );
    assert_eq!(by_namespace.max_age_of("CaepSessionRevoked"), Some(2 * HOUR));
    assert_eq!(by_namespace.max_age_of("https://events.example/custom"), Some(6 * HOUR));
    assert_refused(
        &by_namespace,
        &token(ago(601), &[&format!("{wise}workload-disabled")]),
        "workload-disabled",
    );

    // by the names a configuration has: a family, the start of URIs, an event type; a family of
    // the application among them, here the one of a profile that is a draft
    SsfEventFamily::register("wise", wise).unwrap();
    let by_name = SsfSetMaxAgePolicy::builder()
        .max_age_of("caep", HOUR)
        .max_age_of("WISE", 30 * MINUTE)
        .max_age_of("https://events.example/billing/", 20 * MINUTE)
        .max_age_of("urn:example:events:", 15 * MINUTE)
        .max_age_of("CaepSessionRevoked", 5 * MINUTE)
        .build()
        .unwrap();
    assert_eq!(by_name.max_age_of("CaepCredentialChange"), Some(HOUR));
    assert_eq!(
        by_name.max_age_of(&format!("{wise}workload-disabled")),
        Some(30 * MINUTE)
    );
    assert_eq!(
        by_name.max_age_of("https://events.example/billing/invoice-paid"),
        Some(20 * MINUTE)
    );
    assert_eq!(by_name.max_age_of("urn:example:events:thing"), Some(15 * MINUTE));
    assert_eq!(by_name.max_age_of("CaepSessionRevoked"), Some(5 * MINUTE));
    assert_eq!(by_name.max_age_of("RiscAccountDisabled"), None);
    // a configuration does not always keep the case of an alias
    assert_eq!(
        SsfSetMaxAgePolicy::builder()
            .max_age_of("caepsessionrevoked", 5 * MINUTE)
            .build()
            .unwrap()
            .max_age_of(event_types::CAEP_SESSION_REVOKED),
        Some(5 * MINUTE)
    );
}

/// The age is taken as it is: no clock skew is added to the limit.
#[test]
fn no_clock_skew_is_added_to_the_age() {
    let clock = TestClock::new();
    let policy = SsfSetMaxAgePolicy::builder()
        .max_age(MINUTE)
        .clock(clock.clock())
        .build()
        .unwrap();
    let issued = token(clock.now(), &["CaepSessionRevoked"]);
    clock.advance(Duration::from_secs(60));
    assert!(policy.check(&issued).is_ok());
    clock.advance(Duration::from_secs(2));
    assert_refused(&policy, &issued, "CaepSessionRevoked");
}

/// What an application demands of a SET by its own rules is a policy too, and a SET it refuses
/// is refused with its error.
#[tokio::test]
async fn policy_of_the_application_is_asked_about_a_verified_set() {
    let transmitter = TestTransmitter::new();
    let verifier = verifier(&transmitter);
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = asked.clone();
    verifier.add_policy(Arc::new(move |token: &SsfEventToken| {
        seen.lock().unwrap().push(token.jti().to_owned());
        if token.events().contains_key(event_types::CAEP_CREDENTIAL_CHANGE) {
            return Err(SsfSetVerificationError::rejected(
                SsfErrorCode::InvalidRequest,
                "No credential changes from this transmitter",
            ));
        }
        Ok(())
    }));
    let subject = || Some(iss_sub(transmitter.issuer(), "alice"));
    assert!(
        verifier
            .verify(&transmitter.set("CaepSessionRevoked", subject()))
            .await
            .is_ok()
    );
    let error = verifier
        .verify(&transmitter.set("CaepCredentialChange", subject()))
        .await
        .unwrap_err();
    assert_eq!(error.code(), Some(SsfErrorCode::InvalidRequest));
    assert_eq!(asked.lock().unwrap().len(), 2);
    // not about one that is no SET of the transmitter
    let mut claims = transmitter.set_claims("CaepSessionRevoked", subject());
    claims.insert("iss".to_owned(), json!("https://other.example"));
    let error = verifier.verify(&transmitter.sign_set(&claims)).await.unwrap_err();
    assert_eq!(error.code(), Some(SsfErrorCode::InvalidIssuer));
    assert_eq!(asked.lock().unwrap().len(), 2);
}

/// A verifier that has no way of its own to take policies gets them around it.
#[tokio::test]
async fn policies_are_asked_about_what_another_verifier_has_verified() {
    let asked = Arc::new(Mutex::new(Vec::new()));
    let (first, second) = (asked.clone(), asked.clone());
    let policies: Vec<Arc<dyn SsfSetPolicy>> = vec![
        Arc::new(move |_: &SsfEventToken| {
            first.lock().unwrap().push("first");
            Ok(())
        }),
        Arc::new(move |token: &SsfEventToken| {
            second.lock().unwrap().push("second");
            if token.events().contains_key(event_types::CAEP_CREDENTIAL_CHANGE) {
                return Err(SsfSetVerificationError::rejected(
                    SsfErrorCode::InvalidRequest,
                    "refused",
                ));
            }
            Ok(())
        }),
    ];
    let other: Arc<dyn SsfSetVerifier> = Arc::new(Other);
    let verifier = with_policies(other.clone(), &policies);
    assert!(verifier.verify("CaepSessionRevoked").await.is_ok());
    assert_eq!(*asked.lock().unwrap(), ["first", "second"]);
    let error = verifier.verify("CaepCredentialChange").await.unwrap_err();
    assert!(error.to_string().starts_with("refused"));
    assert!(verifier.knows_issuer("https://transmitter.example"));
    assert!(!verifier.knows_issuer("https://other.example"));
    // nothing to ask: the verifier as it is
    assert!(Arc::ptr_eq(&with_policies(other.clone(), &[]), &other));
}

#[tokio::test]
async fn policy_of_the_verifier_of_the_library_is_taken_away_again() {
    let transmitter = TestTransmitter::new();
    let verifier = verifier(&transmitter);
    assert!(verifier.policies().is_empty());
    let never = refusing(SsfErrorCode::InvalidRequest, "never");
    verifier.add_policy(never.clone());
    assert_eq!(verifier.policies().len(), 1);
    let set = || transmitter.set("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    assert_eq!(
        verifier.verify(&set()).await.unwrap_err().code(),
        Some(SsfErrorCode::InvalidRequest)
    );
    assert!(verifier.remove_policy(never.as_ref()));
    assert!(!verifier.remove_policy(never.as_ref()));
    assert!(verifier.verify(&set()).await.is_ok());
}

#[tokio::test]
async fn verifier_that_another_one_is_put_around_keeps_its_policies() {
    let transmitter = TestTransmitter::new();
    let made = Arc::new(verifier(&transmitter));
    let configured: Arc<dyn SsfSetPolicy> = Arc::new(SsfSetMaxAgePolicy::of(5 * MINUTE).unwrap());
    made.add_policy(configured.clone());
    let asked = Arc::new(AtomicUsize::new(0));
    let around: Arc<dyn SsfSetVerifier> = Arc::new(Other);
    let applied = apply_policies(around.clone(), &[counting(&asked)]);
    // the one that was wrapped may be used on its own as well
    assert_eq!(made.policies().len(), 1);
    assert!(made.policies()[0].same_as(configured.as_ref()));
    assert!(!Arc::ptr_eq(&applied, &around));
    applied.verify("CaepSessionRevoked").await.unwrap();
    assert_eq!(asked.load(Ordering::SeqCst), 1);
}

#[test]
fn verifier_of_the_library_is_not_given_an_age_limit_it_has_a_second_time() {
    let transmitter = TestTransmitter::new();
    let made = Arc::new(verifier(&transmitter));
    made.add_policy(Arc::new(
        SsfSetMaxAgePolicy::builder()
            .max_age(5 * MINUTE)
            .max_age_of("caep", MINUTE)
            .build()
            .unwrap(),
    ));
    let asked = Arc::new(AtomicUsize::new(0));
    let of_the_application = counting(&asked);
    // the same limits, made of the same configuration once more
    let again: Arc<dyn SsfSetPolicy> = Arc::new(
        SsfSetMaxAgePolicy::builder()
            .max_age_of("CAEP", MINUTE)
            .max_age(5 * MINUTE)
            .build()
            .unwrap(),
    );
    let as_verifier: Arc<dyn SsfSetVerifier> = made.clone();
    let applied = apply_policies(
        as_verifier.clone(),
        &[again.clone(), of_the_application.clone(), of_the_application.clone()],
    );
    assert!(Arc::ptr_eq(&applied, &as_verifier));
    let policies = made.policies();
    assert_eq!(policies.len(), 2);
    assert!(policies[0].same_as(again.as_ref()));
    assert!(policies[1].same_as(of_the_application.as_ref()));
}

#[test]
fn verifier_of_the_library_that_has_another_age_limit_is_given_the_one_of_the_configuration_as_well() {
    let transmitter = TestTransmitter::new();
    let of_the_application = Arc::new(verifier(&transmitter));
    let an_hour: Arc<dyn SsfSetPolicy> = Arc::new(SsfSetMaxAgePolicy::of(HOUR).unwrap());
    of_the_application.add_policy(an_hour.clone());
    let five_minutes: Arc<dyn SsfSetPolicy> = Arc::new(SsfSetMaxAgePolicy::of(5 * MINUTE).unwrap());
    apply_policies(of_the_application.clone(), std::slice::from_ref(&five_minutes));
    let policies = of_the_application.policies();
    assert_eq!(policies.len(), 2);
    assert!(policies[0].same_as(an_hour.as_ref()));
    assert!(policies[1].same_as(five_minutes.as_ref()));
    // a policy with a clock of its own is another one than the one without
    let clock = TestClock::new();
    let timed = SsfSetMaxAgePolicy::builder()
        .max_age(HOUR)
        .clock(clock.clock())
        .build()
        .unwrap();
    assert!(!timed.same_as(an_hour.as_ref()));
    assert!(timed.same_as(&timed.clone()));
}

#[test]
fn verifier_is_left_as_it_is_when_nothing_is_demanded() {
    let other: Arc<dyn SsfSetVerifier> = Arc::new(Other);
    assert!(Arc::ptr_eq(&apply_policies(other.clone(), &[]), &other));
}
