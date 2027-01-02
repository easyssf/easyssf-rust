//! `SsfSessionTerminationEventHandlerTests` and `SsfSubjectClaimsMatcherTests` of the Java library.

mod common;

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use common::processor;
use easyssf_core::{SsfDeliveryMethod, SsfSubject};
use easyssf_receiver::BoxError;
use easyssf_receiver::session::subject_claims_matcher::{
    DEFAULT_SCIM_ATTRIBUTE_CLAIMS, matches, matches_with, matches_within,
};
use easyssf_receiver::session::{SsfSessionTerminationEventHandler, SsfSessionTerminator};
use easyssf_receiver::set::SsfSetProcessorOptions;
use easyssf_test::TestTransmitter;
use easyssf_test::subjects::{self, aliases, complex, complex_members, email, iss_sub, opaque, phone_number, scim};
use serde_json::{Map, Value, json};

/// The identity provider is the transmitter: the issuer of the `TestTransmitter`.
const IDP: &str = "https://transmitter.example/realms/test";
/// An issuer the transmitter is not responsible for unless it is given it.
const OTHER: &str = "https://other.example";

/// Sessions by (claims) that a terminator ends when the subject matches.
#[derive(Default)]
struct Sessions {
    logged_in: Mutex<Vec<Map<String, Value>>>,
    terminated: Mutex<Vec<SsfSubject>>,
    issuers: Mutex<Vec<Vec<String>>>,
}

#[async_trait]
impl SsfSessionTerminator for Sessions {
    async fn terminate_sessions(&self, _subject: &SsfSubject) -> Result<usize, BoxError> {
        panic!("sessions are terminated within the issuers of the transmitter");
    }

    async fn terminate_sessions_within(&self, subject: &SsfSubject, issuers: &[String]) -> Result<usize, BoxError> {
        self.terminated.lock().unwrap().push(subject.clone());
        self.issuers.lock().unwrap().push(issuers.to_vec());
        let mut sessions = self.logged_in.lock().unwrap();
        let before = sessions.len();
        sessions.retain(|claims| !matches_within(subject, claims, None, &scim_defaults(), issuers));
        Ok(before - sessions.len())
    }
}

fn scim_defaults() -> Vec<(String, String)> {
    DEFAULT_SCIM_ATTRIBUTE_CLAIMS
        .iter()
        .map(|(attribute, claim)| ((*attribute).to_owned(), (*claim).to_owned()))
        .collect()
}

/// A terminator that only implements the method without issuers.
#[derive(Default)]
struct IssuerUnawareSessions {
    terminated: Mutex<Vec<SsfSubject>>,
}

#[async_trait]
impl SsfSessionTerminator for IssuerUnawareSessions {
    async fn terminate_sessions(&self, subject: &SsfSubject) -> Result<usize, BoxError> {
        self.terminated.lock().unwrap().push(subject.clone());
        Ok(1)
    }
}

fn claims(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

fn subject(identifier: Map<String, Value>) -> SsfSubject {
    SsfSubject::from(Some(&identifier))
}

async fn login_and_handle(
    transmitter: &TestTransmitter,
    sessions: &Arc<Sessions>,
    event_type: &str,
    subject: Map<String, Value>,
) -> usize {
    sessions.terminated.lock().unwrap().clear();
    *sessions.logged_in.lock().unwrap() = vec![
        claims(json!({ "iss": IDP, "sub": "alice", "sid": "s1" })),
        claims(json!({ "iss": IDP, "sub": "alice", "sid": "s2" })),
        claims(json!({ "iss": IDP, "sub": "bob", "sid": "s3" })),
    ];
    let processor = processor(transmitter).handler(SsfSessionTerminationEventHandler::new(sessions.clone()));
    processor
        .process(&transmitter.set(event_type, Some(subject)), SsfDeliveryMethod::Push)
        .await
        .unwrap();
    3 - sessions.logged_in.lock().unwrap().len()
}

#[tokio::test]
async fn session_event_terminates_the_session_named() {
    let transmitter = TestTransmitter::new();
    let sessions = Arc::new(Sessions::default());
    let terminated = login_and_handle(
        &transmitter,
        &sessions,
        "CaepSessionRevoked",
        complex(Some(iss_sub(IDP, "alice")), Some(opaque("s1"))),
    )
    .await;
    assert_eq!(terminated, 1);
    assert_eq!(sessions.terminated.lock().unwrap()[0].session_id(), Some("s1"));
    // naming only the user ends all sessions of the user
    let terminated = login_and_handle(&transmitter, &sessions, "CaepSessionRevoked", iss_sub(IDP, "alice")).await;
    assert_eq!(terminated, 2);
}

#[tokio::test]
async fn user_event_terminates_all_sessions_of_the_user() {
    let transmitter = TestTransmitter::new();
    let sessions = Arc::new(Sessions::default());
    let terminated = login_and_handle(
        &transmitter,
        &sessions,
        "CaepCredentialChange",
        complex(Some(iss_sub(IDP, "alice")), Some(opaque("s1"))),
    )
    .await;
    assert_eq!(terminated, 2, "the user is widened to all sessions");
    // the session by itself first: a receiver that does not find the user of the event in it
    // would otherwise leave open the one session the transmitter names
    let asked = sessions.terminated.lock().unwrap();
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[0].session_id(), Some("s1"));
    assert_eq!(asked[1].session_id(), None);
    assert_eq!(asked[1].subject(), Some("alice"));
}

/// Records what a handler asks of it, and takes the login out of a session if it can.
#[derive(Default)]
struct Asked {
    terminated: Mutex<Vec<SsfSubject>>,
    reauthenticated: Mutex<Vec<SsfSubject>>,
    reauthenticates: bool,
}

#[async_trait]
impl SsfSessionTerminator for Asked {
    async fn terminate_sessions(&self, subject: &SsfSubject) -> Result<usize, BoxError> {
        self.terminated.lock().unwrap().push(subject.clone());
        Ok(1)
    }

    async fn require_authentication(&self, subject: &SsfSubject, issuers: &[String]) -> Result<usize, BoxError> {
        if !self.reauthenticates {
            return self.terminate_sessions_within(subject, issuers).await;
        }
        self.reauthenticated.lock().unwrap().push(subject.clone());
        Ok(1)
    }
}

async fn handle(
    transmitter: &TestTransmitter,
    handler: SsfSessionTerminationEventHandler,
    event_type: &str,
    subject: Map<String, Value>,
) {
    processor(transmitter)
        .handler(handler)
        .process(&transmitter.set(event_type, Some(subject)), SsfDeliveryMethod::Push)
        .await
        .unwrap();
}

fn types(event_types: &[&str]) -> Vec<String> {
    event_types.iter().map(|event_type| (*event_type).to_owned()).collect()
}

#[tokio::test]
async fn user_event_that_names_a_session_and_no_user_terminates_that_session() {
    let transmitter = TestTransmitter::new();
    let asked = Arc::new(Asked::default());
    // nothing says whose session it is: ending no session would leave open the one the
    // transmitter revoked
    handle(
        &transmitter,
        SsfSessionTerminationEventHandler::new(asked.clone()),
        "CaepCredentialChange",
        complex(None, Some(opaque("session-1"))),
    )
    .await;
    let terminated = asked.terminated.lock().unwrap();
    assert_eq!(terminated.len(), 1);
    assert_eq!(terminated[0].session_id(), Some("session-1"));
    assert!(!terminated[0].has_user());
}

#[tokio::test]
async fn event_type_of_both_lists_terminates_the_session_and_the_sessions_of_the_user_once_each() {
    let transmitter = TestTransmitter::new();
    let both = |asked: &Arc<Asked>| {
        SsfSessionTerminationEventHandler::with_event_types(
            asked.clone(),
            &types(&["CaepSessionRevoked"]),
            &types(&["CaepSessionRevoked"]),
        )
    };
    // the session, where nothing says whose it is
    let asked = Arc::new(Asked::default());
    handle(
        &transmitter,
        both(&asked),
        "CaepSessionRevoked",
        complex(None, Some(opaque("session-1"))),
    )
    .await;
    assert_eq!(asked.terminated.lock().unwrap().len(), 1);
    assert_eq!(asked.terminated.lock().unwrap()[0].session_id(), Some("session-1"));
    // the session and all sessions of the user, as until 0.9.0: the session also where the
    // receiver does not find the user of the event in it
    let asked = Arc::new(Asked::default());
    handle(
        &transmitter,
        both(&asked),
        "CaepSessionRevoked",
        complex(Some(iss_sub(IDP, "alice")), Some(opaque("session-1"))),
    )
    .await;
    let terminated = asked.terminated.lock().unwrap();
    assert_eq!(terminated.len(), 2);
    assert_eq!(terminated[0].session_id(), Some("session-1"));
    assert_eq!(terminated[1].session_id(), None);
    assert_eq!(terminated[1].subject(), Some("alice"));
}

#[tokio::test]
async fn event_that_asks_for_a_new_login_is_not_acted_on_for_a_subject_of_another_issuer() {
    let transmitter = TestTransmitter::new();
    let asked = Arc::new(Asked {
        reauthenticates: true,
        ..Asked::default()
    });
    let handler = SsfSessionTerminationEventHandler::with_event_types(asked.clone(), &[], &[])
        .reauthentication_event_types(&types(&["CaepCredentialChange"]));
    handle(&transmitter, handler, "CaepCredentialChange", iss_sub(OTHER, "alice")).await;
    assert!(asked.reauthenticated.lock().unwrap().is_empty());
    assert!(asked.terminated.lock().unwrap().is_empty());
}

#[tokio::test]
async fn event_that_is_only_logged_ends_no_session() {
    let transmitter = TestTransmitter::new();
    let asked = Arc::new(Asked::default());
    let handler = SsfSessionTerminationEventHandler::with_event_types(asked.clone(), &[], &[])
        .logged_event_types(&types(&["CaepSessionRevoked"]));
    handle(&transmitter, handler, "CaepSessionRevoked", iss_sub(IDP, "alice")).await;
    assert!(asked.terminated.lock().unwrap().is_empty());
}

#[tokio::test]
async fn event_that_asks_for_a_new_login_ends_no_session() {
    let transmitter = TestTransmitter::new();
    let asked = Arc::new(Asked {
        reauthenticates: true,
        ..Asked::default()
    });
    let handler = SsfSessionTerminationEventHandler::with_event_types(asked.clone(), &[], &[])
        .reauthentication_event_types(&types(&["CaepCredentialChange"]));
    handle(&transmitter, handler, "CaepCredentialChange", iss_sub(IDP, "alice")).await;
    assert_eq!(asked.reauthenticated.lock().unwrap().len(), 1);
    assert!(asked.terminated.lock().unwrap().is_empty());
}

#[tokio::test]
async fn terminator_that_cannot_take_the_login_out_of_a_session_ends_it() {
    let transmitter = TestTransmitter::new();
    let asked = Arc::new(IssuerUnawareSessions::default());
    let handler = SsfSessionTerminationEventHandler::with_event_types(asked.clone(), &[], &[])
        .reauthentication_event_types(&types(&["CaepCredentialChange"]));
    handle(&transmitter, handler, "CaepCredentialChange", iss_sub(IDP, "alice")).await;
    // nobody stays logged in who should not
    assert_eq!(asked.terminated.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn scim_deactivate_and_delete_terminate_the_sessions_of_the_resource() {
    let transmitter = TestTransmitter::new();
    let sessions = Arc::new(Sessions::default());
    let handler = SsfSessionTerminationEventHandler::with_event_types(
        sessions.clone(),
        &["CaepSessionRevoked".to_owned()],
        &["ScimProvDeactivate".to_owned(), "ScimProvDelete".to_owned()],
    );
    *sessions.logged_in.lock().unwrap() = vec![claims(json!({ "iss": IDP, "sub": "ext-alice", "sid": "s1" }))];
    let processor = processor(&transmitter).handler(handler);
    let set = transmitter.set(
        "ScimProvDeactivate",
        Some(subjects::scim_with_external_id("/Users/42", Some("ext-alice"))),
    );
    processor.process(&set, SsfDeliveryMethod::Push).await.unwrap();
    assert!(sessions.logged_in.lock().unwrap().is_empty());
}

#[tokio::test]
async fn event_without_subject_terminates_nothing() {
    let transmitter = TestTransmitter::new();
    let sessions = Arc::new(Sessions::default());
    *sessions.logged_in.lock().unwrap() = vec![claims(json!({ "iss": IDP, "sub": "alice", "sid": "s1" }))];
    let processor = processor(&transmitter).handler(SsfSessionTerminationEventHandler::new(sessions.clone()));
    // a subject without a format resolves to nothing
    let set = transmitter.set("CaepSessionRevoked", Some(claims(json!({ "sub": "alice" }))));
    processor.process(&set, SsfDeliveryMethod::Push).await.unwrap();
    assert!(sessions.terminated.lock().unwrap().is_empty());
    assert_eq!(sessions.logged_in.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn subject_of_an_issuer_the_transmitter_is_not_responsible_for_terminates_nothing() {
    let transmitter = TestTransmitter::new();
    let sessions = Arc::new(Sessions::default());
    for (event_type, subject) in [
        ("CaepSessionRevoked", iss_sub(OTHER, "alice")),
        (
            "CaepSessionRevoked",
            complex(Some(iss_sub(OTHER, "alice")), Some(opaque("s1"))),
        ),
        (
            "CaepCredentialChange",
            complex(Some(iss_sub(OTHER, "alice")), Some(opaque("s1"))),
        ),
        // the session names the other issuer, its user the one of the transmitter
        (
            "CaepSessionRevoked",
            complex(Some(iss_sub(IDP, "alice")), Some(iss_sub(OTHER, "s1"))),
        ),
    ] {
        assert_eq!(login_and_handle(&transmitter, &sessions, event_type, subject).await, 0);
        assert!(sessions.terminated.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn sessions_are_terminated_within_the_issuers_of_the_transmitter() {
    let transmitter = TestTransmitter::new();
    let sessions = Arc::new(Sessions::default());
    *sessions.logged_in.lock().unwrap() = vec![
        claims(json!({ "iss": IDP, "sub": "alice", "sid": "s1", "email": "alice@example.com" })),
        // the user of another identity provider with the same address, and a login that does
        // not tell its issuer
        claims(json!({ "iss": OTHER, "sub": "alice", "sid": "s2", "email": "alice@example.com" })),
        claims(json!({ "sub": "alice", "sid": "s3", "email": "alice@example.com" })),
    ];
    let processor = processor(&transmitter).handler(SsfSessionTerminationEventHandler::new(sessions.clone()));
    let set = transmitter.set("CaepSessionRevoked", Some(email("alice@example.com")));
    processor.process(&set, SsfDeliveryMethod::Push).await.unwrap();
    assert_eq!(*sessions.issuers.lock().unwrap(), [vec![IDP.to_owned()]]);
    let left: Vec<Value> = sessions
        .logged_in
        .lock()
        .unwrap()
        .iter()
        .map(|claims| claims["sid"].clone())
        .collect();
    assert_eq!(left, [json!("s2"), json!("s3")]);
}

#[tokio::test]
async fn subject_of_a_further_issuer_of_the_transmitter_terminates_its_sessions() {
    let transmitter = TestTransmitter::new();
    let sessions = Arc::new(Sessions::default());
    *sessions.logged_in.lock().unwrap() = vec![claims(json!({ "iss": OTHER, "sub": "alice", "sid": "s1" }))];
    let processor = processor(&transmitter)
        .options(SsfSetProcessorOptions {
            subject_issuers: Some(Arc::new(|_| vec![OTHER.to_owned()])),
            ..SsfSetProcessorOptions::default()
        })
        .handler(SsfSessionTerminationEventHandler::new(sessions.clone()));
    let set = transmitter.set("CaepSessionRevoked", Some(iss_sub(OTHER, "alice")));
    processor.process(&set, SsfDeliveryMethod::Push).await.unwrap();
    assert_eq!(sessions.terminated.lock().unwrap().len(), 1);
    assert_eq!(
        *sessions.issuers.lock().unwrap(),
        [vec![IDP.to_owned(), OTHER.to_owned()]]
    );
    assert!(sessions.logged_in.lock().unwrap().is_empty());
}

#[tokio::test]
async fn terminator_that_does_not_know_issuers_is_still_called() {
    let transmitter = TestTransmitter::new();
    let sessions = Arc::new(IssuerUnawareSessions::default());
    let processor = processor(&transmitter).handler(SsfSessionTerminationEventHandler::new(sessions.clone()));
    let set = transmitter.set("CaepSessionRevoked", Some(iss_sub(OTHER, "alice")));
    processor.process(&set, SsfDeliveryMethod::Push).await.unwrap();
    assert!(sessions.terminated.lock().unwrap().is_empty());
    let set = transmitter.set("CaepSessionRevoked", Some(iss_sub(IDP, "alice")));
    processor.process(&set, SsfDeliveryMethod::Push).await.unwrap();
    assert_eq!(sessions.terminated.lock().unwrap().len(), 1);
}

// SsfSubjectClaimsMatcherTests

#[test]
fn subject_matches_only_users_and_sessions_of_the_given_issuers() {
    let claims = claims(json!({
        "iss": "https://idp.example", "sub": "alice", "sid": "session-1", "email": "alice@example.com"
    }));
    let other = [OTHER.to_owned()];
    for identifier in [
        email("alice@example.com"),
        opaque("alice"),
        complex(None, Some(opaque("session-1"))),
        iss_sub("https://idp.example", "alice"),
        scim("/Users/alice"),
        aliases(vec![
            email("alice@example.com"),
            iss_sub("https://idp.example", "alice"),
        ]),
    ] {
        assert!(matches(&subject(identifier.clone()), &claims, None), "{identifier:?}");
        assert!(
            !matches_within(&subject(identifier.clone()), &claims, None, &scim_defaults(), &other),
            "{identifier:?}"
        );
    }
    // claims that do not tell their issuer belong to none
    let without_issuer = self::claims(json!({ "email": "alice@example.com" }));
    assert!(!matches_within(
        &subject(email("alice@example.com")),
        &without_issuer,
        None,
        &scim_defaults(),
        &["https://idp.example".to_owned()]
    ));
}

#[test]
fn subject_matches_within_the_given_issuers() {
    let claims = claims(json!({
        "iss": "https://idp.example", "sub": "alice", "sid": "session-1", "email": "alice@example.com"
    }));
    let issuers = ["https://idp.example".to_owned(), OTHER.to_owned()];
    let within = |identifier| matches_within(&subject(identifier), &claims, None, &scim_defaults(), &issuers);
    assert!(within(email("alice@example.com")));
    assert!(within(complex(None, Some(opaque("session-1")))));
    assert!(within(iss_sub("https://idp.example", "alice")));
    // the issuer an identifier names still has to be the one of the claims
    assert!(!within(iss_sub(OTHER, "alice")));
}

#[test]
fn session_subject_matches_that_session_only() {
    let subject = subject(complex(Some(iss_sub(IDP, "alice")), Some(opaque("s1"))));
    assert!(matches(
        &subject,
        &claims(json!({ "iss": IDP, "sub": "alice", "sid": "s1" })),
        None
    ));
    assert!(!matches(
        &subject,
        &claims(json!({ "iss": IDP, "sub": "alice", "sid": "s2" })),
        None
    ));
    assert!(!matches(&subject, &claims(json!({ "iss": IDP, "sub": "alice" })), None));
    // the user is not compared when a session is named
    assert!(matches(
        &subject,
        &claims(json!({ "iss": IDP, "sub": "bob", "sid": "s1" })),
        None
    ));
}

#[test]
fn session_subject_matches_only_at_the_issuer_of_its_user() {
    let subject = subject(complex(Some(iss_sub(IDP, "alice")), Some(opaque("s1"))));
    assert!(!matches(
        &subject,
        &claims(json!({ "iss": "https://other.example", "sid": "s1" })),
        None
    ));
    assert!(!matches(&subject, &claims(json!({ "sid": "s1" })), None));
    // a session without an issuer matches any
    let no_issuer = self::subject(complex(None, Some(opaque("s1"))));
    assert!(matches(&no_issuer, &claims(json!({ "sid": "s1" })), None));
    // or the issuer of an iss_sub session identifier
    let session_with_issuer = self::subject(complex(None, Some(iss_sub(IDP, "s1"))));
    assert!(matches(
        &session_with_issuer,
        &claims(json!({ "iss": IDP, "sid": "s1" })),
        None
    ));
    assert!(!matches(
        &session_with_issuer,
        &claims(json!({ "iss": "https://other.example", "sid": "s1" })),
        None
    ));
}

#[test]
fn user_subject_matches_subject_of_that_issuer() {
    let subject = subject(iss_sub(IDP, "alice"));
    assert!(matches(
        &subject,
        &claims(json!({ "iss": IDP, "sub": "alice", "sid": "s1" })),
        None
    ));
    assert!(matches(
        &subject,
        &claims(json!({ "iss": IDP, "sub": "alice", "sid": "s2" })),
        None
    ));
    assert!(!matches(&subject, &claims(json!({ "iss": IDP, "sub": "bob" })), None));
}

#[test]
fn email_subject_matches_ignoring_case() {
    let subject = subject(email("Alice@Example.com"));
    assert!(matches(
        &subject,
        &claims(json!({ "email": "alice@example.com" })),
        None
    ));
    assert!(!matches(&subject, &claims(json!({ "email": "bob@example.com" })), None));
    assert!(!matches(&subject, &claims(json!({ "sub": "Alice@Example.com" })), None));
}

#[test]
fn opaque_subject_matches_session_or_user() {
    let subject = subject(opaque("xyz"));
    assert!(matches(&subject, &claims(json!({ "sid": "xyz" })), None));
    assert!(matches(&subject, &claims(json!({ "sub": "xyz" })), None));
    assert!(!matches(&subject, &claims(json!({ "sub": "abc", "sid": "def" })), None));
}

#[test]
fn name_is_used_when_claims_have_no_subject() {
    let subject = subject(iss_sub(IDP, "alice"));
    assert!(matches(&subject, &claims(json!({ "iss": IDP })), Some("alice")));
    assert!(!matches(&subject, &claims(json!({ "iss": IDP })), Some("bob")));
    assert!(
        !matches(&subject, &claims(json!({ "iss": IDP, "sub": "bob" })), Some("alice")),
        "a sub claim wins over the name"
    );
}

#[test]
fn iss_sub_requires_the_issuer_of_the_claims() {
    let subject = subject(iss_sub(IDP, "alice"));
    assert!(!matches(&subject, &claims(json!({ "sub": "alice" })), None));
    assert!(!matches(
        &subject,
        &claims(json!({ "iss": "https://other.example", "sub": "alice" })),
        None
    ));
}

#[test]
fn phone_number_and_other_formats_match_the_claim_of_the_same_name() {
    assert!(matches(
        &subject(phone_number("+15555550123")),
        &claims(json!({ "phone_number": "+15555550123" })),
        None
    ));
    assert!(!matches(
        &subject(phone_number("+15555550123")),
        &claims(json!({ "phone_number": "+15555550124" })),
        None
    ));
    let custom = subject(claims(json!({ "format": "employee_id", "employee_id": "E-1" })));
    assert!(
        !matches(&custom, &claims(json!({ "employee_id": "E-1" })), None),
        "an unknown format has no value"
    );
    assert!(matches(
        &subject(subjects::did("did:example:1")),
        &claims(json!({ "did": "did:example:1" })),
        None
    ));
}

#[test]
fn aliases_match_if_any_identifier_does() {
    let subject = subject(aliases(vec![iss_sub(IDP, "alice"), email("alice@example.com")]));
    assert!(matches(
        &subject,
        &claims(json!({ "email": "ALICE@example.com" })),
        None
    ));
    assert!(matches(&subject, &claims(json!({ "iss": IDP, "sub": "alice" })), None));
    assert!(!matches(&subject, &claims(json!({ "iss": IDP, "sub": "bob" })), None));
}

#[test]
fn scim_resource_matches_by_external_id_or_id_against_the_subject() {
    let subject = subject(subjects::scim_with_external_id("/Users/42", Some("ext-alice")));
    assert!(matches(&subject, &claims(json!({ "sub": "ext-alice" })), None));
    assert!(matches(&subject, &claims(json!({ "sub": "42" })), None));
    assert!(!matches(&subject, &claims(json!({ "sub": "bob" })), None));
    assert!(matches(&subject, &claims(json!({})), Some("42")));
}

#[test]
fn scim_resource_matches_by_user_name_against_the_preferred_username() {
    let subject = subject(claims(
        json!({ "format": "scim", "uri": "/Users/42", "userName": "alice" }),
    ));
    assert!(matches(
        &subject,
        &claims(json!({ "preferred_username": "alice" })),
        None
    ));
    assert!(!matches(
        &subject,
        &claims(json!({ "preferred_username": "bob" })),
        None
    ));
}

#[test]
fn scim_attribute_claims_are_configurable() {
    let subject = subject(claims(
        json!({ "format": "scim", "uri": "/Users/42", "userName": "alice", "externalId": "ext" }),
    ));
    let pairs = vec![("userName".to_owned(), "sub".to_owned())];
    assert!(matches_with(&subject, &claims(json!({ "sub": "alice" })), None, &pairs));
    assert!(!matches_with(&subject, &claims(json!({ "sub": "ext" })), None, &pairs));
    assert_eq!(DEFAULT_SCIM_ATTRIBUTE_CLAIMS.len(), 3);
}

#[test]
fn multi_valued_scim_attributes_match_by_any_value() {
    let subject = subject(claims(json!({
        "format": "scim", "uri": "/Users/42",
        "emails": [{ "value": "Alice@Example.com", "primary": true }, "alias@example.com", 3]
    })));
    let pairs = vec![("emails".to_owned(), "email".to_owned())];
    assert!(matches_with(
        &subject,
        &claims(json!({ "email": "alice@example.com" })),
        None,
        &pairs
    ));
    assert!(matches_with(
        &subject,
        &claims(json!({ "email": "alias@example.com" })),
        None,
        &pairs
    ));
    assert!(!matches_with(
        &subject,
        &claims(json!({ "email": "bob@example.com" })),
        None,
        &pairs
    ));
}

#[test]
fn complex_subject_with_other_members_only_does_not_match() {
    let subject = subject(complex_members(vec![
        ("device", opaque("d1")),
        ("tenant", opaque("t1")),
    ]));
    assert!(!matches(
        &subject,
        &claims(json!({ "iss": IDP, "sub": "alice", "sid": "d1" })),
        None
    ));
    assert!(!matches(&SsfSubject::empty(), &claims(json!({ "sub": "alice" })), None));
    assert!(!matches(
        &self::subject(scim("/Users/42")),
        &claims(json!({ "sub": "43" })),
        None
    ));
}
