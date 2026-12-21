//! `SsfTokenRevocationTests` of the Java library.

mod common;

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use common::{TestClock, processor};
use easyssf_core::SsfDeliveryMethod;
use easyssf_receiver::revocation::{
    InMemorySsfTokenRevocationStore, SsfTokenClaims, SsfTokenRevocationEventHandler, SsfTokenRevocationStore,
};
use easyssf_receiver::set::SsfSetProcessorOptions;
use easyssf_test::TestTransmitter;
use easyssf_test::subjects::{complex, email, iss_sub, opaque};
use serde_json::{Map, Value, json};

/// The identity provider is the transmitter: the issuer of the `TestTransmitter`.
const IDP: &str = "https://transmitter.example/realms/test";
/// An issuer the transmitter is not responsible for unless it is given it.
const OTHER: &str = "https://other.example";

fn claims(issuer: &str, subject: Option<&str>, session: Option<&str>, issued_at: Option<SystemTime>) -> SsfTokenClaims {
    SsfTokenClaims {
        issuer: Some(issuer.to_owned()),
        subject: subject.map(str::to_owned),
        session_id: session.map(str::to_owned),
        issued_at,
    }
}

async fn revoke(
    transmitter: &TestTransmitter,
    store: Arc<InMemorySsfTokenRevocationStore>,
    event_type: &str,
    subject: Map<String, Value>,
) {
    revoke_as(transmitter, store, event_type, subject, &[]).await;
}

/// Like [`revoke`], with the issuers the transmitter is responsible for besides its own.
async fn revoke_as(
    transmitter: &TestTransmitter,
    store: Arc<InMemorySsfTokenRevocationStore>,
    event_type: &str,
    subject: Map<String, Value>,
    subject_issuers: &[&str],
) {
    let subject_issuers: Vec<String> = subject_issuers.iter().map(|issuer| (*issuer).to_owned()).collect();
    let processor = processor(transmitter)
        .options(SsfSetProcessorOptions {
            subject_issuers: Some(Arc::new(move |_| subject_issuers.clone())),
            ..SsfSetProcessorOptions::default()
        })
        .handler(SsfTokenRevocationEventHandler::new(store));
    processor
        .process(&transmitter.set(event_type, Some(subject)), SsfDeliveryMethod::Push)
        .await
        .unwrap();
}

#[tokio::test]
async fn session_event_revokes_tokens_of_that_session_only() {
    let transmitter = TestTransmitter::new();
    let store = Arc::new(InMemorySsfTokenRevocationStore::default());
    revoke(
        &transmitter,
        store.clone(),
        "CaepSessionRevoked",
        complex(Some(iss_sub(IDP, "alice")), Some(opaque("s1"))),
    )
    .await;
    assert!(
        store
            .is_revoked(&claims(IDP, Some("alice"), Some("s1"), None))
            .await
            .unwrap()
    );
    assert!(
        !store
            .is_revoked(&claims(IDP, Some("alice"), Some("s2"), None))
            .await
            .unwrap()
    );
    assert!(!store.is_revoked(&claims(IDP, Some("alice"), None, None)).await.unwrap());
    assert!(store.is_session_revoked(IDP, "s1").await.unwrap());
}

#[tokio::test]
async fn user_event_revokes_tokens_issued_up_to_the_event() {
    let transmitter = TestTransmitter::new();
    let store = Arc::new(InMemorySsfTokenRevocationStore::default());
    let now = SystemTime::now();
    revoke(&transmitter, store.clone(), "CaepSessionRevoked", iss_sub(IDP, "alice")).await;
    assert!(
        store
            .is_revoked(&claims(IDP, Some("alice"), None, Some(now - Duration::from_secs(5))))
            .await
            .unwrap()
    );
    assert!(
        store
            .is_revoked(&claims(IDP, Some("alice"), Some("any"), None))
            .await
            .unwrap(),
        "without iat: revoked"
    );
    assert!(
        !store
            .is_revoked(&claims(IDP, Some("alice"), None, Some(now + Duration::from_secs(60))))
            .await
            .unwrap()
    );
    assert!(
        !store
            .is_revoked(&claims(IDP, Some("bob"), None, Some(now - Duration::from_secs(5))))
            .await
            .unwrap()
    );
    assert!(store.subject_revoked_at(IDP, "alice").await.unwrap().is_some());
}

#[tokio::test]
async fn opaque_subject_revokes_matching_session_and_subject() {
    let transmitter = TestTransmitter::new();
    let store = Arc::new(InMemorySsfTokenRevocationStore::default());
    revoke(&transmitter, store.clone(), "CaepSessionRevoked", opaque("xyz")).await;
    let issuer = transmitter.issuer();
    assert!(
        store
            .is_revoked(&claims(issuer, None, Some("xyz"), None))
            .await
            .unwrap()
    );
    assert!(
        store
            .is_revoked(&claims(
                issuer,
                Some("xyz"),
                None,
                // well before the event: its `event_timestamp` is in whole seconds, so a token issued
                // one second ago is newer than the event once the clock passes into the next second
                Some(SystemTime::now() - Duration::from_secs(5))
            ))
            .await
            .unwrap()
    );
    assert!(
        !store
            .is_revoked(&claims(issuer, Some("other"), Some("other"), None))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn revocations_are_scoped_to_the_issuer() {
    let transmitter = TestTransmitter::new();
    let store = Arc::new(InMemorySsfTokenRevocationStore::default());
    revoke(
        &transmitter,
        store.clone(),
        "CaepSessionRevoked",
        complex(Some(iss_sub(IDP, "alice")), Some(opaque("s1"))),
    )
    .await;
    assert!(
        !store
            .is_revoked(&claims("https://other-idp.example", Some("alice"), Some("s1"), None))
            .await
            .unwrap()
    );
    assert!(
        !store
            .is_revoked(&SsfTokenClaims {
                issuer: None,
                subject: Some("alice".into()),
                session_id: Some("s1".into()),
                issued_at: None
            })
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn subject_of_an_issuer_the_transmitter_is_not_responsible_for_revokes_nothing() {
    let transmitter = TestTransmitter::new();
    let store = Arc::new(InMemorySsfTokenRevocationStore::default());
    revoke(
        &transmitter,
        store.clone(),
        "CaepSessionRevoked",
        iss_sub(OTHER, "alice"),
    )
    .await;
    revoke(
        &transmitter,
        store.clone(),
        "CaepSessionRevoked",
        complex(Some(iss_sub(OTHER, "alice")), Some(opaque("session-1"))),
    )
    .await;
    // the session names the other issuer, its user the one of the transmitter
    revoke(
        &transmitter,
        store.clone(),
        "CaepSessionRevoked",
        complex(Some(iss_sub(IDP, "alice")), Some(iss_sub(OTHER, "session-2"))),
    )
    .await;
    assert!(store.subject_revoked_at(OTHER, "alice").await.unwrap().is_none());
    assert!(!store.is_session_revoked(OTHER, "session-1").await.unwrap());
    assert!(!store.is_session_revoked(OTHER, "session-2").await.unwrap());
    // and not at the transmitter instead
    assert!(store.subject_revoked_at(IDP, "alice").await.unwrap().is_none());
    assert!(!store.is_session_revoked(IDP, "session-1").await.unwrap());
    assert!(!store.is_session_revoked(IDP, "session-2").await.unwrap());
    assert!(store.is_empty());
}

#[tokio::test]
async fn session_is_revoked_at_the_issuer_of_its_user() {
    let transmitter = TestTransmitter::new();
    let store = Arc::new(InMemorySsfTokenRevocationStore::default());
    revoke_as(
        &transmitter,
        store.clone(),
        "CaepSessionRevoked",
        complex(Some(iss_sub(OTHER, "alice")), Some(opaque("s1"))),
        &[OTHER],
    )
    .await;
    assert!(store.is_session_revoked(OTHER, "s1").await.unwrap());
    assert!(!store.is_session_revoked(transmitter.issuer(), "s1").await.unwrap());
    // a session without a user is revoked at the transmitter
    revoke(
        &transmitter,
        store.clone(),
        "CaepSessionRevoked",
        complex(None, Some(opaque("s2"))),
    )
    .await;
    assert!(store.is_session_revoked(transmitter.issuer(), "s2").await.unwrap());
}

#[tokio::test]
async fn identifier_of_a_further_issuer_of_the_transmitter_is_revoked_at_that_issuer() {
    let transmitter = TestTransmitter::new();
    let store = Arc::new(InMemorySsfTokenRevocationStore::default());
    revoke_as(
        &transmitter,
        store.clone(),
        "CaepSessionRevoked",
        iss_sub("https://third.example", "carol"),
        &["https://third.example"],
    )
    .await;
    assert!(
        store
            .subject_revoked_at("https://third.example", "carol")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .subject_revoked_at(transmitter.issuer(), "carol")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn ignores_other_events_and_subjects_without_session_or_subject() {
    let transmitter = TestTransmitter::new();
    let store = Arc::new(InMemorySsfTokenRevocationStore::default());
    revoke(
        &transmitter,
        store.clone(),
        "CaepCredentialChange",
        complex(Some(iss_sub(IDP, "alice")), Some(opaque("s1"))),
    )
    .await;
    assert!(!store.is_session_revoked(IDP, "s1").await.unwrap());
    revoke(
        &transmitter,
        store.clone(),
        "CaepSessionRevoked",
        email("alice@example.com"),
    )
    .await;
    assert!(
        !store
            .is_revoked(&claims(IDP, Some("alice@example.com"), None, None))
            .await
            .unwrap()
    );
    // user event types revoke the user even if the event names a session
    let handler =
        SsfTokenRevocationEventHandler::with_event_types(store.clone(), &[], &["CaepCredentialChange".to_owned()]);
    let processor = processor(&transmitter).handler(handler);
    let set = transmitter.set(
        "CaepCredentialChange",
        Some(complex(Some(iss_sub(IDP, "alice")), Some(opaque("s1")))),
    );
    processor.process(&set, SsfDeliveryMethod::Push).await.unwrap();
    assert!(!store.is_session_revoked(IDP, "s1").await.unwrap());
    assert!(store.subject_revoked_at(IDP, "alice").await.unwrap().is_some());
}

#[tokio::test]
async fn user_event_revokes_all_tokens_of_the_user_even_if_its_subject_names_a_session() {
    let transmitter = TestTransmitter::new();
    let store = Arc::new(InMemorySsfTokenRevocationStore::default());
    let handler = SsfTokenRevocationEventHandler::with_event_types(
        store.clone(),
        &["CaepSessionRevoked".to_owned()],
        &["CaepCredentialChange".to_owned()],
    );
    let processor = processor(&transmitter).handler(handler);
    let set = transmitter.set(
        "CaepCredentialChange",
        Some(complex(Some(iss_sub(IDP, "alice")), Some(opaque("session-1")))),
    );
    processor.process(&set, SsfDeliveryMethod::Push).await.unwrap();
    let before = Some(SystemTime::now() - Duration::from_secs(60));
    let after = Some(SystemTime::now() + Duration::from_secs(60));
    // the tokens of the other sessions are those of the old credential as well
    for session in ["session-1", "session-2"] {
        assert!(
            store
                .is_revoked(&claims(IDP, Some("alice"), Some(session), before))
                .await
                .unwrap()
        );
    }
    assert!(
        !store
            .is_revoked(&claims(IDP, Some("alice"), Some("session-3"), after))
            .await
            .unwrap()
    );
    assert!(
        !store
            .is_revoked(&claims(IDP, Some("bob"), Some("session-4"), before))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn user_event_that_only_names_a_session_revokes_that_session() {
    let transmitter = TestTransmitter::new();
    let store = Arc::new(InMemorySsfTokenRevocationStore::default());
    let handler =
        SsfTokenRevocationEventHandler::with_event_types(store.clone(), &[], &["CaepCredentialChange".to_owned()]);
    let processor = processor(&transmitter).handler(handler);
    let set = transmitter.set("CaepCredentialChange", Some(complex(None, Some(opaque("session-1")))));
    processor.process(&set, SsfDeliveryMethod::Push).await.unwrap();
    let before = Some(SystemTime::now() - Duration::from_secs(60));
    assert!(
        store
            .is_revoked(&claims(IDP, Some("alice"), Some("session-1"), before))
            .await
            .unwrap()
    );
    assert!(
        !store
            .is_revoked(&claims(IDP, Some("alice"), Some("session-2"), before))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn revocations_expire() {
    let clock = TestClock::new();
    let store = InMemorySsfTokenRevocationStore::new(Duration::from_secs(60)).with_clock(clock.clock());
    store.revoke_session(IDP, "s1").await.unwrap();
    store.revoke_subject(IDP, "alice", clock.now()).await.unwrap();
    clock.advance(Duration::from_secs(59));
    assert!(store.is_session_revoked(IDP, "s1").await.unwrap());
    assert!(store.subject_revoked_at(IDP, "alice").await.unwrap().is_some());
    clock.advance(Duration::from_secs(2));
    assert!(!store.is_session_revoked(IDP, "s1").await.unwrap());
    assert!(store.subject_revoked_at(IDP, "alice").await.unwrap().is_none());
}

#[tokio::test]
async fn event_delivered_late_does_not_shorten_more_recent_revocation() {
    let clock = TestClock::new();
    let store = InMemorySsfTokenRevocationStore::new(Duration::from_secs(3600)).with_clock(clock.clock());
    let now = clock.now();
    store.revoke_subject(IDP, "alice", now).await.unwrap();
    store
        .revoke_subject(IDP, "alice", now - Duration::from_secs(600))
        .await
        .unwrap();
    assert_eq!(store.subject_revoked_at(IDP, "alice").await.unwrap(), Some(now));
    assert!(
        store
            .is_revoked(&claims(IDP, Some("alice"), None, Some(now - Duration::from_secs(300))))
            .await
            .unwrap()
    );
    let _ = json!({});
}

#[tokio::test]
async fn expired_revocations_are_removed_now_and_then_not_with_every_revocation() {
    let clock = TestClock::new();
    let store = InMemorySsfTokenRevocationStore::new(Duration::from_secs(600)).with_clock(clock.clock());
    store.revoke_session(IDP, "session-1").await.unwrap();
    store.revoke_subject(IDP, "alice", clock.now()).await.unwrap();
    clock.advance(Duration::from_secs(599));
    // goes through the revocations, none of which is expired yet
    store.revoke_session(IDP, "session-2").await.unwrap();
    assert_eq!(store.len(), 3);
    // expired, and no longer answered, but a revocation right after another one does not go
    // through all of them again
    clock.advance(Duration::from_secs(2));
    store.revoke_session(IDP, "session-3").await.unwrap();
    assert!(!store.is_session_revoked(IDP, "session-1").await.unwrap());
    assert!(store.subject_revoked_at(IDP, "alice").await.unwrap().is_none());
    assert_eq!(store.len(), 4);
    clock.advance(Duration::from_secs(60));
    store.revoke_session(IDP, "session-4").await.unwrap();
    assert_eq!(store.len(), 3);
    assert!(store.is_session_revoked(IDP, "session-2").await.unwrap());
}

/// An expired revocation stays in memory until the next removal. It must not count for a
/// revocation that follows: the store would answer with a time of revocation that had expired.
#[tokio::test]
async fn expired_revocation_that_was_not_removed_yet_does_not_count_for_a_revocation_that_follows() {
    let clock = TestClock::new();
    let store = InMemorySsfTokenRevocationStore::new(Duration::from_secs(600)).with_clock(clock.clock());
    let now = clock.now();
    store.revoke_subject(IDP, "alice", now).await.unwrap();
    clock.advance(Duration::from_secs(570));
    // removes what is expired, nothing yet, and will not again for a minute
    store.revoke_session(IDP, "session-1").await.unwrap();
    clock.advance(Duration::from_secs(31));
    assert!(store.subject_revoked_at(IDP, "alice").await.unwrap().is_none());
    assert_eq!(store.len(), 2);
    // an event of an earlier revocation, delivered late
    let earlier = now - Duration::from_secs(60);
    store.revoke_subject(IDP, "alice", earlier).await.unwrap();
    assert_eq!(store.subject_revoked_at(IDP, "alice").await.unwrap(), Some(earlier));
    assert!(
        !store
            .is_revoked(&claims(IDP, Some("alice"), None, Some(now - Duration::from_secs(30))))
            .await
            .unwrap()
    );
    assert!(
        store
            .is_revoked(&claims(IDP, Some("alice"), None, Some(earlier)))
            .await
            .unwrap()
    );
}

#[tokio::test]
async fn many_revocations_at_once_do_not_go_through_all_revocations_each_time() {
    let store = InMemorySsfTokenRevocationStore::new(Duration::from_secs(3600));
    let started = std::time::Instant::now();
    for i in 0..200_000 {
        store.revoke_session(IDP, &format!("session-{i}")).await.unwrap();
    }
    // seconds to minutes when every revocation scans the ones before it
    assert!(started.elapsed() < Duration::from_secs(5), "{:?}", started.elapsed());
    assert_eq!(store.len(), 200_000);
}

/// The rule for a subject that is revoked again can be replaced, as a subclass does in Java.
#[tokio::test]
async fn merge_of_a_renewed_revocation_can_be_replaced() {
    let clock = TestClock::new();
    let store = InMemorySsfTokenRevocationStore::new(Duration::from_secs(600))
        .with_clock(clock.clock())
        .with_merge(|_existing, added, _now| added);
    let now = clock.now();
    store.revoke_subject(IDP, "alice", now).await.unwrap();
    let earlier = now - Duration::from_secs(60);
    store.revoke_subject(IDP, "alice", earlier).await.unwrap();
    assert_eq!(store.subject_revoked_at(IDP, "alice").await.unwrap(), Some(earlier));
}
