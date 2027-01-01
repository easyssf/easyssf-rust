//! What a transmitter knows of a receiver and what that limits, and which subjects stand for
//! another. After `SsfReceiverRegistrationStoreTests`, `SsfReceiverSettingsTests` and
//! `SsfStreamSubjectStoreTests` of the Java library.

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use easyssf_core::event::subjects;
use easyssf_core::stream::{SsfStreamDelivery, SsfStreamRequest, SsfStreamState};
use easyssf_core::{SsfDeliveryMethod, SsfGenericEvent, SsfSubject, event_types};
use easyssf_test::{TestCurve, TestSigningKey, TestTransmitter};
use easyssf_transmitter::{
    InMemorySsfReceiverRegistrationStore, JwtSsfReceiverAuthenticator, JwtSsfSetSigner, SsfAuthentication,
    SsfAuthenticationRequest, SsfDefaultSubjects, SsfReceiverAccess, SsfReceiverAuthenticator, SsfReceiverRegistration,
    SsfReceiverRegistrationStore, SsfTransmitter, SsfTransmitterErrorReason, SsfUriOriginSubjectMatcher,
};
use jsonwebtoken::jwk::JwkSet;
use serde_json::json;
use url::Url;

fn transmitter_knowing(registration: SsfReceiverRegistration) -> SsfTransmitter {
    let store = InMemorySsfReceiverRegistrationStore::of(ISSUER, [registration]).unwrap();
    SsfTransmitter::builder(settings(), JwtSsfSetSigner::generate())
        .http_client(PushReceiver::accepting())
        .receiver_registration_store(store)
        .build()
        .unwrap()
}

/// The identifier of the stream of a receiver.
async fn id(transmitter: &SsfTransmitter, receiver: &str) -> Option<String> {
    transmitter
        .event_streams()
        .await
        .unwrap()
        .iter()
        .find(|stream| stream.receiver() == receiver)
        .map(|stream| stream.stream_id().to_owned())
}

fn push_to(endpoint: &str) -> SsfStreamRequest {
    SsfStreamRequest::builder().delivery(SsfStreamDelivery::push(&Url::parse(endpoint).unwrap()).unwrap())
}

fn poll() -> SsfStreamRequest {
    SsfStreamRequest::builder().delivery(SsfStreamDelivery::poll())
}

#[tokio::test]
async fn client_is_one_receiver_of_a_transmitter() {
    let store = InMemorySsfReceiverRegistrationStore::new();
    let acme = SsfReceiverRegistration::builder("acme").client_id("client-1");
    store.save(ISSUER, acme.clone()).await.unwrap();
    // another receiver of the transmitter cannot be the same client
    let error = store
        .save(ISSUER, SsfReceiverRegistration::builder("other").client_id("client-1"))
        .await
        .unwrap_err();
    assert!(error.to_string().contains("acme"), "{error}");
    assert!(store.find_by_name(ISSUER, "other").await.unwrap().is_none());
    assert!(store.save("", acme.clone()).await.is_err());

    // the same receiver again replaces it, and another transmitter has receivers of its own
    store.save(ISSUER, acme.clone().description("Acme")).await.unwrap();
    store
        .save(
            "https://other.example",
            SsfReceiverRegistration::builder("other").client_id("client-1"),
        )
        .await
        .unwrap();
    let found = store.find_by_client_id(ISSUER, "client-1").await.unwrap().unwrap();
    assert_eq!(found.name(), "acme");
    assert_eq!(found.registered_description(), Some("Acme"));
    assert_eq!(store.find_all(ISSUER).await.unwrap().len(), 1);
    assert!(store.find_by_client_id(ISSUER, "client-2").await.unwrap().is_none());
    // a blank client is none
    assert_eq!(
        SsfReceiverRegistration::builder("x")
            .client_id(" ")
            .registered_client_id(),
        None
    );

    assert!(store.delete(ISSUER, "acme").await.unwrap());
    assert!(!store.delete(ISSUER, "acme").await.unwrap());
    assert!(store.find_by_name(ISSUER, "acme").await.unwrap().is_none());
}

#[test]
fn registration_is_read_back_from_the_json_made_of_it() {
    let registration = SsfReceiverRegistration::builder("acme")
        .client_id("acme-client")
        .description("Acme")
        .audience(&["https://rx.example"])
        .events(&["CaepSessionRevoked"])
        .unwrap()
        .delivery_methods(&[SsfDeliveryMethod::Push])
        .access(SsfReceiverAccess::Read)
        .push_endpoint_patterns(&["https://rx.example/ssf/*"])
        .unwrap()
        .min_verification_interval(Duration::from_secs(90))
        .default_stream_status(SsfStreamState::Paused)
        .verify_stream_after_creation(true)
        .verification_regardless_of_status(false)
        .trace_propagation(true)
        .attributes(object(json!({ "tier": "gold" })));
    assert_eq!(registration.claims()["trace_propagation"], true);
    assert_eq!(
        SsfReceiverRegistration::from_claims(&registration.claims()),
        Some(registration.clone())
    );
    let plain = SsfReceiverRegistration::builder("plain");
    assert_eq!(SsfReceiverRegistration::from_claims(&plain.claims()), Some(plain));
    // what cannot be read limits nothing, so it is not read in part
    for (member, value) in [
        ("name", json!(" ")),
        ("access", json!("everything")),
        ("delivery_methods", json!(["urn:example:carrier-pigeon"])),
        ("push_endpoint_patterns", json!(["*"])),
        ("events", json!("CaepSessionRevoked")),
        ("min_verification_interval", json!("soon")),
        ("default_stream_status", json!("asleep")),
        ("verify_stream_after_creation", json!("yes")),
        ("trace_propagation", json!("yes")),
    ] {
        let mut claims = registration.claims();
        claims.insert(member.to_owned(), value);
        assert_eq!(SsfReceiverRegistration::from_claims(&claims), None, "{member}");
    }
}

#[test]
fn pattern_is_a_url_with_at_most_one_star_at_its_end() {
    for pattern in [
        "*",
        "https://*.example/push",
        "https://receiver.example/*/push",
        "receiver.example/push",
        "/push",
        "https://user@receiver.example/push",
        "https://receiver.example/push#here",
        // a prefix is the path an endpoint begins with, which has no query
        "https://receiver.example/push?tenant=*",
        "https://receiver.example/ssf/.",
        "https://receiver.example/ssf/a%5cb*",
        "",
    ] {
        let refused = SsfReceiverRegistration::builder("acme").push_endpoint_patterns(&[pattern]);
        assert!(refused.is_err(), "{pattern}");
    }
    // a family nobody named event types of is a list of nothing
    event_types::SsfEventFamily::register("registration-empty", "urn:example:registration-empty:").unwrap();
    assert!(
        SsfReceiverRegistration::builder("acme")
            .events(&["registration-empty"])
            .is_err()
    );
}

#[test]
fn push_endpoint_that_fits_a_pattern_is_allowed() {
    let registration = SsfReceiverRegistration::builder("acme")
        .push_endpoint_patterns(&[
            "https://receiver.example/ssf/*",
            "https://other.example:8443/push?tenant=1",
        ])
        .unwrap();
    let allows = |url: &str| registration.allows_push_endpoint(&Url::parse(url).unwrap(), url);
    for refused in [
        "https://receiver.example/other",
        "https://receiver.example/ssf",
        "https://receiver.example/ssfx/push",
        "https://receiver.example/ssf/../admin",
        "https://receiver.example/ssf/%2e%2e/admin",
        "https://receiver.example/ssf/./push",
        "https://receiver.example/ssf/push/.",
        "https://receiver.example/ssf/..%5cadmin",
        "https://other.example:8443/push",
        "https://other.example:8443/push?tenant=2",
        "https://other.example/push?tenant=1",
    ] {
        assert!(!allows(refused), "{refused}");
    }
    assert!(allows("https://receiver.example/ssf/push"));
    assert!(allows("https://receiver.example/ssf/push?tenant=1"));
    assert!(allows("https://other.example:8443/push?tenant=1"));
    // without a pattern every URL is one the receiver may name
    assert!(SsfReceiverRegistration::builder("any").allows_push_endpoint(
        &Url::parse("https://anywhere.example/push").unwrap(),
        "https://anywhere.example/push"
    ));
}

#[tokio::test]
async fn stream_is_refused_what_the_registration_of_its_receiver_does_not_allow() {
    let registration = SsfReceiverRegistration::builder(RECEIVER)
        .delivery_methods(&[SsfDeliveryMethod::Push])
        .push_endpoint_patterns(&["https://rx.example/ssf/*"])
        .unwrap();
    let transmitter = transmitter_knowing(registration);

    // polled, which this receiver may not ask for, also by naming no delivery
    for refused in [poll(), SsfStreamRequest::builder()] {
        let error = transmitter.create_stream(RECEIVER, &refused).await.unwrap_err();
        assert_eq!(error.reason(), SsfTransmitterErrorReason::InvalidRequest);
        assert!(error.to_string().contains("urn:ietf:rfc:8935"), "{error}");
        assert!(!error.to_string().contains("urn:ietf:rfc:8936"), "{error}");
    }
    // pushed to another place than it may name
    let error = transmitter
        .create_stream(RECEIVER, &push_to("https://elsewhere.example/ssf/push"))
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "delivery.endpoint_url is not one this receiver may use"
    );
    assert!(transmitter.event_streams().await.unwrap().is_empty());

    let created = transmitter
        .create_stream(RECEIVER, &push_to("https://rx.example/ssf/push"))
        .await
        .unwrap();
    // and not moved there afterwards
    let stream_id = created.stream_id();
    let error = transmitter
        .update_stream(RECEIVER, stream_id, &push_to("https://elsewhere.example/ssf/push"))
        .await
        .unwrap_err();
    assert_eq!(
        error.to_string(),
        "delivery.endpoint_url is not one this receiver may use"
    );

    // a receiver that is not registered gets what every receiver gets
    transmitter.create_stream("another", &poll()).await.unwrap();
}

#[tokio::test]
async fn stream_has_the_audience_the_events_and_the_interval_of_its_registration() {
    let registration = SsfReceiverRegistration::builder(RECEIVER)
        .audience(&["https://rx.example", "urn:acme"])
        .events(&["CaepSessionRevoked", "RiscAccountDisabled"])
        .unwrap()
        .min_verification_interval(Duration::from_secs(600));
    let transmitter = transmitter_knowing(registration);

    let request = SsfStreamRequest::builder()
        .delivery(SsfStreamDelivery::poll())
        .events_requested(&["CaepSessionRevoked", "CaepCredentialChange"])
        .unwrap();
    let created = transmitter.create_stream(RECEIVER, &request).await.unwrap();
    assert_eq!(created.audience(), ["https://rx.example", "urn:acme"]);
    // of what the transmitter supports, what this receiver may get
    assert_eq!(
        created.events_supported(),
        [event_types::CAEP_SESSION_REVOKED, event_types::RISC_ACCOUNT_DISABLED]
    );
    assert_eq!(created.events_delivered(), [event_types::CAEP_SESSION_REVOKED]);
    assert_eq!(created.min_verification_interval(), Some(Duration::from_secs(600)));

    // an event of a type the receiver may not get makes no SET for it
    let alice = SsfSubject::from(Some(&subjects::iss_sub("https://idp.example", "alice")));
    let change = SsfGenericEvent::builder("CaepCredentialChange").build();
    assert!(transmitter.publish(&change, &alice).await.unwrap().is_empty());
    let revoked = SsfGenericEvent::builder("CaepSessionRevoked").build();
    assert_eq!(transmitter.publish(&revoked, &alice).await.unwrap().len(), 1);

    // the interval of the registration, where the settings of the tests have none
    transmitter
        .request_verification(RECEIVER, id(&transmitter, RECEIVER).await.as_deref(), None)
        .await
        .unwrap();
    let error = transmitter
        .request_verification(RECEIVER, id(&transmitter, RECEIVER).await.as_deref(), None)
        .await
        .unwrap_err();
    assert_eq!(error.reason(), SsfTransmitterErrorReason::TooManyRequests);

    // a receiver without a registration has the name of the receiver as its audience
    let other = transmitter.create_stream("another", &request).await.unwrap();
    assert_eq!(other.audience(), ["another"]);
    assert_eq!(other.events_delivered().len(), 2);
    assert_eq!(other.min_verification_interval(), None);
}

#[tokio::test]
async fn stream_starts_as_its_registration_says_and_is_verified_where_it_says() {
    let registration = SsfReceiverRegistration::builder(RECEIVER)
        .default_stream_status(SsfStreamState::Paused)
        .verify_stream_after_creation(true)
        .verification_regardless_of_status(true);
    let transmitter = transmitter_knowing(registration);
    let created = transmitter.create_stream(RECEIVER, &poll()).await.unwrap();
    let stream_id = created.stream_id().unwrap();
    // paused, until somebody enables it
    let stream = transmitter.event_stream(stream_id).await.unwrap().unwrap();
    assert_eq!(stream.state(), SsfStreamState::Paused);
    // and verified without being asked, though it is paused: without a state
    let outbox = transmitter.outbox_entries(stream_id).await.unwrap();
    assert_eq!(outbox.len(), 1);
    assert_eq!(outbox[0].event_type, event_types::SSF_STREAM_VERIFICATION);
    assert_eq!(outbox[0].status, easyssf_transmitter::SsfOutboxStatus::Pending);
    let answer = transmitter
        .poll(RECEIVER, stream_id, &serde_json::Map::new())
        .await
        .unwrap();
    assert_eq!(answer["sets"].as_object().unwrap().len(), 1);

    // a receiver that is not registered gets what the settings say: enabled, and no event
    let other = transmitter.create_stream("another", &poll()).await.unwrap();
    let other_id = other.stream_id().unwrap();
    let stream = transmitter.event_stream(other_id).await.unwrap().unwrap();
    assert_eq!(stream.state(), SsfStreamState::Enabled);
    assert!(transmitter.outbox_entries(other_id).await.unwrap().is_empty());
    // and no verification once it is disabled, as the settings of the tests hold it back
    transmitter
        .set_stream_status(other_id, SsfStreamState::Disabled, None)
        .await
        .unwrap();
    transmitter
        .request_verification("another", Some(other_id), Some("s"))
        .await
        .unwrap();
    let types: Vec<String> = transmitter
        .outbox_entries(other_id)
        .await
        .unwrap()
        .into_iter()
        .map(|entry| entry.event_type)
        .collect();
    assert_eq!(types, [event_types::SSF_STREAM_UPDATED]);
    // where the registered one gets it whatever its status is
    transmitter
        .set_stream_status(stream_id, SsfStreamState::Disabled, None)
        .await
        .unwrap();
    transmitter
        .request_verification(RECEIVER, Some(stream_id), Some("s"))
        .await
        .unwrap();
    let pending = transmitter
        .outbox_entries(stream_id)
        .await
        .unwrap()
        .into_iter()
        .filter(|entry| entry.event_type == event_types::SSF_STREAM_VERIFICATION)
        .count();
    assert_eq!(pending, 2);
}

/// A new stream that is pushed to gets its verification a moment later, when its receiver has
/// the answer that tells it the stream.
#[tokio::test]
async fn new_stream_is_verified_a_moment_after_it_was_created() {
    let clock = TestClock::new();
    let receiver = PushReceiver::accepting();
    let settings = easyssf_transmitter::SsfTransmitterSettings {
        verify_stream_after_creation: true,
        clock: clock.clock(),
        ..settings()
    };
    let transmitter = transmitter_with(settings, &receiver);
    transmitter
        .create_stream(RECEIVER, &push_to("https://rx.example/ssf/push"))
        .await
        .unwrap();
    assert_eq!(transmitter.drain_now().await.delivered, 0);
    clock.advance(Duration::from_millis(1600));
    assert_eq!(transmitter.drain_now().await.delivered, 1);
    assert_eq!(receiver.pushed(), 1);
}

const AUTHORIZATION_SERVER: &str = "https://login.example/realms/demo";

async fn authenticate(authenticator: &JwtSsfReceiverAuthenticator, token: &str) -> SsfAuthentication {
    let url = Url::parse(&format!("{ISSUER}/streams")).unwrap();
    let authorization = format!("Bearer {token}");
    authenticator
        .authenticate(SsfAuthenticationRequest::new(ISSUER, "GET", &url, Some(&authorization)))
        .await
}

#[tokio::test]
async fn client_is_the_receiver_of_its_registration_with_at_most_its_access() {
    let key = TestSigningKey::generate_ec(TestCurve::P384, "as-key");
    let keys = || -> JwkSet { serde_json::from_value(json!({ "keys": [key.public_jwk()] })).unwrap() };
    let token = |client: &str, scope: &str| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let claims = object(json!({
            "iss": AUTHORIZATION_SERVER, "sub": client, "client_id": client, "aud": ISSUER, "exp": now + 300,
            "scope": scope
        }));
        TestTransmitter::sign(&key, Some("at+jwt"), &claims)
    };
    let store = Arc::new(
        InMemorySsfReceiverRegistrationStore::of(
            ISSUER,
            [
                SsfReceiverRegistration::builder("acme")
                    .client_id("acme-client")
                    .access(SsfReceiverAccess::Read),
                SsfReceiverRegistration::builder("ops").client_id("ops-client"),
            ],
        )
        .unwrap(),
    );
    let authenticated = |receiver: &str, access| SsfAuthentication::Authenticated {
        receiver: receiver.to_owned(),
        access,
    };

    let authenticator =
        JwtSsfReceiverAuthenticator::new(AUTHORIZATION_SERVER, keys()).with_receiver_registrations(store.clone());
    // the less of what the token and the registration allow
    assert_eq!(
        authenticate(&authenticator, &token("acme-client", "ssf.manage")).await,
        authenticated("acme", SsfReceiverAccess::Read)
    );
    assert_eq!(
        authenticate(&authenticator, &token("ops-client", "ssf.read")).await,
        authenticated("ops", SsfReceiverAccess::Read)
    );
    assert_eq!(
        authenticate(&authenticator, &token("ops-client", "ssf.manage")).await,
        authenticated("ops", SsfReceiverAccess::Manage)
    );
    // a client that is not registered is a receiver of its client identifier
    assert_eq!(
        authenticate(&authenticator, &token("another-client", "ssf.manage")).await,
        authenticated("another-client", SsfReceiverAccess::Manage)
    );

    // unless only the registered ones may call: a good token that is not for the transmitter
    let registered_only = JwtSsfReceiverAuthenticator::new(AUTHORIZATION_SERVER, keys())
        .with_receiver_registrations(store)
        .configured_clients_only();
    assert_eq!(
        authenticate(&registered_only, &token("another-client", "ssf.manage")).await,
        authenticated("another-client", SsfReceiverAccess::None)
    );
    assert_eq!(
        authenticate(&registered_only, &token("ops-client", "ssf.manage")).await,
        authenticated("ops", SsfReceiverAccess::Manage)
    );
}

// ---- subjects that stand for another

fn workload(name: &str) -> SsfSubject {
    SsfSubject::from(Some(&subjects::uri(&format!(
        "wimse://trust.example.com/workload/{name}"
    ))))
}

fn transmitter_matching(default_subjects: SsfDefaultSubjects, by_origin: bool) -> SsfTransmitter {
    let settings = easyssf_transmitter::SsfTransmitterSettings {
        default_subjects,
        ..settings()
    };
    let mut builder =
        SsfTransmitter::builder(settings, JwtSsfSetSigner::generate()).http_client(PushReceiver::accepting());
    if by_origin {
        builder = builder.subject_matcher(SsfUriOriginSubjectMatcher);
    }
    builder.build().unwrap()
}

#[tokio::test]
async fn trust_domain_stands_for_its_workloads_where_the_transmitter_matches_by_origin() {
    let disabled = SsfGenericEvent::builder("CaepSessionRevoked").build();
    let request = poll().events_requested(&["CaepSessionRevoked"]).unwrap();
    let origin = subjects::uri("wimse://trust.example.com");

    // SSF 1.0 as it is: a subject is matched with itself
    let exact = transmitter_matching(SsfDefaultSubjects::None, false);
    exact.create_stream(RECEIVER, &request).await.unwrap();
    exact
        .add_subject(RECEIVER, id(&exact, RECEIVER).await.as_deref(), &origin)
        .await
        .unwrap();
    assert!(exact.publish(&disabled, &workload("payment")).await.unwrap().is_empty());

    let by_origin = transmitter_matching(SsfDefaultSubjects::None, true);
    by_origin.create_stream(RECEIVER, &request).await.unwrap();
    // nothing before the receiver follows the trust domain, and nothing of another one
    assert!(
        by_origin
            .publish(&disabled, &workload("payment"))
            .await
            .unwrap()
            .is_empty()
    );
    by_origin
        .add_subject(RECEIVER, id(&by_origin, RECEIVER).await.as_deref(), &origin)
        .await
        .unwrap();
    let other = SsfSubject::from(Some(&subjects::uri("wimse://other.example.org/workload/payment")));
    assert!(by_origin.publish(&disabled, &other).await.unwrap().is_empty());
    // a path prefix stands for nothing
    by_origin.create_stream("prefix", &request).await.unwrap();
    by_origin
        .add_subject(
            "prefix",
            id(&by_origin, "prefix").await.as_deref(),
            &subjects::uri("wimse://trust.example.com/workload"),
        )
        .await
        .unwrap();

    assert_eq!(
        by_origin.publish(&disabled, &workload("payment")).await.unwrap().len(),
        1
    );
    assert_eq!(
        by_origin.publish(&disabled, &workload("ledger")).await.unwrap().len(),
        1
    );
    // with a slash at its end as well
    by_origin
        .remove_subject(RECEIVER, id(&by_origin, RECEIVER).await.as_deref(), &origin)
        .await
        .unwrap();
    assert!(
        by_origin
            .publish(&disabled, &workload("payment"))
            .await
            .unwrap()
            .is_empty()
    );
    by_origin
        .add_subject(
            RECEIVER,
            id(&by_origin, RECEIVER).await.as_deref(),
            &subjects::uri("wimse://trust.example.com/"),
        )
        .await
        .unwrap();
    assert_eq!(
        by_origin.publish(&disabled, &workload("payment")).await.unwrap().len(),
        1
    );
}

#[tokio::test]
async fn trust_domain_a_receiver_removed_takes_its_workloads_with_it() {
    let disabled = SsfGenericEvent::builder("CaepSessionRevoked").build();
    let request = poll().events_requested(&["CaepSessionRevoked"]).unwrap();
    let transmitter = transmitter_matching(SsfDefaultSubjects::All, true);
    transmitter.create_stream(RECEIVER, &request).await.unwrap();
    assert_eq!(
        transmitter
            .publish(&disabled, &workload("payment"))
            .await
            .unwrap()
            .len(),
        1
    );

    transmitter
        .remove_subject(
            RECEIVER,
            id(&transmitter, RECEIVER).await.as_deref(),
            &subjects::uri("wimse://trust.example.com"),
        )
        .await
        .unwrap();
    assert!(
        transmitter
            .publish(&disabled, &workload("payment"))
            .await
            .unwrap()
            .is_empty()
    );
    let other = SsfSubject::from(Some(&subjects::uri("wimse://other.example.org/workload/payment")));
    assert_eq!(transmitter.publish(&disabled, &other).await.unwrap().len(), 1);
}
