//! The legacy profile of the drafts that were published as the Shared Signals and Events
//! Framework (`SsfProfile::SseCaep`), for receivers that never moved on: who is not spoken with
//! in it, then what a receiver of it gets. After `SseProfileTests` of the Java library.

mod common;

use common::*;
use easyssf_core::event::subjects;
use easyssf_core::{SsfDeliveryMethod, SsfGenericEvent, SsfProfile, SsfSubject};
use easyssf_transmitter::endpoints::SSE_WELL_KNOWN_PATH;
use easyssf_transmitter::{
    FixedTokenSsfReceiverAuthenticator, InMemorySsfReceiverRegistrationStore, JwtSsfSetSigner, SsfEndpointRequest,
    SsfReceiverRegistration, SsfTransmitter, SsfTransmitterEndpoints, SsfTransmitterSettings, SsfTransmittersEndpoints,
};
use serde_json::{Map, Value, json};
use url::Url;

/// A transmitter that speaks the given profiles, whose receiver is registered with the given
/// one, or not registered at all.
fn endpoints_of(profiles: &[SsfProfile], registered: Option<SsfProfile>) -> SsfTransmitterEndpoints {
    let settings = SsfTransmitterSettings {
        profiles: profiles.to_vec(),
        ..settings()
    };
    let registrations = InMemorySsfReceiverRegistrationStore::of(
        ISSUER,
        registered.map(|profile| SsfReceiverRegistration::builder(RECEIVER).profile(profile)),
    )
    .unwrap();
    let transmitter = SsfTransmitter::builder(settings, JwtSsfSetSigner::generate())
        .http_client(PushReceiver::accepting())
        .receiver_registration_store(registrations)
        .build()
        .unwrap();
    endpoints(&transmitter)
}

const BOTH: [SsfProfile; 2] = [SsfProfile::Ssf10, SsfProfile::SseCaep];

fn legacy_poll() -> Value {
    json!({ "method": SsfDeliveryMethod::Poll.legacy_uri() })
}

fn alice() -> SsfSubject {
    SsfSubject::from(Some(&subjects::iss_sub("https://idp.example", "alice")))
}

fn session_revoked() -> SsfGenericEvent {
    SsfGenericEvent::builder("CaepSessionRevoked").build()
}

/// The claims of the SETs a poll hands out.
async fn polled(endpoints: &SsfTransmitterEndpoints, stream_id: &str) -> Vec<Map<String, Value>> {
    let response = poll(endpoints, stream_id, json!({ "returnImmediately": true })).await;
    response["sets"]
        .as_object()
        .unwrap()
        .values()
        .map(|set| claims_of(set.as_str().unwrap()))
        .collect()
}

// ---- who is not spoken with in the legacy profile

#[tokio::test]
async fn delivery_method_of_the_drafts_is_refused_unless_receiver_and_transmitter_speak_them() {
    for (what, profiles, registered) in [
        ("a transmitter of SSF 1.0", &[SsfProfile::Ssf10][..], None),
        (
            "a transmitter of SSF 1.0, whatever its receiver is registered with",
            &[SsfProfile::Ssf10][..],
            Some(SsfProfile::SseCaep),
        ),
        ("a receiver that is not registered", &BOTH[..], None),
        ("a receiver of SSF 1.0", &BOTH[..], Some(SsfProfile::Ssf10)),
    ] {
        let endpoints = endpoints_of(profiles, registered);
        for delivery in [
            legacy_poll(),
            json!({ "method": SsfDeliveryMethod::Push.legacy_uri(), "endpoint_url": "https://rx.example/push" }),
        ] {
            let response = call(&endpoints, "POST", "/streams", Some(json!({ "delivery": delivery }))).await;
            assert_eq!(response.status, 400, "{what}: {:?}", response.body);
        }
        // and by the names of SSF 1.0 it has its stream
        create_stream(&endpoints, poll_delivery()).await;
    }
}

#[tokio::test]
async fn metadata_of_the_drafts_is_not_there_for_a_transmitter_of_ssf_1_0() {
    let endpoints = endpoints_of(&[SsfProfile::Ssf10], Some(SsfProfile::SseCaep));
    assert!(endpoints.transmitter().sse_metadata().is_none());
    let url = Url::parse(&format!("https://tx.example{SSE_WELL_KNOWN_PATH}/tenants/a")).unwrap();
    assert!(!endpoints.handles(&url));
    assert!(!endpoints.permits_cross_origin(&url));
    let response = endpoints.handle(SsfEndpointRequest::new("GET", url)).await;
    assert_eq!(response.status, 404);

    // and where it is there, it is the one of this issuer, and it is read only
    let endpoints = endpoints_of(&BOTH, None);
    for path in ["", "/tenants", "/tenants/b", "/tenants/a/x"] {
        let url = Url::parse(&format!("https://tx.example{SSE_WELL_KNOWN_PATH}{path}")).unwrap();
        assert_eq!(
            endpoints.handle(SsfEndpointRequest::new("GET", url)).await.status,
            404,
            "{path}"
        );
    }
    let url = Url::parse(&format!("https://tx.example{SSE_WELL_KNOWN_PATH}/tenants/a")).unwrap();
    let response = endpoints.handle(SsfEndpointRequest::new("POST", url)).await;
    assert_eq!(response.status, 405);
}

/// A SET without `sub_id` is no SET of SSF 1.0 (section 4.1.1): only a receiver of the drafts
/// at a transmitter that speaks them gets one.
#[tokio::test]
async fn set_keeps_the_shape_of_ssf_1_0_for_everybody_else() {
    for (what, profiles, registered) in [
        ("a receiver that is not registered", &BOTH[..], None),
        ("a receiver of SSF 1.0", &BOTH[..], Some(SsfProfile::Ssf10)),
        (
            "a transmitter of SSF 1.0",
            &[SsfProfile::Ssf10][..],
            Some(SsfProfile::SseCaep),
        ),
    ] {
        let endpoints = endpoints_of(profiles, registered);
        let stream_id = create_stream(&endpoints, poll_delivery()).await;
        endpoints
            .transmitter()
            .publish(&session_revoked(), &alice())
            .await
            .unwrap();
        let sets = polled(&endpoints, &stream_id).await;
        assert_eq!(sets.len(), 1, "{what}");
        let set = &sets[0];
        assert_eq!(
            set["sub_id"],
            json!({ "format": "iss_sub", "iss": "https://idp.example", "sub": "alice" }),
            "{what}"
        );
        assert!(set.contains_key("txn"), "{what}");
        let event = &set["events"]["https://schemas.openid.net/secevent/caep/event-type/session-revoked"];
        assert!(event.get("subject").is_none(), "{what}");
    }
}

#[test]
fn settings_without_a_profile_and_a_registration_with_one_that_is_not_known_are_refused() {
    let settings = SsfTransmitterSettings {
        profiles: Vec::new(),
        ..settings()
    };
    assert!(settings.validate().is_err());

    let kept = SsfReceiverRegistration::builder("acme")
        .profile(SsfProfile::SseCaep)
        .claims();
    assert_eq!(kept["profile"], "SSE_CAEP");
    let read = SsfReceiverRegistration::from_claims(&kept).unwrap();
    assert_eq!(read.registered_profile(), SsfProfile::SseCaep);
    // SSF 1.0 is what a registration speaks that says nothing, as those kept before did
    let plain = SsfReceiverRegistration::builder("acme").claims();
    assert!(!plain.contains_key("profile"));
    assert_eq!(
        SsfReceiverRegistration::from_claims(&plain)
            .unwrap()
            .registered_profile(),
        SsfProfile::Ssf10
    );
    // a profile nobody knows is not taken for SSF 1.0
    for unknown in [json!("SSE_RISC"), json!("sse_caep"), json!(1)] {
        let mut claims = kept.clone();
        claims.insert("profile".to_owned(), unknown.clone());
        assert!(SsfReceiverRegistration::from_claims(&claims).is_none(), "{unknown}");
    }
}

// ---- what a receiver of the legacy profile gets

#[tokio::test]
async fn metadata_of_the_drafts_has_the_same_endpoints_without_what_the_drafts_did_not_have() {
    let endpoints = endpoints_of(&BOTH, None);
    let url = Url::parse(&format!("https://tx.example{SSE_WELL_KNOWN_PATH}/tenants/a")).unwrap();
    assert!(endpoints.handles(&url));
    assert!(endpoints.permits_cross_origin(&url));
    let response = endpoints.handle(SsfEndpointRequest::new("GET", url.clone())).await;
    assert_eq!(response.status, 200);
    let legacy = json_of(&response);
    let metadata = endpoints.transmitter().metadata();
    let current = metadata.claims();
    for member in ["issuer", "jwks_uri", "configuration_endpoint", "verification_endpoint"] {
        assert_eq!(legacy[member], current[member], "{member}");
    }
    for member in [
        "spec_version",
        "status_endpoint",
        "authorization_schemes",
        "default_subjects",
    ] {
        assert!(current.contains_key(member), "{member}");
        assert!(legacy.get(member).is_none(), "{member}");
    }
    assert_eq!(
        legacy["delivery_methods_supported"],
        json!([
            "https://schemas.openid.net/secevent/risc/delivery-method/push",
            "https://schemas.openid.net/secevent/risc/delivery-method/poll"
        ])
    );
    // the metadata of SSF 1.0 is what it was
    assert_eq!(
        current["delivery_methods_supported"],
        json!(["urn:ietf:rfc:8935", "urn:ietf:rfc:8936"])
    );

    // one transmitter for each tenant: the document of the tenant it names
    let transmitter = endpoints.transmitter().clone();
    let tenants = SsfTransmittersEndpoints::new(
        move |issuer: &str| (issuer == ISSUER).then(|| transmitter.clone()),
        FixedTokenSsfReceiverAuthenticator::new(RECEIVER, TOKEN),
    );
    assert!(tenants.handles(&url));
    assert_eq!(tenants.handle(SsfEndpointRequest::new("GET", url)).await.status, 200);
    let other = Url::parse(&format!("https://tx.example{SSE_WELL_KNOWN_PATH}/tenants/b")).unwrap();
    assert_eq!(tenants.handle(SsfEndpointRequest::new("GET", other)).await.status, 404);
}

#[tokio::test]
async fn receiver_of_the_drafts_names_the_delivery_as_they_did_and_gets_the_subject_in_the_event() {
    let endpoints = endpoints_of(&BOTH, Some(SsfProfile::SseCaep));
    let stream_id = create_stream(&endpoints, legacy_poll()).await;
    // what it sent goes back as it came
    let configuration = json_of(&call(&endpoints, "GET", &format!("/streams?stream_id={stream_id}"), None).await);
    assert_eq!(
        configuration["delivery"]["method"],
        "https://schemas.openid.net/secevent/risc/delivery-method/poll"
    );

    let transmitter = endpoints.transmitter();
    transmitter.publish(&session_revoked(), &alice()).await.unwrap();
    let with_session = SsfSubject::from(Some(&subjects::complex(
        Some(subjects::iss_sub("https://idp.example", "alice")),
        Some(subjects::opaque("session-1")),
    )));
    transmitter.publish(&session_revoked(), &with_session).await.unwrap();

    let sets = polled(&endpoints, &stream_id).await;
    assert_eq!(sets.len(), 2);
    let event_type = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
    for set in &sets {
        // the drafts had neither
        assert!(!set.contains_key("sub_id"));
        assert!(!set.contains_key("txn"));
        assert_eq!(set["iss"], ISSUER);
        assert!(set.contains_key("jti") && set.contains_key("iat"));
    }
    // a simple subject is the user, the members of a complex one are side by side
    assert_eq!(
        sets[0]["events"][event_type]["subject"],
        json!({ "user": { "format": "iss_sub", "iss": "https://idp.example", "sub": "alice" } })
    );
    assert_eq!(
        sets[1]["events"][event_type]["subject"],
        json!({
            "user": { "format": "iss_sub", "iss": "https://idp.example", "sub": "alice" },
            "session": { "format": "opaque", "id": "session-1" }
        })
    );

    // by the names of SSF 1.0 it is served as well
    let other = endpoints_of(&BOTH, Some(SsfProfile::SseCaep));
    create_stream(&other, poll_delivery()).await;
}
