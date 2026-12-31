//! What a receiver gets of an event: the filter of the application, and how a receiver knows a
//! subject and a payload. After `SsfStreamEventFilterTests` and `SsfSubjectMapperTests` of the
//! Java library.

mod common;

use common::*;
use easyssf_core::event::subjects;
use easyssf_core::stream::{SsfStreamDelivery, SsfStreamRequest};
use easyssf_core::{SsfGenericEvent, SsfSubject};
use easyssf_transmitter::{
    JwtSsfSetSigner, SsfDefaultSubjects, SsfEventMappingContext, SsfEventStream, SsfSubjectMapper, SsfTransmitter,
    SsfTransmitterBuilder, SsfTransmitterErrorReason, SsfTransmitterSettings,
};
use serde_json::{Map, Value, json};

fn poll() -> SsfStreamRequest {
    SsfStreamRequest::builder().delivery(SsfStreamDelivery::poll())
}

fn builder(settings: SsfTransmitterSettings) -> SsfTransmitterBuilder {
    SsfTransmitter::builder(settings, JwtSsfSetSigner::generate()).http_client(PushReceiver::accepting())
}

fn user(name: &str) -> SsfSubject {
    SsfSubject::from(Some(&subjects::iss_sub("https://idp.example", name)))
}

async fn polled(transmitter: &SsfTransmitter, receiver: &str) -> Vec<Value> {
    let stream_id = transmitter.stream_configurations(receiver).await.unwrap()[0]
        .stream_id()
        .unwrap()
        .to_owned();
    let answer = transmitter.poll(receiver, &stream_id, &Map::new()).await.unwrap();
    answer["sets"]
        .as_object()
        .unwrap()
        .values()
        .map(|set| Value::Object(claims_of(set.as_str().unwrap())))
        .collect()
}

#[tokio::test]
async fn stream_the_filter_refuses_does_not_get_the_event() {
    // the receiver of a customer hears about the users of that customer only
    let filter = |stream: &SsfEventStream, _event_type: &str, subject: &SsfSubject| {
        subject
            .subject()
            .is_some_and(|user| user.starts_with(stream.receiver()))
    };
    let transmitter = builder(settings()).event_filter(filter).build().unwrap();
    for receiver in ["acme", "globex"] {
        transmitter.create_stream(receiver, &poll()).await.unwrap();
    }
    let revoked = SsfGenericEvent::builder("CaepSessionRevoked").build();
    assert_eq!(
        transmitter.publish(&revoked, &user("acme-alice")).await.unwrap().len(),
        1
    );
    assert!(
        transmitter
            .publish(&revoked, &user("initech-bob"))
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(polled(&transmitter, "acme").await.len(), 1);
    assert!(polled(&transmitter, "globex").await.is_empty());
    // a verification is about the stream itself and is not asked for
    let stream_id = transmitter.stream_configurations("globex").await.unwrap()[0]
        .stream_id()
        .unwrap()
        .to_owned();
    transmitter.send_verification(&stream_id).await.unwrap();
    assert_eq!(polled(&transmitter, "globex").await.len(), 1);
}

/// Every receiver has an identifier of its own for a user, so that two receivers cannot tell
/// that they hear about the same one.
struct Pairwise;

impl Pairwise {
    fn of(receiver: &str, user: &str) -> String {
        format!("{receiver}~{user}")
    }
}

impl SsfSubjectMapper for Pairwise {
    fn to_receiver(&self, context: &SsfEventMappingContext<'_>, subject: &SsfSubject) -> Option<Map<String, Value>> {
        let user = subject.subject()?;
        // a receiver that has no business with the user
        if context.receiver() == "stranger" {
            return None;
        }
        Some(subjects::opaque(&Self::of(context.receiver(), user)))
    }

    fn from_receiver(
        &self,
        context: &SsfEventMappingContext<'_>,
        subject: &Map<String, Value>,
    ) -> Option<Map<String, Value>> {
        // about no event
        assert_eq!(context.event_type(), None);
        let pairwise = subject.get("id")?.as_str()?;
        let user = pairwise.strip_prefix(&format!("{}~", context.receiver()))?;
        Some(subjects::iss_sub("https://idp.example", user))
    }
}

#[tokio::test]
async fn receiver_gets_the_subject_and_the_payload_as_it_knows_them() {
    // the actor of an event is a subject too, and one member is for one receiver only
    let event_mapper = |context: &SsfEventMappingContext<'_>, payload: &Map<String, Value>| {
        let mut mapped = payload.clone();
        if let Some(actor) = payload.get("actor").and_then(Value::as_object) {
            let actor = context.to_receiver(&SsfSubject::from(Some(actor)))?;
            mapped.insert("actor".to_owned(), Value::Object(actor));
        }
        if context.receiver() != "acme" {
            mapped.remove("internal_note");
        }
        // an event one receiver is not to get at all
        (context.receiver() != "quiet").then_some(mapped)
    };
    let settings = SsfTransmitterSettings {
        default_subjects: SsfDefaultSubjects::None,
        ..settings()
    };
    let transmitter = builder(settings)
        .subject_mapper(Pairwise)
        .event_mapper(event_mapper)
        .build()
        .unwrap();
    for receiver in ["acme", "globex", "stranger", "quiet"] {
        let created = transmitter.create_stream(receiver, &poll()).await.unwrap();
        // a subject that is none of the receiver's own is none it can follow
        let foreign = subjects::opaque("somebody~alice");
        let error = transmitter
            .add_subject(receiver, created.stream_id(), &foreign)
            .await
            .unwrap_err();
        assert_eq!(error.reason(), SsfTransmitterErrorReason::NotFound, "{receiver}");
        // it follows alice, by the identifier it has for her
        let own = subjects::opaque(&Pairwise::of(receiver, "alice"));
        transmitter
            .add_subject(receiver, created.stream_id(), &own)
            .await
            .unwrap();
    }

    let event = SsfGenericEvent::builder("CaepSessionRevoked")
        .member(
            "actor",
            Value::Object(subjects::iss_sub("https://idp.example", "admin")),
        )
        .member("internal_note", "ticket 4711")
        .build();
    // one SET for each receiver that is to hear about the subject and to get the event
    assert_eq!(transmitter.publish(&event, &user("alice")).await.unwrap().len(), 2);
    assert!(transmitter.publish(&event, &user("bob")).await.unwrap().is_empty());

    let revoked = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
    let acme = polled(&transmitter, "acme").await.remove(0);
    assert_eq!(acme["sub_id"], json!({ "format": "opaque", "id": "acme~alice" }));
    assert_eq!(
        acme["events"][revoked]["actor"],
        json!({ "format": "opaque", "id": "acme~admin" })
    );
    assert_eq!(acme["events"][revoked]["internal_note"], "ticket 4711");
    let globex = polled(&transmitter, "globex").await.remove(0);
    assert_eq!(globex["sub_id"]["id"], "globex~alice");
    assert_eq!(globex["events"][revoked]["actor"]["id"], "globex~admin");
    assert!(globex["events"][revoked].get("internal_note").is_none());
    assert!(polled(&transmitter, "stranger").await.is_empty());
    assert!(polled(&transmitter, "quiet").await.is_empty());

    // and leaves her out again by the same identifier
    let stream_id = transmitter.stream_configurations("acme").await.unwrap()[0]
        .stream_id()
        .unwrap()
        .to_owned();
    let own = subjects::opaque(&Pairwise::of("acme", "alice"));
    transmitter
        .remove_subject("acme", Some(&stream_id), &own)
        .await
        .unwrap();
    assert_eq!(transmitter.publish(&event, &user("alice")).await.unwrap().len(), 1);
}
