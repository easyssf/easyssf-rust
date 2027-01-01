//! What a tracer is told of an event on its way through a transmitter, and how a push is linked
//! to the publication it comes from. After `SsfTransmitterObservationsTests` of the Java library.

mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use easyssf_core::event::subjects;
use easyssf_core::http::SsfHttpResponse;
use easyssf_core::stream::{SsfStreamDelivery, SsfStreamRequest};
use easyssf_core::{SsfGenericEvent, SsfSubject, event_types};
use easyssf_transmitter::{
    InMemorySsfOutboxStore, InMemorySsfReceiverRegistrationStore, InMemorySsfStreamStore, JwtSsfSetSigner,
    SsfObservedPublication, SsfObservedSet, SsfOutboxEntry, SsfReceiverRegistration, SsfReceiverRegistrationStore,
    SsfTransmitter, SsfTransmitterBuilder, SsfTransmitterObservations,
};
use url::Url;

/// Stands for a tracer: gives everything that is sent from a name of its own, as a propagator
/// writes a `traceparent`, and notes what it is told.
#[derive(Clone, Default)]
struct Tracer {
    told: Arc<Mutex<Vec<String>>>,
    ids: Arc<AtomicUsize>,
}

impl Tracer {
    fn told(&self) -> Vec<String> {
        std::mem::take(&mut self.told.lock().unwrap())
    }

    fn tell(&self, what: String) {
        self.told.lock().unwrap().push(what);
    }

    fn next(&self) -> BTreeMap<String, String> {
        let id = self.ids.fetch_add(1, Ordering::SeqCst) + 1;
        BTreeMap::from([("traceparent".to_owned(), format!("span-{id}"))])
    }
}

fn alias(event_type: &str) -> String {
    event_types::alias_of(event_type)
}

impl SsfTransmitterObservations for Tracer {
    fn publication(&self, publication: &SsfObservedPublication) -> tracing::Span {
        assert_eq!(publication.issuer, ISSUER);
        self.tell(format!("publish {}", alias(&publication.event_type)));
        tracing::Span::none()
    }

    fn queued(&self, set: &SsfObservedSet) -> BTreeMap<String, String> {
        assert!(!set.jti.is_empty() && !set.stream_id.is_empty());
        let carried = self.next();
        self.tell(format!(
            "queued {} for {} as {}",
            alias(&set.event_type),
            set.receiver,
            carried["traceparent"]
        ));
        carried
    }

    fn push(&self, set: &SsfObservedSet, carried: &BTreeMap<String, String>) -> tracing::Span {
        self.tell(format!(
            "push {} to {} parent={}",
            alias(&set.event_type),
            set.receiver,
            carried.get("traceparent").map_or("-", String::as_str)
        ));
        tracing::Span::none()
    }

    fn send(&self, set: &SsfObservedSet) -> BTreeMap<String, String> {
        let headers = self.next();
        self.tell(format!("send to {} as {}", set.receiver, headers["traceparent"]));
        headers
    }

    fn pushed(&self, set: &SsfObservedSet, _: &tracing::Span, outcome: &str) {
        self.tell(format!("pushed to {}: {outcome}", set.receiver));
    }
}

fn builder(receiver: &PushReceiver) -> SsfTransmitterBuilder {
    SsfTransmitter::builder(settings(), JwtSsfSetSigner::generate()).http_client(receiver.clone())
}

async fn push_stream(transmitter: &SsfTransmitter, receiver: &str, header: Option<&str>) -> String {
    let delivery = SsfStreamDelivery::push(&Url::parse("https://rx.example/ssf/push").unwrap())
        .unwrap()
        .with_authorization_header(header);
    let created = transmitter
        .create_stream(receiver, &SsfStreamRequest::builder().delivery(delivery))
        .await
        .unwrap();
    created.stream_id().unwrap().to_owned()
}

async fn publish(transmitter: &SsfTransmitter) {
    let alice = SsfSubject::from(Some(&subjects::iss_sub("https://idp.example", "alice")));
    let revoked = SsfGenericEvent::builder("CaepSessionRevoked").build();
    transmitter.publish(&revoked, &alice).await.unwrap();
}

async fn entry(transmitter: &SsfTransmitter, stream_id: &str) -> SsfOutboxEntry {
    transmitter.outbox_entries(stream_id).await.unwrap().remove(0)
}

async fn registered(registrations: &[SsfReceiverRegistration]) -> InMemorySsfReceiverRegistrationStore {
    let known = InMemorySsfReceiverRegistrationStore::new();
    for registration in registrations {
        known.save(ISSUER, registration.clone()).await.unwrap();
    }
    known
}

#[tokio::test]
async fn nothing_is_kept_with_a_set_when_nothing_is_traced() {
    let receiver = PushReceiver::accepting();
    let transmitter = builder(&receiver).build().unwrap();
    let stream_id = push_stream(&transmitter, "acme", None).await;
    publish(&transmitter).await;
    transmitter.drain_now().await;
    assert_eq!(receiver.pushed(), 1);
    assert!(entry(&transmitter, &stream_id).await.carried.is_empty());
}

#[tokio::test]
async fn receiver_that_did_not_agree_is_told_nothing_of_a_trace() {
    let receiver = PushReceiver::accepting();
    let tracer = Tracer::default();
    // not registered, registered without a word on it, and registered with a no
    let known = registered(&[
        SsfReceiverRegistration::builder("globex"),
        SsfReceiverRegistration::builder("initech").trace_propagation(false),
    ])
    .await;
    let transmitter = builder(&receiver)
        .receiver_registration_store(known)
        .observations(tracer.clone())
        .build()
        .unwrap();
    for name in ["acme", "globex", "initech"] {
        push_stream(&transmitter, name, None).await;
    }
    publish(&transmitter).await;
    transmitter.drain_now().await;
    let requests = receiver.requests();
    assert_eq!(requests.len(), 3);
    for request in requests {
        assert_eq!(request.header("traceparent"), None);
    }
    let told = tracer.told();
    assert!(told.iter().all(|what| !what.starts_with("send")), "{told:?}");
    // its own trace goes on all the same
    assert_eq!(told.iter().filter(|what| what.starts_with("pushed")).count(), 3);
}

#[tokio::test]
async fn push_carries_the_trace_context_where_the_registration_of_the_receiver_says_so() {
    let receiver = PushReceiver::accepting();
    let tracer = Tracer::default();
    let agreed = [SsfReceiverRegistration::builder("acme").trace_propagation(true)];
    let transmitter = builder(&receiver)
        .receiver_registration_store(registered(&agreed).await)
        .observations(tracer.clone())
        .build()
        .unwrap();
    push_stream(&transmitter, "acme", Some("Bearer s3cret")).await;
    publish(&transmitter).await;
    transmitter.drain_now().await;
    // the context of the request, not of what queued
    let requests = receiver.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].header("traceparent"), Some("span-2"));
    assert_eq!(requests[0].header("Authorization"), Some("Bearer s3cret"));
    assert_eq!(
        tracer.told(),
        [
            "publish CaepSessionRevoked",
            "queued CaepSessionRevoked for acme as span-1",
            "push CaepSessionRevoked to acme parent=span-1",
            "send to acme as span-2",
            "pushed to acme: delivered",
        ]
    );

    // and nothing where nothing is traced
    let receiver = PushReceiver::accepting();
    let transmitter = builder(&receiver)
        .receiver_registration_store(registered(&agreed).await)
        .build()
        .unwrap();
    push_stream(&transmitter, "acme", None).await;
    publish(&transmitter).await;
    transmitter.drain_now().await;
    assert_eq!(receiver.requests()[0].header("traceparent"), None);
}

/// A header of the trace does not take the place of one the transmitter sets.
#[tokio::test]
async fn trace_context_does_not_replace_what_the_transmitter_sends() {
    #[derive(Clone)]
    struct Overreaching;
    impl SsfTransmitterObservations for Overreaching {
        fn send(&self, _: &SsfObservedSet) -> BTreeMap<String, String> {
            BTreeMap::from([
                ("Authorization".to_owned(), "Bearer of-the-tracer".to_owned()),
                ("content-type".to_owned(), "text/plain".to_owned()),
                ("traceparent".to_owned(), "span-1".to_owned()),
                ("bad\r\nname".to_owned(), "x".to_owned()),
                ("tracestate".to_owned(), "a\r\nInjected: 1".to_owned()),
            ])
        }
    }
    let receiver = PushReceiver::accepting();
    let agreed = [SsfReceiverRegistration::builder("acme").trace_propagation(true)];
    let transmitter = builder(&receiver)
        .receiver_registration_store(registered(&agreed).await)
        .observations(Overreaching)
        .build()
        .unwrap();
    push_stream(&transmitter, "acme", Some("Bearer s3cret")).await;
    publish(&transmitter).await;
    transmitter.drain_now().await;
    let request = &receiver.requests()[0];
    assert_eq!(request.header("Authorization"), Some("Bearer s3cret"));
    assert_eq!(request.header("Content-Type"), Some("application/secevent+jwt"));
    assert_eq!(request.header("traceparent"), Some("span-1"));
    assert_eq!(request.header("tracestate"), None);
    assert_eq!(
        request.headers.len(),
        4,
        "{:?}",
        request.headers.iter().map(|h| &h.0).collect::<Vec<_>>()
    );
}

#[tokio::test]
async fn push_is_linked_to_the_publication_across_the_outbox() {
    let clock = TestClock::new();
    let streams = Arc::new(InMemorySsfStreamStore::new());
    let outbox = Arc::new(InMemorySsfOutboxStore::new());
    let tracer = Tracer::default();
    let receiver = PushReceiver::default().respond(SsfHttpResponse::new(503, ""));
    let node = || {
        let mut settings = settings();
        settings.clock = clock.clock();
        SsfTransmitter::builder(settings, JwtSsfSetSigner::generate())
            .http_client(receiver.clone())
            .stream_store(streams.clone())
            .outbox_store(outbox.clone())
            .observations(tracer.clone())
            .build()
            .unwrap()
    };
    let transmitter = node();
    let stream_id = push_stream(&transmitter, "acme", None).await;
    publish(&transmitter).await;
    // the SET is queued with what links it, and its first push failed
    let waiting = entry(&transmitter, &stream_id).await;
    assert_eq!(
        waiting.carried,
        BTreeMap::from([("traceparent".to_owned(), "span-1".to_owned())])
    );
    transmitter.drain_now().await;
    assert_eq!(
        tracer.told(),
        [
            "publish CaepSessionRevoked",
            "queued CaepSessionRevoked for acme as span-1",
            "push CaepSessionRevoked to acme parent=span-1",
            "pushed to acme: retry",
        ]
    );
    // later, on another node: the same parent, from what the outbox kept
    receiver.then(SsfHttpResponse::new(202, ""));
    clock.advance(Duration::from_secs(3600));
    node().drain_now().await;
    assert_eq!(
        tracer.told(),
        [
            "push CaepSessionRevoked to acme parent=span-1",
            "pushed to acme: delivered"
        ]
    );
}
