//! A receiver with a stream that is pushed to and one it polls. After `SsfStreamRulesTests` of
//! the Java library.

mod common;

use common::*;
use easyssf_core::event::subjects;
use easyssf_core::stream::{SsfStreamConfiguration, SsfStreamDelivery, SsfStreamRequest};
use easyssf_core::{SsfGenericEvent, SsfSubject, event_types};
use easyssf_transmitter::{SsfTransmitter, SsfTransmitterErrorReason, SsfTransmitterSettings};
use url::Url;

const REVOKED: &str = event_types::CAEP_SESSION_REVOKED;
const CHANGE: &str = event_types::CAEP_CREDENTIAL_CHANGE;
const DISABLED: &str = event_types::RISC_ACCOUNT_DISABLED;

fn two_streams() -> SsfTransmitter {
    let settings = SsfTransmitterSettings {
        stream_per_delivery_method: true,
        ..settings()
    };
    transmitter_with(settings, &PushReceiver::accepting())
}

fn poll(events: &[&str]) -> SsfStreamRequest {
    SsfStreamRequest::builder()
        .delivery(SsfStreamDelivery::poll())
        .events_requested(events)
        .unwrap()
}

fn push(events: &[&str]) -> SsfStreamRequest {
    SsfStreamRequest::builder()
        .delivery(SsfStreamDelivery::push(&Url::parse("https://rx.example/ssf/push").unwrap()).unwrap())
        .events_requested(events)
        .unwrap()
}

async fn delivered(transmitter: &SsfTransmitter, stream: &SsfStreamConfiguration) -> Vec<String> {
    transmitter
        .event_stream(stream.stream_id().unwrap())
        .await
        .unwrap()
        .unwrap()
        .configuration()
        .events_delivered()
}

#[tokio::test]
async fn receiver_has_one_stream_unless_the_transmitter_lets_it_have_one_per_delivery_method() {
    let one = transmitter();
    one.create_stream(RECEIVER, &poll(&[REVOKED])).await.unwrap();
    let error = one.create_stream(RECEIVER, &push(&[CHANGE])).await.unwrap_err();
    assert_eq!(error.reason(), SsfTransmitterErrorReason::Conflict);
    assert_eq!(error.to_string(), "The receiver has a stream already");

    let two = two_streams();
    two.create_stream(RECEIVER, &poll(&[REVOKED])).await.unwrap();
    // a second one that is polled, and one that asks for what the first delivers
    let error = two.create_stream(RECEIVER, &poll(&[CHANGE])).await.unwrap_err();
    assert_eq!(error.to_string(), "The receiver has a stream that is polled already");
    let error = two
        .create_stream(RECEIVER, &push(&[REVOKED, CHANGE]))
        .await
        .unwrap_err();
    assert_eq!(error.reason(), SsfTransmitterErrorReason::Conflict);
    assert!(error.to_string().contains(REVOKED), "{error}");
    assert_eq!(two.event_streams().await.unwrap().len(), 1);

    two.create_stream(RECEIVER, &push(&[CHANGE])).await.unwrap();
    // and no third
    assert!(two.create_stream(RECEIVER, &push(&[DISABLED])).await.is_err());
    // nor two of a kind by a change
    let polled = two.event_streams().await.unwrap().remove(0);
    let error = two
        .update_stream(RECEIVER, Some(polled.stream_id()), &push(&[REVOKED]))
        .await
        .unwrap_err();
    assert_eq!(error.to_string(), "The receiver has a stream that is pushed to already");
    // another receiver has streams of its own
    two.create_stream("another", &push(&[REVOKED])).await.unwrap();
}

#[tokio::test]
async fn event_type_moves_to_the_stream_that_asks_for_it_and_none_falls_between_them() {
    let transmitter = two_streams();
    let polled = transmitter
        .create_stream(RECEIVER, &poll(&[REVOKED, CHANGE]))
        .await
        .unwrap();
    let pushed = transmitter.create_stream(RECEIVER, &push(&[DISABLED])).await.unwrap();

    // the receiver has an event pushed that it fetched so far, in one request
    let changed = transmitter
        .update_stream(RECEIVER, pushed.stream_id(), &push(&[DISABLED, CHANGE]))
        .await
        .unwrap();
    assert_eq!(changed.events_delivered(), [DISABLED, CHANGE]);
    assert_eq!(delivered(&transmitter, &polled).await, [REVOKED]);
    // what it asked for stays as it wrote it
    let kept = transmitter
        .event_stream(polled.stream_id().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(kept.request().requested_events().unwrap(), [REVOKED, CHANGE]);

    // an event reaches the receiver once, by the stream that delivers its type
    let alice = SsfSubject::from(Some(&subjects::iss_sub("https://idp.example", "alice")));
    let change = SsfGenericEvent::builder("CaepCredentialChange").build();
    assert_eq!(transmitter.publish(&change, &alice).await.unwrap().len(), 1);
    let outbox = transmitter.outbox_entries(pushed.stream_id().unwrap()).await.unwrap();
    assert_eq!(outbox.len(), 1);

    // changing something else about a stream does not take events back
    let described = SsfStreamRequest::builder().description("the polled one");
    transmitter
        .update_stream(RECEIVER, polled.stream_id(), &described)
        .await
        .unwrap();
    assert_eq!(delivered(&transmitter, &polled).await, [REVOKED]);
    assert_eq!(delivered(&transmitter, &pushed).await, [DISABLED, CHANGE]);

    // an event type the pushed stream no longer asks for goes back to the one that still does
    transmitter
        .replace_stream(RECEIVER, pushed.stream_id(), &push(&[DISABLED]))
        .await
        .unwrap();
    assert_eq!(delivered(&transmitter, &polled).await, [REVOKED, CHANGE]);

    // and a stream that is deleted leaves its event types to the other one
    transmitter
        .update_stream(RECEIVER, pushed.stream_id(), &push(&[DISABLED, REVOKED]))
        .await
        .unwrap();
    assert_eq!(delivered(&transmitter, &polled).await, [CHANGE]);
    transmitter.delete_stream(RECEIVER, pushed.stream_id()).await.unwrap();
    assert_eq!(delivered(&transmitter, &polled).await, [REVOKED, CHANGE]);
}
