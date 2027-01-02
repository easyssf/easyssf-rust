//! What whoever operates a transmitter does with its streams and its outbox, and what becomes of
//! a stream whose receiver went quiet. After `SsfStreamAdministrationTests` and
//! `SsfOutboxAdministrationTests` of the Java library.

mod common;

use std::time::Duration;

use common::*;
use easyssf_core::event::subjects;
use easyssf_core::http::SsfHttpResponse;
use easyssf_core::stream::{SsfStreamDelivery, SsfStreamRequest, SsfStreamState};
use easyssf_core::{SsfDeliveryMethod, SsfGenericEvent, SsfSubject, event_types};
use easyssf_transmitter::{
    InMemorySsfReceiverRegistrationStore, JwtSsfSetSigner, SsfDeadLetterCause, SsfInactivityAction, SsfOutboxStatus,
    SsfReceiverRegistration, SsfTransmitter, SsfTransmitterErrorReason, SsfTransmitterSettings,
};
use serde_json::Map;
use url::Url;

fn poll() -> SsfStreamRequest {
    SsfStreamRequest::builder().delivery(SsfStreamDelivery::poll())
}

fn push() -> SsfStreamRequest {
    SsfStreamRequest::builder()
        .delivery(SsfStreamDelivery::push(&Url::parse("https://rx.example/ssf/push").unwrap()).unwrap())
}

fn expiring(clock: &TestClock, action: SsfInactivityAction) -> SsfTransmitterSettings {
    SsfTransmitterSettings {
        inactivity_timeout: Some(Duration::from_secs(600)),
        inactivity_action: action,
        clock: clock.clock(),
        ..settings()
    }
}

async fn publish_to_alice(transmitter: &SsfTransmitter) {
    let alice = SsfSubject::from(Some(&subjects::iss_sub("https://idp.example", "alice")));
    let revoked = SsfGenericEvent::builder("CaepSessionRevoked").build();
    assert_eq!(transmitter.publish(&revoked, &alice).await.unwrap().len(), 1);
}

#[test]
fn inactivity_timeout_is_a_second_at_least() {
    let settings = SsfTransmitterSettings {
        inactivity_timeout: Some(Duration::from_millis(500)),
        ..settings()
    };
    assert!(settings.validate().is_err());
}

#[tokio::test]
async fn stream_whose_receiver_went_quiet_is_paused_and_told_so() {
    let clock = TestClock::new();
    let transmitter = transmitter_with(expiring(&clock, SsfInactivityAction::Pause), &PushReceiver::accepting());
    let created = transmitter.create_stream(RECEIVER, &poll()).await.unwrap();
    let stream_id = created.stream_id().unwrap();
    // the receiver is told how long it may stay quiet (SSF 1.0, section 8.1.1)
    assert_eq!(created.inactivity_timeout(), Some(Duration::from_secs(600)));

    // nothing before the timeout is over
    clock.advance(Duration::from_secs(599));
    assert!(transmitter.expire_inactive_streams().await.unwrap().is_empty());
    // the receiver polls: it was seen
    transmitter.poll(RECEIVER, stream_id, &Map::new()).await.unwrap();
    clock.advance(Duration::from_secs(599));
    assert!(transmitter.expire_inactive_streams().await.unwrap().is_empty());
    // and so it was when it read its stream
    transmitter
        .stream_configuration(RECEIVER, Some(stream_id))
        .await
        .unwrap();
    clock.advance(Duration::from_secs(599));
    assert!(transmitter.expire_inactive_streams().await.unwrap().is_empty());

    // quiet for ten minutes: paused, with the reason, and told with a stream updated event
    clock.advance(Duration::from_secs(2));
    let expired = transmitter.expire_inactive_streams().await.unwrap();
    assert_eq!(expired.len(), 1);
    assert_eq!(expired[0].state(), SsfStreamState::Enabled);
    let stream = transmitter.event_stream(stream_id).await.unwrap().unwrap();
    assert_eq!(stream.state(), SsfStreamState::Paused);
    assert_eq!(
        stream.status().reason.as_deref(),
        Some("No activity of the receiver for 600 seconds")
    );
    let outbox = transmitter.outbox_entries(stream_id).await.unwrap();
    assert_eq!(outbox.len(), 1);
    assert_eq!(outbox[0].event_type, event_types::SSF_STREAM_UPDATED);
    // a stream that is paused stays as it is
    clock.advance(Duration::from_secs(6000));
    assert!(transmitter.expire_inactive_streams().await.unwrap().is_empty());
    assert_eq!(transmitter.outbox_entries(stream_id).await.unwrap().len(), 1);
}

#[tokio::test]
async fn stream_whose_receiver_went_quiet_is_disabled_or_deleted_where_the_settings_say() {
    let clock = TestClock::new();
    let disabling = transmitter_with(
        expiring(&clock, SsfInactivityAction::Disable),
        &PushReceiver::accepting(),
    );
    let deleting = transmitter_with(
        expiring(&clock, SsfInactivityAction::Delete),
        &PushReceiver::accepting(),
    );
    let disabled = disabling.create_stream(RECEIVER, &poll()).await.unwrap();
    let deleted = deleting.create_stream(RECEIVER, &poll()).await.unwrap();
    // a stream its receiver paused is disabled all the same
    disabling
        .update_stream_status(RECEIVER, disabled.stream_id(), Some("paused"), None)
        .await
        .unwrap();
    publish_to_alice(&deleting).await;

    clock.advance(Duration::from_secs(601));
    assert_eq!(disabling.expire_inactive_streams().await.unwrap().len(), 1);
    let stream = disabling
        .event_stream(disabled.stream_id().unwrap())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stream.state(), SsfStreamState::Disabled);
    assert!(disabling.expire_inactive_streams().await.unwrap().is_empty());

    assert_eq!(deleting.expire_inactive_streams().await.unwrap().len(), 1);
    assert!(deleting.event_streams().await.unwrap().is_empty());
    // with what waited for it
    assert!(
        deleting
            .outbox_entries(deleted.stream_id().unwrap())
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn registration_says_after_how_long_the_streams_of_its_receiver_expire() {
    let clock = TestClock::new();
    let registrations = InMemorySsfReceiverRegistrationStore::of(
        ISSUER,
        [
            SsfReceiverRegistration::builder("patient").inactivity_timeout(Duration::ZERO),
            SsfReceiverRegistration::builder("hasty").inactivity_timeout(Duration::from_secs(60)),
        ],
    )
    .unwrap();
    let transmitter = SsfTransmitter::builder(
        expiring(&clock, SsfInactivityAction::Pause),
        JwtSsfSetSigner::generate(),
    )
    .http_client(PushReceiver::accepting())
    .receiver_registration_store(registrations)
    .build()
    .unwrap();
    let patient = transmitter.create_stream("patient", &poll()).await.unwrap();
    let hasty = transmitter.create_stream("hasty", &poll()).await.unwrap();
    transmitter.create_stream("another", &poll()).await.unwrap();
    // never, a minute, and what the transmitter says for all
    assert_eq!(patient.inactivity_timeout(), None);
    assert_eq!(hasty.inactivity_timeout(), Some(Duration::from_secs(60)));

    clock.advance(Duration::from_secs(61));
    let expired = transmitter.expire_inactive_streams().await.unwrap();
    assert_eq!(
        expired.iter().map(|stream| stream.receiver()).collect::<Vec<_>>(),
        ["hasty"]
    );
    clock.advance(Duration::from_secs(6000));
    let expired = transmitter.expire_inactive_streams().await.unwrap();
    assert_eq!(
        expired.iter().map(|stream| stream.receiver()).collect::<Vec<_>>(),
        ["another"]
    );
}

#[tokio::test]
async fn stream_is_administered_whoever_its_receiver_is() {
    let transmitter = transmitter();
    let created = transmitter.create_stream(RECEIVER, &poll()).await.unwrap();
    let stream_id = created.stream_id().unwrap();
    publish_to_alice(&transmitter).await;

    let error = transmitter.delete_event_stream("nothing").await.unwrap_err();
    assert_eq!(error.reason(), SsfTransmitterErrorReason::NotFound);
    transmitter.send_verification(stream_id).await.unwrap();
    transmitter.delete_event_stream(stream_id).await.unwrap();
    assert!(transmitter.event_streams().await.unwrap().is_empty());
    assert!(transmitter.outbox_entries(stream_id).await.unwrap().is_empty());
    // its receiver is not told: its next request is answered as for a stream that is not there
    let error = transmitter.stream_status(RECEIVER, Some(stream_id)).await.unwrap_err();
    assert_eq!(error.reason(), SsfTransmitterErrorReason::NotFound);
}

#[tokio::test]
async fn set_that_was_given_up_is_looked_at_and_tried_again() {
    let clock = TestClock::new();
    let receiver = PushReceiver::default().respond(SsfHttpResponse::new(400, r#"{"err":"invalid_request"}"#));
    let transmitter = transmitter_with(
        SsfTransmitterSettings {
            clock: clock.clock(),
            ..settings()
        },
        &receiver,
    );
    let created = transmitter.create_stream(RECEIVER, &push()).await.unwrap();
    let stream_id = created.stream_id().unwrap();
    publish_to_alice(&transmitter).await;
    publish_to_alice(&transmitter).await;
    // refused by the receiver: given up at once, each of them
    assert_eq!(transmitter.drain_now().await.given_up, 2);
    publish_to_alice(&transmitter).await;
    let outbox = transmitter.outbox();

    let counts = outbox.counts(SsfDeliveryMethod::Push).await.unwrap();
    assert_eq!(counts.get(&SsfOutboxStatus::DeadLetter), Some(&2));
    assert_eq!(counts.get(&SsfOutboxStatus::Pending), Some(&1));
    assert!(outbox.counts(SsfDeliveryMethod::Poll).await.unwrap().is_empty());
    let dead = outbox.dead_letters(SsfDeliveryMethod::Push, 10).await.unwrap();
    assert_eq!(dead.len(), 2);
    assert_eq!(outbox.dead_letters(SsfDeliveryMethod::Push, 1).await.unwrap().len(), 1);
    assert_eq!(dead[0].dead_letter_cause, Some(SsfDeadLetterCause::Refused));
    assert_eq!(dead[0].stream_id, stream_id);
    assert_eq!(outbox.entry(&dead[0].id).await.unwrap().as_ref(), Some(&dead[0]));
    assert!(outbox.entry("nothing").await.unwrap().is_none());
    let pending = outbox
        .entries(SsfDeliveryMethod::Push, SsfOutboxStatus::Pending, 10)
        .await
        .unwrap();
    assert_eq!(pending.len(), 1);

    // the receiver is put right, and one SET queued anew, with all its attempts before it;
    // what still waits is left as it is
    receiver.then(SsfHttpResponse::new(202, ""));
    let ids = [dead[0].id.clone(), pending[0].id.clone(), "nothing".to_owned()];
    assert_eq!(outbox.retry(&ids).await.unwrap(), 1);
    assert_eq!(transmitter.drain_now().await.delivered, 2);
    assert_eq!(outbox.dead_letters(SsfDeliveryMethod::Push, 10).await.unwrap().len(), 1);

    // what was delivered can be sent once more as well, and what is of no use removed for good
    assert_eq!(outbox.retry(&ids).await.unwrap(), 2);
    assert_eq!(transmitter.drain_now().await.delivered, 2);
    assert_eq!(receiver.pushed(), 6);
    assert_eq!(
        outbox
            .delete(&[dead[1].id.clone(), "nothing".to_owned()])
            .await
            .unwrap(),
        1
    );
    assert_eq!(transmitter.outbox_entries(stream_id).await.unwrap().len(), 2);
}
