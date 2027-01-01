//! What the application operates a transmitter with asks its authorizer first. After
//! `SsfTransmitterAuthorizerTests` of the Java library.

mod common;

use std::collections::HashSet;
use std::future::Future;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use common::*;
use easyssf_core::event::subjects;
use easyssf_core::stream::{SsfStreamDelivery, SsfStreamRequest, SsfStreamState};
use easyssf_core::{SsfDeliveryMethod, SsfGenericEvent, SsfSubject};
use easyssf_transmitter::{
    JwtSsfSetSigner, SsfAccessDenied, SsfOutboxStatus, SsfTransmitter, SsfTransmitterAuthorizer,
    SsfTransmitterAuthorizerContext, SsfTransmitterError, SsfTransmitterErrorReason, SsfTransmitterOperation,
    as_system,
};

/// Allows what it is told to, and keeps what was asked: the operation, the receiver and whether
/// a stream was named.
#[derive(Clone, Default)]
struct Asking {
    allowed: Arc<Mutex<HashSet<SsfTransmitterOperation>>>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Asking {
    fn allow_all(&self) {
        self.allowed.lock().unwrap().extend(SsfTransmitterOperation::ALL);
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

#[async_trait]
impl SsfTransmitterAuthorizer for Asking {
    async fn authorize(
        &self,
        operation: SsfTransmitterOperation,
        context: &SsfTransmitterAuthorizerContext,
    ) -> Result<(), SsfAccessDenied> {
        assert_eq!(context.issuer, ISSUER);
        self.asked.lock().unwrap().push(format!(
            "{} {} {}",
            operation.value(),
            context.receiver.as_deref().unwrap_or("-"),
            context.stream_id.is_some()
        ));
        match self.allowed.lock().unwrap().contains(&operation) {
            true => Ok(()),
            false => Err(SsfAccessDenied::new(
                operation,
                format!("not allowed: {}", operation.value()),
            )),
        }
    }
}

fn guarded(authorizer: &Asking) -> SsfTransmitter {
    SsfTransmitter::builder(settings(), JwtSsfSetSigner::generate())
        .http_client(PushReceiver::accepting())
        .authorizer(authorizer.clone())
        .build()
        .unwrap()
}

async fn stream(transmitter: &SsfTransmitter) -> String {
    let request = SsfStreamRequest::builder().delivery(SsfStreamDelivery::poll());
    let created = transmitter.create_stream("acme", &request).await.unwrap();
    created.stream_id().unwrap().to_owned()
}

async fn publish_to_alice(transmitter: &SsfTransmitter) {
    let alice = SsfSubject::from(Some(&subjects::iss_sub("https://idp.example", "alice")));
    let revoked = SsfGenericEvent::builder("CaepSessionRevoked").build();
    assert_eq!(transmitter.publish(&revoked, &alice).await.unwrap().len(), 1);
}

async fn refused<T: std::fmt::Debug>(
    operation: SsfTransmitterOperation,
    call: impl Future<Output = Result<T, SsfTransmitterError>>,
) {
    let error = call.await.expect_err(&operation.value());
    assert_eq!(error.reason(), SsfTransmitterErrorReason::AccessDenied, "{operation:?}");
    assert_eq!(error.denied_operation(), Some(operation));
    assert_eq!(error.to_string(), format!("not allowed: {}", operation.value()));
}

#[tokio::test]
async fn caller_that_may_not_is_refused_every_operation_on_streams_and_nothing_is_done() {
    let transmitter = guarded(&Asking::default());
    let stream_id = stream(&transmitter).await;
    use SsfTransmitterOperation::*;
    refused(StreamRead, transmitter.event_streams()).await;
    refused(StreamRead, transmitter.event_stream(&stream_id)).await;
    refused(
        StreamStatus,
        transmitter.set_stream_status(&stream_id, SsfStreamState::Paused, None),
    )
    .await;
    refused(StreamVerify, transmitter.send_verification(&stream_id)).await;
    refused(StreamExpire, transmitter.expire_inactive_streams()).await;
    refused(StreamDelete, transmitter.delete_event_stream(&stream_id)).await;
    // the stream is as it was, and nothing was queued for it
    as_system(async {
        let stream = transmitter.event_stream(&stream_id).await.unwrap().unwrap();
        assert!(stream.is_enabled());
        assert!(
            transmitter
                .outbox()
                .counts(SsfDeliveryMethod::Poll)
                .await
                .unwrap()
                .is_empty()
        );
    })
    .await;
}

#[tokio::test]
async fn caller_that_may_not_is_refused_every_operation_on_the_outbox_and_nothing_is_done() {
    let transmitter = guarded(&Asking::default());
    let stream_id = stream(&transmitter).await;
    publish_to_alice(&transmitter).await;
    let outbox = transmitter.outbox();
    let entry = as_system(outbox.entries(SsfDeliveryMethod::Poll, SsfOutboxStatus::Pending, 10))
        .await
        .unwrap()
        .remove(0);
    let ids = [entry.id.clone()];
    use SsfTransmitterOperation::*;
    refused(OutboxRead, outbox.counts(SsfDeliveryMethod::Poll)).await;
    refused(OutboxRead, outbox.dead_letters(SsfDeliveryMethod::Poll, 10)).await;
    refused(OutboxRead, outbox.entry(&entry.id)).await;
    refused(OutboxRead, transmitter.outbox_entries(&stream_id)).await;
    refused(OutboxRetry, outbox.retry(&ids)).await;
    refused(OutboxDelete, outbox.delete(&ids)).await;
    assert!(as_system(outbox.entry(&entry.id)).await.unwrap().is_some());
}

#[tokio::test]
async fn caller_that_may_not_look_does_not_learn_whether_a_stream_is_there() {
    let transmitter = guarded(&Asking::default());
    use SsfTransmitterOperation::*;
    refused(StreamRead, transmitter.event_stream("no-such-stream")).await;
    refused(OutboxRead, transmitter.outbox().entry("none")).await;
    // nor by what it may not change
    refused(StreamDelete, transmitter.delete_event_stream("no-such-stream")).await;
    refused(
        StreamStatus,
        transmitter.set_stream_status("no-such-stream", SsfStreamState::Paused, None),
    )
    .await;
    refused(StreamVerify, transmitter.send_verification("no-such-stream")).await;
}

#[tokio::test]
async fn what_a_receiver_does_with_its_stream_and_what_is_published_is_not_asked() {
    let authorizer = Asking::default();
    let transmitter = guarded(&authorizer);
    let stream_id = stream(&transmitter).await;
    publish_to_alice(&transmitter).await;
    let endpoints = easyssf_transmitter::SsfTransmitterEndpoints::new(
        transmitter.clone(),
        easyssf_transmitter::FixedTokenSsfReceiverAuthenticator::new("acme", TOKEN),
    );
    assert_eq!(call(&endpoints, "GET", "/streams", None).await.status, 200);
    assert_eq!(
        poll(&endpoints, &stream_id, serde_json::json!({})).await["sets"]
            .as_object()
            .unwrap()
            .len(),
        1
    );
    transmitter.drain_now().await;
    transmitter.reconcile_streams().await.unwrap();
    transmitter.delete_stream("acme", Some(&stream_id)).await.unwrap();
    assert_eq!(authorizer.asked(), Vec::<String>::new());
}

/// The transmitter expires streams by itself: nobody calls, so nobody is asked.
#[tokio::test(start_paused = true)]
async fn what_the_transmitter_does_by_itself_is_not_asked() {
    let authorizer = Asking::default();
    let clock = TestClock::new();
    let mut settings = easyssf_transmitter::SsfTransmitterSettings {
        // looked for every tenth of it, a second at least
        inactivity_timeout: Some(std::time::Duration::from_secs(10)),
        clock: clock.clock(),
        ..settings()
    };
    settings.outbox.interval = std::time::Duration::from_millis(100);
    let transmitter = SsfTransmitter::builder(settings, JwtSsfSetSigner::generate())
        .http_client(PushReceiver::accepting())
        .authorizer(authorizer.clone())
        .build()
        .unwrap();
    let stream_id = stream(&transmitter).await;
    clock.advance(std::time::Duration::from_secs(11));
    transmitter.start();
    until("the stream is paused", || async {
        as_system(transmitter.event_stream(&stream_id))
            .await
            .unwrap()
            .is_some_and(|stream| stream.is_paused())
    })
    .await;
    transmitter.stop().await;
    assert_eq!(authorizer.asked(), Vec::<String>::new());
}

#[tokio::test]
async fn authorizer_is_asked_with_the_receiver_of_the_stream_where_there_is_one() {
    let authorizer = Asking::default();
    authorizer.allow_all();
    let transmitter = guarded(&authorizer);
    let stream_id = stream(&transmitter).await;
    assert_eq!(transmitter.event_streams().await.unwrap().len(), 1);
    let status = transmitter
        .set_stream_status(&stream_id, SsfStreamState::Paused, Some("maintenance"))
        .await
        .unwrap();
    assert_eq!(status.state(), Some(SsfStreamState::Paused));
    assert!(transmitter.event_stream("no-such-stream").await.unwrap().is_none());
    // the stream updated event of the pause
    let outbox = transmitter.outbox();
    let entry = outbox
        .entries(SsfDeliveryMethod::Poll, SsfOutboxStatus::Pending, 10)
        .await
        .unwrap()
        .remove(0);
    assert!(outbox.entry(&entry.id).await.unwrap().is_some());
    assert_eq!(
        authorizer.asked(),
        [
            "stream:read - false",
            "stream:status acme true",
            "stream:read - true",
            "outbox:read - false",
            "outbox:read acme true"
        ]
    );
}

#[tokio::test]
async fn application_itself_is_not_asked_on_its_task_but_is_on_another() {
    let authorizer = Asking::default();
    let transmitter = guarded(&authorizer);
    let stream_id = stream(&transmitter).await;
    as_system(async {
        // also inside another call of the same kind
        as_system(transmitter.send_verification(&stream_id)).await.unwrap();
        let status = transmitter
            .set_stream_status(&stream_id, SsfStreamState::Disabled, None)
            .await
            .unwrap();
        assert_eq!(status.state(), Some(SsfStreamState::Disabled));
        // what it hands to another task is checked there
        let elsewhere = transmitter.clone();
        let spawned = tokio::spawn(async move { elsewhere.event_streams().await });
        assert_eq!(
            spawned.await.unwrap().unwrap_err().reason(),
            SsfTransmitterErrorReason::AccessDenied
        );
    })
    .await;
    assert_eq!(authorizer.asked(), ["stream:read - false"]);
    // and is asked again afterwards
    refused(SsfTransmitterOperation::StreamRead, transmitter.event_streams()).await;
}

#[tokio::test]
async fn everything_is_allowed_without_an_authorizer() {
    let open = transmitter();
    assert!(open.event_streams().await.unwrap().is_empty());
    assert!(open.outbox().counts(SsfDeliveryMethod::Push).await.unwrap().is_empty());
}

#[test]
fn operation_is_named_by_what_it_is_about_and_what_it_does() {
    use SsfTransmitterOperation::*;
    assert_eq!(StreamDelete.value(), "stream:delete");
    assert_eq!(OutboxRead.resource(), "outbox");
    assert!(OutboxRead.is_read());
    assert!(!OutboxRetry.is_read());
    assert_eq!(SsfTransmitterOperation::ALL.len(), 8);
    assert_eq!(SsfTransmitterErrorReason::AccessDenied.status(), 403);
}
