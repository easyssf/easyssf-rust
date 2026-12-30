//! The receiver of easyssf against the transmitter, in one process: the transmitter is the HTTP
//! client of the receiver, and the push handler of the receiver is what the transmitter pushes
//! to. After `SsfTransmitterReceiverTests` and `SsfSetRoundTripTests` of the Java library.

mod common;

use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use common::*;
use easyssf_core::event::subjects;
use easyssf_core::http::{SsfHttpClient, SsfHttpRequest, SsfHttpResponse};
use easyssf_core::{BoxError, SsfGenericEvent, SsfSubject};
use easyssf_receiver::SsfReceiver;
use easyssf_receiver::config::SsfReceiverConfig;
use easyssf_receiver::event::SsfEventContext;
use easyssf_receiver::push::SsfPushHandler;
use easyssf_test::eventually;
use easyssf_transmitter::{SsfDeadLetterCause, SsfOutboxStatus, SsfTransmitter, SsfTransmitterEndpoints};

/// Hands the pushes of the transmitter to the push handler of the receiver, once there is one.
#[derive(Clone, Default)]
struct PushToReceiver(Arc<OnceLock<SsfPushHandler>>);

#[async_trait]
impl SsfHttpClient for PushToReceiver {
    async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        let handler = self.0.get().ok_or("the receiver is not up")?;
        assert_eq!(request.header("Content-Type"), Some("application/secevent+jwt"));
        let body = request.body.clone().unwrap_or_default();
        let response = handler.handle(request.header("Authorization"), body.as_bytes()).await;
        Ok(SsfHttpResponse::new(response.status, response.body.unwrap_or_default()))
    }
}

#[derive(Clone, Default)]
struct Handled(Arc<Mutex<Vec<SsfEventContext>>>);

impl Handled {
    fn handler(&self) -> impl easyssf_receiver::event::SsfEventHandler {
        let handled = self.0.clone();
        move |context: SsfEventContext| {
            let handled = handled.clone();
            async move {
                handled.lock().unwrap().push(context);
                Ok(())
            }
        }
    }

    fn jtis(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .map(|context| context.event_token().jti().to_owned())
            .collect()
    }
}

fn receiver(endpoints: &SsfTransmitterEndpoints, handled: &Handled, delivery: &str) -> SsfReceiver {
    let config: SsfReceiverConfig = toml_config(delivery);
    SsfReceiver::builder(config)
        .http_client(endpoints.clone())
        .handler(handled.handler())
        .build()
        .unwrap()
}

/// The configuration of a receiver that manages its stream at the transmitter of the tests.
fn toml_config(delivery: &str) -> SsfReceiverConfig {
    let mut config = SsfReceiverConfig::for_transmitter(ISSUER);
    config.transmitter.transmitter_access_token = Some(TOKEN.to_owned());
    config.transmitter.stream.management = easyssf_receiver::config::SsfStreamManagement::Receiver;
    config.transmitter.stream.events_requested = vec!["CaepSessionRevoked".to_owned()];
    if delivery == "poll" {
        config.transmitter.delivery_method = easyssf_receiver::config::SsfDeliveryMethodConfig::Poll;
        config.transmitter.poll.interval = Duration::from_millis(50);
        config.transmitter.poll.initial_delay = Duration::ZERO;
    } else {
        config.transmitter.push.delivery_endpoint_url = Some("https://rx.example/ssf/push".parse().unwrap());
        config.transmitter.push.expected_auth_header = Some("Bearer push-secret".to_owned());
    }
    config
}

fn alice() -> SsfSubject {
    SsfSubject::from(Some(&subjects::complex(
        Some(subjects::iss_sub("https://idp.example", "alice")),
        Some(subjects::opaque("session-1")),
    )))
}

async fn registered(transmitter: &SsfTransmitter) -> String {
    eventually(Duration::from_secs(3), "the receiver registers its stream", || {
        !transmitter.event_streams().is_empty()
    })
    .await;
    transmitter.event_streams()[0].stream_id().to_owned()
}

#[tokio::test]
async fn receiver_registers_its_stream_polls_verifies_and_acknowledges() {
    let transmitter = transmitter();
    let endpoints = endpoints(&transmitter);
    let handled = Handled::default();
    let receiver = receiver(&endpoints, &handled, "poll");
    receiver.start();
    let stream_id = registered(&transmitter).await;
    let stream = transmitter.event_stream(&stream_id).unwrap();
    assert_eq!(stream.receiver(), RECEIVER);
    assert!(!stream.is_push());
    assert_eq!(
        stream.configuration().events_delivered(),
        [easyssf_core::event_types::CAEP_SESSION_REVOKED]
    );

    let event = SsfGenericEvent::of("CaepSessionRevoked", None).unwrap();
    let jtis = transmitter.publish(&event, &alice()).await.unwrap();
    eventually(Duration::from_secs(3), "the receiver handles the SET", || {
        handled.jtis() == jtis
    })
    .await;
    // signed by the transmitter, verified with its keys, with the subject as it was published
    let context = handled.0.lock().unwrap()[0].clone();
    assert_eq!(context.event_token().issuer(), ISSUER);
    assert_eq!(context.subject().session_id(), Some("session-1"));
    assert_eq!(context.subject().subject(), Some("alice"));
    // acknowledged: delivered, and not handed out again
    eventually(Duration::from_secs(3), "the receiver acknowledges the SET", || {
        transmitter.outbox_entries(&stream_id)[0].status == SsfOutboxStatus::Delivered
    })
    .await;
    // a transmitter speaks for its own issuer only: this one is not the issuer of the subject,
    // https://idp.example, and the receiver was not told that it is responsible for it, so its
    // event is handled and revokes no token of that issuer
    let claims = easyssf_receiver::revocation::SsfTokenClaims {
        issuer: Some("https://idp.example".to_owned()),
        subject: Some("alice".to_owned()),
        session_id: Some("session-1".to_owned()),
        issued_at: Some(std::time::SystemTime::now()),
    };
    assert!(!receiver.token_revocation_store().is_revoked(&claims).await.unwrap());
    assert_eq!(handled.jtis().len(), 1);

    // a verification the receiver asks for comes back with its state
    let of_the_receiver = receiver.transmitters().all()[0].clone();
    let verification = of_the_receiver.stream_verification().clone();
    verification
        .request_verification(of_the_receiver.stream_client().unwrap(), &stream_id)
        .await
        .unwrap();
    assert!(verification.is_pending());
    eventually(Duration::from_secs(3), "the verification event arrives", || {
        !verification.is_pending()
    })
    .await;
    receiver.shutdown().await;
}

#[tokio::test]
async fn transmitter_pushes_to_the_receiver_which_verifies_and_handles() {
    let push = PushToReceiver::default();
    let transmitter = SsfTransmitter::builder(settings(), easyssf_transmitter::JwtSsfSetSigner::generate())
        .http_client(push.clone())
        .build()
        .unwrap();
    let endpoints = endpoints(&transmitter);
    let handled = Handled::default();
    let receiver = receiver(&endpoints, &handled, "push");
    let _ = push.0.set(receiver.push_handler());
    receiver.start();
    transmitter.start();
    let stream_id = registered(&transmitter).await;
    assert!(transmitter.event_stream(&stream_id).unwrap().is_push());
    // the stream is known to the receiver, with its audience
    eventually(Duration::from_secs(3), "the receiver knows its stream", || {
        receiver.transmitters().all()[0].receiver_stream().stream_id().is_some()
    })
    .await;

    let event = SsfGenericEvent::of("CaepSessionRevoked", None).unwrap();
    let jtis = transmitter.publish(&event, &alice()).await.unwrap();
    eventually(Duration::from_secs(3), "the receiver handles the pushed SET", || {
        handled.jtis() == jtis
    })
    .await;
    eventually(Duration::from_secs(3), "the push is recorded", || {
        transmitter.outbox_entries(&stream_id)[0].status == SsfOutboxStatus::Delivered
    })
    .await;
    transmitter.stop().await;
    receiver.shutdown().await;
}

/// A SET the receiver refuses is reported to the transmitter, which does not send it again.
#[tokio::test]
async fn set_the_receiver_rejects_is_given_up_by_the_transmitter() {
    let transmitter = transmitter();
    let endpoints = endpoints(&transmitter);
    let handled = Handled::default();
    let mut config = toml_config("poll");
    // the receiver demands SETs that are no older than a second
    config.transmitter.set_validation.max_age = Some(Duration::from_secs(1));
    let receiver = SsfReceiver::builder(config)
        .http_client(endpoints.clone())
        .handler(handled.handler())
        .set_policy(|token: &easyssf_core::SsfEventToken| {
            // and none of a transaction it was told to refuse
            match token.txn() {
                Some("refused") => Err(easyssf_receiver::set::SsfSetVerificationError::rejected(
                    easyssf_receiver::set::SsfErrorCode::AccessDenied,
                    "not this transaction",
                )),
                _ => Ok(()),
            }
        })
        .build()
        .unwrap();
    receiver.start();
    let stream_id = registered(&transmitter).await;
    let event = SsfGenericEvent::of("CaepSessionRevoked", None).unwrap();
    let refused = easyssf_transmitter::SsfPublication::of(&event, &alice()).transaction_id("refused");
    transmitter.publish_with(refused).await.unwrap();
    let accepted = transmitter.publish(&event, &alice()).await.unwrap();
    eventually(Duration::from_secs(3), "the receiver reports the SET", || {
        transmitter.outbox_entries(&stream_id)[0].status == SsfOutboxStatus::DeadLetter
    })
    .await;
    let entry = transmitter.outbox_entries(&stream_id)[0].clone();
    assert_eq!(entry.dead_letter_cause, Some(SsfDeadLetterCause::ReceiverError));
    assert!(
        entry.last_error.as_deref().unwrap().contains("access_denied"),
        "{:?}",
        entry.last_error
    );
    eventually(Duration::from_secs(3), "the other SET is handled", || {
        handled.jtis() == accepted
    })
    .await;
    receiver.shutdown().await;
}
