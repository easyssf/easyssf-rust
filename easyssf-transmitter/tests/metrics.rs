//! What a transmitter tells its metrics. After `SsfTransmitterMetricsTests` of the Java library.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use easyssf_core::event::subjects;
use easyssf_core::http::SsfHttpResponse;
use easyssf_core::stream::{SsfStreamDelivery, SsfStreamRequest, SsfStreamState};
use easyssf_core::{SsfDeliveryMethod, SsfGenericEvent, SsfSubject};
use easyssf_transmitter::{
    JwtSsfSetSigner, SsfDeadLetterCause, SsfPublication, SsfPushOutcome, SsfSuppressReason, SsfTransmitter,
    SsfTransmitterMetrics, SsfTransmitterSettings,
};
use serde_json::Map;
use url::Url;

/// Writes down what it is told, one line each.
#[derive(Default)]
struct Recorded(Mutex<Vec<String>>);

impl Recorded {
    fn take(&self) -> Vec<String> {
        std::mem::take(&mut *self.0.lock().unwrap())
    }

    fn note(&self, line: String) {
        self.0.lock().unwrap().push(line);
    }
}

impl SsfTransmitterMetrics for Recorded {
    fn event_queued(&self, issuer: &str, receiver: &str, delivery: SsfDeliveryMethod, event_type: &str) {
        assert_eq!(issuer, ISSUER);
        let alias = easyssf_core::event_types::alias_of(event_type);
        self.note(format!("queued {receiver} {delivery:?} {alias}"));
    }

    fn event_suppressed(&self, _issuer: &str, receiver: &str, reason: SsfSuppressReason) {
        self.note(format!("suppressed {receiver} {}", reason.as_str()));
    }

    fn pushed(&self, _issuer: &str, receiver: Option<&str>, outcome: SsfPushOutcome, _duration: Duration) {
        self.note(format!("pushed {} {}", receiver.unwrap_or("-"), outcome.as_str()));
    }

    fn dead_lettered(
        &self,
        _issuer: &str,
        receiver: Option<&str>,
        delivery: SsfDeliveryMethod,
        cause: SsfDeadLetterCause,
    ) {
        self.note(format!(
            "dead {} {delivery:?} {}",
            receiver.unwrap_or("-"),
            cause.value()
        ));
    }

    fn polled(&self, _issuer: &str, receiver: &str, served: usize, acknowledged: usize, rejected: usize) {
        self.note(format!("polled {receiver} {served} {acknowledged} {rejected}"));
    }

    fn verification_requested(&self, _issuer: &str, receiver: &str) {
        self.note(format!("verification {receiver} sent"));
    }

    fn verification_refused(&self, _issuer: &str, receiver: &str) {
        self.note(format!("verification {receiver} rate_limited"));
    }
}

fn transmitter_with_metrics(
    settings: SsfTransmitterSettings,
    receiver: &PushReceiver,
) -> (SsfTransmitter, Arc<Recorded>) {
    let recorded = Arc::new(Recorded::default());
    let transmitter = SsfTransmitter::builder(settings, JwtSsfSetSigner::generate())
        .http_client(receiver.clone())
        .metrics(recorded.clone())
        .build()
        .unwrap();
    (transmitter, recorded)
}

fn alice() -> SsfSubject {
    SsfSubject::from(Some(&subjects::iss_sub("https://idp.example", "alice")))
}

fn request(delivery: SsfStreamDelivery, events: &[&str]) -> SsfStreamRequest {
    SsfStreamRequest::builder()
        .delivery(delivery)
        .events_requested(events)
        .unwrap()
}

#[tokio::test]
async fn publishing_and_polling_are_counted_by_receiver() {
    let (transmitter, recorded) = transmitter_with_metrics(
        SsfTransmitterSettings {
            min_verification_interval: Duration::from_secs(60),
            ..settings()
        },
        &PushReceiver::accepting(),
    );
    let polled = transmitter
        .create_stream("polls", &request(SsfStreamDelivery::poll(), &["CaepSessionRevoked"]))
        .await
        .unwrap();
    let stream_id = polled.stream_id().unwrap();
    let other = transmitter
        .create_stream("other", &request(SsfStreamDelivery::poll(), &["CaepCredentialChange"]))
        .await
        .unwrap();
    let disabled = transmitter
        .create_stream("disabled", &request(SsfStreamDelivery::poll(), &["CaepSessionRevoked"]))
        .await
        .unwrap();
    transmitter
        .set_stream_status(disabled.stream_id().unwrap(), SsfStreamState::Disabled, None)
        .await
        .unwrap();
    // the receiver left alice out
    transmitter
        .remove_subject("other", other.stream_id(), alice().raw())
        .await
        .unwrap();
    recorded.take();

    let revoked = SsfGenericEvent::builder("CaepSessionRevoked").build();
    let once = SsfPublication::of(&revoked, &alice()).idempotency_key("logout-1");
    transmitter.publish_with(once.clone()).await.unwrap();
    assert_eq!(
        recorded.take(),
        [
            "suppressed other event_not_requested",
            "suppressed disabled stream_disabled",
            "queued polls Poll CaepSessionRevoked",
        ]
    );
    // again under the same key: the stream has its SET from then
    transmitter.publish_with(once).await.unwrap();
    assert!(recorded.take().contains(&"suppressed polls duplicate".to_owned()));
    let change = SsfGenericEvent::builder("CaepCredentialChange").build();
    transmitter.publish(&change, &alice()).await.unwrap();
    assert!(recorded.take().contains(&"suppressed other subject".to_owned()));

    // fetched, then acknowledged and reported
    let answer = transmitter.poll("polls", stream_id, &Map::new()).await.unwrap();
    let jti = answer["sets"].as_object().unwrap().keys().next().unwrap().clone();
    assert_eq!(recorded.take(), ["polled polls 1 0 0"]);
    transmitter.publish(&revoked, &alice()).await.unwrap();
    let second = transmitter.outbox_entries(stream_id).await.unwrap()[1].jti.clone();
    recorded.take();
    let settle =
        object(serde_json::json!({ "ack": [jti, "nothing"], "setErrs": { second: { "err": "invalid_key" } } }));
    transmitter.poll("polls", stream_id, &settle).await.unwrap();
    assert_eq!(
        recorded.take(),
        ["dead polls Poll RECEIVER_ERROR", "polled polls 0 1 1"]
    );

    // a verification, and one that comes too soon
    transmitter
        .request_verification("polls", Some(stream_id), Some("s"))
        .await
        .unwrap();
    assert!(
        transmitter
            .request_verification("polls", Some(stream_id), Some("s"))
            .await
            .is_err()
    );
    assert_eq!(
        recorded.take(),
        [
            "queued polls Poll SsfStreamVerification",
            "verification polls sent",
            "verification polls rate_limited",
        ]
    );
}

#[tokio::test]
async fn pushes_are_counted_by_what_became_of_them() {
    let clock = TestClock::new();
    let receiver = PushReceiver::default().respond(SsfHttpResponse::new(503, "").with_header("Retry-After", "30"));
    let settings = SsfTransmitterSettings {
        clock: clock.clock(),
        ..settings()
    };
    let (transmitter, recorded) = transmitter_with_metrics(settings, &receiver);
    let delivery = SsfStreamDelivery::push(&Url::parse("https://rx.example/ssf/push").unwrap()).unwrap();
    transmitter
        .create_stream(RECEIVER, &request(delivery, &["CaepSessionRevoked"]))
        .await
        .unwrap();
    let revoked = SsfGenericEvent::builder("CaepSessionRevoked").build();
    transmitter.publish(&revoked, &alice()).await.unwrap();
    recorded.take();

    let drain = async |answer: Option<SsfHttpResponse>, advance: u64| {
        if let Some(answer) = answer {
            receiver.then(answer);
        }
        clock.advance(Duration::from_secs(advance));
        transmitter.drain_now().await;
        recorded.take()
    };
    assert_eq!(drain(None, 0).await, [format!("pushed {RECEIVER} deferred")]);
    assert_eq!(
        drain(Some(SsfHttpResponse::new(500, "")), 31).await,
        [format!("pushed {RECEIVER} retry")]
    );
    assert_eq!(
        drain(Some(SsfHttpResponse::new(400, r#"{"err":"invalid_request"}"#)), 3600).await,
        [
            format!("pushed {RECEIVER} refused"),
            format!("dead {RECEIVER} Push REFUSED")
        ]
    );
    transmitter.publish(&revoked, &alice()).await.unwrap();
    recorded.take();
    assert_eq!(
        drain(Some(SsfHttpResponse::new(202, "")), 0).await,
        [format!("pushed {RECEIVER} delivered")]
    );
}
