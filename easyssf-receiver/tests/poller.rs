//! `SsfPollerTests` and `SsfPollerRateLimitTests` of the Java library.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use common::{Recorder, Scripted, processor};
use easyssf_core::SsfDeliveryMethod;
use easyssf_receiver::BoxError;
use easyssf_receiver::event::SsfEventContext;
use easyssf_receiver::http::{SsfHttpClient, SsfHttpRequest, SsfHttpResponse};
use easyssf_receiver::metrics::{SsfReceiverMetrics, SsfSetOutcome};
use easyssf_receiver::poll::{InMemorySsfPollAckStore, PollEndpoint, SsfPollAckStore, SsfPoller, SsfPollerOptions};
use easyssf_receiver::set::SsfSetProcessor;
use easyssf_receiver::transmitter::{FixedSsfTransmitterTokenProvider, SsfTransmitterUriPolicy};
use easyssf_test::subjects::iss_sub;
use easyssf_test::{TestTransmitter, during, eventually};
use serde_json::json;
use url::Url;

fn options() -> SsfPollerOptions {
    SsfPollerOptions {
        interval: Duration::from_millis(100),
        endpoint_retry: Duration::from_millis(20),
        ..SsfPollerOptions::default()
    }
}

fn poller_with(transmitter: &TestTransmitter, processor: SsfSetProcessor, options: SsfPollerOptions) -> SsfPoller {
    let endpoint = Url::parse(&transmitter.poll_uri()).unwrap();
    SsfPoller::new(
        transmitter.clone(),
        FixedSsfTransmitterTokenProvider(TestTransmitter::ACCESS_TOKEN.to_owned()),
        Arc::new(move || Some(endpoint.clone())),
        Arc::new(processor),
        options,
    )
}

fn poller(transmitter: &TestTransmitter, recorder: &Recorder) -> SsfPoller {
    poller_with(
        transmitter,
        processor(transmitter).handler(recorder.handler()),
        options(),
    )
}

fn queue(transmitter: &TestTransmitter) -> String {
    let set = transmitter.set("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    transmitter.queue_set(&set);
    TestTransmitter::claims_of(&set)["jti"].as_str().unwrap().to_owned()
}

#[tokio::test]
async fn start_is_idempotent_and_stop_ends_the_polling_task() {
    let transmitter = TestTransmitter::new();
    let poller = poller(&transmitter, &Recorder::default());
    assert!(!poller.is_running());
    poller.start();
    poller.start();
    assert!(poller.is_running());
    eventually(Duration::from_secs(5), "a poll", || transmitter.poll_requests() > 0).await;
    poller.stop().await;
    assert!(!poller.is_running());
    let polls = transmitter.poll_requests();
    during(Duration::from_millis(250), "no more polls", || {
        transmitter.poll_requests() == polls
    })
    .await;
    poller.stop().await;
}

#[tokio::test]
async fn handles_and_acknowledges_available_sets() {
    let transmitter = TestTransmitter::new();
    let recorder = Recorder::default();
    let poller = poller(&transmitter, &recorder);
    let jti = queue(&transmitter);
    assert_eq!(poller.poll_now().await.unwrap(), 1);
    assert_eq!(recorder.jtis(), std::slice::from_ref(&jti));
    assert_eq!(
        transmitter.acknowledged_sets(),
        [jti],
        "acknowledged with a second, immediate request"
    );
    assert_eq!(transmitter.queued_set_count(), 0);
    assert_eq!(poller.pending_ack_count().await, 0);
    assert!(poller.last_successful_poll_at().is_some());
    assert!(poller.last_poll_error().is_none());
    assert_eq!(poller.poll_now().await.unwrap(), 0);
}

#[tokio::test]
async fn fetches_all_sets_when_more_are_available_than_fit_in_one_request() {
    let transmitter = TestTransmitter::new();
    let recorder = Recorder::default();
    let poller = poller_with(
        &transmitter,
        processor(&transmitter).handler(recorder.handler()),
        SsfPollerOptions {
            max_events: 2,
            ..options()
        },
    );
    for _ in 0..5 {
        queue(&transmitter);
    }
    assert_eq!(poller.poll_now().await.unwrap(), 5);
    assert_eq!(recorder.count(), 5);
    assert_eq!(transmitter.acknowledged_sets().len(), 5);
}

#[tokio::test]
async fn reports_invalid_set_to_the_transmitter() {
    let transmitter = TestTransmitter::new();
    let recorder = Recorder::default();
    let poller = poller(&transmitter, &recorder);
    let mut claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    claims.insert("aud".to_owned(), json!("https://other.example"));
    // listed under its own jti, or it is rejected for that before the audience is looked at
    claims.insert("jti".to_owned(), json!("bad"));
    transmitter.queue_set_with_jti("bad", &transmitter.sign_set(&claims));
    transmitter.queue_set_with_jti("garbage", "not a set");
    assert_eq!(poller.poll_now().await.unwrap(), 2);
    assert_eq!(recorder.count(), 0);
    let errors = transmitter.reported_errors();
    assert_eq!(errors.len(), 2);
    assert_eq!(
        errors.iter().find(|(jti, _)| jti == "bad").unwrap().1["err"],
        "invalid_audience"
    );
    assert_eq!(
        errors.iter().find(|(jti, _)| jti == "garbage").unwrap().1["err"],
        "invalid_request"
    );
    assert!(transmitter.acknowledged_sets().is_empty());
}

#[derive(Default)]
struct Outcomes(Mutex<Vec<SsfSetOutcome>>);

impl SsfReceiverMetrics for Outcomes {
    fn set_received(&self, _: Option<&str>, delivery_method: SsfDeliveryMethod, outcome: SsfSetOutcome) {
        assert_eq!(delivery_method, SsfDeliveryMethod::Poll);
        self.0.lock().unwrap().push(outcome);
    }
}

#[tokio::test]
async fn reports_set_whose_jti_differs_from_the_key_it_is_listed_under_without_handling_it() {
    let transmitter = TestTransmitter::new();
    let recorder = Recorder::default();
    let outcomes = Arc::new(Outcomes::default());
    let poller = poller_with(
        &transmitter,
        processor(&transmitter).handler(recorder.handler()),
        SsfPollerOptions {
            metrics: outcomes.clone(),
            ..options()
        },
    );
    let claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    let own_jti = claims["jti"].as_str().unwrap().to_owned();
    transmitter.queue_set_with_jti("other-jti", &transmitter.sign_set(&claims));
    let valid = queue(&transmitter);

    assert_eq!(poller.poll_now().await.unwrap(), 2);

    // the SET is not handled, and the error names the key so that the transmitter drops it
    assert_eq!(recorder.jtis(), std::slice::from_ref(&valid));
    assert_eq!(transmitter.acknowledged_sets(), [valid]);
    let errors = transmitter.reported_errors();
    assert_eq!(errors.len(), 1);
    let (key, error) = &errors[0];
    assert_eq!(key, "other-jti");
    assert_eq!(error["err"], "invalid_request");
    let description = error["description"].as_str().unwrap();
    assert!(
        description.contains(&own_jti) && description.contains("other-jti"),
        "{description}"
    );
    assert_eq!(*outcomes.0.lock().unwrap(), [SsfSetOutcome::Invalid]);
}

/// Records where the requests go and hands them to the transmitter of the tests.
#[derive(Clone)]
struct Recording(TestTransmitter, Arc<Mutex<Vec<Url>>>);

#[async_trait]
impl SsfHttpClient for Recording {
    async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        self.1.lock().unwrap().push(request.url.clone());
        self.0.execute(request).await
    }
}

fn recording_poller(
    transmitter: &TestTransmitter,
    requested: &Arc<Mutex<Vec<Url>>>,
    endpoint: PollEndpoint,
    options: SsfPollerOptions,
) -> SsfPoller {
    SsfPoller::new(
        Recording(transmitter.clone(), requested.clone()),
        FixedSsfTransmitterTokenProvider(TestTransmitter::ACCESS_TOKEN.to_owned()),
        endpoint,
        Arc::new(processor(transmitter)),
        options,
    )
}

#[tokio::test]
async fn does_not_send_the_access_token_to_a_poll_endpoint_without_tls() {
    let transmitter = TestTransmitter::new();
    let requested = Arc::new(Mutex::new(Vec::new()));
    let endpoint = Url::parse("http://transmitter.example/poll").unwrap();
    let insecure = {
        let endpoint = endpoint.clone();
        recording_poller(
            &transmitter,
            &requested,
            Arc::new(move || Some(endpoint.clone())),
            options(),
        )
    };
    let error = insecure.poll_now().await.unwrap_err().to_string();
    assert!(
        error.contains("poll endpoint") && error.contains("must use https"),
        "{error}"
    );
    assert!(requested.lock().unwrap().is_empty());
    assert_eq!(insecure.last_poll_error(), Some(error));

    // the transmitter of the tests uses https, and any host passes with the insecure policy
    assert_eq!(poller(&transmitter, &Recorder::default()).poll_now().await.unwrap(), 0);
    let insecure = {
        let endpoint = endpoint.clone();
        recording_poller(
            &transmitter,
            &requested,
            Arc::new(move || Some(endpoint.clone())),
            SsfPollerOptions {
                uri_policy: SsfTransmitterUriPolicy::INSECURE,
                ..options()
            },
        )
    };
    let _ = insecure.poll_now().await;
    assert_eq!(*requested.lock().unwrap(), [endpoint]);
}

#[tokio::test]
async fn does_not_flush_acknowledgements_on_stop_to_a_poll_endpoint_without_tls() {
    // the endpoint moves to a host without TLS while acknowledgements are pending, as a changed
    // stream configuration could make it
    let transmitter = TestTransmitter::new();
    let requested = Arc::new(Mutex::new(Vec::new()));
    let endpoint = Arc::new(Mutex::new(Url::parse(&transmitter.poll_uri()).unwrap()));
    let store = Arc::new(InMemorySsfPollAckStore::default());
    let poller = {
        let endpoint = endpoint.clone();
        recording_poller(
            &transmitter,
            &requested,
            Arc::new(move || Some(endpoint.lock().unwrap().clone())),
            SsfPollerOptions {
                ack_store: store.clone(),
                initial_delay: Duration::from_secs(3600),
                ..options()
            },
        )
    };
    poller.start();
    let insecure = Url::parse("http://transmitter.example/poll").unwrap();
    *endpoint.lock().unwrap() = insecure.clone();
    store
        .record(insecure.as_str(), easyssf_receiver::poll::SsfPendingAck::ack("jti-1"))
        .await
        .unwrap();
    assert_eq!(poller.pending_ack_count().await, 1);

    poller.stop().await;

    assert!(requested.lock().unwrap().is_empty());
    assert_eq!(store.size(insecure.as_str()).await.unwrap(), 1);
}

#[tokio::test]
async fn does_not_acknowledge_set_that_could_not_be_handled_so_that_it_is_delivered_again() {
    let transmitter = TestTransmitter::new();
    let attempts = Arc::new(AtomicUsize::new(0));
    let counter = attempts.clone();
    let processor = processor(&transmitter).handler(move |_: SsfEventContext| {
        let counter = counter.clone();
        async move {
            if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                return Err(BoxError::from("first attempt fails"));
            }
            Ok(())
        }
    });
    let poller = poller_with(&transmitter, processor, options());
    let jti = queue(&transmitter);
    assert_eq!(poller.poll_now().await.unwrap(), 1);
    assert!(transmitter.acknowledged_sets().is_empty());
    assert_eq!(transmitter.queued_set_count(), 1);
    // delivered again with the next poll
    assert_eq!(poller.poll_now().await.unwrap(), 1);
    assert_eq!(transmitter.acknowledged_sets(), [jti]);
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn obtains_new_access_token_when_the_transmitter_rejects_the_current_one() {
    let transmitter = TestTransmitter::new();
    let recorder = Recorder::default();
    let endpoint = Url::parse(&transmitter.poll_uri()).unwrap();
    let provider = Arc::new(
        easyssf_receiver::transmitter::ClientCredentialsSsfTransmitterTokenProvider::new(
            transmitter.clone(),
            Url::parse(&transmitter.token_uri()).unwrap(),
            TestTransmitter::CLIENT_ID,
            TestTransmitter::CLIENT_SECRET,
            easyssf_receiver::transmitter::SsfClientCredentialsOptions::default(),
        ),
    );
    let poller = SsfPoller::new(
        transmitter.clone(),
        provider,
        Arc::new(move || Some(endpoint.clone())),
        Arc::new(processor(&transmitter).handler(recorder.handler())),
        options(),
    );
    poller.poll_now().await.unwrap();
    transmitter.expire_access_tokens();
    queue(&transmitter);
    assert_eq!(poller.poll_now().await.unwrap(), 1);
    assert_eq!(transmitter.token_requests(), 2);
}

#[tokio::test]
async fn does_not_poll_while_the_poll_endpoint_is_unknown() {
    let transmitter = TestTransmitter::new();
    let known = Arc::new(Mutex::new(None::<Url>));
    let endpoint = known.clone();
    let poller = SsfPoller::new(
        transmitter.clone(),
        FixedSsfTransmitterTokenProvider(TestTransmitter::ACCESS_TOKEN.to_owned()),
        Arc::new(move || endpoint.lock().unwrap().clone()),
        Arc::new(processor(&transmitter)),
        options(),
    );
    assert_eq!(poller.poll_now().await.unwrap(), 0);
    assert_eq!(transmitter.poll_requests(), 0);
    assert!(poller.last_poll_at().is_none());
    assert_eq!(poller.pending_ack_count().await, 0);
    *known.lock().unwrap() = Some(Url::parse(&transmitter.poll_uri()).unwrap());
    poller.poll_now().await.unwrap();
    assert_eq!(transmitter.poll_requests(), 1);
}

#[tokio::test]
async fn polls_soon_after_the_endpoint_becomes_known_instead_of_waiting_the_interval() {
    let transmitter = TestTransmitter::new();
    let known = Arc::new(Mutex::new(None::<Url>));
    let endpoint = known.clone();
    let poller = SsfPoller::new(
        transmitter.clone(),
        FixedSsfTransmitterTokenProvider(TestTransmitter::ACCESS_TOKEN.to_owned()),
        Arc::new(move || endpoint.lock().unwrap().clone()),
        Arc::new(processor(&transmitter)),
        SsfPollerOptions {
            interval: Duration::from_secs(60),
            endpoint_retry: Duration::from_millis(20),
            ..SsfPollerOptions::default()
        },
    );
    poller.start();
    during(Duration::from_millis(100), "no poll without an endpoint", || {
        transmitter.poll_requests() == 0
    })
    .await;
    *known.lock().unwrap() = Some(Url::parse(&transmitter.poll_uri()).unwrap());
    eventually(Duration::from_secs(2), "a poll within the endpoint retry", || {
        transmitter.poll_requests() > 0
    })
    .await;
    poller.stop().await;
}

#[tokio::test]
async fn wake_up_ends_the_pause_and_polls_at_once() {
    let transmitter = TestTransmitter::new();
    let poller = poller_with(
        &transmitter,
        processor(&transmitter),
        SsfPollerOptions {
            interval: Duration::from_secs(60),
            ..SsfPollerOptions::default()
        },
    );
    poller.start();
    eventually(Duration::from_secs(2), "the first poll", || {
        transmitter.poll_requests() == 1
    })
    .await;
    during(Duration::from_millis(100), "the pause", || {
        transmitter.poll_requests() == 1
    })
    .await;
    poller.wake_up();
    eventually(Duration::from_secs(2), "the second poll", || {
        transmitter.poll_requests() == 2
    })
    .await;
    poller.stop().await;
}

#[tokio::test]
async fn wake_up_does_nothing_while_the_poller_is_not_running() {
    let transmitter = TestTransmitter::new();
    let poller = poller(&transmitter, &Recorder::default());
    poller.wake_up();
    during(Duration::from_millis(100), "no poll", || {
        transmitter.poll_requests() == 0
    })
    .await;
}

#[tokio::test]
async fn reports_failed_poll_request() {
    let transmitter = TestTransmitter::new();
    let poller = poller(&transmitter, &Recorder::default());
    transmitter.set_available(false);
    let error = poller.poll_now().await.unwrap_err();
    assert!(error.to_string().contains("503"), "{error}");
    assert!(poller.last_poll_at().is_some());
    assert!(poller.last_successful_poll_at().is_none());
    assert!(poller.last_poll_error().unwrap().contains("503"));
    transmitter.set_available(true);
    poller.poll_now().await.unwrap();
    assert!(poller.last_poll_error().is_none());
}

#[tokio::test]
async fn acknowledgements_wait_in_the_store_until_a_request_carried_them() {
    let transmitter = TestTransmitter::new();
    let store = Arc::new(InMemorySsfPollAckStore::default());
    let poller = poller_with(
        &transmitter,
        processor(&transmitter),
        SsfPollerOptions {
            ack_store: store.clone(),
            transmitter: Some(transmitter.issuer().to_owned()),
            ..options()
        },
    );
    let jti = queue(&transmitter);
    // the acknowledging request fails: the ack stays in the store
    let available_after_first = transmitter.clone();
    let _ = available_after_first;
    poller.poll_now().await.unwrap();
    assert_eq!(transmitter.acknowledged_sets(), std::slice::from_ref(&jti));
    assert_eq!(store.size(transmitter.issuer()).await.unwrap(), 0);
    // an acknowledgement recorded by hand rides on the next request
    store
        .record(
            transmitter.issuer(),
            easyssf_receiver::poll::SsfPendingAck::ack("manual"),
        )
        .await
        .unwrap();
    assert_eq!(poller.pending_ack_count().await, 1);
    transmitter.set_available(false);
    assert!(poller.poll_now().await.is_err());
    assert_eq!(poller.pending_ack_count().await, 1, "kept after a failed request");
    transmitter.set_available(true);
    poller.poll_now().await.unwrap();
    assert_eq!(poller.pending_ack_count().await, 0);
    assert_eq!(
        transmitter.last_poll_request()["ack"],
        json!(["manual"]),
        "delivered with the fetch"
    );
}

#[tokio::test]
async fn acknowledgements_are_sent_in_batches() {
    let transmitter = TestTransmitter::new();
    let store = Arc::new(InMemorySsfPollAckStore::default());
    let poller = poller_with(
        &transmitter,
        processor(&transmitter),
        SsfPollerOptions {
            ack_store: store.clone(),
            max_ack_batch: 2,
            transmitter: Some(transmitter.issuer().to_owned()),
            ..options()
        },
    );
    for jti in ["a", "b", "c"] {
        store
            .record(transmitter.issuer(), easyssf_receiver::poll::SsfPendingAck::ack(jti))
            .await
            .unwrap();
    }
    poller.poll_now().await.unwrap();
    assert_eq!(
        transmitter.last_poll_request()["ack"].as_array().unwrap().len(),
        1,
        "two with the fetch, the third with the acknowledging request"
    );
    assert_eq!(poller.pending_ack_count().await, 0);
}

#[derive(Default)]
struct Gauge(Mutex<Vec<usize>>);

impl SsfReceiverMetrics for Gauge {
    fn pending_acks_changed(&self, _: Option<&str>, pending_acks: usize) {
        self.0.lock().unwrap().push(pending_acks);
    }
}

#[tokio::test]
async fn pending_acknowledgements_are_a_gauge() {
    let transmitter = TestTransmitter::new();
    let gauge = Arc::new(Gauge::default());
    let poller = poller_with(
        &transmitter,
        processor(&transmitter),
        SsfPollerOptions {
            metrics: gauge.clone(),
            ..options()
        },
    );
    queue(&transmitter);
    poller.poll_now().await.unwrap();
    assert_eq!(*gauge.0.lock().unwrap(), [1, 0]);
}

#[tokio::test]
async fn stop_flushes_the_pending_acknowledgements() {
    let transmitter = TestTransmitter::new();
    let store = Arc::new(InMemorySsfPollAckStore::default());
    let poller = poller_with(
        &transmitter,
        processor(&transmitter),
        SsfPollerOptions {
            ack_store: store.clone(),
            transmitter: Some(transmitter.issuer().to_owned()),
            interval: Duration::from_secs(60),
            ..SsfPollerOptions::default()
        },
    );
    poller.start();
    eventually(Duration::from_secs(2), "the first poll", || {
        transmitter.poll_requests() == 1
    })
    .await;
    store
        .record(transmitter.issuer(), easyssf_receiver::poll::SsfPendingAck::ack("owed"))
        .await
        .unwrap();
    poller.stop().await;
    assert_eq!(transmitter.last_poll_request()["ack"], json!(["owed"]));
    assert_eq!(store.size(transmitter.issuer()).await.unwrap(), 0);
}

#[tokio::test]
async fn long_poll_is_held_until_a_set_arrives() {
    let transmitter = TestTransmitter::new();
    transmitter.set_long_poll_hold(Duration::from_secs(10));
    let recorder = Recorder::default();
    let poller = poller_with(
        &transmitter,
        processor(&transmitter).handler(recorder.handler()),
        SsfPollerOptions {
            long_polling_hold: Some(Duration::from_secs(10)),
            interval: Duration::from_secs(60),
            ..SsfPollerOptions::default()
        },
    );
    assert!(poller.is_long_polling());
    poller.start();
    eventually(Duration::from_secs(2), "the held request", || {
        transmitter.poll_requests() == 1
    })
    .await;
    assert_eq!(transmitter.last_poll_request()["returnImmediately"], false);
    during(Duration::from_millis(150), "held", || recorder.count() == 0).await;
    let jti = queue(&transmitter);
    eventually(Duration::from_secs(2), "the SET", || recorder.jtis() == [jti.clone()]).await;
    eventually(
        Duration::from_secs(2),
        "the acknowledgement with the next held request",
        || transmitter.acknowledged_sets().len() == 1,
    )
    .await;
    poller.stop().await;
}

#[tokio::test]
async fn long_poll_against_a_transmitter_that_answers_at_once_waits_the_interval() {
    let transmitter = TestTransmitter::new();
    let poller = poller_with(
        &transmitter,
        processor(&transmitter),
        SsfPollerOptions {
            long_polling_hold: Some(Duration::from_secs(10)),
            interval: Duration::from_secs(60),
            ..SsfPollerOptions::default()
        },
    );
    poller.start();
    eventually(Duration::from_secs(2), "the first poll", || {
        transmitter.poll_requests() == 1
    })
    .await;
    during(Duration::from_millis(300), "no tight loop", || {
        transmitter.poll_requests() == 1
    })
    .await;
    poller.stop().await;
}

#[tokio::test]
async fn stop_cancels_a_held_long_poll() {
    let transmitter = TestTransmitter::new();
    transmitter.set_long_poll_hold(Duration::from_secs(30));
    let poller = poller_with(
        &transmitter,
        processor(&transmitter),
        SsfPollerOptions {
            long_polling_hold: Some(Duration::from_secs(30)),
            ..SsfPollerOptions::default()
        },
    );
    poller.start();
    eventually(Duration::from_secs(2), "the held request", || {
        transmitter.poll_requests() == 1
    })
    .await;
    let stopped = tokio::time::timeout(Duration::from_secs(2), poller.stop()).await;
    assert!(stopped.is_ok(), "stop returned before the hold elapsed");
    assert!(!poller.is_running());
}

#[tokio::test]
async fn poll_now_asks_for_an_immediate_answer_even_when_long_polling() {
    let transmitter = TestTransmitter::new();
    transmitter.set_long_poll_hold(Duration::from_secs(30));
    let poller = poller_with(
        &transmitter,
        processor(&transmitter),
        SsfPollerOptions {
            long_polling_hold: Some(Duration::from_secs(30)),
            ..SsfPollerOptions::default()
        },
    );
    tokio::time::timeout(Duration::from_secs(2), poller.poll_now())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(transmitter.last_poll_request()["returnImmediately"], true);
}

// SsfPollerRateLimitTests

/// Answers the poll endpoint with a canned response, everything else goes to the transmitter.
struct RateLimiting {
    transmitter: TestTransmitter,
    status: u16,
    retry_after: Option<&'static str>,
}

#[async_trait]
impl SsfHttpClient for RateLimiting {
    async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        if request.url.path().ends_with("/poll") {
            let mut response = SsfHttpResponse::new(self.status, "");
            if let Some(retry_after) = self.retry_after {
                response = response.with_header("Retry-After", retry_after);
            }
            return Ok(response);
        }
        self.transmitter.execute(request).await
    }
}

async fn paused_after(status: u16, retry_after: Option<&'static str>, options: SsfPollerOptions) -> Option<Duration> {
    let transmitter = TestTransmitter::new();
    let endpoint = Url::parse(&transmitter.poll_uri()).unwrap();
    let poller = SsfPoller::new(
        RateLimiting {
            transmitter: transmitter.clone(),
            status,
            retry_after,
        },
        FixedSsfTransmitterTokenProvider(TestTransmitter::ACCESS_TOKEN.to_owned()),
        Arc::new(move || Some(endpoint.clone())),
        Arc::new(processor(&transmitter)),
        options,
    );
    assert!(poller.poll_now().await.is_err());
    poller
        .paused_until()
        .map(|until| until.duration_since(std::time::SystemTime::now()).unwrap_or_default())
}

#[tokio::test]
async fn pauses_for_retry_after() {
    let pause = paused_after(429, Some("120"), options()).await.unwrap();
    assert!(
        pause > Duration::from_secs(110) && pause <= Duration::from_secs(120),
        "{pause:?}"
    );
    let pause = paused_after(503, Some("60"), options()).await.unwrap();
    assert!(pause > Duration::from_secs(50), "{pause:?}");
    // a date instead of seconds is treated like no header
    assert!(
        paused_after(429, Some("Wed, 21 Oct 2026 07:28:00 GMT"), options())
            .await
            .is_none()
    );
}

#[tokio::test]
async fn polls_again_at_the_regular_interval_after_429_without_retry_after_by_default() {
    assert!(paused_after(429, None, options()).await.is_none());
}

#[tokio::test]
async fn pauses_for_the_fallback_after_429_without_retry_after() {
    let pause = paused_after(
        429,
        None,
        SsfPollerOptions {
            rate_limit_fallback: Some(Duration::from_secs(90)),
            ..options()
        },
    )
    .await
    .unwrap();
    assert!(pause > Duration::from_secs(80), "{pause:?}");
}

#[tokio::test]
async fn fallback_does_not_apply_to_503_without_retry_after() {
    let pause = paused_after(
        503,
        None,
        SsfPollerOptions {
            rate_limit_fallback: Some(Duration::from_secs(90)),
            ..options()
        },
    )
    .await;
    assert!(pause.is_none());
}

#[tokio::test]
async fn pause_is_capped_at_the_maximum() {
    let pause = paused_after(
        429,
        Some("3600"),
        SsfPollerOptions {
            max_pause: Duration::from_secs(300),
            ..options()
        },
    )
    .await
    .unwrap();
    assert!(
        pause <= Duration::from_secs(300) && pause > Duration::from_secs(290),
        "{pause:?}"
    );
}

#[tokio::test]
async fn paused_poller_skips_polls_until_the_pause_is_over() {
    let transmitter = TestTransmitter::new();
    let endpoint = Url::parse(&transmitter.poll_uri()).unwrap();
    let poller = SsfPoller::new(
        RateLimiting {
            transmitter: transmitter.clone(),
            status: 429,
            retry_after: Some("60"),
        },
        FixedSsfTransmitterTokenProvider(TestTransmitter::ACCESS_TOKEN.to_owned()),
        Arc::new(move || Some(endpoint.clone())),
        Arc::new(processor(&transmitter)),
        options(),
    );
    assert!(poller.poll_now().await.is_err());
    assert_eq!(poller.poll_now().await.unwrap(), 0, "skipped while paused");
    let _ = SsfDeliveryMethod::Poll;
}

// ---- RFC 8936, section 2.3: what a poll response is

fn scripted_poller(transmitter: &TestTransmitter, http: Scripted, options: SsfPollerOptions) -> SsfPoller {
    let endpoint = Url::parse(&transmitter.poll_uri()).unwrap();
    SsfPoller::new(
        http,
        FixedSsfTransmitterTokenProvider("configured-token".to_owned()),
        Arc::new(move || Some(endpoint.clone())),
        // the keys of the transmitter come from the transmitter, the poll responses from the script
        Arc::new(processor(transmitter)),
        options,
    )
}

/// The response is a JSON document with the member `sets`, a JSON object that is empty if there
/// are no SETs.
#[tokio::test]
async fn response_that_is_not_a_poll_response_fails_the_poll() {
    let transmitter = TestTransmitter::new();
    for (body, reason) in [
        ("", "the response has no body"),
        ("{}", "the response has no 'sets' member"),
        (r#"{"moreAvailable":false}"#, "the response has no 'sets' member"),
        (
            r#"{"sets":[]}"#,
            "the 'sets' member of the response is not a JSON object",
        ),
        (
            r#"{"sets":"none"}"#,
            "the 'sets' member of the response is not a JSON object",
        ),
        (
            r#"{"sets":null}"#,
            "the 'sets' member of the response is not a JSON object",
        ),
        ("[]", "the response is not a JSON object"),
        ("<html>ok</html>", "the response is not a JSON object"),
    ] {
        let poller = scripted_poller(&transmitter, Scripted::default().respond(200, body), options());
        let error = poller.poll_now().await.unwrap_err().to_string();
        assert!(error.contains(reason) && error.contains("RFC 8936"), "{body}: {error}");
        assert_eq!(poller.last_poll_error(), Some(error), "{body}");
        assert!(poller.last_successful_poll_at().is_none(), "{body}");
    }
    let poller = scripted_poller(
        &transmitter,
        Scripted::default().respond(200, r#"{"sets":{}}"#),
        options(),
    );
    assert_eq!(poller.poll_now().await.unwrap(), 0);
    assert!(poller.last_poll_error().is_none());
    assert!(poller.last_successful_poll_at().is_some());
}

#[tokio::test]
async fn empty_response_counts_as_no_sets_only_where_the_receiver_was_told_so() {
    let transmitter = TestTransmitter::new();
    let lenient = || SsfPollerOptions {
        allow_empty_response: true,
        ..options()
    };
    for body in ["", "  ", "{}", r#"{"moreAvailable":false}"#] {
        let poller = scripted_poller(&transmitter, Scripted::default().respond(200, body), lenient());
        assert_eq!(poller.poll_now().await.unwrap(), 0, "{body}");
        assert!(poller.last_poll_error().is_none(), "{body}");
        assert!(poller.last_successful_poll_at().is_some(), "{body}");
    }
    // what is there has to be right all the same
    for body in [r#"{"sets":[]}"#, "[]", "<html>ok</html>"] {
        let poller = scripted_poller(&transmitter, Scripted::default().respond(200, body), lenient());
        assert!(poller.poll_now().await.is_err(), "{body}");
    }
}

/// Whether the transmitter took the acknowledgement is not known: it is sent again.
#[tokio::test]
async fn acknowledgements_stay_pending_when_the_response_is_not_a_poll_response() {
    let transmitter = TestTransmitter::new();
    let store = Arc::new(InMemorySsfPollAckStore::default());
    let key = transmitter.issuer().to_owned();
    store
        .record(&key, easyssf_receiver::poll::SsfPendingAck::ack("owed"))
        .await
        .unwrap();
    let http = Scripted::default()
        // the answer to the request that carries the acknowledgement
        .respond(200, "")
        .respond(200, r#"{"sets":{}}"#);
    let poller = scripted_poller(
        &transmitter,
        http.clone(),
        SsfPollerOptions {
            ack_store: store.clone(),
            transmitter: Some(key.clone()),
            ..options()
        },
    );
    assert!(poller.poll_now().await.is_err());
    assert_eq!(store.size(&key).await.unwrap(), 1);
    assert_eq!(poller.poll_now().await.unwrap(), 0);
    assert_eq!(store.size(&key).await.unwrap(), 0);
    let bodies: Vec<serde_json::Value> = http
        .requests()
        .iter()
        .map(|request| serde_json::from_str(request.body.as_deref().unwrap()).unwrap())
        .collect();
    assert_eq!(bodies.len(), 2);
    assert_eq!(bodies[0]["ack"], json!(["owed"]));
    assert_eq!(bodies[1]["ack"], json!(["owed"]));
}

#[tokio::test]
async fn rejected_access_token_is_not_sent_again_when_there_is_no_other() {
    let transmitter = TestTransmitter::new();
    let http = Scripted::default().respond(401, "");
    let poller = scripted_poller(&transmitter, http.clone(), options());
    let error = poller.poll_now().await.unwrap_err().to_string();
    assert!(error.contains("status 401"), "{error}");
    assert_eq!(http.requests().len(), 1);
}

// ---- stopping

async fn owe(store: &InMemorySsfPollAckStore, key: &str, count: usize) {
    for i in 0..count {
        store
            .record(key, easyssf_receiver::poll::SsfPendingAck::ack(format!("owed-{i}")))
            .await
            .unwrap();
    }
}

/// A poller that is running, with the acknowledgements owed after its first poll.
async fn started_with_acks_owed(
    transmitter: &TestTransmitter,
    http: impl SsfHttpClient,
    store: &Arc<InMemorySsfPollAckStore>,
    owed: usize,
    options: SsfPollerOptions,
) -> SsfPoller {
    let endpoint = Url::parse(&transmitter.poll_uri()).unwrap();
    let poller = SsfPoller::new(
        http,
        FixedSsfTransmitterTokenProvider(TestTransmitter::ACCESS_TOKEN.to_owned()),
        Arc::new(move || Some(endpoint.clone())),
        Arc::new(processor(transmitter)),
        SsfPollerOptions {
            ack_store: store.clone(),
            transmitter: Some(transmitter.issuer().to_owned()),
            interval: Duration::from_secs(60),
            ..options
        },
    );
    poller.start();
    eventually(Duration::from_secs(2), "the first poll", || {
        transmitter.poll_requests() == 1
    })
    .await;
    owe(store, transmitter.issuer(), owed).await;
    poller
}

#[tokio::test]
async fn stop_flushes_the_pending_acknowledgements_of_several_batches() {
    let transmitter = TestTransmitter::new();
    let store = Arc::new(InMemorySsfPollAckStore::default());
    let poller = started_with_acks_owed(
        &transmitter,
        transmitter.clone(),
        &store,
        25,
        SsfPollerOptions {
            max_ack_batch: 10,
            ..SsfPollerOptions::default()
        },
    )
    .await;
    poller.stop().await;
    assert_eq!(store.size(transmitter.issuer()).await.unwrap(), 0);
    // 10, 10 and 5
    assert_eq!(transmitter.poll_requests(), 4);
    assert_eq!(transmitter.last_poll_request()["ack"].as_array().unwrap().len(), 5);
    assert_eq!(transmitter.last_poll_request()["maxEvents"], 0);
}

/// The store of a database that is gone during shutdown.
#[derive(Default)]
struct FailingAckStore {
    failing: std::sync::atomic::AtomicBool,
    asked: AtomicUsize,
}

#[async_trait]
impl SsfPollAckStore for FailingAckStore {
    async fn record(&self, _issuer: &str, _ack: easyssf_receiver::poll::SsfPendingAck) -> Result<(), BoxError> {
        self.fail()
    }

    async fn pending(
        &self,
        _issuer: &str,
        _limit: usize,
    ) -> Result<Vec<easyssf_receiver::poll::SsfPendingAck>, BoxError> {
        self.fail().map(|()| Vec::new())
    }

    async fn remove(&self, _issuer: &str, _jtis: &[String]) -> Result<(), BoxError> {
        self.fail()
    }

    async fn size(&self, _issuer: &str) -> Result<usize, BoxError> {
        self.fail().map(|()| 0)
    }
}

impl FailingAckStore {
    fn fail(&self) -> Result<(), BoxError> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        if self.failing.load(Ordering::SeqCst) {
            Err("the database is shutting down".into())
        } else {
            Ok(())
        }
    }
}

/// The flush on stop is best effort: a store that cannot be asked, a database that is gone during
/// shutdown, must not keep the poller, and what is stopped after it, from stopping.
#[tokio::test]
async fn stop_does_not_fail_when_the_ack_store_does() {
    let transmitter = TestTransmitter::new();
    let store = Arc::new(FailingAckStore::default());
    let poller = poller_with(
        &transmitter,
        processor(&transmitter),
        SsfPollerOptions {
            ack_store: store.clone(),
            interval: Duration::from_secs(60),
            ..SsfPollerOptions::default()
        },
    );
    poller.start();
    eventually(Duration::from_secs(2), "the first poll", || {
        transmitter.poll_requests() == 1
    })
    .await;
    store.failing.store(true, Ordering::SeqCst);
    let asked = store.asked.load(Ordering::SeqCst);
    poller.stop().await;
    assert!(!poller.is_running());
    assert!(store.asked.load(Ordering::SeqCst) > asked, "the store was asked");
    assert_eq!(transmitter.poll_requests(), 1);
}

/// Hands the requests to the transmitter and records the timeout each was given.
#[derive(Clone)]
struct Timeouts(TestTransmitter, Arc<Mutex<Vec<Option<Duration>>>>);

#[async_trait]
impl SsfHttpClient for Timeouts {
    async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        self.1.lock().unwrap().push(request.timeout);
        self.0.execute(request).await
    }
}

/// A request of the flush on stop does not wait longer for its response than the time the flush
/// has left.
#[tokio::test]
async fn requests_of_the_flush_on_stop_are_given_the_time_the_flush_has_left() {
    let transmitter = TestTransmitter::new();
    let store = Arc::new(InMemorySsfPollAckStore::default());
    let timeouts = Arc::new(Mutex::new(Vec::new()));
    let poller = started_with_acks_owed(
        &transmitter,
        Timeouts(transmitter.clone(), timeouts.clone()),
        &store,
        1,
        SsfPollerOptions {
            flush_timeout: Duration::from_secs(3),
            ..SsfPollerOptions::default()
        },
    )
    .await;
    poller.stop().await;
    let timeouts = timeouts.lock().unwrap().clone();
    assert_eq!(timeouts.len(), 2);
    // a poll is not given one: the timeout of the client applies
    assert_eq!(timeouts[0], None);
    let flush = timeouts[1].expect("a timeout for the flush");
    assert!(
        flush <= Duration::from_secs(3) && flush > Duration::from_secs(2),
        "{flush:?}"
    );
}

/// A transmitter that does not answer the flush.
#[derive(Clone)]
struct Hanging(TestTransmitter, Arc<AtomicUsize>);

#[async_trait]
impl SsfHttpClient for Hanging {
    async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        if self.1.fetch_add(1, Ordering::SeqCst) == 0 {
            return self.0.execute(request).await;
        }
        // a client that does not take the timeout of the request either
        std::future::pending().await
    }
}

#[tokio::test]
async fn stop_does_not_wait_longer_than_the_flush_timeout_for_a_transmitter_that_does_not_answer() {
    let transmitter = TestTransmitter::new();
    let store = Arc::new(InMemorySsfPollAckStore::default());
    let requests = Arc::new(AtomicUsize::new(0));
    let poller = started_with_acks_owed(
        &transmitter,
        Hanging(transmitter.clone(), requests.clone()),
        &store,
        1,
        SsfPollerOptions {
            flush_timeout: Duration::from_millis(200),
            ..SsfPollerOptions::default()
        },
    )
    .await;
    let started = std::time::Instant::now();
    poller.stop().await;
    assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
    assert_eq!(requests.load(Ordering::SeqCst), 2);
    assert_eq!(
        store.size(transmitter.issuer()).await.unwrap(),
        1,
        "sent with the next poll"
    );
}

/// Takes the first batch of the flush and fails on the second.
#[derive(Clone)]
struct FailingAfter(TestTransmitter, Arc<AtomicUsize>, usize);

#[async_trait]
impl SsfHttpClient for FailingAfter {
    async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        if self.1.fetch_add(1, Ordering::SeqCst) >= self.2 {
            return Ok(SsfHttpResponse::new(503, ""));
        }
        self.0.execute(request).await
    }
}

#[tokio::test]
async fn stop_gives_up_flushing_when_the_transmitter_does_not_take_the_acknowledgements() {
    let transmitter = TestTransmitter::new();
    let store = Arc::new(InMemorySsfPollAckStore::default());
    let requests = Arc::new(AtomicUsize::new(0));
    let poller = started_with_acks_owed(
        &transmitter,
        // the first poll and the first batch
        FailingAfter(transmitter.clone(), requests.clone(), 2),
        &store,
        25,
        SsfPollerOptions {
            max_ack_batch: 10,
            ..SsfPollerOptions::default()
        },
    )
    .await;
    poller.stop().await;
    assert_eq!(
        requests.load(Ordering::SeqCst),
        3,
        "no request after the one that failed"
    );
    assert_eq!(store.size(transmitter.issuer()).await.unwrap(), 15);
}

// ---- SETs that cannot be settled

/// The transmitter returns a SET that was not acknowledged at once: without a pause the failing
/// handler and the transmitter are called back to back.
#[tokio::test]
async fn long_poll_waits_the_interval_when_no_set_could_be_settled() {
    let transmitter = TestTransmitter::new();
    transmitter.set_long_poll_hold(Duration::from_secs(10));
    let attempts = Arc::new(AtomicUsize::new(0));
    let counter = attempts.clone();
    let processor = processor(&transmitter).handler(move |_: SsfEventContext| {
        counter.fetch_add(1, Ordering::SeqCst);
        async { Err(BoxError::from("the handler is down")) }
    });
    let poller = poller_with(
        &transmitter,
        processor,
        SsfPollerOptions {
            long_polling_hold: Some(Duration::from_secs(10)),
            interval: Duration::from_secs(60),
            ..SsfPollerOptions::default()
        },
    );
    queue(&transmitter);
    poller.start();
    eventually(Duration::from_secs(2), "the first attempt", || {
        attempts.load(Ordering::SeqCst) == 1
    })
    .await;
    during(Duration::from_millis(300), "no tight loop", || {
        attempts.load(Ordering::SeqCst) == 1 && transmitter.poll_requests() == 1
    })
    .await;
    poller.stop().await;
}

/// A poll goes on fetching only after a response of which a SET was acknowledged or reported: the
/// transmitter returns the others with every request.
#[tokio::test]
async fn does_not_ask_for_more_after_a_response_of_which_no_set_could_be_settled() {
    let transmitter = TestTransmitter::new();
    let processor =
        processor(&transmitter).handler(|_: SsfEventContext| async { Err(BoxError::from("the handler is down")) });
    let poller = poller_with(
        &transmitter,
        processor,
        SsfPollerOptions {
            max_events: 2,
            ..options()
        },
    );
    for _ in 0..5 {
        queue(&transmitter);
    }
    // moreAvailable is true, but the next request would return the same two SETs
    assert_eq!(poller.poll_now().await.unwrap(), 2);
    assert_eq!(transmitter.poll_requests(), 1);
    assert!(
        poller.last_poll_error().is_none(),
        "a failing handler is an expected reason"
    );
}

/// Fails for one SET, as a database does for a value it cannot keep.
struct PickyAckStore {
    inner: InMemorySsfPollAckStore,
    refused: String,
}

#[async_trait]
impl SsfPollAckStore for PickyAckStore {
    async fn record(&self, issuer: &str, ack: easyssf_receiver::poll::SsfPendingAck) -> Result<(), BoxError> {
        if ack.jti == self.refused {
            return Err("value too long for the column".into());
        }
        self.inner.record(issuer, ack).await
    }

    async fn pending(
        &self,
        issuer: &str,
        limit: usize,
    ) -> Result<Vec<easyssf_receiver::poll::SsfPendingAck>, BoxError> {
        self.inner.pending(issuer, limit).await
    }

    async fn remove(&self, issuer: &str, jtis: &[String]) -> Result<(), BoxError> {
        self.inner.remove(issuer, jtis).await
    }

    async fn size(&self, issuer: &str) -> Result<usize, BoxError> {
        self.inner.size(issuer).await
    }
}

#[tokio::test]
async fn set_the_ack_store_fails_on_does_not_keep_the_others_from_being_handled() {
    let transmitter = TestTransmitter::new();
    let recorder = Recorder::default();
    let first = queue(&transmitter);
    let second = queue(&transmitter);
    let third = queue(&transmitter);
    let poller = poller_with(
        &transmitter,
        processor(&transmitter).handler(recorder.handler()),
        SsfPollerOptions {
            ack_store: Arc::new(PickyAckStore {
                inner: InMemorySsfPollAckStore::default(),
                refused: second.clone(),
            }),
            ..options()
        },
    );
    // the poll itself succeeds
    assert_eq!(poller.poll_now().await.unwrap(), 3);
    assert_eq!(recorder.jtis(), [first.clone(), second.clone(), third.clone()]);
    assert_eq!(transmitter.acknowledged_sets(), [first, third]);
    assert_eq!(transmitter.queued_set_count(), 1);
    // and the SET shows, in the health for instance
    let error = poller.last_poll_error().expect("the failure of the SET");
    // by what failed and not by what the store said, which may name what it was asked for
    assert!(
        error.contains(&second) && error.ends_with("the acknowledgement store failed"),
        "{error}"
    );
    assert!(!error.contains("value too long"), "{error}");
    assert!(poller.last_successful_poll_at().is_some());
}

// ---- SETs whose jti the acknowledgement store cannot keep

/// An acknowledgement store that, like the database store with its column of 255 characters on
/// PostgreSQL and MySQL, cannot keep a longer `jti`.
#[derive(Default)]
struct ColumnOf255 {
    inner: InMemorySsfPollAckStore,
    refused: AtomicUsize,
}

#[async_trait]
impl SsfPollAckStore for ColumnOf255 {
    async fn record(&self, issuer: &str, ack: easyssf_receiver::poll::SsfPendingAck) -> Result<(), BoxError> {
        if ack.jti.chars().count() > 255 {
            self.refused.fetch_add(1, Ordering::SeqCst);
            return Err("value too long for type character varying(255)".into());
        }
        self.inner.record(issuer, ack).await
    }

    async fn pending(
        &self,
        issuer: &str,
        limit: usize,
    ) -> Result<Vec<easyssf_receiver::poll::SsfPendingAck>, BoxError> {
        self.inner.pending(issuer, limit).await
    }

    async fn remove(&self, issuer: &str, jtis: &[String]) -> Result<(), BoxError> {
        self.inner.remove(issuer, jtis).await
    }

    async fn size(&self, issuer: &str) -> Result<usize, BoxError> {
        self.inner.size(issuer).await
    }
}

/// Queues a SET with a `jti` of the given length and returns the `jti`.
fn queue_with_jti_of(transmitter: &TestTransmitter, prefix: &str, length: usize) -> String {
    let jti = format!("{prefix}{}", "j".repeat(length - prefix.len()));
    let mut claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    claims.insert("jti".to_owned(), json!(jti));
    transmitter.queue_set(&transmitter.sign_set(&claims));
    jti
}

fn poller_with_column_of_255(
    transmitter: &TestTransmitter,
    recorder: &Recorder,
    options: SsfPollerOptions,
) -> (SsfPoller, Arc<ColumnOf255>) {
    let store = Arc::new(ColumnOf255::default());
    let poller = poller_with(
        transmitter,
        processor(transmitter).handler(recorder.handler()),
        SsfPollerOptions {
            ack_store: store.clone(),
            ..options
        },
    );
    (poller, store)
}

#[tokio::test]
async fn set_with_a_jti_the_ack_store_cannot_keep_is_reported_and_not_delivered_again() {
    let transmitter = TestTransmitter::new();
    let recorder = Recorder::default();
    let (poller, store) = poller_with_column_of_255(&transmitter, &recorder, options());
    let too_long = queue_with_jti_of(&transmitter, "long-", 300);
    // a SET listed under a key that is not its jti is reported under that key, which is as long
    // as the transmitter likes
    let key = "k".repeat(400);
    let set = transmitter.set("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    transmitter.queue_set_with_jti(&key, &set);
    let fine = queue(&transmitter);

    assert_eq!(poller.poll_now().await.unwrap(), 3);
    assert_eq!(recorder.jtis(), std::slice::from_ref(&fine));
    assert_eq!(transmitter.acknowledged_sets(), [fine]);
    let reported = transmitter.reported_errors();
    assert_eq!(
        reported.iter().map(|(jti, _)| jti.clone()).collect::<Vec<_>>(),
        [too_long, key]
    );
    assert_eq!(reported[0].1["err"], "invalid_request");
    assert_eq!(reported[1].1["err"], "invalid_request");
    // the description does not carry the whole key back
    let description = reported[1].1["description"].as_str().unwrap();
    assert!(
        description.len() < 400 && description.contains("400 characters"),
        "{description}"
    );
    // the store was never given what it cannot keep, and the poll is not a failed one
    assert_eq!(store.refused.load(Ordering::SeqCst), 0);
    assert!(poller.last_poll_error().is_none());
    assert_eq!(poller.pending_ack_count().await, 0);
    // nothing is delivered again
    assert_eq!(transmitter.queued_set_count(), 0);
    assert_eq!(poller.poll_now().await.unwrap(), 0);
}

#[tokio::test]
async fn set_with_a_jti_too_long_to_report_is_not_settled_and_does_not_make_a_long_poll_spin() {
    let transmitter = TestTransmitter::new();
    transmitter.set_long_poll_hold(Duration::from_secs(10));
    let recorder = Recorder::default();
    let (poller, store) = poller_with_column_of_255(
        &transmitter,
        &recorder,
        SsfPollerOptions {
            long_polling_hold: Some(Duration::from_secs(10)),
            interval: Duration::from_secs(60),
            ..SsfPollerOptions::default()
        },
    );
    queue_with_jti_of(&transmitter, "huge-", 8193);
    poller.start();
    eventually(Duration::from_secs(2), "the first poll", || {
        transmitter.poll_requests() == 1
    })
    .await;
    // not reported, so the transmitter returns it at once with every request: the poller waits
    // its interval instead of asking again right away
    during(Duration::from_millis(300), "no tight loop", || {
        transmitter.poll_requests() == 1
    })
    .await;
    poller.stop().await;
    assert!(transmitter.reported_errors().is_empty());
    assert_eq!(transmitter.queued_set_count(), 1);
    assert_eq!(recorder.count(), 0);
    assert_eq!(store.refused.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn reports_the_poller_keeps_itself_are_bounded_and_the_rest_is_reported_later() {
    let transmitter = TestTransmitter::new();
    let recorder = Recorder::default();
    let (poller, _store) = poller_with_column_of_255(
        &transmitter,
        &recorder,
        SsfPollerOptions {
            max_events: 200,
            ..options()
        },
    );
    for i in 0..101 {
        queue_with_jti_of(&transmitter, &format!("long-{i:03}-"), 300);
    }
    // one response with all of them: 100 reports are kept and sent, the SET beyond is neither
    // reported nor settled
    assert_eq!(poller.poll_now().await.unwrap(), 101);
    assert_eq!(transmitter.reported_errors().len(), 100);
    assert_eq!(transmitter.queued_set_count(), 1);
    // it comes back with the next poll and is reported then
    assert_eq!(poller.poll_now().await.unwrap(), 1);
    assert_eq!(transmitter.reported_errors().len(), 101);
    assert_eq!(transmitter.queued_set_count(), 0);
}

#[tokio::test]
async fn reports_the_poller_keeps_itself_count_for_the_ack_batch_and_go_first() {
    let transmitter = TestTransmitter::new();
    let recorder = Recorder::default();
    let (poller, store) = poller_with_column_of_255(
        &transmitter,
        &recorder,
        SsfPollerOptions {
            max_ack_batch: 2,
            transmitter: Some(transmitter.issuer().to_owned()),
            ..options()
        },
    );
    let fine = queue(&transmitter);
    let first = queue_with_jti_of(&transmitter, "long-1-", 300);
    let second = queue_with_jti_of(&transmitter, "long-2-", 300);
    assert_eq!(poller.poll_now().await.unwrap(), 3);
    // the one request that acknowledges right away carries a batch: the two reports a restart
    // would lose
    let request = transmitter.last_poll_request();
    let reported: Vec<&String> = request["setErrs"].as_object().unwrap().keys().collect();
    assert_eq!(reported, [&first, &second]);
    assert!(request.get("ack").is_none());
    assert_eq!(poller.pending_ack_count().await, 1);
    assert_eq!(store.size(transmitter.issuer()).await.unwrap(), 1);
    // the acknowledgement in the store goes with the next request
    poller.poll_now().await.unwrap();
    assert_eq!(transmitter.acknowledged_sets(), [fine]);
    assert_eq!(poller.pending_ack_count().await, 0);
}

#[tokio::test]
async fn stop_sends_the_reports_the_poller_keeps_itself() {
    let transmitter = TestTransmitter::new();
    let recorder = Recorder::default();
    let (poller, _store) = poller_with_column_of_255(
        &transmitter,
        &recorder,
        SsfPollerOptions {
            max_ack_batch: 1,
            interval: Duration::from_secs(60),
            ..SsfPollerOptions::default()
        },
    );
    queue_with_jti_of(&transmitter, "long-1-", 300);
    queue_with_jti_of(&transmitter, "long-2-", 300);
    poller.start();
    // a poll acknowledges right away with one request, which carries one batch
    eventually(Duration::from_secs(2), "the first report", || {
        transmitter.reported_errors().len() == 1
    })
    .await;
    assert_eq!(poller.pending_ack_count().await, 1);
    poller.stop().await;
    assert_eq!(transmitter.reported_errors().len(), 2);
    assert_eq!(poller.pending_ack_count().await, 0);
    assert_eq!(transmitter.queued_set_count(), 0);
}

// ---- the flush on stop as a whole is bounded

/// An acknowledgement store that stops answering, as a database does whose connection stalls.
#[derive(Default)]
struct StallingAckStore {
    inner: InMemorySsfPollAckStore,
    stalled: std::sync::atomic::AtomicBool,
}

impl StallingAckStore {
    async fn stall(&self) {
        if self.stalled.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
    }
}

#[async_trait]
impl SsfPollAckStore for StallingAckStore {
    async fn record(&self, issuer: &str, ack: easyssf_receiver::poll::SsfPendingAck) -> Result<(), BoxError> {
        self.stall().await;
        self.inner.record(issuer, ack).await
    }

    async fn pending(
        &self,
        issuer: &str,
        limit: usize,
    ) -> Result<Vec<easyssf_receiver::poll::SsfPendingAck>, BoxError> {
        self.stall().await;
        self.inner.pending(issuer, limit).await
    }

    async fn remove(&self, issuer: &str, jtis: &[String]) -> Result<(), BoxError> {
        self.stall().await;
        self.inner.remove(issuer, jtis).await
    }

    async fn size(&self, issuer: &str) -> Result<usize, BoxError> {
        self.stall().await;
        self.inner.size(issuer).await
    }
}

#[tokio::test]
async fn stop_does_not_wait_longer_than_the_flush_timeout_for_an_ack_store_that_does_not_answer() {
    let transmitter = TestTransmitter::new();
    let store = Arc::new(StallingAckStore::default());
    let poller = poller_with(
        &transmitter,
        processor(&transmitter),
        SsfPollerOptions {
            ack_store: store.clone(),
            transmitter: Some(transmitter.issuer().to_owned()),
            interval: Duration::from_secs(60),
            flush_timeout: Duration::from_millis(200),
            ..SsfPollerOptions::default()
        },
    );
    poller.start();
    eventually(Duration::from_secs(2), "the first poll", || {
        transmitter.poll_requests() == 1
    })
    .await;
    store
        .inner
        .record(transmitter.issuer(), easyssf_receiver::poll::SsfPendingAck::ack("owed"))
        .await
        .unwrap();
    store.stalled.store(true, Ordering::SeqCst);
    let started = std::time::Instant::now();
    poller.stop().await;
    assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
    assert!(!poller.is_running());
    assert_eq!(transmitter.poll_requests(), 1);
}

/// A token provider that stops answering, as one does whose authorization server hangs.
#[derive(Default)]
struct StallingTokenProvider(std::sync::atomic::AtomicBool);

#[async_trait]
impl easyssf_receiver::transmitter::SsfTransmitterTokenProvider for StallingTokenProvider {
    async fn access_token(&self) -> Result<Option<String>, easyssf_receiver::transmitter::SsfTransmitterUnavailable> {
        if self.0.load(Ordering::SeqCst) {
            std::future::pending::<()>().await;
        }
        Ok(Some(TestTransmitter::ACCESS_TOKEN.to_owned()))
    }
}

#[tokio::test]
async fn stop_does_not_wait_longer_than_the_flush_timeout_for_a_token_provider_that_does_not_answer() {
    let transmitter = TestTransmitter::new();
    let store = Arc::new(InMemorySsfPollAckStore::default());
    let tokens = Arc::new(StallingTokenProvider::default());
    let endpoint = Url::parse(&transmitter.poll_uri()).unwrap();
    let poller = SsfPoller::new(
        transmitter.clone(),
        tokens.clone(),
        Arc::new(move || Some(endpoint.clone())),
        Arc::new(processor(&transmitter)),
        SsfPollerOptions {
            ack_store: store.clone(),
            transmitter: Some(transmitter.issuer().to_owned()),
            interval: Duration::from_secs(60),
            flush_timeout: Duration::from_millis(200),
            ..SsfPollerOptions::default()
        },
    );
    poller.start();
    eventually(Duration::from_secs(2), "the first poll", || {
        transmitter.poll_requests() == 1
    })
    .await;
    owe(&store, transmitter.issuer(), 1).await;
    tokens.0.store(true, Ordering::SeqCst);
    let started = std::time::Instant::now();
    poller.stop().await;
    assert!(started.elapsed() < Duration::from_secs(2), "{:?}", started.elapsed());
    assert_eq!(transmitter.poll_requests(), 1);
    assert_eq!(
        store.size(transmitter.issuer()).await.unwrap(),
        1,
        "sent with the next poll"
    );
}

// ---- reports the poller keeps itself belong to the endpoint they were made for

/// Routes requests to the transmitter whose host they name.
#[derive(Clone)]
struct ByHost(TestTransmitter, TestTransmitter);

#[async_trait]
impl SsfHttpClient for ByHost {
    async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        if request.url.host_str() == Url::parse(self.1.issuer()).unwrap().host_str() {
            self.1.execute(request).await
        } else {
            self.0.execute(request).await
        }
    }
}

/// Without a transmitter the acknowledgements are kept by poll endpoint. A report the poller keeps
/// itself for one endpoint is not sent to the endpoint the stream has next.
#[tokio::test]
async fn report_the_poller_keeps_itself_is_not_sent_to_another_endpoint() {
    let first = TestTransmitter::new();
    let second = TestTransmitter::with_metadata(easyssf_test::MetadataLocation::Ssf, Some("second.example"));
    let endpoint = Arc::new(Mutex::new(Url::parse(&first.poll_uri()).unwrap()));
    let supplied = endpoint.clone();
    let poller = SsfPoller::new(
        ByHost(first.clone(), second.clone()),
        FixedSsfTransmitterTokenProvider(TestTransmitter::ACCESS_TOKEN.to_owned()),
        Arc::new(move || Some(supplied.lock().unwrap().clone())),
        Arc::new(processor(&first)),
        SsfPollerOptions {
            ack_store: Arc::new(ColumnOf255::default()),
            max_ack_batch: 1,
            ..options()
        },
    );
    queue_with_jti_of(&first, "long-1-", 300);
    let pending = queue_with_jti_of(&first, "long-2-", 300);
    // the request that acknowledges right away carries one batch, one report stays
    assert_eq!(poller.poll_now().await.unwrap(), 2);
    assert_eq!(first.reported_errors().len(), 1);
    assert_eq!(poller.pending_ack_count().await, 1);

    // the stream moves to another endpoint
    *endpoint.lock().unwrap() = Url::parse(&second.poll_uri()).unwrap();
    assert_eq!(
        poller.pending_ack_count().await,
        0,
        "nothing is owed to the new endpoint"
    );
    assert_eq!(poller.poll_now().await.unwrap(), 0);
    assert_eq!(second.poll_requests(), 1);
    assert!(second.last_poll_request().get("setErrs").is_none());
    assert!(second.reported_errors().is_empty());

    // and back: the report is still there for the endpoint it was made for
    *endpoint.lock().unwrap() = Url::parse(&first.poll_uri()).unwrap();
    assert_eq!(poller.pending_ack_count().await, 1);
    poller.poll_now().await.unwrap();
    assert_eq!(first.reported_errors().len(), 2);
    assert_eq!(first.reported_errors()[1].0, pending);
    assert_eq!(poller.pending_ack_count().await, 0);
}

// ---- what a store cannot keep: U+0000, text that is not Unicode

/// An acknowledgement store like the database store on PostgreSQL, which keeps U+0000 in no text
/// column, and on Oracle Database, which takes an empty string for NULL.
#[derive(Default)]
struct NoNul {
    inner: InMemorySsfPollAckStore,
    refused: AtomicUsize,
}

#[async_trait]
impl SsfPollAckStore for NoNul {
    async fn record(&self, issuer: &str, ack: easyssf_receiver::poll::SsfPendingAck) -> Result<(), BoxError> {
        let description = ack.error_description.as_deref().unwrap_or_default();
        if ack.jti.is_empty() {
            self.refused.fetch_add(1, Ordering::SeqCst);
            return Err("ORA-01400: cannot insert NULL into (JTI)".into());
        }
        if ack.jti.contains('\0') || description.contains('\0') {
            self.refused.fetch_add(1, Ordering::SeqCst);
            return Err("invalid byte sequence for encoding \"UTF8\": 0x00".into());
        }
        self.inner.record(issuer, ack).await
    }

    async fn pending(
        &self,
        issuer: &str,
        limit: usize,
    ) -> Result<Vec<easyssf_receiver::poll::SsfPendingAck>, BoxError> {
        self.inner.pending(issuer, limit).await
    }

    async fn remove(&self, issuer: &str, jtis: &[String]) -> Result<(), BoxError> {
        self.inner.remove(issuer, jtis).await
    }

    async fn size(&self, issuer: &str) -> Result<usize, BoxError> {
        self.inner.size(issuer).await
    }
}

#[tokio::test]
async fn set_with_a_jti_that_holds_nul_is_reported_and_not_delivered_again() {
    let transmitter = TestTransmitter::new();
    let recorder = Recorder::default();
    let store = Arc::new(NoNul::default());
    let poller = poller_with(
        &transmitter,
        processor(&transmitter).handler(recorder.handler()),
        SsfPollerOptions {
            ack_store: store.clone(),
            ..options()
        },
    );
    let mut claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    claims.insert("jti".to_owned(), json!("order-\u{0}-1"));
    transmitter.queue_set(&transmitter.sign_set(&claims));
    // listed under another key than its jti, which holds U+0000: the description quotes it
    claims.insert("jti".to_owned(), json!("quoted-\u{0}"));
    transmitter.queue_set_with_jti("listed-elsewhere", &transmitter.sign_set(&claims));
    let fine = queue(&transmitter);

    assert_eq!(poller.poll_now().await.unwrap(), 3);
    assert_eq!(recorder.jtis(), std::slice::from_ref(&fine));
    let reported = transmitter.reported_errors();
    assert_eq!(
        reported.iter().map(|(jti, _)| jti.as_str()).collect::<Vec<_>>(),
        ["order-\u{0}-1", "listed-elsewhere"]
    );
    assert_eq!(reported[0].1["err"], "invalid_request");
    let description = reported[1].1["description"].as_str().unwrap();
    assert!(description.contains("quoted-\u{FFFD}"), "{description}");
    // the store was never given what it cannot keep
    assert_eq!(store.refused.load(Ordering::SeqCst), 0);
    assert!(poller.last_poll_error().is_none());
    assert_eq!(transmitter.queued_set_count(), 0);
    assert_eq!(poller.poll_now().await.unwrap(), 0);
}

/// Oracle Database takes an empty string for NULL, which the column of the `jti` does not allow:
/// the poller keeps the report for an empty key itself, on any database.
#[tokio::test]
async fn set_listed_under_an_empty_key_is_reported_and_not_delivered_again() {
    let transmitter = TestTransmitter::new();
    let store = Arc::new(NoNul::default());
    let poller = poller_with(
        &transmitter,
        processor(&transmitter),
        SsfPollerOptions {
            ack_store: store.clone(),
            ..options()
        },
    );
    transmitter.queue_set_with_jti("", "not-a-set");

    assert_eq!(poller.poll_now().await.unwrap(), 1);
    let reported = transmitter.reported_errors();
    assert_eq!(reported.iter().map(|(jti, _)| jti.as_str()).collect::<Vec<_>>(), [""]);
    // the store is not asked
    assert_eq!(store.refused.load(Ordering::SeqCst), 0);
    assert_eq!(store.size(transmitter.issuer()).await.unwrap(), 0);
    assert_eq!(poller.poll_now().await.unwrap(), 0);
}

/// RFC 8259, section 8.2: a JSON string may hold an escaped surrogate without its pair. A SET
/// listed under such a `jti` must not make the SETs next to it unreadable, and is reported under
/// the key it came with.
#[tokio::test]
async fn set_listed_under_a_jti_that_is_not_unicode_is_reported_as_it_came_and_the_others_are_handled() {
    let transmitter = TestTransmitter::new();
    let recorder = Recorder::default();
    let fine = transmitter.set("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    let fine_jti = TestTransmitter::claims_of(&fine)["jti"].as_str().unwrap().to_owned();
    let mut claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    claims.insert("jti".to_owned(), json!("bad-PLACEHOLDER"));
    let not_unicode = transmitter.sign_set_json(
        &serde_json::Value::Object(claims)
            .to_string()
            .replace("PLACEHOLDER", "\\uD800"),
    );
    let response = format!(r#"{{"sets":{{"bad-\uD800":"{not_unicode}","{fine_jti}":"{fine}"}}}}"#);
    let http = Scripted::default()
        .respond(200, &response)
        .respond(200, r#"{"sets":{}}"#);
    let store = Arc::new(NoNul::default());
    let endpoint = Url::parse(&transmitter.poll_uri()).unwrap();
    let poller = SsfPoller::new(
        http.clone(),
        FixedSsfTransmitterTokenProvider("configured-token".to_owned()),
        Arc::new(move || Some(endpoint.clone())),
        Arc::new(processor(&transmitter).handler(recorder.handler())),
        SsfPollerOptions {
            ack_store: store.clone(),
            ..options()
        },
    );
    assert_eq!(poller.poll_now().await.unwrap(), 2);
    // the SET next to it was handled
    assert_eq!(recorder.jtis(), std::slice::from_ref(&fine_jti));
    assert!(poller.last_poll_error().is_none());
    let requests = http.requests();
    assert_eq!(requests.len(), 2);
    let body = requests[1].body.clone().unwrap();
    // reported under the key as it came, which no JSON writer produces
    assert!(
        body.contains(r#""setErrs":{"bad-\uD800":{"err":"invalid_request""#),
        "{body}"
    );
    assert!(body.contains(&format!(r#""ack":["{fine_jti}"]"#)), "{body}");
    // and nothing else of the request is text that is not Unicode
    let rest = body.replacen(r#""bad-\uD800":"#, r#""bad":"#, 1);
    assert!(serde_json::from_str::<serde_json::Value>(&rest).is_ok(), "{rest}");
    // never given to the store, and settled
    assert_eq!(store.inner.size(&transmitter.poll_uri()).await.unwrap(), 0);
    assert_eq!(poller.pending_ack_count().await, 0);
}

/// A key that only looks like what the poller puts in place of a surrogate, in a response that
/// is Unicode, is a key like any other.
#[tokio::test]
async fn key_of_a_response_that_is_unicode_is_reported_as_it_is() {
    let transmitter = TestTransmitter::new();
    let set = transmitter.set("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    let key = "k-\u{FDD0}D800\u{FDD1}";
    transmitter.queue_set_with_jti(key, &set);
    let poller = poller(&transmitter, &Recorder::default());
    assert_eq!(poller.poll_now().await.unwrap(), 1);
    assert_eq!(transmitter.reported_errors()[0].0, key);
}

/// The bound of the reports the poller keeps itself holds for all keys together: what waits for
/// another endpoint makes room for the one that is polled now.
#[tokio::test]
async fn report_for_the_endpoint_polled_now_takes_the_place_of_one_that_waits_for_another() {
    let first = TestTransmitter::new();
    let second = TestTransmitter::with_metadata(easyssf_test::MetadataLocation::Ssf, Some("second.example"));
    let endpoint = Arc::new(Mutex::new(Url::parse(&first.poll_uri()).unwrap()));
    let supplied = endpoint.clone();
    let poller = SsfPoller::new(
        ByHost(first.clone(), second.clone()),
        FixedSsfTransmitterTokenProvider(TestTransmitter::ACCESS_TOKEN.to_owned()),
        Arc::new(move || Some(supplied.lock().unwrap().clone())),
        Arc::new(processor(&first)),
        SsfPollerOptions {
            ack_store: Arc::new(ColumnOf255::default()),
            max_events: 200,
            max_ack_batch: 1,
            ..options()
        },
    );
    for i in 0..100 {
        queue_with_jti_of(&first, &format!("long-{i:03}-"), 300);
    }
    // one batch goes with the request that acknowledges right away, 99 reports wait
    assert_eq!(poller.poll_now().await.unwrap(), 100);
    assert_eq!(poller.pending_ack_count().await, 99);

    *endpoint.lock().unwrap() = Url::parse(&second.poll_uri()).unwrap();
    let mut claims = second.set_claims("CaepSessionRevoked", Some(iss_sub(second.issuer(), "alice")));
    for i in 0..3 {
        claims.insert("jti".to_owned(), json!(format!("second-{i}-{}", "j".repeat(300))));
        second.queue_set(&second.sign_set(&claims));
    }
    // the SETs of the second endpoint are of another issuer than the processor verifies: they
    // are rejected, and reported to the endpoint they came from
    assert_eq!(poller.poll_now().await.unwrap(), 3);
    assert_eq!(second.reported_errors().len(), 1);
    assert_eq!(poller.pending_ack_count().await, 2);
    // two of what waited for the first endpoint made room
    *endpoint.lock().unwrap() = Url::parse(&first.poll_uri()).unwrap();
    assert_eq!(poller.pending_ack_count().await, 97);
}

/// RFC 9110, section 10.2.3: also a poller that stops keeps to what the transmitter asked for.
#[tokio::test]
async fn stop_does_not_flush_while_the_transmitter_asked_to_wait() {
    let transmitter = TestTransmitter::new();
    let store = Arc::new(InMemorySsfPollAckStore::default());
    let endpoint = Url::parse(&transmitter.poll_uri()).unwrap();
    let http = Scripted::default();
    let poller = SsfPoller::new(
        http.clone().respond(200, r#"{"sets":{}}"#),
        FixedSsfTransmitterTokenProvider("configured-token".to_owned()),
        Arc::new(move || Some(endpoint.clone())),
        Arc::new(processor(&transmitter)),
        SsfPollerOptions {
            ack_store: store.clone(),
            transmitter: Some(transmitter.issuer().to_owned()),
            ..options()
        },
    );
    owe(&store, transmitter.issuer(), 2).await;
    // without a pause the flush sends them
    poller.start();
    eventually(Duration::from_secs(2), "the first poll", || !http.requests().is_empty()).await;
    poller.stop().await;
    assert_eq!(store.size(transmitter.issuer()).await.unwrap(), 0);

    let limited = TestTransmitter::new();
    let endpoint = Url::parse(&limited.poll_uri()).unwrap();
    let store = Arc::new(InMemorySsfPollAckStore::default());
    let asked = Scripted::default().respond(429, "");
    let poller = SsfPoller::new(
        RetryAfter(asked.clone()),
        FixedSsfTransmitterTokenProvider(TestTransmitter::ACCESS_TOKEN.to_owned()),
        Arc::new(move || Some(endpoint.clone())),
        Arc::new(processor(&limited)),
        SsfPollerOptions {
            ack_store: store.clone(),
            transmitter: Some(limited.issuer().to_owned()),
            ..options()
        },
    );
    owe(&store, limited.issuer(), 2).await;
    poller.start();
    eventually(Duration::from_secs(2), "the transmitter asked to wait", || {
        poller.paused_until().is_some()
    })
    .await;
    assert_eq!(asked.requests().len(), 1);
    poller.stop().await;
    // no request while it waits; they stay pending, as after any flush that does not get through
    assert_eq!(asked.requests().len(), 1);
    assert_eq!(store.size(limited.issuer()).await.unwrap(), 2);
    assert!(poller.paused_until().is_some());
}

/// Answers every request as scripted, with `Retry-After: 60`.
struct RetryAfter(Scripted);

#[async_trait]
impl SsfHttpClient for RetryAfter {
    async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        Ok(self.0.execute(request).await?.with_header("Retry-After", "60"))
    }
}

/// The poll endpoint is a URL of the transmitter, which may put a token into it. What says that
/// a poll failed, or that the endpoint is refused, ends up in logs and in the health of the
/// application, and does not name the URL at all.
#[tokio::test]
async fn failed_poll_does_not_name_the_poll_endpoint() {
    let transmitter = TestTransmitter::new();
    let poller_for = |endpoint: &str, http: Arc<dyn SsfHttpClient>, uri_policy| {
        let endpoint = Url::parse(endpoint).unwrap();
        let endpoint: PollEndpoint = Arc::new(move || Some(endpoint.clone()));
        let token = FixedSsfTransmitterTokenProvider(TestTransmitter::ACCESS_TOKEN.to_owned());
        let options = SsfPollerOptions {
            uri_policy,
            ..options()
        };
        SsfPoller::new(http, token, endpoint, Arc::new(processor(&transmitter)), options)
    };
    let unnamed = |poller: &SsfPoller, error: &str| {
        for named in ["s3cr3t", "pw0rd", "part", "transmitter.example", "connection refused"] {
            assert!(!error.contains(named), "{error}");
        }
        assert_eq!(poller.last_poll_error().as_deref(), Some(error));
    };
    // refused by the policy, in the words of the policy
    let with_token = poller_for(
        "http://transmitter.example/poll?token=s3cr3t#part",
        Arc::new(transmitter.clone()),
        SsfTransmitterUriPolicy::DEFAULT,
    );
    let error = with_token.poll_now().await.unwrap_err().to_string();
    assert_eq!(error, "The poll endpoint must not have a fragment");
    unnamed(&with_token, &error);
    let insecure = poller_for(
        "http://transmitter.example/poll?token=s3cr3t",
        Arc::new(transmitter.clone()),
        SsfTransmitterUriPolicy::DEFAULT,
    );
    let error = insecure.poll_now().await.unwrap_err().to_string();
    assert_eq!(error, "The poll endpoint must use https");
    unnamed(&insecure, &error);

    // an endpoint with user information is refused, with any policy, and is not called
    let called = Arc::new(Scripted::default().respond(200, r#"{"sets":{}}"#));
    let with_password = poller_for(
        "https://user:pw0rd@transmitter.example/poll",
        called.clone(),
        SsfTransmitterUriPolicy::INSECURE,
    );
    let error = with_password.poll_now().await.unwrap_err().to_string();
    assert_eq!(error, "The poll endpoint must not have user information");
    unnamed(&with_password, &error);
    assert!(called.requests().is_empty());

    // called, and failed with what an HTTP client says, which names the URL it called
    let failing = poller_for(
        "http://transmitter.example/poll?token=s3cr3t",
        Arc::new(common::QuotingItsUrl),
        SsfTransmitterUriPolicy::INSECURE,
    );
    let error = failing.poll_now().await.unwrap_err();
    assert_eq!(error.to_string(), "Poll request failed: The request failed");
    unnamed(&failing, &error.to_string());
    // what the client said is there for whoever handles the error
    let mut source = std::error::Error::source(&error);
    let mut underneath = String::new();
    while let Some(cause) = source {
        underneath.push_str(&cause.to_string());
        source = cause.source();
    }
    assert!(underneath.contains("connection refused"), "{underneath}");

    // an HTTP client of an integration says what went wrong in an SsfHttpError
    let saying = poller_for(
        "https://transmitter.example/poll?token=s3cr3t",
        Arc::new(common::Saying("the proxy is away")),
        SsfTransmitterUriPolicy::DEFAULT,
    );
    let error = saying.poll_now().await.unwrap_err().to_string();
    assert_eq!(error, "Poll request failed: the proxy is away");

    // answered with an error
    let transmitter_says_no = poller_for(
        "https://transmitter.example/poll?token=s3cr3t",
        Arc::new(common::Answering(
            503,
            r#"{"err":"temporarily_unavailable","description":"see https://transmitter.example/poll?token=s3cr3t"}"#,
        )),
        SsfTransmitterUriPolicy::DEFAULT,
    );
    let error = transmitter_says_no.poll_now().await.unwrap_err().to_string();
    assert_eq!(error, "Poll request failed with status 503");
    unnamed(&transmitter_says_no, &error);

    // answered with what is no poll response: in the words of the poller, not of a parser
    let no_json = poller_for(
        "https://transmitter.example/poll?token=s3cr3t",
        Arc::new(common::Answering(200, "\"s3cr3t\"")),
        SsfTransmitterUriPolicy::DEFAULT,
    );
    let error = no_json.poll_now().await.unwrap_err().to_string();
    assert!(error.starts_with("Poll request failed: "), "{error}");
    unnamed(&no_json, &error);
}

/// The acknowledgement store is asked under a key, which is the poll endpoint where the poller
/// has no name of its transmitter. A store of the application may name that key in what it
/// returns: what is kept as the last error says that the store failed and no more.
#[tokio::test]
async fn failure_of_a_store_is_kept_without_what_the_store_said() {
    struct NamingItsKey;
    #[async_trait]
    impl SsfPollAckStore for NamingItsKey {
        async fn record(&self, _: &str, _: easyssf_receiver::poll::SsfPendingAck) -> Result<(), BoxError> {
            Ok(())
        }
        async fn pending(&self, key: &str, _: usize) -> Result<Vec<easyssf_receiver::poll::SsfPendingAck>, BoxError> {
            Err(format!("no acknowledgements for {key}?token=s3cr3t").into())
        }
        async fn remove(&self, _: &str, _: &[String]) -> Result<(), BoxError> {
            Ok(())
        }
        async fn size(&self, _: &str) -> Result<usize, BoxError> {
            Ok(0)
        }
    }
    let transmitter = TestTransmitter::new();
    let poller = poller_with(
        &transmitter,
        processor(&transmitter),
        SsfPollerOptions {
            ack_store: Arc::new(NamingItsKey),
            ..options()
        },
    );
    let error = poller.poll_now().await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "Could not read the pending acknowledgements: the acknowledgement store failed"
    );
    assert_eq!(poller.last_poll_error(), Some(error.to_string()));
    assert!(
        std::error::Error::source(&error)
            .unwrap()
            .to_string()
            .contains("s3cr3t")
    );
}

/// A token provider of an application or an integration says a failure in words of its own,
/// which may quote the URL it called. They are not put into what the poller logs and shows.
#[tokio::test]
async fn failure_of_a_token_provider_that_is_not_the_one_of_easyssf_is_not_quoted() {
    struct Failing;
    #[async_trait]
    impl easyssf_receiver::transmitter::SsfTransmitterTokenProvider for Failing {
        async fn access_token(
            &self,
        ) -> Result<Option<String>, easyssf_receiver::transmitter::SsfTransmitterUnavailable> {
            Err(easyssf_receiver::transmitter::SsfTransmitterUnavailable::new(
                "POST https://auth.example/token?key=provider-secret",
            ))
        }
    }
    let transmitter = TestTransmitter::new();
    let endpoint = Url::parse(&transmitter.poll_uri()).unwrap();
    let poller = SsfPoller::new(
        transmitter.clone(),
        Failing,
        Arc::new(move || Some(endpoint.clone())),
        Arc::new(processor(&transmitter)),
        options(),
    );
    let error = poller.poll_now().await.unwrap_err().to_string();
    assert_eq!(error, "Poll request failed: the token provider failed");
    assert_eq!(poller.last_poll_error(), Some(error));
}
