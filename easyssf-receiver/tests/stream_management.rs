//! `SsfStreamManagementTests` of the Java library.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use easyssf_core::stream::{SsfStreamConfiguration, SsfStreamRequest, SsfStreamStatus};
use easyssf_receiver::BoxError;
use easyssf_receiver::http::{SsfHttpClient, SsfHttpRequest, SsfHttpResponse};
use easyssf_receiver::stream::{
    SsfReceiverStream, SsfStreamClient, SsfStreamError, SsfStreamRegistrar, SsfStreamRegistrarState,
};
use easyssf_receiver::transmitter::{
    ClientCredentialsSsfTransmitterTokenProvider, SsfClientCredentialsOptions, SsfTransmitterTokenProvider,
};
use easyssf_test::subjects::email;
use easyssf_test::{TestTransmitter, during, eventually};
use serde_json::json;
use url::Url;

fn token_provider(transmitter: &TestTransmitter) -> impl SsfTransmitterTokenProvider {
    ClientCredentialsSsfTransmitterTokenProvider::new(
        transmitter.clone(),
        Url::parse(&transmitter.token_uri()).unwrap(),
        TestTransmitter::CLIENT_ID,
        TestTransmitter::CLIENT_SECRET,
        SsfClientCredentialsOptions::default(),
    )
}

fn client(transmitter: &TestTransmitter) -> Arc<SsfStreamClient> {
    Arc::new(SsfStreamClient::new(
        transmitter.clone(),
        token_provider(transmitter),
        common::metadata_resolver(transmitter),
    ))
}

fn push_stream(events: &[&str]) -> SsfStreamRequest {
    SsfStreamRequest::push(
        &Url::parse("https://app.example/ssf/push").unwrap(),
        Some("Bearer s3cr3t"),
        &events.iter().map(|e| (*e).to_owned()).collect::<Vec<_>>(),
        Some("test stream"),
    )
    .unwrap()
}

#[tokio::test]
async fn manages_stream() {
    let transmitter = TestTransmitter::new();
    let client = client(&transmitter);
    assert!(client.streams().await.unwrap().is_empty());
    let created = client
        .create_stream(&push_stream(&["CaepSessionRevoked"]))
        .await
        .unwrap();
    let stream_id = created.stream_id().unwrap().to_owned();
    assert_eq!(created.issuer(), Some(transmitter.issuer()));
    assert_eq!(
        created.audience(),
        [format!("{}/{stream_id}", TestTransmitter::CLIENT_ID)]
    );
    assert_eq!(
        created.events_delivered(),
        [easyssf_core::event_types::CAEP_SESSION_REVOKED]
    );
    assert!(
        created.claims()["delivery"].get("authorization_header").is_none(),
        "the transmitter does not echo the header"
    );

    assert_eq!(client.streams().await.unwrap().len(), 1);
    assert_eq!(
        client.stream(&stream_id).await.unwrap().stream_id(),
        Some(stream_id.as_str())
    );

    let changes = SsfStreamRequest::builder().description("changed");
    assert_eq!(
        client.update_stream(&stream_id, &changes).await.unwrap().description(),
        Some("changed")
    );
    let replaced = client
        .replace_stream(&stream_id, &push_stream(&["CaepCredentialChange"]))
        .await
        .unwrap();
    assert_eq!(
        replaced.events_requested(),
        [easyssf_core::event_types::CAEP_CREDENTIAL_CHANGE]
    );

    assert_eq!(
        client.status(&stream_id).await.unwrap().status,
        SsfStreamStatus::ENABLED
    );
    let paused = client
        .update_status(&stream_id, SsfStreamStatus::PAUSED, Some("maintenance"))
        .await
        .unwrap();
    assert_eq!(paused.status, SsfStreamStatus::PAUSED);

    client
        .add_subject(&stream_id, &email("alice@example.com"), true)
        .await
        .unwrap();
    assert_eq!(transmitter.added_subjects()[0]["email"], "alice@example.com");
    client
        .remove_subject(&stream_id, &email("alice@example.com"))
        .await
        .unwrap();
    assert_eq!(transmitter.removed_subjects().len(), 1);
    client.request_verification(&stream_id, Some("state-1")).await.unwrap();
    assert_eq!(transmitter.verification_requests(), ["state-1"]);

    client.delete_stream(&stream_id).await.unwrap();
    assert!(client.streams().await.unwrap().is_empty());
}

#[tokio::test]
async fn reports_status_of_failed_calls() {
    let transmitter = TestTransmitter::new();
    let client = client(&transmitter);
    let error = client.stream("missing").await.unwrap_err();
    assert_eq!(error.status(), 404);
    assert!(error.to_string().contains("404"), "{error}");
    transmitter.set_available(false);
    let error = client.streams().await.unwrap_err();
    assert_eq!(
        error.status(),
        503,
        "the cached token was used, the transmitter answered: {error}"
    );
    let fresh = self::client(&transmitter);
    let error = fresh.streams().await.unwrap_err();
    assert_eq!(
        error.status(),
        0,
        "the token request failed, the transmitter was not called: {error}"
    );
}

#[tokio::test]
async fn refuses_stream_created_with_another_issuer() {
    let transmitter = TestTransmitter::new();
    transmitter.set_stream_issuer(Some("https://other.example"));
    let error = client(&transmitter)
        .create_stream(&push_stream(&["CaepSessionRevoked"]))
        .await
        .unwrap_err();
    // the issuer it returned is text of the transmitter and is not quoted
    assert!(error.to_string().contains("with another issuer than"), "{error}");
    assert!(!error.to_string().contains("other.example"), "{error}");
    let SsfStreamError::IssuerMismatch { stream, .. } = error else {
        panic!("{error}");
    };
    assert_eq!(stream.issuer(), Some("https://other.example"));
}

#[tokio::test]
async fn registrar_deletes_stream_created_with_another_issuer_and_gives_up() {
    let transmitter = TestTransmitter::new();
    transmitter.set_stream_issuer(Some("https://other.example"));
    let stream = Arc::new(SsfReceiverStream::new());
    let registrar = SsfStreamRegistrar::for_managed_stream(
        client(&transmitter),
        stream.clone(),
        push_stream(&["CaepSessionRevoked"]),
    );
    registrar.start();
    eventually(Duration::from_secs(5), "the registrar gave up", || {
        registrar.state() == SsfStreamRegistrarState::Failed
    })
    .await;
    let last_error = registrar.last_error().unwrap();
    assert!(last_error.contains("with another issuer than"), "{last_error}");
    assert!(!last_error.contains("other.example"), "{last_error}");
    assert!(transmitter.streams().is_empty(), "the stream was deleted");
    assert!(stream.configuration().is_none());
    registrar.stop().await;
}

#[tokio::test]
async fn obtains_new_access_token_when_the_transmitter_rejects_the_current_one() {
    let transmitter = TestTransmitter::new();
    let client = client(&transmitter);
    client.streams().await.unwrap();
    transmitter.expire_access_tokens();
    client.streams().await.unwrap();
    assert_eq!(transmitter.token_requests(), 2);
}

#[tokio::test]
async fn registrar_creates_stream() {
    let transmitter = TestTransmitter::new();
    let stream = Arc::new(SsfReceiverStream::new());
    let registrar = SsfStreamRegistrar::for_managed_stream(
        client(&transmitter),
        stream.clone(),
        push_stream(&["CaepSessionRevoked"]),
    );
    assert_eq!(registrar.state(), SsfStreamRegistrarState::NotStarted);
    let registered = registrar.register().await.unwrap();
    assert_eq!(registrar.state(), SsfStreamRegistrarState::Registered);
    assert_eq!(stream.stream_id(), registered.stream_id().map(str::to_owned));
    assert_eq!(stream.audience().len(), 1);
    assert_eq!(transmitter.streams().len(), 1);
}

#[tokio::test]
async fn registrar_tells_its_listeners_once_the_stream_is_registered() {
    let transmitter = TestTransmitter::new();
    let stream = Arc::new(SsfReceiverStream::new());
    let registrar = SsfStreamRegistrar::for_managed_stream(
        client(&transmitter),
        stream.clone(),
        push_stream(&["CaepSessionRevoked"]),
    );
    let told = Arc::new(Mutex::new(Vec::new()));
    let listener = told.clone();
    registrar.add_listener(move |stream| listener.lock().unwrap().push(stream.stream_id().unwrap().to_owned()));
    registrar.start();
    assert!(registrar.is_running());
    eventually(Duration::from_secs(5), "the listener was told", || {
        !told.lock().unwrap().is_empty()
    })
    .await;
    assert_eq!(told.lock().unwrap()[0], stream.stream_id().unwrap());
    registrar.stop().await;
    assert!(!registrar.is_running());
}

#[tokio::test]
async fn registrar_reuses_existing_stream() {
    let transmitter = TestTransmitter::new();
    let existing = transmitter.add_stream(&push_stream(&["CaepSessionRevoked"]).claims());
    let stream = Arc::new(SsfReceiverStream::new());
    let registrar = SsfStreamRegistrar::for_managed_stream(
        client(&transmitter),
        stream.clone(),
        push_stream(&["CaepSessionRevoked"]),
    );
    let registered = registrar.register().await.unwrap();
    assert_eq!(registered.stream_id(), existing["stream_id"].as_str());
    assert_eq!(transmitter.streams().len(), 1);
}

#[tokio::test]
async fn registrar_updates_requested_events_of_existing_stream() {
    let transmitter = TestTransmitter::new();
    let existing = transmitter.add_stream(&push_stream(&["CaepSessionRevoked"]).claims());
    let stream = Arc::new(SsfReceiverStream::new());
    let desired = push_stream(&["CaepSessionRevoked", "CaepCredentialChange"]);
    let registrar = SsfStreamRegistrar::for_managed_stream(client(&transmitter), stream.clone(), desired);
    let registered = registrar.register().await.unwrap();
    assert_eq!(registered.stream_id(), existing["stream_id"].as_str());
    assert_eq!(registered.events_requested().len(), 2);
    assert_eq!(transmitter.streams().len(), 1);
}

#[tokio::test]
async fn registrar_changes_delivery_of_the_only_stream_the_transmitter_allows() {
    let transmitter = TestTransmitter::new();
    let poll = SsfStreamRequest::poll(&["CaepSessionRevoked".to_owned()], None).unwrap();
    let existing = transmitter.add_stream(&poll.claims());
    let stream = Arc::new(SsfReceiverStream::new());
    let registrar = SsfStreamRegistrar::for_managed_stream(
        client(&transmitter),
        stream.clone(),
        push_stream(&["CaepSessionRevoked"]),
    );
    let registered = registrar.register().await.unwrap();
    assert_eq!(registered.stream_id(), existing["stream_id"].as_str());
    assert_eq!(registered.delivery_method(), Some("urn:ietf:rfc:8935"));
    assert_eq!(
        registered.delivery_endpoint_url().unwrap().as_str(),
        "https://app.example/ssf/push"
    );
}

#[tokio::test]
async fn registrar_looks_up_stream_created_at_the_transmitter() {
    let transmitter = TestTransmitter::new();
    let existing = transmitter.add_stream(
        &SsfStreamRequest::poll(&["CaepSessionRevoked".to_owned()], None)
            .unwrap()
            .claims(),
    );
    let stream_id = existing["stream_id"].as_str().unwrap();
    let stream = Arc::new(SsfReceiverStream::new());
    let registrar = SsfStreamRegistrar::for_existing_stream(client(&transmitter), stream.clone(), stream_id);
    registrar.register().await.unwrap();
    assert_eq!(stream.stream_id().as_deref(), Some(stream_id));
    assert_eq!(
        stream
            .configuration()
            .unwrap()
            .delivery_endpoint_url()
            .unwrap()
            .as_str(),
        transmitter.poll_uri()
    );
    let missing =
        SsfStreamRegistrar::for_existing_stream(client(&transmitter), Arc::new(SsfReceiverStream::new()), "missing");
    assert_eq!(missing.register().await.unwrap_err().status(), 404);
}

#[tokio::test]
async fn registrar_retries_in_the_background_until_the_transmitter_answers() {
    let transmitter = TestTransmitter::new();
    transmitter.set_available(false);
    let stream = Arc::new(SsfReceiverStream::new());
    let registrar = SsfStreamRegistrar::for_managed_stream(
        client(&transmitter),
        stream.clone(),
        push_stream(&["CaepSessionRevoked"]),
    )
    .with_initial_retry_delay(Duration::from_millis(20));
    registrar.start();
    eventually(Duration::from_secs(5), "a failed attempt", || {
        registrar.last_error().is_some()
    })
    .await;
    assert_eq!(registrar.state(), SsfStreamRegistrarState::Registering);
    transmitter.set_available(true);
    eventually(Duration::from_secs(5), "the registration", || {
        registrar.state() == SsfStreamRegistrarState::Registered
    })
    .await;
    assert!(registrar.last_error().is_none());
    assert!(stream.stream_id().is_some());
    registrar.stop().await;
}

#[tokio::test]
async fn registrar_deletes_managed_stream_on_shutdown_if_asked() {
    let transmitter = TestTransmitter::new();
    let stream = Arc::new(SsfReceiverStream::new());
    let registrar = SsfStreamRegistrar::for_managed_stream(
        client(&transmitter),
        stream.clone(),
        push_stream(&["CaepSessionRevoked"]),
    )
    .with_delete_on_shutdown(true);
    registrar.start();
    eventually(Duration::from_secs(5), "the registration", || {
        registrar.state() == SsfStreamRegistrarState::Registered
    })
    .await;
    assert_eq!(transmitter.streams().len(), 1);
    registrar.stop().await;
    assert!(transmitter.streams().is_empty());
    // not asked: the stream stays
    let keep = SsfStreamRegistrar::for_managed_stream(
        client(&transmitter),
        Arc::new(SsfReceiverStream::new()),
        push_stream(&["CaepSessionRevoked"]),
    );
    keep.register().await.unwrap();
    keep.stop().await;
    assert_eq!(transmitter.streams().len(), 1);
    let _ = json!({});
}

#[tokio::test]
async fn refuses_existing_streams_with_another_issuer() {
    let transmitter = TestTransmitter::new();
    transmitter.set_stream_issuer(Some("https://other.example"));
    let existing = transmitter.add_stream(
        &SsfStreamRequest::poll(&["CaepSessionRevoked".to_owned()], None)
            .unwrap()
            .claims(),
    );
    let stream_id = existing["stream_id"].as_str().unwrap();
    let client = client(&transmitter);
    let mismatch = |result: Result<SsfStreamConfiguration, SsfStreamError>| {
        matches!(result, Err(SsfStreamError::IssuerMismatch { .. }))
    };
    assert!(mismatch(client.stream(stream_id).await));
    assert!(matches!(
        client.streams().await,
        Err(SsfStreamError::IssuerMismatch { .. })
    ));
    let changes = SsfStreamRequest::builder().description("x");
    assert!(mismatch(client.update_stream(stream_id, &changes).await));
    assert!(mismatch(
        client
            .replace_stream(
                stream_id,
                &SsfStreamRequest::poll(&["CaepSessionRevoked".to_owned()], None).unwrap()
            )
            .await
    ));
}

#[tokio::test]
async fn registrar_gives_up_on_existing_stream_with_another_issuer_without_deleting_it() {
    let transmitter = TestTransmitter::new();
    transmitter.set_stream_issuer(Some("https://other.example"));
    let existing = transmitter.add_stream(
        &SsfStreamRequest::poll(&["CaepSessionRevoked".to_owned()], None)
            .unwrap()
            .claims(),
    );
    let stream = Arc::new(SsfReceiverStream::new());
    let registrar = SsfStreamRegistrar::for_existing_stream(
        client(&transmitter),
        stream.clone(),
        existing["stream_id"].as_str().unwrap(),
    )
    .with_initial_retry_delay(Duration::from_millis(50));
    registrar.start();
    eventually(Duration::from_secs(5), "the registrar gave up", || {
        registrar.state() == SsfStreamRegistrarState::Failed
    })
    .await;
    registrar.stop().await;
    let last_error = registrar.last_error().unwrap();
    assert!(last_error.contains("with another issuer than"), "{last_error}");
    assert!(!last_error.contains("other.example"), "{last_error}");
    assert!(stream.stream_id().is_none());
    // the stream is not this registrar's to delete
    assert_eq!(transmitter.streams().len(), 1);

    // nor is one the receiver manages that it found at the transmitter
    let managed = SsfStreamRegistrar::for_managed_stream(
        client(&transmitter),
        Arc::new(SsfReceiverStream::new()),
        SsfStreamRequest::poll(&["CaepSessionRevoked".to_owned()], None).unwrap(),
    )
    .with_delete_on_shutdown(true);
    assert!(matches!(
        managed.register().await,
        Err(SsfStreamError::IssuerMismatch { .. })
    ));
    managed.stop().await;
    assert_eq!(transmitter.streams().len(), 1);
}

/// Hands the requests to the transmitter of the tests and records them; holds a list of the
/// streams (`GET .../streams`) until [opened](Self::open), as a transmitter that is slow to answer.
#[derive(Clone)]
struct Gated {
    transmitter: TestTransmitter,
    requests: Arc<Mutex<Vec<String>>>,
    held: Arc<AtomicUsize>,
    open: tokio::sync::watch::Sender<bool>,
}

impl Gated {
    fn new(transmitter: &TestTransmitter, open: bool) -> Self {
        Self {
            transmitter: transmitter.clone(),
            requests: Arc::default(),
            held: Arc::default(),
            open: tokio::sync::watch::Sender::new(open),
        }
    }

    fn open(&self) {
        self.open.send_replace(true);
    }

    fn requests(&self) -> usize {
        self.requests.lock().unwrap().len()
    }

    fn client(&self) -> Arc<SsfStreamClient> {
        Arc::new(SsfStreamClient::new(
            self.clone(),
            token_provider(&self.transmitter),
            common::metadata_resolver(&self.transmitter),
        ))
    }
}

#[async_trait]
impl SsfHttpClient for Gated {
    async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        self.requests
            .lock()
            .unwrap()
            .push(format!("{} {}", request.method, request.url.path()));
        if request.method == "GET" && request.url.path().ends_with("/streams") {
            self.held.fetch_add(1, Ordering::SeqCst);
            let _ = self.open.subscribe().wait_for(|open| *open).await;
        }
        self.transmitter.execute(request).await
    }
}

fn poll_stream() -> SsfStreamRequest {
    SsfStreamRequest::poll(&["CaepSessionRevoked".to_owned()], None).unwrap()
}

#[tokio::test]
async fn registrar_start_is_idempotent_and_stop_ends_the_registration() {
    let transmitter = TestTransmitter::new();
    transmitter.set_available(false);
    let stream = Arc::new(SsfReceiverStream::new());
    let registrar = SsfStreamRegistrar::for_managed_stream(client(&transmitter), stream.clone(), poll_stream())
        .with_initial_retry_delay(Duration::from_millis(20));
    registrar.start();
    registrar.start();
    assert!(registrar.is_running());
    // the metadata cannot be fetched, every attempt asks for it again
    eventually(Duration::from_secs(5), "three attempts", || transmitter.requests() >= 3).await;

    registrar.stop().await;
    registrar.stop().await;
    assert!(!registrar.is_running());
    let requests = transmitter.requests();
    during(Duration::from_millis(200), "no more attempts", || {
        transmitter.requests() == requests
    })
    .await;
    assert!(stream.stream_id().is_none());
}

#[tokio::test]
async fn registration_that_completes_after_stop_publishes_nothing() {
    let transmitter = TestTransmitter::new();
    let http = Gated::new(&transmitter, false);
    let stream = Arc::new(SsfReceiverStream::new());
    let registered = Arc::new(AtomicUsize::new(0));
    let registrar = SsfStreamRegistrar::for_managed_stream(http.client(), stream.clone(), poll_stream())
        .with_delete_on_shutdown(true);
    let counter = registered.clone();
    registrar.add_listener(move |_| {
        counter.fetch_add(1, Ordering::SeqCst);
    });
    registrar.start();
    eventually(Duration::from_secs(5), "the list of streams requested", || {
        http.held.load(Ordering::SeqCst) == 1
    })
    .await;

    // stop() lets the call complete, which creates the stream
    let stopping = tokio::spawn({
        let registrar = registrar.clone();
        async move { registrar.stop_with_timeout(Duration::MAX).await }
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!stopping.is_finished());
    http.open();
    tokio::time::timeout(Duration::from_secs(5), stopping)
        .await
        .unwrap()
        .unwrap();

    // the stream created on the way is deleted, as it would have been on shutdown
    assert!(http.requests.lock().unwrap().iter().any(|r| r.starts_with("POST")));
    assert!(transmitter.streams().is_empty());
    assert_eq!(registered.load(Ordering::SeqCst), 0);
    assert!(stream.stream_id().is_none());
    assert_ne!(registrar.state(), SsfStreamRegistrarState::Registered);
}

#[tokio::test]
async fn stop_with_timeout_abandons_a_call_that_takes_longer() {
    let transmitter = TestTransmitter::new();
    let http = Gated::new(&transmitter, false);
    let stream = Arc::new(SsfReceiverStream::new());
    let registrar = SsfStreamRegistrar::for_managed_stream(http.client(), stream.clone(), poll_stream())
        .with_delete_on_shutdown(true);
    registrar.start();
    eventually(Duration::from_secs(5), "the list of streams requested", || {
        http.held.load(Ordering::SeqCst) == 1
    })
    .await;

    tokio::time::timeout(
        Duration::from_secs(5),
        registrar.stop_with_timeout(Duration::from_millis(100)),
    )
    .await
    .unwrap();
    assert!(!registrar.is_running());

    // the call was dropped, nothing follows it
    http.open();
    during(Duration::from_millis(200), "no stream created", || {
        transmitter.streams().is_empty()
    })
    .await;
    assert!(stream.stream_id().is_none());
}

#[tokio::test]
async fn start_during_stop_waits_for_it() {
    let transmitter = TestTransmitter::new();
    let http = Gated::new(&transmitter, false);
    let stream = Arc::new(SsfReceiverStream::new());
    let registrar = SsfStreamRegistrar::for_managed_stream(http.client(), stream.clone(), poll_stream())
        .with_delete_on_shutdown(true);
    registrar.start();
    eventually(Duration::from_secs(5), "the list of streams requested", || {
        http.held.load(Ordering::SeqCst) == 1
    })
    .await;
    let stopping = tokio::spawn({
        let registrar = registrar.clone();
        async move { registrar.stop_with_timeout(Duration::MAX).await }
    });
    eventually(Duration::from_secs(5), "stop() took the registration", || {
        !registrar.is_running()
    })
    .await;

    registrar.start();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        http.held.load(Ordering::SeqCst),
        1,
        "the new registration waits for stop()"
    );
    http.open();
    tokio::time::timeout(Duration::from_secs(5), stopping)
        .await
        .unwrap()
        .unwrap();
    eventually(Duration::from_secs(5), "the new registration", || {
        registrar.state() == SsfStreamRegistrarState::Registered
    })
    .await;

    // the stream of the stopped registration is gone, the new one is the receiver's
    let streams = transmitter.streams();
    assert_eq!(streams.len(), 1);
    assert_eq!(streams[0]["stream_id"].as_str(), stream.stream_id().as_deref());
    registrar.stop().await;
    assert!(transmitter.streams().is_empty());
}

#[tokio::test]
async fn stop_deletes_only_a_stream_published_since_the_last_stop() {
    let transmitter = TestTransmitter::new();
    let http = Gated::new(&transmitter, true);
    let stream = Arc::new(SsfReceiverStream::new());
    let registrar = SsfStreamRegistrar::for_managed_stream(http.client(), stream.clone(), poll_stream())
        .with_delete_on_shutdown(true);

    // never started: nothing to delete
    registrar.stop().await;
    assert_eq!(http.requests(), 0);

    registrar.register().await.unwrap();
    registrar.stop().await;
    assert!(transmitter.streams().is_empty());
    let requests = http.requests();

    // the receiver keeps the stream id, a second stop() does not delete it again
    assert!(stream.stream_id().is_some());
    registrar.stop().await;
    assert_eq!(http.requests(), requests);
}

/// A transmitter that echoes the rejected stream configuration: the message of the error is
/// logged and shown by the health of the receiver.
#[tokio::test]
async fn failed_call_does_not_report_the_body_of_the_transmitter_as_it_is() {
    let transmitter = TestTransmitter::new();
    let echo = r#"{"err":"invalid_delivery","description":"cannot push with 'Bearer top-secret'","request":{"delivery":{"authorization_header":"Bearer top-secret"}}}"#;
    let scripted = common::Scripted::default()
        .respond(400, echo)
        .respond(500, "<html>Bearer top-secret</html>");
    let client = SsfStreamClient::new(
        scripted,
        easyssf_receiver::transmitter::FixedSsfTransmitterTokenProvider("token".to_owned()),
        common::metadata_resolver(&transmitter),
    );
    let stream = SsfStreamRequest::push(
        &Url::parse("https://app.example/ssf/push").unwrap(),
        Some("Bearer top-secret"),
        &["CaepSessionRevoked".to_owned()],
        None,
    )
    .unwrap();
    let error = client.create_stream(&stream).await.unwrap_err();
    assert_eq!(error.status(), 400);
    let message = error.to_string();
    assert!(!message.contains("top-secret"), "{message}");
    // no description, which is text of the transmitter, and no code that is none easyssf
    // knows: the transmitter may put anything there
    assert_eq!(message, "Stream management request (POST) failed with status 400");
    let message = client.create_stream(&stream).await.unwrap_err().to_string();
    assert!(!message.contains("top-secret"), "{message}");
    assert!(message.ends_with("status 500"), "{message}");
}

#[tokio::test]
async fn failed_call_reports_the_error_code_of_oauth_and_no_description() {
    let transmitter = TestTransmitter::new();
    let scripted = common::Scripted::default()
        .respond(
            403,
            r#"{"error":"insufficient_scope","error_description":"ssf.manage is needed"}"#,
        )
        .respond(400, r#"{"err":"bad","description":"told at length"}"#);
    let client = SsfStreamClient::new(
        scripted,
        easyssf_receiver::transmitter::FixedSsfTransmitterTokenProvider("token".to_owned()),
        common::metadata_resolver(&transmitter),
    );
    let message = client.streams().await.unwrap_err().to_string();
    assert_eq!(
        message,
        "Stream management request (GET) failed with status 403: insufficient_scope"
    );
    let message = client.streams().await.unwrap_err().to_string();
    assert_eq!(message, "Stream management request (GET) failed with status 400");
}

/// What a transmitter puts where an error code belongs is taken if it is a code that is known.
/// A header of one word that it echoes there is none.
#[tokio::test]
async fn echoed_credential_where_a_code_belongs_is_not_quoted() {
    let transmitter = TestTransmitter::new();
    let scripted = common::Scripted::default()
        .respond(400, r#"{"err":"push-credential-123"}"#)
        .respond(400, r#"{"error":"invalid_request","err":"push-credential-123"}"#)
        .respond(400, r#"{"err":42,"error":["invalid_request"]}"#);
    let client = SsfStreamClient::new(
        scripted,
        easyssf_receiver::transmitter::FixedSsfTransmitterTokenProvider("token".to_owned()),
        common::metadata_resolver(&transmitter),
    );
    let stream = SsfStreamRequest::push(
        &Url::parse("https://app.example/ssf/push").unwrap(),
        Some("push-credential-123"),
        &["CaepSessionRevoked".to_owned()],
        None,
    )
    .unwrap();
    let message = client.create_stream(&stream).await.unwrap_err().to_string();
    assert!(
        !message.contains("push-credential") && message.ends_with("status 400"),
        "{message}"
    );
    let message = client.create_stream(&stream).await.unwrap_err().to_string();
    assert!(
        !message.contains("push-credential") && message.ends_with("status 400: invalid_request"),
        "{message}"
    );
    let message = client.create_stream(&stream).await.unwrap_err().to_string();
    assert!(message.ends_with("status 400"), "{message}");
}

/// A transmitter of easyssf keeps the error code a receiver refuses a SET with if it is one it
/// knows. The codes of this receiver are among them.
#[test]
fn error_codes_of_the_receiver_are_known_to_a_transmitter_of_easyssf() {
    use easyssf_receiver::set::SsfErrorCode;
    for code in [
        SsfErrorCode::InvalidRequest,
        SsfErrorCode::InvalidKey,
        SsfErrorCode::InvalidIssuer,
        SsfErrorCode::InvalidAudience,
        SsfErrorCode::InvalidState,
        SsfErrorCode::AuthenticationFailed,
        SsfErrorCode::AccessDenied,
    ] {
        assert_eq!(
            easyssf_core::protocol::known_error_code(code.as_str()),
            Some(code.as_str())
        );
    }
}

/// A token provider of an application or an integration may say a failure in words of its own.
/// They are not the words of easyssf, and are not put into what the registration logs and shows.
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
    let client = SsfStreamClient::new(
        common::Scripted::default(),
        Failing,
        common::metadata_resolver(&transmitter),
    );
    let error = client.streams().await.unwrap_err();
    assert_eq!(
        error.to_string(),
        "Stream management request (GET) failed: the token provider failed"
    );
    assert_eq!(error.status(), 0);
    // behind an Arc as well, as the receiver holds it
    let provider: Arc<dyn easyssf_receiver::transmitter::SsfTransmitterTokenProvider> = Arc::new(Failing);
    let failure = provider.access_token().await.unwrap_err();
    assert_eq!(provider.reason_of(&failure), "the token provider failed");
}

#[tokio::test]
async fn rejected_access_token_is_not_sent_again_when_there_is_no_other() {
    let transmitter = TestTransmitter::new();
    let scripted = common::Scripted::default().respond(401, "");
    let client = SsfStreamClient::new(
        scripted.clone(),
        easyssf_receiver::transmitter::FixedSsfTransmitterTokenProvider("configured-token".to_owned()),
        common::metadata_resolver(&transmitter),
    );
    assert_eq!(client.streams().await.unwrap_err().status(), 401);
    assert_eq!(scripted.requests().len(), 1);
}

/// The transmitter does not return the header, so the receiver cannot tell whether the one it
/// expects now is the one the transmitter sends.
#[tokio::test]
async fn registrar_sends_a_changed_authorization_header_to_the_existing_stream() {
    let transmitter = TestTransmitter::new();
    let push = |header: &str| {
        SsfStreamRequest::push(
            &Url::parse("https://app.example/ssf/push").unwrap(),
            Some(header),
            &["CaepSessionRevoked".to_owned()],
            None,
        )
        .unwrap()
    };
    let registrar = |stream| {
        SsfStreamRegistrar::for_managed_stream(client(&transmitter), Arc::new(SsfReceiverStream::new()), stream)
    };
    let created = registrar(push("Bearer old")).register().await.unwrap();
    let stream_id = created.stream_id().unwrap().to_owned();
    assert_eq!(
        transmitter.push_authorization_header(&stream_id).as_deref(),
        Some("Bearer old")
    );
    let stream = registrar(push("Bearer new")).register().await.unwrap();
    assert_eq!(stream.stream_id(), Some(stream_id.as_str()));
    assert_eq!(
        transmitter.push_authorization_header(&stream_id).as_deref(),
        Some("Bearer new")
    );
    assert_eq!(transmitter.streams().len(), 1);
}

/// A stream without a header, or with POLL delivery, is only looked up as before.
#[tokio::test]
async fn registrar_does_not_update_an_existing_stream_that_needs_no_header() {
    let transmitter = TestTransmitter::new();
    let registrar = || {
        SsfStreamRegistrar::for_managed_stream(client(&transmitter), Arc::new(SsfReceiverStream::new()), poll_stream())
    };
    registrar().register().await.unwrap();
    let requests = transmitter.requests();
    registrar().register().await.unwrap();
    // a client of its own each time: the metadata, a token and the look-up, no PATCH
    assert_eq!(transmitter.requests(), requests + 3);
}

/// What a transmitter defines for itself goes to it as it is, with a create, an update and a
/// replace, on the stream and on the delivery.
#[tokio::test]
async fn stream_request_carries_properties_a_transmitter_defines_for_itself() {
    use easyssf_core::stream::SsfStreamDelivery;
    let transmitter = TestTransmitter::new();
    let client = client(&transmitter);
    let request = SsfStreamRequest::builder()
        .delivery(
            SsfStreamDelivery::poll()
                .with_property("https://vendor.example/batch", 10)
                .unwrap()
                // null is a member that is not there
                .with_property("https://vendor.example/gone", serde_json::Value::Null)
                .unwrap(),
        )
        .events_requested(&["CaepSessionRevoked"])
        .unwrap()
        .property("https://vendor.example/priority", "high")
        .unwrap();
    let created = client.create_stream(&request).await.unwrap();
    let stream_id = created.stream_id().unwrap().to_owned();
    let kept = transmitter.streams().remove(0);
    assert_eq!(kept["https://vendor.example/priority"], "high");
    assert_eq!(kept["delivery"]["https://vendor.example/batch"], 10);
    assert!(
        !kept["delivery"]
            .as_object()
            .unwrap()
            .contains_key("https://vendor.example/gone")
    );
    assert!(created.satisfies(&request));

    let low = SsfStreamRequest::builder()
        .property("https://vendor.example/priority", "low")
        .unwrap();
    let updated = client.update_stream(&stream_id, &low).await.unwrap();
    assert_eq!(updated.claims()["https://vendor.example/priority"], "low");
    // an update sends what it names only
    assert_eq!(updated.events_requested().len(), 1);
    assert!(!updated.satisfies(&request));
    let replaced = client.replace_stream(&stream_id, &request).await.unwrap();
    assert!(replaced.satisfies(&request));
}

#[tokio::test]
async fn registrar_sends_a_changed_additional_property_to_the_existing_stream() {
    let transmitter = TestTransmitter::new();
    let desired = |priority: &str| {
        poll_stream()
            .property("https://vendor.example/priority", priority)
            .unwrap()
    };
    let registrar = |request: SsfStreamRequest| {
        SsfStreamRegistrar::for_managed_stream(client(&transmitter), Arc::new(SsfReceiverStream::new()), request)
    };
    let first = registrar(desired("low")).register().await.unwrap();
    let before = transmitter.requests();
    let stream = registrar(desired("high")).register().await.unwrap();
    let changing = transmitter.requests() - before;
    // the same stream, updated
    assert_eq!(stream.stream_id(), first.stream_id());
    assert_eq!(transmitter.streams().len(), 1);
    assert_eq!(transmitter.streams()[0]["https://vendor.example/priority"], "high");
    // and left alone once it is what is asked for: one request less, the update
    let before = transmitter.requests();
    registrar(desired("high")).register().await.unwrap();
    assert_eq!(transmitter.requests() - before, changing - 1);
    assert_eq!(transmitter.streams()[0]["https://vendor.example/priority"], "high");
}

/// A transmitter of the drafts names the delivery methods as RISC did.
#[tokio::test]
async fn stream_with_a_legacy_delivery_method_is_read_as_push_or_poll() {
    use easyssf_core::SsfDeliveryMethod;
    let transmitter = TestTransmitter::new();
    let legacy = json!({
        "delivery": { "method": SsfDeliveryMethod::Poll.legacy_uri(), "endpoint_url": "https://transmitter.example/poll" },
        "events_requested": [easyssf_core::event_types::CAEP_SESSION_REVOKED]
    });
    transmitter.add_stream(legacy.as_object().unwrap());
    let stream = client(&transmitter).streams().await.unwrap().remove(0);
    let delivery = stream.delivery().unwrap();
    assert!(delivery.is_poll());
    assert!(delivery.has_legacy_method());
    assert_eq!(delivery.delivery_method(), Some(SsfDeliveryMethod::Poll));
}

#[tokio::test]
async fn status_of_a_stream_is_one_of_three_states() {
    use easyssf_core::stream::SsfStreamState;
    let transmitter = TestTransmitter::new();
    let client = client(&transmitter);
    let stream = client.create_stream(&poll_stream()).await.unwrap();
    let stream_id = stream.stream_id().unwrap();
    let status = client.status(stream_id).await.unwrap();
    assert_eq!(status.state(), Some(SsfStreamState::Enabled));
    assert!(status.is_enabled());
    let paused = client
        .update_status(stream_id, SsfStreamState::Paused.value(), Some("maintenance"))
        .await
        .unwrap();
    assert!(paused.is_paused());
    // what the transmitter says that is none of the three can still be read
    let other = client.update_status(stream_id, "suspended", None).await.unwrap();
    assert_eq!(other.status, "suspended");
    assert_eq!(other.state(), None);
}

/// The transmitter of the tests for its metadata, and an error that quotes URLs for all else.
#[derive(Clone)]
struct QuotingUrls(TestTransmitter, &'static str);

#[async_trait]
impl SsfHttpClient for QuotingUrls {
    async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        if request.url.path().contains("/.well-known/") {
            return self.0.execute(request).await;
        }
        Ok(SsfHttpResponse {
            status: 400,
            headers: Vec::new(),
            body: self.1.to_owned(),
        })
    }
}

/// A transmitter may quote the URL it was called with in what it says about an error, or another
/// URL of its own: the description is text of the transmitter and is not quoted at all.
#[tokio::test]
async fn description_of_the_transmitter_is_not_quoted() {
    let transmitter = TestTransmitter::new();
    let quoting = r#"{"error":"invalid_request","error_description":"no stream at https://idp.example/streams?stream_id=1&access_token=s3cr3t, see https://user:pw0rd@idp.example/docs"}"#;
    let client = SsfStreamClient::new(
        QuotingUrls(transmitter.clone(), quoting),
        easyssf_receiver::transmitter::FixedSsfTransmitterTokenProvider("token".to_owned()),
        common::metadata_resolver(&transmitter),
    );
    let error = client.create_stream(&poll_stream()).await.unwrap_err().to_string();
    for quoted in ["s3cr3t", "pw0rd", "no stream at", "idp.example"] {
        assert!(!error.contains(quoted), "{error}");
    }
    assert!(error.ends_with("failed with status 400: invalid_request"), "{error}");

    // and what an HTTP client says of the call that failed
    let failing = SsfStreamClient::new(
        common::QuotingItsUrl,
        easyssf_receiver::transmitter::FixedSsfTransmitterTokenProvider("token".to_owned()),
        Arc::new(
            easyssf_receiver::transmitter::SsfTransmitterMetadataResolver::new(
                "https://idp.example",
                Some(Url::parse("https://idp.example/metadata?token=s3cr3t").unwrap()),
                common::QuotingItsUrl,
                easyssf_receiver::transmitter::SsfTransmitterUriPolicy::DEFAULT,
            )
            .unwrap(),
        ),
    );
    let error = failing.streams().await.unwrap_err().to_string();
    assert!(
        !error.contains("s3cr3t") && !error.contains("connection refused"),
        "{error}"
    );
    // the location of the metadata is of the configuration, and is named without its query
    assert!(error.contains("https://idp.example/metadata"), "{error}");

    // the endpoints are of the transmitter: a call that failed does not name them
    let unreachable = SsfStreamClient::new(
        FailingBeyondMetadata(transmitter.clone()),
        easyssf_receiver::transmitter::FixedSsfTransmitterTokenProvider("token".to_owned()),
        common::metadata_resolver(&transmitter),
    );
    let error = unreachable.streams().await.unwrap_err().to_string();
    assert_eq!(error, "Stream management request (GET) failed: The request failed");
}

/// Answers the metadata and fails every other call as an HTTP client that names its URL.
struct FailingBeyondMetadata(TestTransmitter);

#[async_trait]
impl SsfHttpClient for FailingBeyondMetadata {
    async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        if request.url.path().contains("/.well-known/") {
            return self.0.execute(request).await;
        }
        Err(format!("error sending request for url ({}?token=s3cr3t)", request.url).into())
    }
}
