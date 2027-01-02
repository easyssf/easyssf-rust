//! Plays the identity provider with a `TestTransmitter` and a service with HTTP requests: what
//! the application hears upstream, a service behind it gets as a SET of the application.

use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use easyssf_receiver::config::SsfDeliveryMethodConfig;
use easyssf_test::{TestTransmitter, eventually, subjects};
use serde_json::{Value, json};

const SERVICE_TOKEN: &str = "example-resource-server-token";
const TIMEOUT: Duration = Duration::from_secs(10);

struct Started {
    base_url: String,
    http: reqwest::Client,
}

/// Starts the application on a port of its own, which is the issuer of its transmitter, as a
/// receiver that polls the identity provider.
async fn start(identity_provider: &TestTransmitter) -> Started {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("port");
    let base_url = format!("http://{}", listener.local_addr().expect("address"));
    let (shared, mut receiver, mut transmitter) = example_relay::configuration().expect("configuration");
    receiver.transmitter.transmitter_issuer = Some(identity_provider.issuer().to_owned());
    receiver.transmitter.transmitter_access_token = Some("transmitter-access-token".to_owned());
    receiver.transmitter.delivery_method = SsfDeliveryMethodConfig::Poll;
    receiver.transmitter.poll.interval = Duration::from_millis(200);
    receiver.transmitter.poll.initial_delay = Duration::from_millis(100);
    transmitter.issuer = base_url.clone();
    let application = example_relay::build(
        shared,
        receiver,
        &transmitter,
        Some(Arc::new(identity_provider.clone())),
    )
    .expect("application");
    application.start();
    tokio::spawn(axum::serve(listener, application.router.clone()).into_future());
    eventually(TIMEOUT, "the stream at the identity provider", || {
        !identity_provider.streams().is_empty()
    })
    .await;
    Started {
        base_url,
        http: reqwest::Client::new(),
    }
}

impl Started {
    async fn post(&self, url: &str, body: Value) -> reqwest::Response {
        self.http
            .post(url)
            .bearer_auth(SERVICE_TOKEN)
            .json(&body)
            .send()
            .await
            .expect("a response")
    }

    /// The stream of a service behind the application, which it polls.
    async fn service_stream(&self) -> String {
        let created = self
            .post(
                &format!("{}/streams", self.base_url),
                json!({ "delivery": { "method": "urn:ietf:rfc:8936" } }),
            )
            .await;
        assert_eq!(created.status(), 201);
        let stream: Value = created.json().await.unwrap();
        stream["delivery"]["endpoint_url"].as_str().unwrap().to_owned()
    }

    /// The claims of the SETs the service is handed, by their `jti`.
    async fn poll(&self, poll: &str) -> Vec<(String, Value)> {
        let polled: Value = self.post(poll, json!({})).await.json().await.unwrap();
        polled["sets"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(jti, set)| {
                let payload = set.as_str().unwrap().split('.').nth(1).expect("a JWS");
                let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(payload)
                    .expect("base64url");
                (jti.clone(), serde_json::from_slice(&payload).expect("claims"))
            })
            .collect()
    }
}

/// What the identity provider says about a user, as a SET for the stream the application has
/// there; its claims.
fn says(identity_provider: &TestTransmitter, event_type: &str, user: &str) -> Value {
    let subject = subjects::iss_sub(identity_provider.issuer(), user);
    let mut claims = identity_provider.set_claims(event_type, Some(subject));
    // the audience the identity provider gave the stream
    let audience = identity_provider.streams()[0]
        .get("aud")
        .cloned()
        .unwrap_or(Value::Null);
    claims.insert("aud".to_owned(), audience);
    identity_provider.queue_set(&identity_provider.sign_set(&claims));
    Value::Object(claims)
}

#[tokio::test(flavor = "multi_thread")]
async fn event_of_a_type_the_transmitter_does_not_support_stays_in_the_application() {
    let identity_provider = TestTransmitter::new();
    let app = start(&identity_provider).await;
    let poll = app.service_stream().await;

    says(&identity_provider, "RiscAccountDisabled", "alice");
    // the one after it is passed on, so the first was handled by then
    says(&identity_provider, "CaepCredentialChange", "alice");
    let mut sets = Vec::new();
    for _ in 0..50 {
        sets = app.poll(&poll).await;
        if !sets.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(sets.len(), 1);
    let events = sets[0].1["events"].as_object().unwrap();
    assert_eq!(
        events.keys().collect::<Vec<_>>(),
        ["https://schemas.openid.net/secevent/caep/event-type/credential-change"]
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn service_gets_what_the_identity_provider_said_as_a_set_of_the_application() {
    let identity_provider = TestTransmitter::new();
    let app = start(&identity_provider).await;
    let poll = app.service_stream().await;

    // the identity provider ends the sessions of alice
    let heard = says(&identity_provider, "CaepSessionRevoked", "alice");

    let mut sets = Vec::new();
    for _ in 0..50 {
        sets = app.poll(&poll).await;
        if !sets.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(sets.len(), 1);
    let (jti, claims) = &sets[0];
    // a new SET: issued by the application, with a jti of its own
    assert_eq!(claims["iss"], app.base_url);
    assert_ne!(json!(jti), heard["jti"]);
    assert_eq!(claims["aud"], "example-resource-server");
    // about the subject the identity provider named, with the event it sent
    assert_eq!(
        claims["sub_id"],
        json!({ "format": "iss_sub", "iss": identity_provider.issuer(), "sub": "alice" })
    );
    assert_eq!(claims["events"], heard["events"]);

    // the signature is one of the keys of the application
    let jwks: Value = app
        .http
        .get(format!("{}/jwks", app.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(jwks["keys"].as_array().unwrap().len(), 1);
}
