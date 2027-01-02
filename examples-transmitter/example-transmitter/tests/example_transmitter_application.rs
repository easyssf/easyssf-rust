//! The walk through the README section "Just a transmitter": a receiver finds the transmitter,
//! creates a stream it polls, and fetches and acknowledges what happens to a user.

use base64::Engine;
use serde_json::{Value, json};

const TOKEN: &str = "demo-token";

/// Starts the application on a port of its own, which is its issuer.
async fn start() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("port");
    let base_url = format!("http://{}", listener.local_addr().expect("address"));
    let mut config = example_transmitter::transmitter_config().expect("configuration");
    config.issuer = base_url.clone();
    let application = example_transmitter::build(&config).expect("application");
    application.transmitter.start();
    tokio::spawn(axum::serve(listener, application.router.clone()).into_future());
    base_url
}

fn claims_of(set: &str) -> Value {
    let payload = set.split('.').nth(1).expect("a JWS");
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .expect("base64url");
    serde_json::from_slice(&payload).expect("claims")
}

async fn post(http: &reqwest::Client, url: &str, token: Option<&str>, body: Value) -> reqwest::Response {
    let mut request = http.post(url).json(&body);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    request.send().await.expect("a response")
}

#[tokio::test(flavor = "multi_thread")]
async fn stream_is_not_created_without_the_token_of_the_receiver() {
    let base_url = start().await;
    let http = reqwest::Client::new();
    let stream = json!({ "delivery": { "method": "urn:ietf:rfc:8936" } });
    let streams = format!("{base_url}/streams");
    assert_eq!(post(&http, &streams, None, stream.clone()).await.status(), 401);
    assert_eq!(post(&http, &streams, Some("another"), stream).await.status(), 401);
    // and what is no endpoint of the transmitter is none of the application
    assert_eq!(
        http.get(format!("{base_url}/nothing")).send().await.unwrap().status(),
        404
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn receiver_polls_what_happens_to_a_user() {
    let base_url = start().await;
    let http = reqwest::Client::new();

    let metadata: Value = http
        .get(format!("{base_url}/.well-known/ssf-configuration"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(metadata["issuer"], base_url);
    let configuration_endpoint = metadata["configuration_endpoint"].as_str().unwrap();

    // the receiver "demo" of the configuration, with its token
    let created = post(
        &http,
        configuration_endpoint,
        Some(TOKEN),
        json!({
            "delivery": { "method": "urn:ietf:rfc:8936" },
            "events_requested": ["https://schemas.openid.net/secevent/caep/event-type/session-revoked"],
        }),
    )
    .await;
    assert_eq!(created.status(), 201);
    let stream: Value = created.json().await.unwrap();
    let poll = stream["delivery"]["endpoint_url"].as_str().unwrap().to_owned();
    assert!(poll.starts_with(&base_url), "{poll}");

    // something happens to a user
    let published: Value = post(
        &http,
        &format!("{base_url}/users/alice/revoke-sessions"),
        None,
        json!({}),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(published["sets"].as_array().unwrap().len(), 1);
    // the stream did not ask for this one
    let other: Value = post(
        &http,
        &format!("{base_url}/users/alice/change-password"),
        None,
        json!({}),
    )
    .await
    .json()
    .await
    .unwrap();
    assert_eq!(other["sets"], json!([]));

    // the receiver fetches the SET and looks into it
    let polled: Value = post(&http, &poll, Some(TOKEN), json!({})).await.json().await.unwrap();
    let sets = polled["sets"].as_object().unwrap();
    assert_eq!(sets.len(), 1);
    let (jti, set) = sets.iter().next().unwrap();
    assert_eq!(published["sets"][0], json!(jti));
    let claims = claims_of(set.as_str().unwrap());
    assert_eq!(claims["iss"], base_url);
    // the name of the receiver, as the configuration of the stream says
    assert_eq!(claims["aud"], "demo");
    assert_eq!(stream["aud"], json!(["demo"]));
    assert_eq!(
        claims["sub_id"],
        json!({ "format": "iss_sub", "iss": base_url, "sub": "alice" })
    );
    let event = &claims["events"]["https://schemas.openid.net/secevent/caep/event-type/session-revoked"];
    assert_eq!(event["initiating_entity"], "admin");
    assert_eq!(event["reason_admin"]["en"], "Sessions ended by an administrator");
    assert!(event["event_timestamp"].is_i64());

    // and acknowledges it
    let acknowledged: Value = post(&http, &poll, Some(TOKEN), json!({ "ack": [jti] }))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(acknowledged["sets"], json!({}));
}
