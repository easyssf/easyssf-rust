//! Shared helpers of the transmitter tests.
#![allow(dead_code)]

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use easyssf_core::BoxError;
use easyssf_core::http::{SsfHttpClient, SsfHttpRequest, SsfHttpResponse};
use easyssf_transmitter::{
    Clock, FixedTokenSsfReceiverAuthenticator, JwtSsfSetSigner, SsfEndpointRequest, SsfEndpointResponse,
    SsfTransmitter, SsfTransmitterEndpoints, SsfTransmitterSettings,
};
use serde_json::{Map, Value, json};
use url::Url;

pub const ISSUER: &str = "https://tx.example/tenants/a";
pub const RECEIVER: &str = "receiver";
pub const TOKEN: &str = "receiver-token";

/// A clock the tests move by hand.
#[derive(Clone)]
pub struct TestClock(Arc<Mutex<SystemTime>>);

impl TestClock {
    pub fn new() -> Self {
        Self(Arc::new(Mutex::new(SystemTime::now())))
    }

    pub fn clock(&self) -> Clock {
        let time = self.0.clone();
        Arc::new(move || *time.lock().unwrap())
    }

    pub fn advance(&self, duration: Duration) {
        *self.0.lock().unwrap() += duration;
    }
}

/// A receiver that answers pushes as scripted and records them: the last response is repeated.
#[derive(Clone, Default)]
pub struct PushReceiver {
    responses: Arc<Mutex<VecDeque<SsfHttpResponse>>>,
    requests: Arc<Mutex<Vec<SsfHttpRequest>>>,
}

impl PushReceiver {
    pub fn accepting() -> Self {
        Self::default().respond(SsfHttpResponse::new(202, ""))
    }

    pub fn respond(self, response: SsfHttpResponse) -> Self {
        self.responses.lock().unwrap().push_back(response);
        self
    }

    pub fn then(&self, response: SsfHttpResponse) {
        let mut responses = self.responses.lock().unwrap();
        responses.clear();
        responses.push_back(response);
    }

    pub fn requests(&self) -> Vec<SsfHttpRequest> {
        self.requests.lock().unwrap().clone()
    }

    pub fn pushed(&self) -> usize {
        self.requests.lock().unwrap().len()
    }
}

#[async_trait]
impl SsfHttpClient for PushReceiver {
    async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        self.requests.lock().unwrap().push(request);
        let mut responses = self.responses.lock().unwrap();
        match responses.len() {
            0 => Err("the receiver cannot be reached".into()),
            1 => Ok(responses[0].clone()),
            _ => Ok(responses.pop_front().unwrap()),
        }
    }
}

pub fn settings() -> SsfTransmitterSettings {
    SsfTransmitterSettings {
        // tests ask for verifications as often as they like, unless they test the interval
        min_verification_interval: Duration::ZERO,
        ..SsfTransmitterSettings::new(ISSUER)
    }
}

pub fn transmitter_with(settings: SsfTransmitterSettings, receiver: &PushReceiver) -> SsfTransmitter {
    SsfTransmitter::builder(settings, JwtSsfSetSigner::generate())
        .http_client(receiver.clone())
        .build()
        .unwrap()
}

pub fn transmitter() -> SsfTransmitter {
    transmitter_with(settings(), &PushReceiver::accepting())
}

pub fn endpoints(transmitter: &SsfTransmitter) -> SsfTransmitterEndpoints {
    SsfTransmitterEndpoints::new(
        transmitter.clone(),
        FixedTokenSsfReceiverAuthenticator::new(RECEIVER, TOKEN),
    )
}

pub fn object(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}

/// A request of the receiver to an endpoint below the issuer.
pub async fn call(
    endpoints: &SsfTransmitterEndpoints,
    method: &str,
    path_and_query: &str,
    body: Option<Value>,
) -> SsfEndpointResponse {
    call_as(
        endpoints,
        Some(&format!("Bearer {TOKEN}")),
        method,
        path_and_query,
        body,
    )
    .await
}

pub async fn call_as(
    endpoints: &SsfTransmitterEndpoints,
    authorization: Option<&str>,
    method: &str,
    path_and_query: &str,
    body: Option<Value>,
) -> SsfEndpointResponse {
    let url = Url::parse(&format!("{}{path_and_query}", endpoints.transmitter().issuer())).unwrap();
    let body = body.map(|body| body.to_string());
    endpoints
        .handle(
            SsfEndpointRequest::new(method, url)
                .with_authorization(authorization)
                .with_body(body.as_deref()),
        )
        .await
}

pub fn json_of(response: &SsfEndpointResponse) -> Value {
    serde_json::from_str(response.body.as_deref().unwrap_or("null")).unwrap()
}

pub fn header<'a>(response: &'a SsfEndpointResponse, name: &str) -> Option<&'a str> {
    response
        .headers
        .iter()
        .find(|(known, _)| known.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

pub fn poll_delivery() -> Value {
    json!({ "method": "urn:ietf:rfc:8936" })
}

pub fn push_delivery() -> Value {
    json!({ "method": "urn:ietf:rfc:8935", "endpoint_url": "https://rx.example/ssf/push", "authorization_header": "Bearer push-secret" })
}

/// Creates the stream of the receiver and returns its identifier.
pub async fn create_stream(endpoints: &SsfTransmitterEndpoints, delivery: Value) -> String {
    let response = call(
        endpoints,
        "POST",
        "/streams",
        Some(json!({ "delivery": delivery, "events_requested": ["CaepSessionRevoked", "CaepCredentialChange"] })),
    )
    .await;
    assert_eq!(response.status, 201, "{:?}", response.body);
    json_of(&response)["stream_id"].as_str().unwrap().to_owned()
}

/// Polls the stream and returns the response.
pub async fn poll(endpoints: &SsfTransmitterEndpoints, stream_id: &str, request: Value) -> Value {
    let response = call(endpoints, "POST", &format!("/poll/{stream_id}"), Some(request)).await;
    assert_eq!(response.status, 200, "{:?}", response.body);
    json_of(&response)
}

/// The `jti` of the SETs a poll response hands out, in their order.
pub fn jtis(response: &Value) -> Vec<String> {
    response["sets"].as_object().unwrap().keys().cloned().collect()
}

/// The claims of a SET, without any verification.
pub fn claims_of(set: &str) -> Map<String, Value> {
    use base64::Engine;
    let payload = set.split('.').nth(1).unwrap();
    let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(payload)
        .unwrap();
    serde_json::from_slice(&payload).unwrap()
}

/// Waits until a condition that has to be asked for holds, three seconds at most.
#[allow(dead_code)]
pub async fn until<F, Fut>(what: &str, condition: F)
where
    F: Fn() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while !condition().await {
        assert!(tokio::time::Instant::now() < deadline, "Timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}
