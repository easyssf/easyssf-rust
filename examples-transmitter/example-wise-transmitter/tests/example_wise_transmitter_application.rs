//! The walk through the README section "Workload identity events": a relying party follows
//! workloads and the trust domain, and learns what happens to them.

use base64::Engine;
use example_wise_transmitter::wise::{EVENT_TYPES, Scope};
use serde_json::{Map, Value, json};

const TOKEN: &str = "demo-token";
const WISE: &str = "https://schemas.openid.net/secevent/wise/event-type/";

struct Started {
    base_url: String,
    http: reqwest::Client,
}

/// Starts the application on a port of its own, which is its issuer.
async fn start() -> Started {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("port");
    let base_url = format!("http://{}", listener.local_addr().expect("address"));
    let (example, shared, mut config) = example_wise_transmitter::configuration().expect("configuration");
    config.issuer = base_url.clone();
    let application = example_wise_transmitter::build(&example, &shared, &config).expect("application");
    application.transmitter.start();
    tokio::spawn(axum::serve(listener, application.router.clone()).into_future());
    Started {
        base_url,
        http: reqwest::Client::new(),
    }
}

impl Started {
    async fn post(&self, path: &str, token: Option<&str>, body: Value) -> reqwest::Response {
        let url = if path.starts_with("http") {
            path.to_owned()
        } else {
            format!("{}{path}", self.base_url)
        };
        let mut request = self.http.post(url).json(&body);
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        request.send().await.expect("a response")
    }

    /// A stream of the receiver that is polled; the response to its creation.
    async fn new_stream(&self, events_requested: Option<&[&str]>) -> Value {
        let mut request = json!({ "delivery": { "method": "urn:ietf:rfc:8936" } });
        if let Some(events) = events_requested {
            let events: Vec<String> = events.iter().map(|name| format!("{WISE}{name}")).collect();
            request["events_requested"] = json!(events);
        }
        let created = self.post("/streams", Some(TOKEN), request).await;
        assert_eq!(created.status(), 201);
        created.json().await.unwrap()
    }

    async fn follow(&self, stream: &Value, uri: &str) {
        let request = json!({ "stream_id": stream["stream_id"], "subject": { "format": "uri", "uri": uri } });
        let added = self.post("/subjects/add", Some(TOKEN), request).await;
        assert_eq!(added.status(), 200, "{uri}");
    }

    /// The claims of the SETs a poll hands out.
    async fn poll(&self, stream: &Value) -> Vec<Value> {
        let poll = stream["delivery"]["endpoint_url"].as_str().unwrap();
        let polled: Value = self.post(poll, Some(TOKEN), json!({})).await.json().await.unwrap();
        polled["sets"]
            .as_object()
            .unwrap()
            .values()
            .map(|set| {
                let payload = set.as_str().unwrap().split('.').nth(1).expect("a JWS");
                let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(payload)
                    .expect("base64url");
                serde_json::from_slice(&payload).expect("claims")
            })
            .collect()
    }
}

fn event_of<'a>(sets: &'a [Value], name: &str) -> Option<&'a Value> {
    sets.iter()
        .find(|claims| claims["events"].get(format!("{WISE}{name}")).is_some())
}

#[tokio::test(flavor = "multi_thread")]
async fn event_that_the_profile_does_not_have_or_that_lacks_what_it_needs_is_refused() {
    let app = start().await;
    let status = |path: &'static str, body: Value| {
        let app = &app;
        async move { app.post(path, None, body).await.status().as_u16() }
    };
    assert_eq!(
        status("/events/workload-teleported?workload=ledger", json!({})).await,
        404
    );
    // an event about a workload names the workload
    assert_eq!(status("/events/workload-enabled", json!({})).await, 400);
    // and has the members the profile requires
    assert_eq!(
        status("/events/credential-issued?workload=ledger", json!({})).await,
        400
    );
    assert_eq!(
        status("/events/trust-anchor-added", json!({ "anchor_type": "jwks" })).await,
        400
    );
    assert_eq!(
        status(
            "/events/credential-issued?workload=ledger",
            json!({ "credential_type": "wit" })
        )
        .await,
        200
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn relying_party_follows_a_workload_and_the_trust_domain_and_learns_what_happens_to_them() {
    let app = start().await;
    let metadata: Value = app
        .http
        .get(format!("{}/.well-known/ssf-configuration", app.base_url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    // a stream gets the events of the subjects its receiver adds, and of no others
    assert_eq!(metadata["default_subjects"], "NONE");
    assert_eq!(
        metadata["add_subject_endpoint"],
        format!("{}/subjects/add", app.base_url)
    );
    let stream = app
        .new_stream(Some(&[
            "workload-disabled",
            "credential-revoked",
            "trust-anchor-rotated",
        ]))
        .await;

    // nothing about a workload the relying party does not follow
    let unknown: Value = app
        .post("/workloads/payment-service/disable", None, json!({}))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(unknown["sets"], json!([]));

    app.follow(&stream, "wimse://trust.example.com/workload/payment-service")
        .await;
    app.follow(&stream, "wimse://trust.example.com").await;
    let disabled = app
        .post("/workloads/payment-service/disable?reason=compromise", None, json!({}))
        .await;
    assert_eq!(disabled.status(), 200);
    let disabled: Value = disabled.json().await.unwrap();
    let txn = disabled["txn"].as_str().unwrap();

    // the workload that was disabled and its credential that was revoked with it
    let sets = app.poll(&stream).await;
    assert_eq!(sets.len(), 2);
    for name in ["workload-disabled", "credential-revoked"] {
        let claims = event_of(&sets, name).unwrap_or_else(|| panic!("no {name}"));
        // one cause: the same txn (WISE, "Correlating Related Events")
        assert_eq!(claims["txn"], txn);
        // the subject is the workload, a top-level sub_id in the uri format
        assert_eq!(
            claims["sub_id"],
            json!({ "format": "uri", "uri": "wimse://trust.example.com/workload/payment-service" })
        );
        // every WISE event says when it happened, as a number
        assert!(claims["events"][format!("{WISE}{name}")]["event_timestamp"].is_i64());
    }
    let revoked = &event_of(&sets, "credential-revoked").unwrap()["events"][format!("{WISE}credential-revoked")];
    assert_eq!(revoked["credential_type"], "wit");
    assert_eq!(revoked["reason"], "compromise");

    // an event the stream did not ask for is not delivered
    let other: Value = app
        .post(
            "/events/credential-compromised?workload=payment-service",
            None,
            json!({ "credential_type": "wit" }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(other["sets"], json!([]));

    // an event about the trust domain itself has the trust domain as its subject
    let rotated: Value = app
        .post(
            "/events/trust-anchor-rotated",
            None,
            json!({ "anchor_type": "jwks", "trust_domain": "trust.example.com" }),
        )
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(rotated["sets"].as_array().unwrap().len(), 1);
    // nothing was acknowledged: the two from before are handed out again
    let all = app.poll(&stream).await;
    assert_eq!(all.len(), 3);
    let rotated = event_of(&all, "trust-anchor-rotated").unwrap();
    assert_eq!(rotated["sub_id"]["uri"], "wimse://trust.example.com");
    assert_eq!(
        rotated["events"][format!("{WISE}trust-anchor-rotated")]["trust_domain"],
        "trust.example.com"
    );
}

/// Every event type of the profile is one the transmitter supports, by the alias the
/// configuration registers for it, and one the application publishes.
#[tokio::test(flavor = "multi_thread")]
async fn every_event_type_of_the_profile_is_delivered_to_a_stream_that_follows_its_subject() {
    let app = start().await;
    // without events_requested a stream asks for every event type
    let stream = app.new_stream(None).await;
    app.follow(&stream, "wimse://trust.example.com/workload/ledger").await;
    app.follow(&stream, "wimse://trust.example.com").await;
    // the partner of a federation is another trust domain
    app.follow(&stream, "wimse://partner.example.org").await;

    let subject_of = |event_type: &example_wise_transmitter::wise::WiseEventType| match event_type.scope {
        Scope::Workload => "wimse://trust.example.com/workload/ledger",
        Scope::TrustDomain if event_type.name.starts_with("trust-domain-federation") => "wimse://partner.example.org",
        Scope::TrustDomain => "wimse://trust.example.com",
    };
    for event_type in EVENT_TYPES {
        let alias = event_type.alias().unwrap();
        let uri = format!("{WISE}{}", event_type.name);
        assert!(
            stream["events_delivered"].as_array().unwrap().contains(&json!(uri)),
            "{alias}"
        );
        let mut payload = Map::new();
        for member in event_type.required {
            let value = match *member {
                "trust_domain" => subject_of(&event_type).trim_start_matches("wimse://"),
                _ => "x",
            };
            payload.insert((*member).to_owned(), json!(value));
        }
        let query = if event_type.scope == Scope::Workload {
            "?workload=ledger"
        } else {
            ""
        };
        let published = app
            .post(
                &format!("/events/{}{query}", event_type.name),
                None,
                Value::Object(payload),
            )
            .await;
        assert_eq!(published.status(), 200, "{alias}");
        let published: Value = published.json().await.unwrap();
        assert_eq!(published["event"], json!(alias));
        assert_eq!(published["sets"].as_array().unwrap().len(), 1, "{alias}");
    }

    let sets = app.poll(&stream).await;
    assert_eq!(sets.len(), EVENT_TYPES.len());
    for event_type in EVENT_TYPES {
        let claims = event_of(&sets, event_type.name).unwrap_or_else(|| panic!("no {}", event_type.name));
        assert_eq!(claims["sub_id"]["uri"], subject_of(&event_type), "{}", event_type.name);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn publication_always_adds_a_numeric_event_timestamp() {
    let app = start().await;
    let stream = app.new_stream(None).await;
    app.follow(&stream, "wimse://trust.example.com/workload/ledger").await;
    for value in [Value::Null, json!("yesterday")] {
        let published = app
            .post(
                "/events/workload-enabled?workload=ledger",
                None,
                json!({ "event_timestamp": value }),
            )
            .await;
        assert_eq!(published.status(), 200);
    }
    let sets = app.poll(&stream).await;
    assert_eq!(sets.len(), 2);
    for claims in &sets {
        assert!(claims["events"][format!("{WISE}workload-enabled")]["event_timestamp"].is_i64());
    }
}
