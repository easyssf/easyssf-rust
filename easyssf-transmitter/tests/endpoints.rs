//! The endpoints of the transmitter: metadata, who may call, and stream management (SSF 1.0,
//! sections 7 and 8.1). After `SsfTransmitterEndpointsTests`, `SsfTransmitterMetadataPathTests`,
//! `SsfReceiverAccessTests` and `SsfPushEndpointPolicyTests` of the Java library.

mod common;

use std::time::Duration;

use common::*;
use easyssf_core::SsfDeliveryMethod;
use easyssf_core::metadata::SsfTransmitterMetadata;
use easyssf_transmitter::{
    FixedTokenSsfReceiverAuthenticator, SsfEndpointRequest, SsfReceiverAccess, SsfTransmitterEndpoints,
    SsfTransmitterSettings,
};
use serde_json::json;
use url::Url;

async fn get(endpoints: &SsfTransmitterEndpoints, url: &str) -> easyssf_transmitter::SsfEndpointResponse {
    endpoints
        .handle(SsfEndpointRequest::new("GET", Url::parse(url).unwrap()))
        .await
}

// ---- metadata

#[tokio::test]
async fn what_is_no_endpoint_is_not_found() {
    let endpoints = endpoints(&transmitter());
    for url in [
        "https://tx.example/.well-known/ssf-configuration",
        "https://tx.example/.well-known/ssf-configuration/tenants/b",
        "https://tx.example/.well-known/ssf-configurationx/tenants/a",
        "https://other.example/.well-known/ssf-configuration/tenants/a",
        "https://tx.example:8443/.well-known/ssf-configuration/tenants/a",
        "https://tx.example/tenants/b/jwks",
        "https://tx.example/jwks",
        "https://tx.example/tenants/a/poll",
        "https://tx.example/tenants/a/poll/",
        "https://tx.example/tenants/a/poll/a/b",
        "https://tx.example/tenants/a/nothing",
    ] {
        let url = Url::parse(url).unwrap();
        assert!(!endpoints.handles(&url), "{url}");
        assert_eq!(
            endpoints
                .handle(SsfEndpointRequest::new("GET", url.clone()))
                .await
                .status,
            404,
            "{url}"
        );
    }
    assert_eq!(call(&endpoints, "POST", "/jwks", None).await.status, 405);
}

#[tokio::test]
async fn metadata_is_at_the_well_known_location_of_an_issuer_with_and_without_a_path() {
    // SSF 1.0, section 7.2: the well-known part goes before the path of the issuer
    let with_path = endpoints(&transmitter());
    assert_eq!(
        SsfTransmitterEndpoints::metadata_path(ISSUER).as_deref(),
        Some("/.well-known/ssf-configuration/tenants/a")
    );
    let response = get(&with_path, "https://tx.example/.well-known/ssf-configuration/tenants/a").await;
    assert_eq!(response.status, 200);
    let metadata = SsfTransmitterMetadata::from_claims(object(json_of(&response))).unwrap();
    assert_eq!(metadata.issuer(), ISSUER);
    assert_eq!(metadata.spec_version(), Some("1_0"));
    assert_eq!(
        metadata.jwks_uri().unwrap().as_str(),
        "https://tx.example/tenants/a/jwks"
    );
    assert_eq!(
        metadata.configuration_endpoint().unwrap().as_str(),
        "https://tx.example/tenants/a/streams"
    );
    // without the colon of the examples of the specification
    assert_eq!(
        metadata.add_subject_endpoint().unwrap().path(),
        "/tenants/a/subjects/add"
    );
    assert_eq!(
        metadata.remove_subject_endpoint().unwrap().path(),
        "/tenants/a/subjects/remove"
    );
    assert_eq!(metadata.verification_endpoint().unwrap().path(), "/tenants/a/verify");
    assert_eq!(metadata.status_endpoint().unwrap().path(), "/tenants/a/status");
    assert!(metadata.supports_delivery_method(SsfDeliveryMethod::Push));
    assert_eq!(metadata.default_subjects(), Some("ALL"));
    assert_eq!(metadata.authorization_schemes()[0]["spec_urn"], "urn:ietf:rfc:6750");
    // every endpoint the metadata names is one the transmitter answers
    for endpoint in [
        metadata.jwks_uri().cloned(),
        metadata.configuration_endpoint(),
        metadata.status_endpoint(),
        metadata.add_subject_endpoint(),
        metadata.remove_subject_endpoint(),
        metadata.verification_endpoint(),
    ] {
        assert!(with_path.handles(&endpoint.unwrap()));
    }

    let without_path = endpoints(&transmitter_with(
        SsfTransmitterSettings::new("https://idp.example"),
        &PushReceiver::accepting(),
    ));
    assert_eq!(
        SsfTransmitterEndpoints::metadata_path("https://idp.example").as_deref(),
        Some("/.well-known/ssf-configuration")
    );
    let response = get(&without_path, "https://idp.example/.well-known/ssf-configuration").await;
    assert_eq!(response.status, 200);
    assert_eq!(json_of(&response)["jwks_uri"], "https://idp.example/jwks");
    // the keys are there without credentials
    let keys = get(&without_path, "https://idp.example/jwks").await;
    assert_eq!(json_of(&keys)["keys"][0]["kty"], "EC");
    assert_eq!(json_of(&keys)["keys"][0]["use"], "sig");
}

#[tokio::test]
async fn transmitter_without_subject_management_names_and_answers_neither_endpoint() {
    let transmitter = transmitter_with(
        SsfTransmitterSettings {
            subject_management_enabled: false,
            ..settings()
        },
        &PushReceiver::accepting(),
    );
    let endpoints = endpoints(&transmitter);
    assert!(transmitter.metadata().add_subject_endpoint().is_none());
    assert!(transmitter.metadata().remove_subject_endpoint().is_none());
    // not there, whoever asks and whatever is sent: before the request is looked at
    for path in ["/subjects/add", "/subjects/remove"] {
        assert_eq!(call_as(&endpoints, None, "POST", path, None).await.status, 404);
        assert_eq!(call(&endpoints, "POST", path, Some(json!({}))).await.status, 404);
    }
}

// ---- who may call

#[tokio::test]
async fn caller_without_credentials_or_with_ones_nobody_knows_is_refused() {
    let endpoints = endpoints(&transmitter());
    for (method, path) in [
        ("GET", "/streams"),
        ("POST", "/streams"),
        ("GET", "/status?stream_id=x"),
        ("POST", "/subjects/add"),
        ("POST", "/verify"),
        ("POST", "/poll/x"),
    ] {
        let missing = call_as(&endpoints, None, method, path, Some(json!({}))).await;
        assert_eq!(missing.status, 401, "{method} {path}");
        // RFC 6750, section 3: without credentials no error code is named
        assert_eq!(header(&missing, "WWW-Authenticate"), Some("Bearer"));
        for wrong in [
            "Bearer wrong-token",
            "Bearer ",
            "Basic cmVjZWl2ZXI6dG9rZW4=",
            "receiver-token",
            "Bearer receiver-token2",
        ] {
            let rejected = call_as(&endpoints, Some(wrong), method, path, Some(json!({}))).await;
            assert_eq!(rejected.status, 401, "{method} {path} {wrong}");
            assert_eq!(
                header(&rejected, "WWW-Authenticate"),
                Some("Bearer error=\"invalid_token\"")
            );
        }
    }
    // a token in the query is not looked at (RFC 6750, section 2.3)
    assert_eq!(
        call_as(&endpoints, None, "GET", "/streams?access_token=receiver-token", None)
            .await
            .status,
        401
    );
}

#[tokio::test]
async fn receiver_with_read_access_reads_and_polls_and_changes_nothing() {
    let transmitter = transmitter();
    let manage = endpoints(&transmitter);
    let stream_id = create_stream(&manage, poll_delivery()).await;
    let read = SsfTransmitterEndpoints::new(
        transmitter.clone(),
        FixedTokenSsfReceiverAuthenticator::new(RECEIVER, TOKEN).with_access(SsfReceiverAccess::Read),
    );
    // refused: everything that changes a stream
    let stream = json!({ "stream_id": stream_id });
    for (method, path, body) in [
        ("POST", "/streams".to_owned(), Some(json!({}))),
        ("PATCH", "/streams".to_owned(), Some(stream.clone())),
        ("PUT", "/streams".to_owned(), Some(stream.clone())),
        ("DELETE", format!("/streams?stream_id={stream_id}"), None),
        (
            "POST",
            "/status".to_owned(),
            Some(json!({ "stream_id": stream_id, "status": "disabled" })),
        ),
        ("POST", "/subjects/add".to_owned(), Some(stream.clone())),
        ("POST", "/subjects/remove".to_owned(), Some(stream.clone())),
        ("POST", "/verify".to_owned(), Some(stream.clone())),
    ] {
        let response = call(&read, method, &path, body).await;
        assert_eq!(response.status, 403, "{method} {path}");
        assert_eq!(
            header(&response, "WWW-Authenticate"),
            Some("Bearer error=\"insufficient_scope\"")
        );
    }
    assert!(
        transmitter
            .event_stream(&stream_id)
            .await
            .unwrap()
            .unwrap()
            .is_enabled()
    );
    // allowed: reading the configuration and the status, and polling
    assert_eq!(call(&read, "GET", "/streams", None).await.status, 200);
    assert_eq!(
        call(&read, "GET", &format!("/status?stream_id={stream_id}"), None)
            .await
            .status,
        200
    );
    assert_eq!(
        call(&read, "POST", &format!("/poll/{stream_id}"), Some(json!({})))
            .await
            .status,
        200
    );
}

// ---- stream management: what is refused

#[tokio::test]
async fn request_that_cannot_be_read_is_refused_with_the_member_that_is_wrong() {
    let endpoints = endpoints(&transmitter());
    for (body, member) in [
        (json!({ "delivery": "push" }), "delivery must be an object"),
        (json!({ "delivery": {} }), "delivery.method is required"),
        (
            json!({ "delivery": { "method": "urn:ietf:rfc:8935" } }),
            "delivery.endpoint_url is required for push delivery",
        ),
        (
            json!({ "delivery": { "method": "urn:ietf:rfc:8935", "endpoint_url": "/relative" } }),
            "delivery.endpoint_url must be an absolute URL",
        ),
        (
            json!({ "delivery": { "method": "urn:ietf:rfc:8935", "endpoint_url": "https://rx.example/p", "authorization_header": 1 } }),
            "delivery.authorization_header must be a string",
        ),
        (
            json!({ "events_requested": "CaepSessionRevoked" }),
            "events_requested must be an array of strings",
        ),
        (json!({ "description": 1 }), "description must be a string"),
    ] {
        let response = call(&endpoints, "POST", "/streams", Some(body)).await;
        assert_eq!(response.status, 400, "{member}");
        assert_eq!(json_of(&response)["err"], "invalid_request");
        assert_eq!(json_of(&response)["description"], member);
    }
    // no body, and a body that is no JSON object
    assert_eq!(call(&endpoints, "POST", "/streams", None).await.status, 400);
    assert_eq!(call(&endpoints, "POST", "/streams", Some(json!([]))).await.status, 400);
    assert!(endpoints.transmitter().event_streams().await.unwrap().is_empty());
    // more than a request may have
    let large = json!({ "description": "d".repeat(300 * 1024) });
    assert_eq!(call(&endpoints, "POST", "/streams", Some(large)).await.status, 413);
}

#[tokio::test]
async fn transmitter_delivers_as_it_offers_and_pushes_over_https_only() {
    let endpoints = endpoints(&transmitter());
    for delivery in [
        json!({ "method": "urn:example:carrier-pigeon" }),
        // the names of the drafts are for receivers of the drafts
        json!({ "method": SsfDeliveryMethod::Poll.legacy_uri() }),
        json!({ "method": SsfDeliveryMethod::Push.legacy_uri(), "endpoint_url": "https://rx.example/push" }),
        // RFC 8935, section 5.1: no push without TLS, also not to this machine
        json!({ "method": "urn:ietf:rfc:8935", "endpoint_url": "http://rx.example/push" }),
        json!({ "method": "urn:ietf:rfc:8935", "endpoint_url": "http://localhost:9001/push" }),
        json!({ "method": "urn:ietf:rfc:8935", "endpoint_url": "ftp://rx.example/push" }),
        json!({ "method": "urn:ietf:rfc:8935", "endpoint_url": "https://rx.example/push#fragment" }),
        json!({ "method": "urn:ietf:rfc:8935", "endpoint_url": "https://user:secret@rx.example/push" }),
    ] {
        let response = call(&endpoints, "POST", "/streams", Some(json!({ "delivery": delivery }))).await;
        assert_eq!(response.status, 400, "{delivery}");
        assert_eq!(json_of(&response)["err"], "invalid_request");
    }
    assert!(endpoints.transmitter().event_streams().await.unwrap().is_empty());

    // a transmitter that polls only
    let poll_only = common::endpoints(&transmitter_with(
        SsfTransmitterSettings {
            delivery_methods: vec![SsfDeliveryMethod::Poll],
            ..settings()
        },
        &PushReceiver::accepting(),
    ));
    let response = call(
        &poll_only,
        "POST",
        "/streams",
        Some(json!({ "delivery": push_delivery() })),
    )
    .await;
    assert_eq!(response.status, 400);
    assert!(
        json_of(&response)["description"]
            .as_str()
            .unwrap()
            .contains("urn:ietf:rfc:8936")
    );

    // an http URL the settings name, for development, and nothing next to it
    let development = common::endpoints(&transmitter_with(
        SsfTransmitterSettings {
            insecure_push_endpoint_patterns: vec!["http://localhost:9001/ssf/*".to_owned()],
            ..settings()
        },
        &PushReceiver::accepting(),
    ));
    let push = |url: &str| json!({ "delivery": { "method": "urn:ietf:rfc:8935", "endpoint_url": url } });
    for refused in [
        "http://localhost:9002/ssf/push",
        "http://localhost:9001/other",
        "http://localhost:9001/ssf/../admin",
    ] {
        assert_eq!(
            call(&development, "POST", "/streams", Some(push(refused))).await.status,
            400,
            "{refused}"
        );
    }
    assert_eq!(
        call(
            &development,
            "POST",
            "/streams",
            Some(push("http://localhost:9001/ssf/push"))
        )
        .await
        .status,
        201
    );
}

#[tokio::test]
async fn rule_of_the_application_says_where_the_transmitter_pushes_for_a_receiver() {
    let transmitter =
        easyssf_transmitter::SsfTransmitter::builder(settings(), easyssf_transmitter::JwtSsfSetSigner::generate())
            .http_client(PushReceiver::accepting())
            .push_endpoint_policy(|endpoint, receiver| {
                (endpoint.host_str() != Some("rx.example") || receiver != RECEIVER)
                    .then(|| "delivery.endpoint_url is not a host of this receiver".to_owned())
            })
            .build()
            .unwrap();
    let endpoints = endpoints(&transmitter);
    let elsewhere =
        json!({ "delivery": { "method": "urn:ietf:rfc:8935", "endpoint_url": "https://elsewhere.example/push" } });
    let response = call(&endpoints, "POST", "/streams", Some(elsewhere)).await;
    assert_eq!(response.status, 400);
    assert_eq!(
        json_of(&response)["description"],
        "delivery.endpoint_url is not a host of this receiver"
    );
    assert_eq!(
        call(
            &endpoints,
            "POST",
            "/streams",
            Some(json!({ "delivery": push_delivery() }))
        )
        .await
        .status,
        201
    );
}

#[tokio::test]
async fn stream_of_another_receiver_is_not_found() {
    let transmitter = transmitter();
    let mine = endpoints(&transmitter);
    let stream_id = create_stream(&mine, poll_delivery()).await;
    let other = SsfTransmitterEndpoints::new(
        transmitter.clone(),
        FixedTokenSsfReceiverAuthenticator::new("other-receiver", "other-token"),
    );
    let as_other = Some("Bearer other-token");
    let stream = json!({ "stream_id": stream_id });
    for (method, path, body) in [
        ("GET", format!("/streams?stream_id={stream_id}"), None),
        ("PATCH", "/streams".to_owned(), Some(stream.clone())),
        ("PUT", "/streams".to_owned(), Some(stream.clone())),
        ("DELETE", format!("/streams?stream_id={stream_id}"), None),
        ("GET", format!("/status?stream_id={stream_id}"), None),
        (
            "POST",
            "/status".to_owned(),
            Some(json!({ "stream_id": stream_id, "status": "disabled" })),
        ),
        (
            "POST",
            "/subjects/add".to_owned(),
            Some(json!({ "stream_id": stream_id, "subject": { "format": "email", "email": "a@b.example" } })),
        ),
        ("POST", "/verify".to_owned(), Some(stream.clone())),
        ("POST", format!("/poll/{stream_id}"), Some(json!({}))),
    ] {
        let response = call_as(&other, as_other, method, &path, body).await;
        assert_eq!(response.status, 404, "{method} {path}");
    }
    // and it sees none of them in its list
    assert_eq!(
        json_of(&call_as(&other, as_other, "GET", "/streams", None).await),
        json!([])
    );
    assert!(
        transmitter
            .event_stream(&stream_id)
            .await
            .unwrap()
            .unwrap()
            .is_enabled()
    );
    // a stream nobody has, and none named
    assert_eq!(call(&mine, "GET", "/streams?stream_id=nope", None).await.status, 404);
    assert_eq!(call(&mine, "DELETE", "/streams", None).await.status, 400);
    assert_eq!(
        call(&mine, "POST", "/status", Some(json!({ "status": "paused" })))
            .await
            .status,
        400
    );
}

// ---- stream management: what is accepted

#[tokio::test]
async fn receiver_creates_reads_updates_replaces_and_deletes_its_stream() {
    let transmitter = transmitter();
    let endpoints = endpoints(&transmitter);
    assert_eq!(json_of(&call(&endpoints, "GET", "/streams", None).await), json!([]));
    let created = call(
        &endpoints,
        "POST",
        "/streams",
        Some(json!({
            "delivery": push_delivery(),
            "events_requested": ["CaepSessionRevoked", "https://events.example/not-supported"],
            "description": "mine",
            // members the transmitter supplies are ignored on create
            "iss": "https://someone.else", "aud": "x"
        })),
    )
    .await;
    assert_eq!(created.status, 201);
    let stream = json_of(&created);
    let stream_id = stream["stream_id"].as_str().unwrap().to_owned();
    assert_eq!(stream["iss"], ISSUER);
    assert_eq!(stream["aud"], json!([RECEIVER]));
    assert_eq!(stream["delivery"]["endpoint_url"], "https://rx.example/ssf/push");
    // the header is the receiver's secret and write-only
    assert!(stream["delivery"].get("authorization_header").is_none());
    assert_eq!(stream["events_requested"].as_array().unwrap().len(), 2);
    assert_eq!(
        stream["events_delivered"],
        json!([easyssf_core::event_types::CAEP_SESSION_REVOKED])
    );
    assert_eq!(stream["description"], "mine");
    assert!(stream.get("min_verification_interval").is_none());

    // one stream per receiver (SSF 1.0, section 8.1.1.1)
    let second = call(
        &endpoints,
        "POST",
        "/streams",
        Some(json!({ "delivery": poll_delivery() })),
    )
    .await;
    assert_eq!(second.status, 409);

    let read = call(&endpoints, "GET", &format!("/streams?stream_id={stream_id}"), None).await;
    assert_eq!(json_of(&read), stream);
    assert_eq!(
        json_of(&call(&endpoints, "GET", "/streams", None).await),
        json!([stream])
    );

    // an update changes what it names only, and keeps the header of a delivery it does not name
    let updated = call(
        &endpoints,
        "PATCH",
        "/streams",
        Some(json!({ "stream_id": stream_id, "description": "changed", "iss": ISSUER })),
    )
    .await;
    assert_eq!(updated.status, 200);
    assert_eq!(json_of(&updated)["description"], "changed");
    assert_eq!(json_of(&updated)["events_requested"].as_array().unwrap().len(), 2);
    let kept = transmitter.event_stream(&stream_id).await.unwrap().unwrap();
    assert_eq!(
        kept.request().requested_delivery().unwrap().authorization_header(),
        Some("Bearer push-secret")
    );
    // members the transmitter supplies have to match (SSF 1.0, section 8.1.1.3)
    let mismatch = call(
        &endpoints,
        "PATCH",
        "/streams",
        Some(json!({ "stream_id": stream_id, "iss": "https://someone.else" })),
    )
    .await;
    assert_eq!(mismatch.status, 400);
    assert_eq!(json_of(&mismatch)["description"], "iss does not match");

    // a replacement is all the receiver supplies: polled now, and the description is gone
    let replaced = call(
        &endpoints,
        "PUT",
        "/streams",
        Some(json!({ "stream_id": stream_id, "delivery": poll_delivery(), "events_requested": ["CaepCredentialChange"] })),
    )
    .await;
    assert_eq!(replaced.status, 200);
    let replaced = json_of(&replaced);
    assert!(replaced.get("description").is_none());
    assert_eq!(
        replaced["delivery"]["endpoint_url"],
        format!("{ISSUER}/poll/{stream_id}")
    );
    assert_eq!(
        replaced["events_delivered"],
        json!([easyssf_core::event_types::CAEP_CREDENTIAL_CHANGE])
    );

    assert_eq!(
        call(&endpoints, "DELETE", &format!("/streams?stream_id={stream_id}"), None)
            .await
            .status,
        204
    );
    assert_eq!(
        call(&endpoints, "GET", &format!("/streams?stream_id={stream_id}"), None)
            .await
            .status,
        404
    );
    assert!(transmitter.event_streams().await.unwrap().is_empty());
    // and the receiver may have a stream again
    create_stream(&endpoints, poll_delivery()).await;
}

#[tokio::test]
async fn receiver_reads_and_sets_the_status_of_its_stream() {
    let endpoints = endpoints(&transmitter());
    let stream_id = create_stream(&endpoints, poll_delivery()).await;
    let status = json_of(&call(&endpoints, "GET", &format!("/status?stream_id={stream_id}"), None).await);
    assert_eq!(status, json!({ "stream_id": stream_id, "status": "enabled" }));
    // a status that is none of the three
    for wrong in [json!("Enabled"), json!("suspended"), json!(null), json!(1)] {
        let response = call(
            &endpoints,
            "POST",
            "/status",
            Some(json!({ "stream_id": stream_id, "status": wrong })),
        )
        .await;
        assert_eq!(response.status, 400, "{wrong}");
    }
    let paused = call(
        &endpoints,
        "POST",
        "/status",
        Some(json!({ "stream_id": stream_id, "status": "paused", "reason": "maintenance" })),
    )
    .await;
    assert_eq!(paused.status, 200);
    assert_eq!(
        json_of(&paused),
        json!({ "stream_id": stream_id, "status": "paused", "reason": "maintenance" })
    );
    assert!(
        endpoints
            .transmitter()
            .event_stream(&stream_id)
            .await
            .unwrap()
            .unwrap()
            .is_paused()
    );
    assert_eq!(call(&endpoints, "PUT", "/status", None).await.status, 405);
}

#[tokio::test]
async fn receiver_may_ask_for_a_verification_once_in_the_interval() {
    let clock = TestClock::new();
    let transmitter = transmitter_with(
        SsfTransmitterSettings {
            min_verification_interval: Duration::from_secs(60),
            clock: clock.clock(),
            ..settings()
        },
        &PushReceiver::accepting(),
    );
    let endpoints = endpoints(&transmitter);
    let stream_id = create_stream(&endpoints, poll_delivery()).await;
    // the stream tells the interval (SSF 1.0, section 8.1.1)
    assert_eq!(
        transmitter
            .event_stream(&stream_id)
            .await
            .unwrap()
            .unwrap()
            .configuration()
            .min_verification_interval(),
        Some(Duration::from_secs(60))
    );
    let verify = json!({ "stream_id": stream_id, "state": "state-1" });
    assert_eq!(
        call(&endpoints, "POST", "/verify", Some(verify.clone())).await.status,
        204
    );
    clock.advance(Duration::from_millis(20_500));
    let sooner = call(&endpoints, "POST", "/verify", Some(verify.clone())).await;
    assert_eq!(sooner.status, 429);
    // whole seconds, and not sooner than it is true (RFC 9110, section 10.2.3)
    assert_eq!(header(&sooner, "Retry-After"), Some("40"));
    assert_eq!(transmitter.outbox_entries(&stream_id).await.unwrap().len(), 1);
    // what the transmitter sends by itself does not count
    transmitter.send_verification(&stream_id).await.unwrap();
    clock.advance(Duration::from_secs(40));
    assert_eq!(call(&endpoints, "POST", "/verify", Some(verify)).await.status, 204);
    let response = poll(&endpoints, &stream_id, json!({})).await;
    let sets: Vec<_> = response["sets"]
        .as_object()
        .unwrap()
        .values()
        .map(|set| claims_of(set.as_str().unwrap()))
        .collect();
    assert_eq!(sets.len(), 3);
    let verification = &sets[0]["events"][easyssf_core::event_types::SSF_STREAM_VERIFICATION];
    assert_eq!(verification["state"], "state-1");
    // the one nobody asked for has no state (SSF 1.0, section 8.1.4)
    assert_eq!(
        sets[1]["events"][easyssf_core::event_types::SSF_STREAM_VERIFICATION],
        json!({})
    );
    // the subject is the stream
    assert_eq!(sets[0]["sub_id"], json!({ "format": "opaque", "id": stream_id }));
    assert_eq!(sets[0]["iss"], ISSUER);
}

// ---- a page of another origin (CORS)

async fn preflight(endpoints: &SsfTransmitterEndpoints, url: &str) -> easyssf_transmitter::SsfEndpointResponse {
    let request = easyssf_transmitter::SsfEndpointRequest::new("OPTIONS", url::Url::parse(url).unwrap())
        .with_header("origin", "https://console.example")
        .with_header("Access-Control-Request-Method", "GET")
        .with_header("Access-Control-Request-Headers", "x-requested-with");
    endpoints.handle(request).await
}

fn cors_headers(response: &easyssf_transmitter::SsfEndpointResponse) -> Vec<&str> {
    response
        .headers
        .iter()
        .map(|(name, _)| name.as_str())
        .filter(|name| name.starts_with("Access-Control-"))
        .collect()
}

const METADATA: &str = "https://tx.example/.well-known/ssf-configuration/tenants/a";

#[tokio::test]
async fn endpoints_that_need_credentials_permit_no_other_origin() {
    let endpoints = endpoints(&transmitter());
    let stream_id = create_stream(&endpoints, poll_delivery()).await;
    for path in [
        "/streams".to_owned(),
        "/status".to_owned(),
        "/verify".to_owned(),
        "/subjects/add".to_owned(),
        "/subjects/remove".to_owned(),
        format!("/poll/{stream_id}"),
    ] {
        let preflight = preflight(&endpoints, &format!("{ISSUER}{path}")).await;
        assert!([401, 405].contains(&preflight.status), "{path}: {}", preflight.status);
        assert!(cors_headers(&preflight).is_empty(), "{path}");
        let url = url::Url::parse(&format!("{ISSUER}{path}")).unwrap();
        assert!(!endpoints.permits_cross_origin(&url), "{path}");
    }
    let read = call(&endpoints, "GET", "/streams", None).await;
    assert_eq!(read.status, 200);
    assert!(cors_headers(&read).is_empty());
    // of another transmitter
    let other = url::Url::parse("https://other.example/jwks").unwrap();
    assert!(!endpoints.permits_cross_origin(&other));
}

#[tokio::test]
async fn metadata_and_keys_are_not_read_from_another_origin_when_that_is_turned_off() {
    let endpoints = endpoints(&transmitter()).with_cors_enabled(false);
    for url in [METADATA.to_owned(), format!("{ISSUER}/jwks")] {
        assert!(
            !endpoints.permits_cross_origin(&url::Url::parse(&url).unwrap()),
            "{url}"
        );
        let preflight = preflight(&endpoints, &url).await;
        assert_eq!(preflight.status, 405, "{url}");
        assert!(cors_headers(&preflight).is_empty(), "{url}");
        let read = endpoints
            .handle(easyssf_transmitter::SsfEndpointRequest::new(
                "GET",
                url::Url::parse(&url).unwrap(),
            ))
            .await;
        assert_eq!(read.status, 200, "{url}");
        assert!(cors_headers(&read).is_empty(), "{url}");
    }
}

#[tokio::test]
async fn metadata_and_keys_are_read_from_any_origin() {
    let endpoints = endpoints(&transmitter());
    for url in [METADATA.to_owned(), format!("{ISSUER}/jwks")] {
        let parsed = url::Url::parse(&url).unwrap();
        assert!(endpoints.permits_cross_origin(&parsed), "{url}");
        let read = endpoints
            .handle(easyssf_transmitter::SsfEndpointRequest::new("GET", parsed.clone()))
            .await;
        assert_eq!(read.status, 200, "{url}");
        assert_eq!(header(&read, "Access-Control-Allow-Origin"), Some("*"), "{url}");
        assert_eq!(header(&read, "Access-Control-Allow-Credentials"), None, "{url}");

        let preflight = preflight(&endpoints, &url).await;
        assert_eq!(preflight.status, 204, "{url}");
        assert_eq!(preflight.body, None, "{url}");
        assert_eq!(header(&preflight, "Access-Control-Allow-Origin"), Some("*"), "{url}");
        assert_eq!(header(&preflight, "Access-Control-Allow-Methods"), Some("GET"), "{url}");
        assert_eq!(
            header(&preflight, "Access-Control-Allow-Headers"),
            Some("x-requested-with"),
            "{url}"
        );
        assert_eq!(header(&preflight, "Access-Control-Allow-Credentials"), None, "{url}");
        // OPTIONS that is no preflight request is a method the document does not have
        let options = endpoints
            .handle(easyssf_transmitter::SsfEndpointRequest::new("OPTIONS", parsed))
            .await;
        assert_eq!(options.status, 405, "{url}");
    }
}

// ---- public addresses only (`SsfPushEndpointPolicyTests` of the Java library)

fn public_only() -> easyssf_transmitter::SsfTransmitterBuilder {
    let mut settings = settings();
    settings.public_push_endpoints_only = true;
    easyssf_transmitter::SsfTransmitter::builder(settings, easyssf_transmitter::JwtSsfSetSigner::generate())
        .http_client(PushReceiver::accepting())
}

fn push_to(endpoint: &str) -> serde_json::Value {
    json!({ "delivery": { "method": "urn:ietf:rfc:8935", "endpoint_url": endpoint } })
}

#[tokio::test]
async fn address_that_is_not_public_is_refused() {
    let endpoints = endpoints(&public_only().build().unwrap());
    for host in [
        "127.0.0.1",
        "127.8.8.8",
        "10.1.2.3",
        "172.16.0.1",
        "172.31.255.254",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
        "100.127.255.254",
        "0.0.0.0",
        "0.1.2.3",
        "224.0.0.1",
        "[::1]",
        "[::]",
        "[fe80::1]",
        "[fec0::1]",
        "[fc00::1]",
        "[fd12:3456::1]",
        "[ff02::1]",
        "[::ffff:10.0.0.1]",
        "[::ffff:127.0.0.1]",
        // the same address written in other ways, which the URL Standard reads as 127.0.0.1
        "2130706433",
        "0x7f.1",
        "017700000001",
    ] {
        let response = call(
            &endpoints,
            "POST",
            "/streams",
            Some(push_to(&format!("https://{host}/push"))),
        )
        .await;
        assert_eq!(response.status, 400, "{host}");
        assert_eq!(
            json_of(&response)["description"],
            "delivery.endpoint_url must not lead into a private network",
            "{host}"
        );
    }
}

#[tokio::test]
async fn host_that_leads_to_an_address_that_is_not_public_is_refused() {
    let transmitter = public_only()
        .push_host_resolver(|host| {
            let addresses: &[&str] = match host {
                "inside.example" => &["10.0.0.5"],
                // one address of several is enough
                "both.example" => &["93.184.216.34", "192.168.0.9"],
                "outside.example" => &["93.184.216.34", "2606:2800:220:1::1"],
                _ => &[],
            };
            addresses.iter().map(|address| address.parse().unwrap()).collect()
        })
        .build()
        .unwrap();
    let endpoints = endpoints(&transmitter);
    for (host, status) in [
        ("inside.example", 400),
        ("both.example", 400),
        ("outside.example", 201),
        // nothing to call: the push fails by itself
        ("unknown.example", 201),
    ] {
        let response = call(
            &endpoints,
            "POST",
            "/streams",
            Some(push_to(&format!("https://{host}/push"))),
        )
        .await;
        assert_eq!(response.status, status, "{host}");
        if status == 201 {
            let stream_id = json_of(&response)["stream_id"].as_str().unwrap().to_owned();
            call(&endpoints, "DELETE", &format!("/streams?stream_id={stream_id}"), None).await;
        }
    }
}

#[tokio::test]
async fn public_address_is_pushed_to() {
    let endpoints = endpoints(&public_only().build().unwrap());
    for host in [
        "93.184.216.34",
        "100.63.255.255",
        "100.128.0.1",
        "172.32.0.1",
        "11.0.0.1",
        "[2606:2800:220:1::1]",
        "[fb00::1]",
        "[fe00::1]",
    ] {
        let response = call(
            &endpoints,
            "POST",
            "/streams",
            Some(push_to(&format!("https://{host}/push"))),
        )
        .await;
        assert_eq!(response.status, 201, "{host}");
        let stream_id = json_of(&response)["stream_id"].as_str().unwrap().to_owned();
        call(&endpoints, "DELETE", &format!("/streams?stream_id={stream_id}"), None).await;
    }
}

#[tokio::test]
async fn private_address_is_pushed_to_unless_the_settings_say_otherwise() {
    // a transmitter may well push to receivers next to it
    let endpoints = endpoints(&transmitter());
    assert_eq!(
        call(&endpoints, "POST", "/streams", Some(push_to("https://10.1.2.3/push")))
            .await
            .status,
        201
    );
}
