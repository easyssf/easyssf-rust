//! A transmitter for each tenant of an application. After `SsfTransmittersTests` of the Java
//! library.

mod common;

use common::*;
use easyssf_core::event::subjects;
use easyssf_core::{SsfGenericEvent, SsfSubject};
use easyssf_transmitter::{
    FixedTokenSsfReceiverAuthenticator, JwtSsfSetSigner, SsfEndpointRequest, SsfEndpointResponse, SsfTransmitter,
    SsfTransmitterResolver, SsfTransmitterSettings, SsfTransmitters, SsfTransmittersEndpoints,
};
use serde_json::{Value, json};
use url::Url;

const ACME: &str = "https://tx.example/tenants/acme";
const GLOBEX: &str = "https://tx.example/tenants/globex";

fn tenant(issuer: &str) -> SsfTransmitter {
    let settings = SsfTransmitterSettings {
        min_verification_interval: std::time::Duration::ZERO,
        ..SsfTransmitterSettings::new(issuer)
    };
    SsfTransmitter::builder(settings, JwtSsfSetSigner::generate())
        .http_client(PushReceiver::accepting())
        .build()
        .unwrap()
}

fn endpoints(transmitters: &SsfTransmitters) -> SsfTransmittersEndpoints {
    SsfTransmittersEndpoints::new(
        transmitters.clone(),
        FixedTokenSsfReceiverAuthenticator::new(RECEIVER, TOKEN),
    )
}

async fn call(
    endpoints: &SsfTransmittersEndpoints,
    method: &str,
    url: &str,
    body: Option<Value>,
) -> SsfEndpointResponse {
    let body = body.map(|body| body.to_string());
    endpoints
        .handle(
            SsfEndpointRequest::new(method, Url::parse(url).unwrap())
                .with_authorization(Some(&format!("Bearer {TOKEN}")))
                .with_body(body.as_deref()),
        )
        .await
}

#[test]
fn issuer_names_one_transmitter() {
    let transmitters = SsfTransmitters::of([tenant(ACME)]).unwrap();
    assert!(transmitters.register(tenant(ACME)).is_err());
    assert!(SsfTransmitters::of([tenant(ACME), tenant(ACME)]).is_err());
    transmitters.register(tenant(GLOBEX)).unwrap();
    assert_eq!(transmitters.all().len(), 2);
    assert_eq!(transmitters.resolve(GLOBEX).unwrap().issuer(), GLOBEX);
    // as its settings have it, and no other way
    assert!(transmitters.resolve("https://tx.example/tenants/Acme").is_none());
    assert!(transmitters.resolve("https://tx.example").is_none());
    // taken out of service, for the caller to stop
    assert_eq!(transmitters.unregister(ACME).unwrap().issuer(), ACME);
    assert!(transmitters.unregister(ACME).is_none());
    assert!(transmitters.resolve(ACME).is_none());
    // a closure resolves as well
    let known = tenant(ACME);
    let resolver = move |issuer: &str| (issuer == ACME).then(|| known.clone());
    assert!(resolver.resolve(ACME).is_some());
    assert!(resolver.resolve(GLOBEX).is_none());
}

#[tokio::test]
async fn request_for_an_issuer_nobody_has_finds_no_endpoint() {
    let transmitters = SsfTransmitters::of([tenant(ACME)]).unwrap();
    let endpoints = endpoints(&transmitters);
    for url in [
        "https://tx.example/tenants/globex/streams",
        "https://tx.example/.well-known/ssf-configuration/tenants/globex",
        "https://tx.example/.well-known/ssf-configuration",
        "https://tx.example/.well-known/ssf-configurationx/tenants/acme",
        "https://tx.example/streams",
        "https://other.example/tenants/acme/streams",
        "https://tx.example:8443/tenants/acme/streams",
        "https://tx.example/tenants/acme/poll/",
        "https://tx.example/tenants/acme/nothing",
        // as it was sent: an issuer that is written another way is another one
        "https://tx.example/tenants/%61cme/streams",
    ] {
        let parsed = Url::parse(url).unwrap();
        assert!(!endpoints.handles(&parsed), "{url}");
        assert!(!endpoints.permits_cross_origin(&parsed), "{url}");
        assert_eq!(call(&endpoints, "GET", url, None).await.status, 404, "{url}");
    }
    // without TLS behind what ends it, and whatever the case of the host is
    for url in [
        "http://tx.example/tenants/acme/streams",
        "https://TX.example:443/tenants/acme/streams",
    ] {
        assert!(endpoints.handles(&Url::parse(url).unwrap()), "{url}");
    }
}

#[tokio::test]
async fn each_tenant_has_its_metadata_its_keys_and_its_streams() {
    let transmitters = SsfTransmitters::of([tenant(ACME), tenant(GLOBEX)]).unwrap();
    let endpoints = endpoints(&transmitters);

    let mut keys = Vec::new();
    for issuer in [ACME, GLOBEX] {
        let path = issuer.strip_prefix("https://tx.example").unwrap();
        let well_known = format!("https://tx.example/.well-known/ssf-configuration{path}");
        assert!(endpoints.permits_cross_origin(&Url::parse(&well_known).unwrap()));
        let metadata = json_of(&call(&endpoints, "GET", &well_known, None).await);
        assert_eq!(metadata["issuer"], issuer);
        assert_eq!(metadata["jwks_uri"], format!("{issuer}/jwks"));
        let jwks = json_of(&call(&endpoints, "GET", &format!("{issuer}/jwks"), None).await);
        keys.push(jwks["keys"][0]["kid"].clone());
    }
    assert_ne!(keys[0], keys[1]);

    // the same receiver has a stream at each, which the other one does not know
    let stream = json!({ "delivery": { "method": "urn:ietf:rfc:8936" } });
    let created = call(&endpoints, "POST", &format!("{ACME}/streams"), Some(stream.clone())).await;
    assert_eq!(created.status, 201);
    let acme_stream = json_of(&created);
    assert_eq!(acme_stream["iss"], ACME);
    let stream_id = acme_stream["stream_id"].as_str().unwrap();
    let elsewhere = call(
        &endpoints,
        "GET",
        &format!("{GLOBEX}/streams?stream_id={stream_id}"),
        None,
    )
    .await;
    assert_eq!(elsewhere.status, 404);
    assert_eq!(
        call(&endpoints, "POST", &format!("{GLOBEX}/streams"), Some(stream))
            .await
            .status,
        201
    );

    // an event of one tenant is one for its streams
    let alice = SsfSubject::from(Some(&subjects::iss_sub("https://idp.example", "alice")));
    let revoked = SsfGenericEvent::builder("CaepSessionRevoked").build();
    let published = transmitters
        .resolve(ACME)
        .unwrap()
        .publish(&revoked, &alice)
        .await
        .unwrap();
    assert_eq!(published.len(), 1);
    let poll = acme_stream["delivery"]["endpoint_url"].as_str().unwrap();
    assert!(poll.starts_with(ACME), "{poll}");
    let polled = json_of(&call(&endpoints, "POST", poll, Some(json!({}))).await);
    assert_eq!(polled["sets"].as_object().unwrap().len(), 1);
    let globex = transmitters.resolve(GLOBEX).unwrap();
    let streams = globex.event_streams().await.unwrap();
    assert!(globex.outbox_entries(streams[0].stream_id()).await.unwrap().is_empty());

    // a tenant that leaves is no longer answered; its streams stay where they are kept
    let left = transmitters.unregister(ACME).unwrap();
    assert_eq!(call(&endpoints, "GET", &format!("{ACME}/jwks"), None).await.status, 404);
    assert_eq!(left.event_streams().await.unwrap().len(), 1);
}

#[tokio::test]
async fn transmitter_on_this_machine_is_found_without_tls() {
    let local = "http://localhost:9002/tenants/acme";
    let transmitters = SsfTransmitters::of([tenant(local)]).unwrap();
    let endpoints = endpoints(&transmitters);
    let jwks = call(&endpoints, "GET", &format!("{local}/jwks"), None).await;
    assert_eq!(jwks.status, 200);
    // and on no other machine
    let public = Url::parse("http://tx.example/tenants/acme/jwks").unwrap();
    assert!(!endpoints.handles(&public));
}
