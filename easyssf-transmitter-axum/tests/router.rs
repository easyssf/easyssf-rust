//! The endpoints of a transmitter behind axum: what the router refuses before the transmitter is
//! asked, and that a request reaches it as it was sent.

use std::sync::Arc;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::routing::get;
use easyssf_core::BoxError;
use easyssf_core::http::{SsfHttpClient, SsfHttpRequest, SsfHttpResponse};
use easyssf_transmitter::{
    FixedTokenSsfReceiverAuthenticator, JwtSsfSetSigner, SsfAuthentication, SsfAuthenticationRequest,
    SsfReceiverAccess, SsfReceiverAuthenticator, SsfTransmitter, SsfTransmitterEndpoints, SsfTransmitterSettings,
    SsfTransmittersEndpoints,
};
use easyssf_transmitter_axum::{SsfClientCertificate, router, tenants_router};
use http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

const ISSUER: &str = "https://tx.example/tenants/a";
const TOKEN: &str = "receiver-token";

/// Nobody is pushed to in these tests.
struct NoHttp;

#[async_trait]
impl SsfHttpClient for NoHttp {
    async fn execute(&self, _request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        Err("no network in a test".into())
    }
}

fn transmitter(issuer: &str) -> SsfTransmitter {
    let settings = SsfTransmitterSettings {
        max_request_size: 512,
        ..SsfTransmitterSettings::new(issuer)
    };
    SsfTransmitter::builder(settings, JwtSsfSetSigner::generate())
        .http_client(NoHttp)
        .build()
        .unwrap()
}

fn app() -> Router {
    let endpoints = SsfTransmitterEndpoints::new(
        transmitter(ISSUER),
        FixedTokenSsfReceiverAuthenticator::new("receiver", TOKEN),
    );
    Router::new()
        .route("/health", get(|| async { "up" }))
        .merge(router(endpoints))
}

fn request(method: &str, path: &str) -> http::request::Builder {
    // sent to another host than the issuer names, as behind a proxy
    Request::builder()
        .method(method)
        .uri(path)
        .header("host", "internal:8080")
}

async fn send(app: Router, request: Request<Body>) -> (StatusCode, http::HeaderMap, String) {
    let response = app.oneshot(request).await.unwrap();
    let (parts, body) = response.into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    (parts.status, parts.headers, String::from_utf8(body.to_vec()).unwrap())
}

fn create_stream(token: &str) -> Request<Body> {
    request("POST", "/tenants/a/streams")
        .header("authorization", format!("Bearer {token}"))
        .header("content-type", "application/json")
        .body(Body::from(
            json!({ "delivery": { "method": "urn:ietf:rfc:8936" } }).to_string(),
        ))
        .unwrap()
}

// ---- what is refused

#[tokio::test]
async fn path_that_is_none_of_the_transmitter_is_not_found_and_its_body_is_not_read() {
    for path in [
        "/streams",
        "/tenants/b/streams",
        "/tenants/a",
        "/tenants/a/streams/../../b",
    ] {
        let large = Body::from(vec![b'x'; 4096]);
        let (status, _, _) = send(app(), request("POST", path).body(large).unwrap()).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
    // the routes of the application stay its own
    let (status, _, body) = send(app(), request("GET", "/health").body(Body::empty()).unwrap()).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "up"));
}

#[tokio::test]
async fn request_without_or_with_a_wrong_token_is_refused() {
    let without = request("GET", "/tenants/a/streams").body(Body::empty()).unwrap();
    let (status, headers, _) = send(app(), without).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(headers.contains_key("www-authenticate"));
    let (status, _, _) = send(app(), create_stream("another-token")).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // a header that is no text is not a missing header that something else could stand in for
    let unreadable = request("GET", "/tenants/a/streams")
        .header("authorization", http::HeaderValue::from_bytes(b"Bearer \xff").unwrap())
        .body(Body::empty())
        .unwrap();
    let (status, _, _) = send(app(), unreadable).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn body_that_is_too_large_or_no_text_is_refused() {
    let large = request("POST", "/tenants/a/streams")
        .header("authorization", format!("Bearer {TOKEN}"))
        .body(Body::from(vec![b' '; 513]))
        .unwrap();
    let (status, _, _) = send(app(), large).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    let no_text = request("POST", "/tenants/a/streams")
        .header("authorization", format!("Bearer {TOKEN}"))
        .body(Body::from(vec![0xff, 0xfe]))
        .unwrap();
    let (status, _, _) = send(app(), no_text).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

/// What an authenticator is asked with, to see what the router hands on.
#[derive(Clone, Default)]
struct Seen(Arc<std::sync::Mutex<Vec<Asked>>>);

/// The URL, the proofs and the certificate of a request.
type Asked = (String, Option<String>, Option<Vec<u8>>);

#[async_trait]
impl SsfReceiverAuthenticator for Seen {
    async fn authenticate(&self, request: SsfAuthenticationRequest<'_>) -> SsfAuthentication {
        self.0.lock().unwrap().push((
            request.url.to_string(),
            request.dpop.map(str::to_owned),
            request.client_certificate.map(<[u8]>::to_vec),
        ));
        SsfAuthentication::Authenticated {
            receiver: "receiver".to_owned(),
            access: SsfReceiverAccess::Read,
        }
    }
}

/// RFC 9449, section 4.3: a request has one proof. Two are handed on as two, so that what
/// verifies them refuses them, and neither is picked.
#[tokio::test]
async fn proofs_and_the_certificate_of_a_request_reach_the_authenticator_as_they_came() {
    let seen = Seen::default();
    let app = router(SsfTransmitterEndpoints::new(transmitter(ISSUER), seen.clone()));
    let two_proofs = request("GET", "/tenants/a/streams?stream_id=1")
        .header("authorization", "DPoP token")
        .header("dpop", "first")
        .header("dpop", "second")
        .body(Body::empty())
        .unwrap();
    send(app.clone(), two_proofs).await;
    let mut with_certificate = request("GET", "/tenants/a/streams")
        .header("authorization", "Bearer token")
        // a header is not the TLS handshake
        .header("x-client-cert", "claimed")
        .body(Body::empty())
        .unwrap();
    with_certificate
        .extensions_mut()
        .insert(SsfClientCertificate(vec![1, 2, 3]));
    send(app.clone(), with_certificate).await;
    let plain = request("GET", "/tenants/a/streams")
        .header("authorization", "Bearer token")
        .header("x-client-cert", "claimed")
        .body(Body::empty())
        .unwrap();
    send(app, plain).await;

    let seen = seen.0.lock().unwrap().clone();
    // below the issuer, whatever host the request named
    assert_eq!(seen[0].0, "https://tx.example/tenants/a/streams?stream_id=1");
    assert_eq!(seen[0].1.as_deref(), Some("first,second"));
    assert_eq!(seen[0].2, None);
    assert_eq!(seen[1].1, None);
    assert_eq!(seen[1].2, Some(vec![1, 2, 3]));
    assert_eq!(seen[2].2, None);
}

// ---- what is served

#[tokio::test]
async fn metadata_is_public_and_a_receiver_manages_its_stream() {
    let app = app();
    let metadata = request("GET", "/.well-known/ssf-configuration/tenants/a")
        .header("origin", "https://console.example")
        .body(Body::empty())
        .unwrap();
    let (status, headers, body) = send(app.clone(), metadata).await;
    assert_eq!(status, StatusCode::OK);
    let metadata: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(metadata["issuer"], ISSUER);
    // a page of another origin may read it
    assert_eq!(headers.get("access-control-allow-origin").unwrap(), "*");

    let (status, _, body) = send(app.clone(), create_stream(TOKEN)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let stream: Value = serde_json::from_str(&body).unwrap();
    let stream_id = stream["stream_id"].as_str().unwrap();
    let read = request("GET", &format!("/tenants/a/streams?stream_id={stream_id}"))
        .header("authorization", format!("Bearer {TOKEN}"))
        .body(Body::empty())
        .unwrap();
    let (status, _, body) = send(app, read).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["stream_id"], stream_id);
}

#[tokio::test]
async fn each_tenant_is_answered_by_its_own_transmitter_and_an_unknown_one_by_nobody() {
    let tenants = [
        transmitter("https://tx.example/tenants/a"),
        transmitter("https://tx.example/tenants/b"),
    ];
    let resolver = move |issuer: &str| tenants.iter().find(|tenant| tenant.issuer() == issuer).cloned();
    let endpoints = SsfTransmittersEndpoints::new(resolver, FixedTokenSsfReceiverAuthenticator::new("receiver", TOKEN));
    let app = tenants_router(endpoints, "https://tx.example", 512);
    for (tenant, expected) in [
        ("a", StatusCode::OK),
        ("b", StatusCode::OK),
        ("c", StatusCode::NOT_FOUND),
    ] {
        let metadata = request("GET", &format!("/.well-known/ssf-configuration/tenants/{tenant}"))
            .body(Body::empty())
            .unwrap();
        let (status, _, body) = send(app.clone(), metadata).await;
        assert_eq!(status, expected, "{tenant}");
        if expected == StatusCode::OK {
            let metadata: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(metadata["issuer"], format!("https://tx.example/tenants/{tenant}"));
        }
    }
    let large = request("POST", "/tenants/a/streams")
        .header("authorization", format!("Bearer {TOKEN}"))
        .body(Body::from(vec![b' '; 513]))
        .unwrap();
    let (status, _, _) = send(app, large).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}
