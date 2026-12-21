//! The router of a configured receiver and the tower-sessions hook.

use axum::body::Body;
use easyssf_receiver::SsfReceiver;
use easyssf_receiver::config::SsfReceiverConfig;
use easyssf_receiver_axum::push_router_for;
use easyssf_test::subjects::iss_sub;
use easyssf_test::{MetadataLocation, TestTransmitter};
use http::{Request, StatusCode};
use tower::ServiceExt;

fn config(transmitter: &TestTransmitter) -> SsfReceiverConfig {
    toml::from_str(&format!(
        r#"
        transmitter-issuer = "{}"
        expected-audience = "{}"
        [push]
        endpoint-path = "/events/ssf"
        expected-auth-header = "Bearer s3cr3t"
        "#,
        transmitter.issuer(),
        TestTransmitter::AUDIENCE
    ))
    .unwrap()
}

#[tokio::test]
async fn push_router_mounts_the_endpoint_at_the_configured_path() {
    let transmitter = TestTransmitter::new();
    let receiver = SsfReceiver::builder(config(&transmitter))
        .http_client(transmitter.clone())
        .build()
        .unwrap();
    let app = push_router_for(&receiver);
    let set = transmitter.set("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    let request = Request::post("/events/ssf")
        .header("authorization", "Bearer s3cr3t")
        .body(Body::from(set.clone()))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        StatusCode::ACCEPTED
    );
    let request = Request::post("/ssf/push")
        .header("authorization", "Bearer s3cr3t")
        .body(Body::from(set))
        .unwrap();
    assert_eq!(app.oneshot(request).await.unwrap().status(), StatusCode::NOT_FOUND);
}

/// The tower-sessions hook, feature `tower-sessions`.
#[cfg(feature = "tower-sessions")]
#[tokio::test]
async fn revoked_session_is_flushed_on_its_next_request() {
    use axum::Router;
    use axum::routing::get;
    use easyssf_receiver_axum::sessions::{SsfSessionLogin, SsfSessionRevocationLayer, login, record_login};
    use easyssf_test::subjects::{complex, opaque};
    use tower_sessions::{MemoryStore, Session, SessionManagerLayer};

    let transmitter = TestTransmitter::new();
    let receiver = SsfReceiver::builder(config(&transmitter))
        .http_client(transmitter.clone())
        .build()
        .unwrap();
    let issuer = transmitter.issuer().to_owned();
    let app = Router::new()
        .route(
            "/login/{sid}",
            get(
                move |session: Session, axum::extract::Path(sid): axum::extract::Path<String>| {
                    let issuer = issuer.clone();
                    async move {
                        record_login(&session, &SsfSessionLogin::new(issuer, Some("alice"), Some(&sid)))
                            .await
                            .unwrap();
                        "logged in"
                    }
                },
            ),
        )
        .route(
            "/me",
            get(|session: Session| async move {
                match login(&session).await.unwrap() {
                    Some(login) => (StatusCode::OK, login.subject.unwrap_or_default()),
                    None => (StatusCode::UNAUTHORIZED, String::new()),
                }
            }),
        )
        .layer(SsfSessionRevocationLayer::new(receiver.token_revocation_store()))
        .layer(SessionManagerLayer::new(MemoryStore::default()).with_secure(false))
        .merge(push_router_for(&receiver));

    let login_response = app
        .clone()
        .oneshot(Request::get("/login/session-1").body(Body::empty()).unwrap())
        .await
        .unwrap();
    let cookie = login_response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let me = |cookie: String| {
        let app = app.clone();
        async move {
            app.oneshot(
                Request::get("/me")
                    .header("cookie", cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap()
            .status()
        }
    };
    assert_eq!(me(cookie.clone()).await, StatusCode::OK);

    // the transmitter revokes another session: nothing happens
    let other = transmitter.set(
        "CaepSessionRevoked",
        Some(complex(
            Some(iss_sub(transmitter.issuer(), "alice")),
            Some(opaque("session-2")),
        )),
    );
    let request = Request::post("/events/ssf")
        .header("authorization", "Bearer s3cr3t")
        .body(Body::from(other))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        StatusCode::ACCEPTED
    );
    assert_eq!(me(cookie.clone()).await, StatusCode::OK);

    // then the session of the login
    let set = transmitter.set(
        "CaepSessionRevoked",
        Some(complex(
            Some(iss_sub(transmitter.issuer(), "alice")),
            Some(opaque("session-1")),
        )),
    );
    let request = Request::post("/events/ssf")
        .header("authorization", "Bearer s3cr3t")
        .body(Body::from(set))
        .unwrap();
    assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        StatusCode::ACCEPTED
    );
    assert_eq!(me(cookie.clone()).await, StatusCode::UNAUTHORIZED);
    assert_eq!(
        me(cookie).await,
        StatusCode::UNAUTHORIZED,
        "flushed, not only rejected once"
    );
}

/// Routes requests to the transmitter whose host they name.
struct TwoTransmitters(TestTransmitter, TestTransmitter);

#[async_trait::async_trait]
impl easyssf_receiver::http::SsfHttpClient for TwoTransmitters {
    async fn execute(
        &self,
        request: easyssf_receiver::http::SsfHttpRequest,
    ) -> Result<easyssf_receiver::http::SsfHttpResponse, easyssf_receiver::BoxError> {
        if request.url.host_str() == Some("first.example") {
            self.0.execute(request).await
        } else {
            self.1.execute(request).await
        }
    }
}

/// A receiver of two transmitters that push, `default` with `Bearer first` and `second` with
/// `Bearer second`, and one that is polled, with the given `push.endpoints`.
fn two_transmitters(endpoints: &str) -> (TestTransmitter, TestTransmitter, SsfReceiverConfig) {
    let first = TestTransmitter::with_metadata(MetadataLocation::Ssf, Some("first.example"));
    let second = TestTransmitter::with_metadata(MetadataLocation::Ssf, Some("second.example"));
    let config = toml::from_str(&format!(
        r#"
        transmitter-issuer = "{}"
        expected-audience = "{aud}"
        [push]
        expected-auth-header = "Bearer first"
        endpoints = "{endpoints}"
        [transmitters.second]
        transmitter-issuer = "{}"
        expected-audience = "{aud}"
        [transmitters.second.push]
        expected-auth-header = "Bearer second"
        [transmitters.polled]
        transmitter-issuer = "https://polled.example"
        expected-audience = "{aud}"
        delivery-method = "poll"
        [transmitters.polled.poll]
        endpoint-url = "https://polled.example/poll"
        auto-startup = false
        "#,
        first.issuer(),
        second.issuer(),
        aud = TestTransmitter::AUDIENCE
    ))
    .unwrap();
    (first, second, config)
}

async fn post(app: &axum::Router, path: &str, authorization: Option<&str>, body: String) -> (StatusCode, String) {
    let mut request = Request::post(path);
    if let Some(authorization) = authorization {
        request = request.header("authorization", authorization);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

fn set(transmitter: &TestTransmitter) -> String {
    transmitter.set("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")))
}

#[tokio::test]
async fn every_transmitter_that_pushes_has_an_endpoint_of_its_own() {
    let (first, second, config) = two_transmitters("per-transmitter");
    let receiver = SsfReceiver::builder(config)
        .http_client(TwoTransmitters(first.clone(), second.clone()))
        .build()
        .unwrap();
    let app = push_router_for(&receiver);
    let accepted = StatusCode::ACCEPTED;
    assert_eq!(
        post(&app, "/ssf/push/default", Some("Bearer first"), set(&first))
            .await
            .0,
        accepted
    );
    assert_eq!(
        post(&app, "/ssf/push/second", Some("Bearer second"), set(&second))
            .await
            .0,
        accepted
    );
    // the header of the transmitter of the endpoint, whatever the SET says
    let (status, body) = post(&app, "/ssf/push/default", Some("Bearer second"), set(&second)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(body.contains("authentication_failed"), "{body}");
    // a valid SET of another transmitter of the receiver at the wrong endpoint
    let (status, body) = post(&app, "/ssf/push/default", Some("Bearer first"), set(&second)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert!(body.contains("invalid_issuer"), "{body}");
    // not the name of a transmitter that pushes, and no shared endpoint
    for path in ["/ssf/push/polled", "/ssf/push/unknown", "/ssf/push"] {
        let (status, _) = post(&app, path, Some("Bearer first"), set(&first)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
}

#[tokio::test]
async fn shared_endpoint_stays_next_to_the_endpoints_per_transmitter_if_asked() {
    let (first, second, config) = two_transmitters("both");
    let receiver = SsfReceiver::builder(config)
        .http_client(TwoTransmitters(first.clone(), second.clone()))
        .build()
        .unwrap();
    let app = push_router_for(&receiver);
    assert_eq!(
        post(&app, "/ssf/push", Some("Bearer second"), set(&second)).await.0,
        StatusCode::ACCEPTED
    );
    assert_eq!(
        post(&app, "/ssf/push/default", Some("Bearer first"), set(&first))
            .await
            .0,
        StatusCode::ACCEPTED
    );
}

/// A body that fails when it is read: an endpoint that reads it does not answer with `401`.
fn unreadable_body() -> Body {
    Body::from_stream(futures_util::stream::once(async {
        Err::<axum::body::Bytes, std::io::Error>(std::io::Error::other("the body was read"))
    }))
}

#[tokio::test]
async fn header_is_checked_before_the_body_is_read() {
    let (first, second, config) = two_transmitters("both");
    let receiver = SsfReceiver::builder(config)
        .http_client(TwoTransmitters(first.clone(), second.clone()))
        .build()
        .unwrap();
    let app = push_router_for(&receiver);
    let request = Request::post("/ssf/push/default")
        .header("authorization", "Bearer wrong")
        .body(unreadable_body())
        .unwrap();
    assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );

    // with one transmitter the shared endpoint knows the header as well
    let transmitter = TestTransmitter::new();
    let receiver = SsfReceiver::builder(self::config(&transmitter))
        .http_client(transmitter.clone())
        .build()
        .unwrap();
    let app = push_router_for(&receiver);
    let request = Request::post("/events/ssf").body(unreadable_body()).unwrap();
    assert_eq!(
        app.clone().oneshot(request).await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    // and a SET that is too large is answered with the error document
    let (status, body) = post(
        &app,
        "/events/ssf",
        Some("Bearer s3cr3t"),
        "a".repeat(easyssf_receiver::push::SsfPushHandler::MAX_SET_SIZE + 2),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(body.contains("invalid_request"), "{body}");
}
