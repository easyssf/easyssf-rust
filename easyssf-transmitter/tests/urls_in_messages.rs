//! A URL may hold a secret, a token in its query or user information: what the transmitter says,
//! shows, logs or keeps names a URL of its configuration without them, names no URL of a receiver
//! or of what an authorization server answers, and quotes nothing somebody else said. User
//! information is refused where a URL is taken. After `SsfUrlsInMessagesTests` of the Java
//! library.

mod common;

use async_trait::async_trait;
use common::*;
use easyssf_core::BoxError;
use easyssf_core::http::{SsfHttpClient, SsfHttpRequest, SsfHttpResponse};
use easyssf_core::{SsfGenericEvent, SsfSubject};
use easyssf_transmitter::{
    HttpSsfTokenIntrospector, JwtSsfSetSigner, SsfAuthenticationRequest, SsfAuthorizationServerMetadata,
    SsfEndpointRequest, SsfReceiverRegistration, SsfTokenIntrospector, SsfTransmitter, SsfTransmitterErrorReason,
    SsfTransmitterSettings, allows_url, patterns,
};
use serde_json::json;
use url::Url;

#[test]
fn refused_issuer_of_an_authorization_server_is_named_without_its_query() {
    for issuer in [
        "https://login.example/realm?access_token=s3cr3t",
        "https://login.example/realm#s3cr3t",
        "ftp://user:s3cr3t@login.example/realm",
        "https:///realm?access_token=s3cr3t",
        "https://login example/?access_token=s3cr3t",
        "https:/login.example/realm?access_token=s3cr3t",
        "s3cr3t@login.example",
    ] {
        let refused = SsfAuthorizationServerMetadata::check_issuer(issuer).unwrap_err();
        assert!(!refused.contains("s3cr3t"), "{issuer}: {refused}");
        let refused = SsfAuthorizationServerMetadata::locations(issuer).unwrap_err();
        assert!(!refused.contains("s3cr3t"), "{issuer}: {refused}");
    }
    let refused =
        SsfAuthorizationServerMetadata::check_issuer("https://login.example/realm?access_token=s3cr3t").unwrap_err();
    assert!(
        refused.contains("https://login.example/realm (the rest of the URL is left out)"),
        "{refused}"
    );
}

/// Nothing of SSF logs in with a password in a URL: an issuer names a transmitter or an
/// authorization server, and a URL of an authorization server is called with the credentials of
/// a client.
#[test]
fn user_information_is_refused_in_an_issuer_and_in_a_url_that_is_called() {
    for issuer in [
        "https://user:issuer-secret@login.example/realm",
        "https://issuer-secret@login.example/realm",
        "https://@login.example/realm",
    ] {
        let refused = SsfAuthorizationServerMetadata::check_issuer(issuer).unwrap_err();
        assert!(
            refused.contains("it may have no user information"),
            "{issuer}: {refused}"
        );
        assert!(!refused.contains("issuer-secret"), "{issuer}: {refused}");
        // the issuer of the transmitter itself: the iss of every SET, the address of its metadata
        let refused = SsfTransmitterSettings::new(issuer).validate().unwrap_err();
        assert_eq!(refused, "The issuer must not have user information", "{issuer}");
    }
    assert!(SsfAuthorizationServerMetadata::check_issuer("https://login.example/realm/a@b").is_ok());

    // never called, whatever is allowed for development
    let development = ["http://*".to_owned(), "https://*".to_owned()];
    for url in [
        "https://user:pw0rd@login.example/keys",
        "http://user:pw0rd@localhost:8080/keys",
        "https://pw0rd@login.example/keys",
    ] {
        assert!(!allows_url(&Url::parse(url).unwrap(), url, &development), "{url}");
    }
    // none for a parser, and written all the same
    let written = "https://@login.example/keys";
    assert!(!allows_url(&Url::parse(written).unwrap(), written, &[]));
    assert!(allows_url(
        &Url::parse("https://login.example/keys").unwrap(),
        "https://login.example/keys",
        &[]
    ));
}

/// An HTTP client that names the URL it called in its error, as reqwest does.
struct QuotingItsUrl;

#[async_trait]
impl SsfHttpClient for QuotingItsUrl {
    async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        Err(format!("error sending request for url ({}?probe=s3cr3t): refused", request.url).into())
    }
}

/// Answers every request the same.
struct Answering(u16, &'static str);

#[async_trait]
impl SsfHttpClient for Answering {
    async fn execute(&self, _: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        Ok(SsfHttpResponse::new(self.0, self.1))
    }
}

#[tokio::test]
async fn authorization_server_that_cannot_be_asked_is_named_without_what_a_client_says_of_its_url() {
    let not_read = SsfAuthorizationServerMetadata::jwk_set_uri("https://login.example/realm", &QuotingItsUrl, &[])
        .await
        .unwrap_err();
    // the locations are made of the issuer, which is of the configuration
    assert!(not_read.contains("https://login.example/"), "{not_read}");
    assert!(not_read.contains("The request failed"), "{not_read}");
    assert!(
        !not_read.contains("s3cr3t") && !not_read.contains("refused"),
        "{not_read}"
    );

    // the issuer the metadata claims is text of whoever answered, and is not quoted
    let of_another = SsfAuthorizationServerMetadata::jwk_set_uri(
        "https://login.example/realm",
        &Answering(
            200,
            r#"{"issuer":"https://login.evil.example","jwks_uri":"https://login.evil.example/keys"}"#,
        ),
        &[],
    )
    .await
    .unwrap_err();
    assert!(of_another.contains("is of another issuer"), "{of_another}");
    assert!(!of_another.contains("login.evil.example"), "{of_another}");

    // the introspection endpoint: the token goes there, and nothing of the call comes back
    let endpoint = Url::parse("https://login.example/introspect?key=s3cr3t").unwrap();
    let introspector = HttpSsfTokenIntrospector::new(endpoint, "tx", "client-s3cr3t", QuotingItsUrl, &[]).unwrap();
    let failed = introspector.introspect("token-s3cr3t").await.unwrap_err();
    assert_eq!(
        failed.to_string(),
        "The introspection endpoint did not answer: The request failed"
    );
    // said in the one error whose words are logged
    assert_eq!(
        easyssf_core::http::SsfHttpError::said_by(&*failed),
        Some("The introspection endpoint did not answer: The request failed")
    );
    let other: BoxError = "POST https://login.example/introspect?key=s3cr3t failed".into();
    assert_eq!(easyssf_core::http::SsfHttpError::said_by(&*other), None);
    let refused = HttpSsfTokenIntrospector::new(
        Url::parse("http://user:s3cr3t@login.example/introspect?key=s3cr3t").unwrap(),
        "tx",
        "secret",
        QuotingItsUrl,
        &[],
    )
    .err()
    .unwrap();
    assert!(!refused.contains("s3cr3t"), "{refused}");
    // with https as well: user information is never called
    assert!(
        HttpSsfTokenIntrospector::new(
            Url::parse("https://user:s3cr3t@login.example/introspect").unwrap(),
            "tx",
            "secret",
            QuotingItsUrl,
            &[],
        )
        .is_err()
    );
}

#[test]
fn refused_push_endpoint_pattern_is_named_without_its_query() {
    for pattern in [
        "https://receiver.example/push?token=s3cr3t*",
        "https://user:s3cr3t@receiver.example/push",
        "https://receiver.example/../push?token=s3cr3t",
        "https://receiver.example/push#s3cr3t",
        "https://*.receiver.example/push?token=s3cr3t",
    ] {
        let refused = patterns::validate(&[pattern]).unwrap_err();
        assert!(!refused.contains("s3cr3t"), "{pattern}: {refused}");
        assert!(refused.contains("receiver.example"), "{pattern}: {refused}");
        let refused = SsfReceiverRegistration::builder("acme")
            .push_endpoint_patterns(&[pattern])
            .unwrap_err();
        assert!(!refused.contains("s3cr3t"), "{pattern}: {refused}");
    }
}

/// RFC 6750, section 2.3: a receiver may have put its token into the query. Never the
/// credentials, nor the body, nor the query of the URL.
#[test]
fn request_of_a_receiver_is_shown_without_its_query_and_its_credentials() {
    let url = Url::parse("https://transmitter.example/streams?stream_id=1&access_token=s3cr3t").unwrap();
    let request = SsfEndpointRequest::new("GET", url.clone())
        .with_authorization(Some("Bearer s3cr3t-token"))
        .with_dpop(Some("s3cr3t-proof"))
        .with_client_certificate(Some(b"s3cr3t-certificate"))
        .with_header("Origin", "https://console.example")
        .with_body(Some(r#"{"delivery":{"authorization_header":"Bearer s3cr3t-push"}}"#));
    let shown = format!("{request:?}");
    assert!(shown.contains("https://transmitter.example/streams"), "{shown}");
    assert!(shown.contains("GET") && shown.contains("Origin"), "{shown}");
    assert!(!shown.contains("s3cr3t") && !shown.contains("115, 51"), "{shown}");

    let authentication = SsfAuthenticationRequest {
        dpop: Some("s3cr3t-proof"),
        client_certificate: Some(b"s3cr3t-certificate"),
        ..SsfAuthenticationRequest::new(
            "https://user:s3cr3t@transmitter.example",
            "GET",
            &url,
            Some("Bearer s3cr3t-token"),
        )
    };
    let shown = format!("{authentication:?}");
    assert!(shown.contains("https://transmitter.example/streams"), "{shown}");
    assert!(!shown.contains("s3cr3t") && !shown.contains("115, 51"), "{shown}");

    // and the request the transmitter makes itself: a push with the header the receiver asked for
    let push = SsfHttpRequest::of(
        "POST",
        Url::parse("https://user:s3cr3t@receiver.example/push?token=s3cr3t").unwrap(),
    )
    .with_header("Authorization", "Bearer s3cr3t-push")
    .with_body("application/secevent+jwt", "s3cr3t.set".to_owned());
    let shown = format!("{push:?}");
    assert!(shown.contains("https://receiver.example/push"), "{shown}");
    assert!(shown.contains("Authorization"), "{shown}");
    assert!(!shown.contains("s3cr3t"), "{shown}");
}

fn alice() -> SsfSubject {
    SsfSubject::from(Some(&easyssf_core::event::subjects::iss_sub(
        "https://idp.example",
        "alice",
    )))
}

/// What is kept with the entry of the outbox after one SET was published and the outbox drained.
async fn kept_after_a_push(transmitter: &SsfTransmitter, delivery: serde_json::Value) -> String {
    let stream_id = create_stream(&endpoints(transmitter), delivery).await;
    transmitter
        .publish(&SsfGenericEvent::builder("CaepSessionRevoked").build(), &alice())
        .await
        .unwrap();
    transmitter.drain_now().await;
    let entries = transmitter.outbox_entries(&stream_id).await.unwrap();
    entries[0].last_error.clone().unwrap()
}

/// A push endpoint is a URL of the receiver. A password in it is refused when a stream names
/// it: a push is authorized with the authorization_header of the stream (SSF 1.0, section 6.1.1).
#[tokio::test]
async fn push_endpoint_with_user_information_is_refused_when_a_stream_names_it() {
    let transmitter = transmitter();
    let endpoints = endpoints(&transmitter);
    for endpoint in [
        "https://user:pw0rd@rx.example/ssf/push",
        "https://pw0rd@rx.example/ssf/push",
        "https://@rx.example/ssf/push",
    ] {
        let response = call(
            &endpoints,
            "POST",
            "/streams",
            Some(json!({ "delivery": { "method": "urn:ietf:rfc:8935", "endpoint_url": endpoint } })),
        )
        .await;
        assert_eq!(response.status, 400, "{endpoint}");
        let said = json_of(&response).to_string();
        assert!(
            said.contains("delivery.endpoint_url must not have user information"),
            "{endpoint}: {said}"
        );
        assert!(!said.contains("pw0rd"), "{endpoint}: {said}");
    }
    // and where a stream that is there is given another endpoint
    let stream_id = create_stream(&endpoints, push_delivery()).await;
    let response = call(
        &endpoints,
        "PATCH",
        "/streams",
        Some(json!({
            "stream_id": stream_id,
            "delivery": { "method": "urn:ietf:rfc:8935", "endpoint_url": "https://user:pw0rd@rx.example/ssf/push" },
        })),
    )
    .await;
    assert_eq!(response.status, 400);
    assert!(!json_of(&response).to_string().contains("pw0rd"));
}

/// A receiver may have a token in the URL it is pushed to. What a push failed with is kept in
/// the outbox, shown to whoever operates the transmitter, and logged: nothing an HTTP client
/// said, which may name the URL it called, unless it says it in an SsfHttpError.
#[tokio::test]
async fn failed_push_is_kept_without_what_the_http_client_said() {
    struct Refusing;

    #[async_trait]
    impl SsfHttpClient for Refusing {
        async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
            Err(format!("error sending request for url ({}): connection refused", request.url).into())
        }
    }
    let transmitter = SsfTransmitter::builder(settings(), JwtSsfSetSigner::generate())
        .http_client(Refusing)
        .build()
        .unwrap();
    let delivery = json!({ "method": "urn:ietf:rfc:8935", "endpoint_url": "https://rx.example/ssf/push?token=s3cr3t" });
    let kept = kept_after_a_push(&transmitter, delivery.clone()).await;
    assert_eq!(kept, "The request failed");

    struct Saying;

    #[async_trait]
    impl SsfHttpClient for Saying {
        async fn execute(&self, _: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
            Err(easyssf_core::http::SsfHttpError::new("the proxy is away").into())
        }
    }
    let transmitter = SsfTransmitter::builder(settings(), JwtSsfSetSigner::generate())
        .http_client(Saying)
        .build()
        .unwrap();
    assert_eq!(kept_after_a_push(&transmitter, delivery).await, "the proxy is away");
}

/// What a receiver says when it refuses a SET is text of another party, and may quote the push
/// endpoint with its query or the header of the push: the error code is kept if it is one that
/// is known, and invalid_request otherwise.
#[tokio::test]
async fn refusal_of_a_receiver_is_kept_by_its_error_code_and_without_its_description() {
    for (answer, kept) in [
        (
            json!({
                "err": "invalid_key",
                "description": "not at https://user:pw0rd@rx.example/ssf/push?token=s3cr3t"
            }),
            "HTTP 400 invalid_key",
        ),
        // something that is no error code where one belongs, the header of the push it echoes
        (
            json!({ "err": "Bearer push-secret", "description": "POST with Bearer push-secret refused" }),
            "HTTP 400 invalid_request",
        ),
        (json!({ "err": 42 }), "HTTP 400 invalid_request"),
        (json!("Bearer push-secret"), "HTTP 400 invalid_request"),
        // what a receiver of easyssf refuses a verification event with
        (json!({ "err": "invalid_state" }), "HTTP 400 invalid_state"),
    ] {
        let receiver = PushReceiver::default().respond(SsfHttpResponse::new(400, answer.to_string()));
        let transmitter = transmitter_with(settings(), &receiver);
        assert_eq!(kept_after_a_push(&transmitter, push_delivery()).await, kept, "{answer}");
    }
}

/// A receiver of easyssf shows the error code of a failed stream management request if it is one
/// it knows. The codes of this transmitter are among them, so that the two understand each other.
#[test]
fn error_codes_of_the_endpoints_are_known_to_a_receiver_of_easyssf() {
    for reason in [
        SsfTransmitterErrorReason::InvalidRequest,
        SsfTransmitterErrorReason::NotFound,
        SsfTransmitterErrorReason::Conflict,
        SsfTransmitterErrorReason::TooManyRequests,
        SsfTransmitterErrorReason::Unavailable,
    ] {
        assert_eq!(
            easyssf_core::protocol::known_error_code(reason.code()),
            Some(reason.code())
        );
    }
    assert_eq!(easyssf_core::protocol::known_error_code("push-credential-123"), None);
}
