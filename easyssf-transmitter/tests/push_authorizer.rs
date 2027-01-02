//! What sends a push in the way its receiver takes it for authorized: the header of the stream
//! by default, and whatever an application needs beyond that. After `SsfPushAuthorizerTests` of
//! the Java library.

mod common;

use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use common::*;
use easyssf_core::event::subjects;
use easyssf_core::http::{SsfHttpClient, SsfHttpError, SsfHttpRequest, SsfHttpResponse};
use easyssf_core::stream::{SsfStreamDelivery, SsfStreamRequest};
use easyssf_core::{BoxError, SsfGenericEvent, SsfSubject};
use easyssf_transmitter::{
    InMemorySsfReceiverRegistrationStore, JwtSsfSetSigner, SsfHeaderPushAuthorizer, SsfOutboxEntry, SsfOutboxStatus,
    SsfPushAuthorizer, SsfPushContext, SsfReceiverRegistration, SsfTransmitter, as_system,
};
use serde_json::json;
use url::Url;

/// Has nothing to authorize a push with: in the words of easyssf, or in those of somebody else.
struct Refusing(bool);

#[async_trait]
impl SsfPushAuthorizer for Refusing {
    async fn push(
        &self,
        request: SsfHttpRequest,
        context: &SsfPushContext,
        _: &dyn SsfHttpClient,
    ) -> Result<SsfHttpResponse, BoxError> {
        match self.0 {
            true => Err(SsfHttpError::new(format!("no access token for {}", context.receiver)).into()),
            false => Err(format!("POST {} failed", request.url).into()),
        }
    }
}

/// Sends a token of the transmitter's own in place of the header of the stream, and keeps what
/// it was handed.
struct OwnToken(Arc<Mutex<Option<SsfHttpRequest>>>);

#[async_trait]
impl SsfPushAuthorizer for OwnToken {
    async fn push(
        &self,
        request: SsfHttpRequest,
        context: &SsfPushContext,
        client: &dyn SsfHttpClient,
    ) -> Result<SsfHttpResponse, BoxError> {
        *self.0.lock().unwrap() = Some(request.clone());
        let token = format!("token-for-{}", context.receiver);
        client.execute(request.with_bearer_token(Some(&token))).await
    }
}

/// Sends a proof, and again with the nonce the receiver asks for (RFC 9449, section 8).
struct WithNonce;

#[async_trait]
impl SsfPushAuthorizer for WithNonce {
    async fn push(
        &self,
        request: SsfHttpRequest,
        _: &SsfPushContext,
        client: &dyn SsfHttpClient,
    ) -> Result<SsfHttpResponse, BoxError> {
        let first = client.execute(request.clone().with_header("DPoP", "proof")).await?;
        match first.header("DPoP-Nonce").map(str::to_owned) {
            Some(nonce) if first.status == 401 => {
                client
                    .execute(request.with_header("DPoP", &format!("proof with {nonce}")))
                    .await
            }
            _ => Ok(first),
        }
    }
}

/// Sends with a client of its own: one that presents a certificate for this receiver, say.
struct OwnClient(PushReceiver);

#[async_trait]
impl SsfPushAuthorizer for OwnClient {
    async fn push(
        &self,
        request: SsfHttpRequest,
        _: &SsfPushContext,
        _: &dyn SsfHttpClient,
    ) -> Result<SsfHttpResponse, BoxError> {
        self.0.execute(request).await
    }
}

/// Keeps what it is told, and sends as the transmitter does by default.
struct Telling(Arc<Mutex<Vec<SsfPushContext>>>);

#[async_trait]
impl SsfPushAuthorizer for Telling {
    async fn push(
        &self,
        request: SsfHttpRequest,
        context: &SsfPushContext,
        client: &dyn SsfHttpClient,
    ) -> Result<SsfHttpResponse, BoxError> {
        self.0.lock().unwrap().push(context.clone());
        SsfHeaderPushAuthorizer.push(request, context, client).await
    }
}

fn pushing(receiver: &PushReceiver, authorizer: impl SsfPushAuthorizer) -> SsfTransmitter {
    SsfTransmitter::builder(settings(), JwtSsfSetSigner::generate())
        .http_client(receiver.clone())
        .push_authorizer(authorizer)
        .build()
        .unwrap()
}

/// Creates a stream that is pushed to, publishes an event and pushes: the entry of the outbox.
async fn push_one(transmitter: &SsfTransmitter, header: Option<&str>) -> SsfOutboxEntry {
    let delivery = SsfStreamDelivery::push(&Url::parse("https://rx.example/ssf/push?token=s3cr3t").unwrap())
        .unwrap()
        .with_authorization_header(header);
    let created = transmitter
        .create_stream("acme", &SsfStreamRequest::builder().delivery(delivery))
        .await
        .unwrap();
    let alice = SsfSubject::from(Some(&subjects::iss_sub("https://idp.example", "alice")));
    let revoked = SsfGenericEvent::builder("CaepSessionRevoked").build();
    transmitter.publish(&revoked, &alice).await.unwrap();
    transmitter.drain_now().await;
    as_system(transmitter.outbox_entries(created.stream_id().unwrap()))
        .await
        .unwrap()
        .remove(0)
}

#[tokio::test]
async fn push_that_cannot_be_authorized_has_failed_and_nothing_is_sent() {
    let receiver = PushReceiver::accepting();
    let entry = push_one(&pushing(&receiver, Refusing(true)), Some("Bearer s3cret")).await;
    // worth another try, as a receiver that cannot be reached is
    assert_eq!(entry.status, SsfOutboxStatus::Pending);
    assert_eq!(entry.attempts, 1);
    assert_eq!(entry.last_error.as_deref(), Some("no access token for acme"));
    assert_eq!(receiver.pushed(), 0);

    // an error that is none of easyssf is not kept with the entry: its message is text of
    // somebody else and may name the endpoint with its query
    let entry = push_one(&pushing(&receiver, Refusing(false)), Some("Bearer s3cret")).await;
    assert_eq!(entry.last_error.as_deref(), Some("The request failed"));
    assert_eq!(receiver.pushed(), 0);
}

#[tokio::test]
async fn header_of_the_stream_is_sent_by_default() {
    let receiver = PushReceiver::accepting();
    let transmitter = transmitter_with(settings(), &receiver);
    assert_eq!(
        push_one(&transmitter, Some("Bearer s3cret")).await.status,
        SsfOutboxStatus::Delivered
    );
    let authorized = &receiver.requests()[0];
    assert_eq!(authorized.header("Authorization"), Some("Bearer s3cret"));
    assert_eq!(authorized.url.as_str(), "https://rx.example/ssf/push?token=s3cr3t");

    let receiver = PushReceiver::accepting();
    let transmitter = pushing(&receiver, SsfHeaderPushAuthorizer);
    assert_eq!(push_one(&transmitter, None).await.status, SsfOutboxStatus::Delivered);
    assert_eq!(receiver.requests()[0].header("Authorization"), None);
}

#[tokio::test]
async fn request_is_handed_over_without_any_authorization() {
    let receiver = PushReceiver::accepting();
    let handed: Arc<Mutex<Option<SsfHttpRequest>>> = Arc::default();
    push_one(&pushing(&receiver, OwnToken(handed.clone())), Some("Bearer s3cret")).await;
    let handed = handed.lock().unwrap().clone().unwrap();
    assert_eq!(handed.header("Authorization"), None);
    // the SET as its body (RFC 8935, section 2)
    assert_eq!(handed.header("Content-Type"), Some("application/secevent+jwt"));
    assert_eq!(
        receiver.requests()[0].header("Authorization"),
        Some("Bearer token-for-acme")
    );
}

#[tokio::test]
async fn authorizer_sends_again_when_the_receiver_asks_for_something() {
    let receiver = PushReceiver::default()
        .respond(SsfHttpResponse::new(401, "").with_header("DPoP-Nonce", "nonce-1"))
        .respond(SsfHttpResponse::new(202, ""));
    // judged by the last answer
    assert_eq!(
        push_one(&pushing(&receiver, WithNonce), None).await.status,
        SsfOutboxStatus::Delivered
    );
    let proofs: Vec<_> = receiver
        .requests()
        .iter()
        .map(|request| request.header("DPoP").unwrap().to_owned())
        .collect();
    assert_eq!(proofs, ["proof", "proof with nonce-1"]);
}

#[tokio::test]
async fn authorizer_sends_with_a_client_of_its_own() {
    let receiver = PushReceiver::accepting();
    let with_certificate = PushReceiver::default().respond(SsfHttpResponse::new(400, r#"{"err":"invalid_key"}"#));
    // and the transmitter reads its answer as any other (RFC 8935, section 2.3)
    let entry = push_one(&pushing(&receiver, OwnClient(with_certificate.clone())), None).await;
    assert_eq!(entry.status, SsfOutboxStatus::DeadLetter);
    assert_eq!(entry.last_error.as_deref(), Some("HTTP 400 invalid_key"));
    assert_eq!(with_certificate.pushed(), 1);
    assert_eq!(receiver.pushed(), 0);
}

#[tokio::test]
async fn authorizer_is_told_the_stream_and_what_is_known_of_its_receiver() {
    let attributes = json!({ "authorization": "dpop" }).as_object().unwrap().clone();
    let receiver = PushReceiver::accepting();
    let asked: Arc<Mutex<Vec<SsfPushContext>>> = Arc::default();
    let transmitter = SsfTransmitter::builder(settings(), JwtSsfSetSigner::generate())
        .http_client(receiver.clone())
        .receiver_registration_store(InMemorySsfReceiverRegistrationStore::new())
        .push_authorizer(Telling(asked.clone()))
        .build()
        .unwrap();
    transmitter
        .receiver_registrations()
        .save(ISSUER, SsfReceiverRegistration::builder("acme").attributes(attributes))
        .await
        .unwrap();
    let entry = push_one(&transmitter, Some("Bearer s3cret")).await;
    let asked = asked.lock().unwrap();
    assert_eq!(asked.len(), 1);
    let context = &asked[0];
    assert_eq!(context.issuer, ISSUER);
    assert_eq!(context.receiver, "acme");
    assert_eq!(context.stream_id, entry.stream_id);
    assert_eq!(
        context.registration.as_ref().unwrap().registered_attributes()["authorization"],
        "dpop"
    );
    assert_eq!(context.authorization_header(), Some("Bearer s3cret"));
    // a secret: not in what is logged of the context
    assert!(!format!("{context:?}").contains("s3cret"), "{context:?}");
    assert_eq!(receiver.requests()[0].header("Authorization"), Some("Bearer s3cret"));
}
