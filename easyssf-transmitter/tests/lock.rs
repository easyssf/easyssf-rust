//! The lock the streams of a transmitter are changed under, and where the secret of a stream is
//! kept. After `SsfSecretStoreTests` of the Java library.

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use common::*;
use easyssf_core::BoxError;
use easyssf_core::event::subjects;
use easyssf_core::stream::{SsfStreamDelivery, SsfStreamRequest};
use easyssf_core::{SsfGenericEvent, SsfSubject};
use easyssf_transmitter::{
    JwtSsfSetSigner, SsfLocalTransmitterLock, SsfSecretContext, SsfSecretStore, SsfTransmitter,
    SsfTransmitterErrorReason, SsfTransmitterLock, streams_lock_of,
};
use url::Url;

fn push(header: Option<&str>) -> SsfStreamRequest {
    SsfStreamRequest::builder().delivery(
        SsfStreamDelivery::push(&Url::parse("https://rx.example/ssf/push").unwrap())
            .unwrap()
            .with_authorization_header(header),
    )
}

fn poll() -> SsfStreamRequest {
    SsfStreamRequest::builder().delivery(SsfStreamDelivery::poll())
}

#[tokio::test]
async fn lock_is_one_holders_at_a_time() {
    let lock = SsfLocalTransmitterLock::new();
    let lease = Duration::from_secs(30);
    assert!(lock.try_acquire("streams", "a", lease).await.unwrap());
    // the same holder may take a lock again that it has
    assert!(lock.try_acquire("streams", "a", lease).await.unwrap());
    assert!(!lock.try_acquire("streams", "b", lease).await.unwrap());
    assert!(lock.try_acquire("other", "b", lease).await.unwrap());
    // given back by its holder only
    lock.release("streams", "b").await.unwrap();
    assert!(!lock.try_acquire("streams", "b", lease).await.unwrap());
    lock.release("streams", "a").await.unwrap();
    assert!(lock.try_acquire("streams", "b", lease).await.unwrap());
}

/// Another instance of the application is changing the streams: a change here waits for it, and
/// is refused, to be tried again, if it waits too long.
#[tokio::test(start_paused = true)]
async fn stream_is_not_changed_while_another_instance_changes_the_streams() {
    let shared = Arc::new(SsfLocalTransmitterLock::new());
    let transmitter = SsfTransmitter::builder(settings(), JwtSsfSetSigner::generate())
        .http_client(PushReceiver::accepting())
        .lock(shared.clone())
        .build()
        .unwrap();
    let name = streams_lock_of(ISSUER);
    let lease = Duration::from_secs(30);
    assert!(shared.try_acquire(&name, "another-instance", lease).await.unwrap());

    let error = transmitter.create_stream(RECEIVER, &poll()).await.unwrap_err();
    assert_eq!(error.reason(), SsfTransmitterErrorReason::Conflict);
    assert!(transmitter.event_streams().await.unwrap().is_empty());

    // it goes on when the other one is done, while this one waits
    let waiting = {
        let transmitter = transmitter.clone();
        tokio::spawn(async move { transmitter.create_stream(RECEIVER, &poll()).await })
    };
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!waiting.is_finished());
    shared.release(&name, "another-instance").await.unwrap();
    let created = waiting.await.unwrap().unwrap();

    // and gives the lock back after every change, also one that is refused
    let stream_id = created.stream_id();
    assert!(transmitter.create_stream(RECEIVER, &poll()).await.is_err());
    transmitter.update_stream(RECEIVER, stream_id, &poll()).await.unwrap();
    transmitter.delete_stream(RECEIVER, stream_id).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(shared.try_acquire(&name, "another-instance", lease).await.unwrap());
}

/// A vault: keeps the secrets by a path and hands out the path.
#[derive(Default)]
struct Vault {
    secrets: Mutex<HashMap<String, String>>,
    versions: Mutex<u32>,
    fails: Mutex<bool>,
}

impl Vault {
    fn secrets(&self) -> Vec<String> {
        let mut secrets: Vec<String> = self.secrets.lock().unwrap().values().cloned().collect();
        secrets.sort();
        secrets
    }

    fn fail(&self, fails: bool) {
        *self.fails.lock().unwrap() = fails;
    }

    fn check(&self) -> Result<(), BoxError> {
        match *self.fails.lock().unwrap() {
            true => Err("the vault is sealed".into()),
            false => Ok(()),
        }
    }
}

#[async_trait]
impl SsfSecretStore for Vault {
    async fn store(&self, context: SsfSecretContext<'_>, secret: &str) -> Result<String, BoxError> {
        self.check()?;
        assert_eq!(context.issuer, ISSUER);
        let mut versions = self.versions.lock().unwrap();
        *versions += 1;
        let reference = format!("vault:{}/{}/v{}", context.receiver, context.stream_id, *versions);
        self.secrets
            .lock()
            .unwrap()
            .insert(reference.clone(), secret.to_owned());
        Ok(reference)
    }

    async fn resolve(&self, _context: SsfSecretContext<'_>, reference: &str) -> Result<String, BoxError> {
        self.check()?;
        self.secrets
            .lock()
            .unwrap()
            .get(reference)
            .cloned()
            .ok_or_else(|| "no such secret".into())
    }

    async fn delete(&self, _context: SsfSecretContext<'_>, reference: &str) -> Result<(), BoxError> {
        self.check()?;
        self.secrets.lock().unwrap().remove(reference);
        Ok(())
    }
}

#[tokio::test]
async fn header_of_the_pushes_is_kept_in_the_secret_store_and_asked_for_right_before_a_push() {
    let vault = Arc::new(Vault::default());
    let receiver = PushReceiver::accepting();
    let transmitter = SsfTransmitter::builder(settings(), JwtSsfSetSigner::generate())
        .http_client(receiver.clone())
        .secret_store(vault.clone())
        .build()
        .unwrap();

    // a secret that cannot be put away refuses the request, and leaves no stream
    vault.fail(true);
    let error = transmitter
        .create_stream(RECEIVER, &push(Some("Bearer push-secret")))
        .await
        .unwrap_err();
    assert_eq!(error.reason(), SsfTransmitterErrorReason::Unavailable);
    assert!(transmitter.event_streams().await.unwrap().is_empty());
    vault.fail(false);

    let created = transmitter
        .create_stream(RECEIVER, &push(Some("Bearer push-secret")))
        .await
        .unwrap();
    let stream_id = created.stream_id().unwrap().to_owned();
    assert_eq!(vault.secrets(), ["Bearer push-secret"]);
    // the stream is kept with what stands for the header, and its receiver is shown that
    let reference = format!("vault:{RECEIVER}/{stream_id}/v1");
    let kept = transmitter.event_stream(&stream_id).await.unwrap().unwrap();
    let delivery = kept.request().requested_delivery().unwrap();
    assert_eq!(delivery.authorization_header(), Some(reference.as_str()));
    assert!(!format!("{:?}", created.claims()).contains("push-secret"));

    // the header itself is sent with the push
    let alice = SsfSubject::from(Some(&subjects::iss_sub("https://idp.example", "alice")));
    let revoked = SsfGenericEvent::builder("CaepSessionRevoked").build();
    transmitter.publish(&revoked, &alice).await.unwrap();
    // a secret that cannot be read has the push tried again later
    vault.fail(true);
    let summary = transmitter.drain_now().await;
    assert_eq!((summary.delivered, summary.retried), (0, 1));
    assert_eq!(receiver.pushed(), 0);
    vault.fail(false);

    // a change that names no delivery keeps the header
    let described = SsfStreamRequest::builder().description("renamed");
    transmitter
        .update_stream(RECEIVER, Some(&stream_id), &described)
        .await
        .unwrap();
    assert_eq!(vault.secrets(), ["Bearer push-secret"]);
    // one that names it brings a new header, and the one before is forgotten
    transmitter
        .update_stream(RECEIVER, Some(&stream_id), &push(Some("Bearer another")))
        .await
        .unwrap();
    assert_eq!(vault.secrets(), ["Bearer another"]);
    transmitter.publish(&revoked, &alice).await.unwrap();
    let outbox = transmitter.outbox_entries(&stream_id).await.unwrap();
    assert_eq!(outbox.len(), 2);

    // or none
    transmitter
        .replace_stream(RECEIVER, Some(&stream_id), &push(None))
        .await
        .unwrap();
    assert!(vault.secrets().is_empty());
    transmitter
        .update_stream(RECEIVER, Some(&stream_id), &push(Some("Bearer last")))
        .await
        .unwrap();
    // and a stream that is deleted takes its secret with it
    transmitter.delete_stream(RECEIVER, Some(&stream_id)).await.unwrap();
    assert!(vault.secrets().is_empty());
}

#[tokio::test(start_paused = true)]
async fn push_carries_the_header_the_secret_store_resolves() {
    let vault = Arc::new(Vault::default());
    let receiver = PushReceiver::accepting();
    let transmitter = SsfTransmitter::builder(settings(), JwtSsfSetSigner::generate())
        .http_client(receiver.clone())
        .secret_store(vault.clone())
        .build()
        .unwrap();
    transmitter
        .create_stream(RECEIVER, &push(Some("Bearer push-secret")))
        .await
        .unwrap();
    let alice = SsfSubject::from(Some(&subjects::iss_sub("https://idp.example", "alice")));
    transmitter
        .publish(&SsfGenericEvent::builder("CaepSessionRevoked").build(), &alice)
        .await
        .unwrap();
    assert_eq!(transmitter.drain_now().await.delivered, 1);
    assert_eq!(
        receiver.requests()[0].header("Authorization"),
        Some("Bearer push-secret")
    );
}
