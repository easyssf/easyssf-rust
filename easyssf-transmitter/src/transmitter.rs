//! One issuer: its settings, metadata and keys, its streams, and `publish`.

use easyssf_core::uris;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use tracing::Instrument;

use easyssf_core::event::subjects;
use easyssf_core::http::{SsfHttpClient, SsfHttpError, SsfHttpRequest};
use easyssf_core::metadata::SsfTransmitterMetadata;
use easyssf_core::stream::{SsfStreamConfiguration, SsfStreamEvent, SsfStreamRequest, SsfStreamState, SsfStreamStatus};
use easyssf_core::{BoxError, SsfDeliveryMethod, SsfEvent, SsfProfile, SsfSubject, SsfVersion, event_types, protocol};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::authorizer::{SsfTransmitterAuthorizer, SsfTransmitterAuthorizerContext, SsfTransmitterOperation};
use crate::error::{SsfTransmitterError, SsfTransmitterErrorReason};
use crate::lock::{
    SsfLocalTransmitterLock, SsfPlainSecretStore, SsfSecretContext, SsfSecretStore, SsfTransmitterLock, streams_lock_of,
};
use crate::mapping::{SsfEventMapper, SsfEventMappingContext, SsfStreamEventFilter, SsfSubjectMapper};
use crate::metrics::{NoopSsfTransmitterMetrics, SsfPushOutcome, SsfSuppressReason, SsfTransmitterMetrics};
use crate::observation::{
    NoopSsfTransmitterObservations, SsfObservedPublication, SsfObservedSet, SsfTransmitterObservations,
};
use crate::outbox::{SsfDeadLetterCause, SsfOutboxEntry, SsfOutboxStatus, SsfOutboxUpdate};
use crate::push::{SsfHeaderPushAuthorizer, SsfPushAuthorizer, SsfPushContext};
use crate::registration::{
    InMemorySsfReceiverRegistrationStore, SsfReceiverRegistration, SsfReceiverRegistrationStore,
};
use crate::settings::{SsfDefaultSubjects, SsfInactivityAction, SsfTransmitterSettings};
use crate::signer::SsfSetSigner;
use crate::store::{
    InMemorySsfOutboxStore, InMemorySsfStreamStore, InMemorySsfStreamSubjectStore, SsfOutboxStore, SsfStreamStore,
    SsfStreamSubjectStore,
};
use crate::stream::SsfEventStream;
use crate::subjects::{SsfSubjectMatcher, matching};

/// Says whether the transmitter pushes to the URL a receiver names for its stream, besides what
/// the settings say: asked with the URL and the name of the receiver when a stream is created or
/// its delivery changed, and again before every push, as a host name may lead somewhere else by
/// then. Answers with why not, which the receiver is told with `invalid_request`.
pub type SsfPushEndpointPolicy = Arc<dyn Fn(&Url, &str) -> Option<String> + Send + Sync>;

/// Why an event could not be published.
#[derive(Debug, thiserror::Error)]
pub enum SsfPublishError {
    /// The event has no type, or no subject (SSF 1.0, section 4.1.2: a SET has a `sub_id`).
    #[error("{0}")]
    InvalidEvent(String),
    /// The SET of the event is larger than a SET of the transmitter may be.
    #[error(
        "The SET of the event {event_type} for the stream {stream_id} is {size} bytes, more than the {max} a SET of \
         this transmitter may be (max_set_size)"
    )]
    TooLarge {
        /// The event type.
        event_type: String,
        /// The stream the SET was for.
        stream_id: String,
        /// The size of the SET in bytes.
        size: usize,
        /// The most a SET may have.
        max: usize,
    },
    /// The SET could not be signed.
    #[error("The SET could not be signed: {0}")]
    Signing(#[source] BoxError),
    /// A store of the transmitter failed. An event for several streams may have reached some of
    /// them: publishing it again under an [idempotency key](SsfPublication::idempotency_key)
    /// reaches the others.
    #[error("A store of the transmitter failed: {0}")]
    Store(#[source] BoxError),
}

impl From<SsfTransmitterError> for SsfPublishError {
    fn from(error: SsfTransmitterError) -> Self {
        Self::Store(Box::new(error))
    }
}

/// An event to publish: its type and payload, its subject, and what makes it the same event when
/// it is published again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfPublication {
    event_type: String,
    payload: Map<String, Value>,
    subject: SsfSubject,
    idempotency_key: Option<String>,
    transaction_id: Option<String>,
}

impl SsfPublication {
    /// An event about a subject.
    pub fn of(event: &dyn SsfEvent, subject: &SsfSubject) -> Self {
        Self {
            event_type: event.event_type().to_owned(),
            payload: event.payload().clone(),
            subject: subject.clone(),
            idempotency_key: None,
            transaction_id: None,
        }
    }

    /// An event of a type (alias or URI) with its payload, about the subject with the given
    /// identifier.
    pub fn new(event_type: &str, subject_id: &Map<String, Value>, payload: Map<String, Value>) -> Self {
        Self {
            event_type: event_types::resolve(event_type),
            payload,
            subject: SsfSubject::from(Some(subject_id)),
            idempotency_key: None,
            transaction_id: None,
        }
    }

    /// Names what happened, so that the event is the same SET however often it is published:
    /// the SET of a stream gets a `jti` made of the key, the event type and the stream, and a
    /// stream that has the SET is passed over by the next publication. The `jti` is the SHA-256
    /// of the three in hexadecimal and tells nothing of the key.
    pub fn idempotency_key(mut self, key: &str) -> Self {
        self.idempotency_key = Some(key.to_owned());
        self
    }

    /// The `txn` of the SETs (RFC 8417, section 2.2), for an occurrence that causes events of
    /// several types: their SETs get one transaction identifier, so that a receiver sees that
    /// they belong together. A new one for each event otherwise.
    pub fn transaction_id(mut self, txn: &str) -> Self {
        self.transaction_id = Some(txn.to_owned());
        self
    }
}

/// What one look through the outbox did with the SETs that were due to be pushed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SsfDrainSummary {
    /// The receiver accepted the SET.
    pub delivered: usize,
    /// The push failed and is tried again.
    pub retried: usize,
    /// The SET was put off and no attempt is counted: the receiver asked to wait with
    /// `Retry-After`, or the stream is polled by now and the SET is handed over to the poll.
    pub deferred: usize,
    /// The SET was given up.
    pub given_up: usize,
    /// The stream of the SET is paused; it waits until the stream is enabled.
    pub held: usize,
}

/// Assembles an [`SsfTransmitter`].
pub struct SsfTransmitterBuilder {
    settings: SsfTransmitterSettings,
    signer: Arc<dyn SsfSetSigner>,
    http: Option<Arc<dyn SsfHttpClient>>,
    push_endpoint_policy: Option<SsfPushEndpointPolicy>,
    push_host_resolver: Option<crate::addresses::SsfHostResolver>,
    authorizer: Option<Arc<dyn SsfTransmitterAuthorizer>>,
    push_authorizer: Arc<dyn SsfPushAuthorizer>,
    observations: Arc<dyn SsfTransmitterObservations>,
    registrations: Arc<dyn SsfReceiverRegistrationStore>,
    subject_matchers: Vec<Arc<dyn SsfSubjectMatcher>>,
    streams: Arc<dyn SsfStreamStore>,
    subjects: Arc<dyn SsfStreamSubjectStore>,
    outbox: Arc<dyn SsfOutboxStore>,
    lock: Arc<dyn SsfTransmitterLock>,
    secrets: Arc<dyn SsfSecretStore>,
    metrics: Arc<dyn SsfTransmitterMetrics>,
    event_filter: Option<Arc<dyn SsfStreamEventFilter>>,
    subject_mapper: Option<Arc<dyn SsfSubjectMapper>>,
    event_mapper: Option<Arc<dyn SsfEventMapper>>,
}

impl SsfTransmitterBuilder {
    /// Decides whether an event about a subject is one for a stream at all, on top of what its
    /// receiver registered, see [`SsfStreamEventFilter`]. Every event is, by default.
    pub fn event_filter(mut self, filter: impl SsfStreamEventFilter) -> Self {
        self.event_filter = Some(Arc::new(filter));
        self
    }

    /// Says how a receiver knows a subject, see [`SsfSubjectMapper`]: pairwise identifiers for
    /// instance. As the application does, by default.
    pub fn subject_mapper(mut self, mapper: impl SsfSubjectMapper) -> Self {
        self.subject_mapper = Some(Arc::new(mapper));
        self
    }

    /// Says what the payload of an event is for a receiver, see [`SsfEventMapper`]. As the
    /// application published it, by default.
    pub fn event_mapper(mut self, mapper: impl SsfEventMapper) -> Self {
        self.event_mapper = Some(Arc::new(mapper));
        self
    }

    /// What is told what the transmitter does, to count and time it; nothing by default. With
    /// the feature `metrics`, `MetricsSsfTransmitterMetrics` records with the `metrics` facade.
    pub fn metrics(mut self, metrics: impl SsfTransmitterMetrics) -> Self {
        self.metrics = Arc::new(metrics);
        self
    }

    /// The lock the streams are changed under, which the instances of an application share
    /// where they share the stores; one of this process by default.
    pub fn lock(mut self, lock: impl SsfTransmitterLock) -> Self {
        self.lock = Arc::new(lock);
        self
    }

    /// Where the `Authorization` header a receiver wants on its pushes is kept, see
    /// [`SsfSecretStore`]. With the stream, in clear text, by default.
    pub fn secret_store(mut self, secrets: impl SsfSecretStore) -> Self {
        self.secrets = Arc::new(secrets);
        self
    }

    /// Where the streams are kept, in memory by default.
    pub fn stream_store(mut self, store: impl SsfStreamStore) -> Self {
        self.streams = Arc::new(store);
        self
    }

    /// Where the subjects of the streams are kept, in memory by default.
    pub fn stream_subject_store(mut self, store: impl SsfStreamSubjectStore) -> Self {
        self.subjects = Arc::new(store);
        self
    }

    /// Where the SETs wait for delivery, in memory by default.
    pub fn outbox_store(mut self, store: impl SsfOutboxStore) -> Self {
        self.outbox = Arc::new(store);
        self
    }

    /// Where the registrations of the receivers are kept: what a receiver may get, how and
    /// where, see [`SsfReceiverRegistration`]. In memory and empty by default, and every
    /// receiver gets what the settings say. Give the same store to what authenticates the
    /// receivers ([`JwtSsfReceiverAuthenticator::with_receiver_registrations`](crate::JwtSsfReceiverAuthenticator::with_receiver_registrations)).
    pub fn receiver_registration_store(mut self, store: impl SsfReceiverRegistrationStore) -> Self {
        self.registrations = Arc::new(store);
        self
    }

    /// Which subjects stand for the subject of an event besides itself, see
    /// [`SsfSubjectMatcher`]: [`SsfUriOriginSubjectMatcher`](crate::SsfUriOriginSubjectMatcher)
    /// for a trust domain that stands for its workloads. Several add up.
    pub fn subject_matcher(mut self, matcher: impl SsfSubjectMatcher) -> Self {
        self.subject_matchers.push(Arc::new(matcher));
        self
    }

    /// The HTTP client the SETs are pushed with. A transmitter without one offers no push
    /// delivery.
    pub fn http_client(mut self, http: impl SsfHttpClient) -> Self {
        self.http = Some(Arc::new(http));
        self
    }

    /// A rule of the application for where the transmitter pushes, on top of what the settings
    /// say (https, or an http URL that is named), see [`SsfPushEndpointPolicy`].
    pub fn push_endpoint_policy(
        mut self,
        policy: impl Fn(&Url, &str) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        self.push_endpoint_policy = Some(Arc::new(policy));
        self
    }

    /// How a transmitter that pushes to
    /// [public addresses only](SsfTransmitterSettings::public_push_endpoints_only) looks a host
    /// up: the addresses of the host, none if it has none. Asked when a stream is created and
    /// before every push, so it should answer quickly. By default the resolver of the system is
    /// asked.
    pub fn push_host_resolver(
        mut self,
        resolver: impl Fn(&str) -> Vec<std::net::IpAddr> + Send + Sync + 'static,
    ) -> Self {
        self.push_host_resolver = Some(Arc::new(resolver));
        self
    }

    /// Is told of every publication, of every SET that is queued and of every push, for a
    /// tracer, see [`SsfTransmitterObservations`]. Nothing by default.
    pub fn observations(mut self, observations: impl SsfTransmitterObservations) -> Self {
        self.observations = Arc::new(observations);
        self
    }

    /// Sends the pushes in the way their receivers take them for authorized: with the
    /// `Authorization` header a receiver named for its stream by default, see
    /// [`SsfPushAuthorizer`].
    pub fn push_authorizer(mut self, authorizer: impl SsfPushAuthorizer) -> Self {
        self.push_authorizer = Arc::new(authorizer);
        self
    }

    /// Says whether whoever calls may do what the application operates the transmitter with:
    /// look at the streams of all receivers, change and delete them, and look at the outbox and
    /// change it. Without one everything is allowed.
    pub fn authorizer(mut self, authorizer: impl SsfTransmitterAuthorizer) -> Self {
        self.authorizer = Some(Arc::new(authorizer));
        self
    }

    /// The transmitter. Nothing is started.
    ///
    /// # Errors
    ///
    /// If the settings are not usable, or push delivery is offered without an HTTP client.
    pub fn build(self) -> Result<SsfTransmitter, String> {
        self.settings.validate()?;
        if self.http.is_none() && self.settings.delivery_methods.contains(&SsfDeliveryMethod::Push) {
            return Err("A transmitter that offers push delivery needs an HTTP client to push with".to_owned());
        }
        Ok(SsfTransmitter {
            inner: Arc::new(Inner {
                settings: self.settings,
                signer: self.signer,
                http: self.http,
                push_endpoint_policy: self.push_endpoint_policy,
                push_host_resolver: self.push_host_resolver,
                authorizer: self.authorizer,
                push_authorizer: self.push_authorizer,
                observations: self.observations,
                registrations: self.registrations,
                subject_matchers: self.subject_matchers,
                streams: self.streams,
                subjects: self.subjects,
                outbox: self.outbox,
                lock: self.lock,
                secrets: self.secrets,
                metrics: self.metrics,
                event_filter: self.event_filter,
                subject_mapper: self.subject_mapper,
                event_mapper: self.event_mapper,
                stream_changes: Arc::new(tokio::sync::Mutex::new(())),
                draining: tokio::sync::Mutex::new(()),
                wake: Notify::new(),
                task: Mutex::new(None),
            }),
        })
    }
}

struct Inner {
    settings: SsfTransmitterSettings,
    signer: Arc<dyn SsfSetSigner>,
    http: Option<Arc<dyn SsfHttpClient>>,
    push_endpoint_policy: Option<SsfPushEndpointPolicy>,
    push_host_resolver: Option<crate::addresses::SsfHostResolver>,
    authorizer: Option<Arc<dyn SsfTransmitterAuthorizer>>,
    push_authorizer: Arc<dyn SsfPushAuthorizer>,
    observations: Arc<dyn SsfTransmitterObservations>,
    registrations: Arc<dyn SsfReceiverRegistrationStore>,
    subject_matchers: Vec<Arc<dyn SsfSubjectMatcher>>,
    streams: Arc<dyn SsfStreamStore>,
    subjects: Arc<dyn SsfStreamSubjectStore>,
    outbox: Arc<dyn SsfOutboxStore>,
    /// Held while a stream is created, changed or deleted, or its status changed, one at a time:
    /// a change that is told to the delivery after a later one was made would undo it.
    lock: Arc<dyn SsfTransmitterLock>,
    secrets: Arc<dyn SsfSecretStore>,
    metrics: Arc<dyn SsfTransmitterMetrics>,
    event_filter: Option<Arc<dyn SsfStreamEventFilter>>,
    subject_mapper: Option<Arc<dyn SsfSubjectMapper>>,
    event_mapper: Option<Arc<dyn SsfEventMapper>>,
    stream_changes: Arc<tokio::sync::Mutex<()>>,
    /// One look through the outbox at a time.
    draining: tokio::sync::Mutex<()>,
    wake: Notify,
    task: Mutex<Option<(CancellationToken, tokio::task::JoinHandle<()>)>>,
}

/// A minimal SSF transmitter for one issuer, everything in memory: transmitter metadata, stream
/// management, verification, and poll and push delivery of signed SETs through an outbox. A proof
/// of concept, see the [crate documentation](crate). Cheap to clone; clones share the state.
#[derive(Clone)]
pub struct SsfTransmitter {
    inner: Arc<Inner>,
}

impl SsfTransmitter {
    /// How long a publisher waits for a change of the streams in progress before it leaves the
    /// look at its stream to the background.
    const STREAM_LOCK_WAIT: Duration = Duration::from_secs(2);
    /// How often a poll reads the outbox again after it dropped SETs of an earlier generation.
    const MAX_POLL_READS: usize = 4;

    /// Starts a transmitter with the given settings and signer.
    pub fn builder(settings: SsfTransmitterSettings, signer: impl SsfSetSigner) -> SsfTransmitterBuilder {
        SsfTransmitterBuilder {
            settings,
            signer: Arc::new(signer),
            http: None,
            push_endpoint_policy: None,
            push_host_resolver: None,
            authorizer: None,
            push_authorizer: Arc::new(SsfHeaderPushAuthorizer),
            observations: Arc::new(NoopSsfTransmitterObservations),
            registrations: Arc::new(InMemorySsfReceiverRegistrationStore::new()),
            subject_matchers: Vec::new(),
            streams: Arc::new(InMemorySsfStreamStore::new()),
            subjects: Arc::new(InMemorySsfStreamSubjectStore::new()),
            outbox: Arc::new(InMemorySsfOutboxStore::new()),
            lock: Arc::new(SsfLocalTransmitterLock::new()),
            secrets: Arc::new(SsfPlainSecretStore),
            metrics: Arc::new(NoopSsfTransmitterMetrics),
            event_filter: None,
            subject_mapper: None,
            event_mapper: None,
        }
    }

    /// The settings.
    pub fn settings(&self) -> &SsfTransmitterSettings {
        &self.inner.settings
    }

    /// The issuer.
    pub fn issuer(&self) -> &str {
        &self.inner.settings.issuer
    }

    fn now(&self) -> SystemTime {
        (self.inner.settings.clock)()
    }

    fn endpoint(&self, path: &str) -> Url {
        Url::parse(&format!("{}{path}", self.issuer())).expect("the issuer was validated")
    }

    /// The transmitter metadata (SSF 1.0, section 7.1), made of the settings. The endpoints are
    /// below the issuer; the two for subjects are named without the colon the examples of the
    /// specification have, which some HTTP clients and proxies send percent-encoded.
    pub fn metadata(&self) -> SsfTransmitterMetadata {
        let settings = &self.inner.settings;
        let mut metadata = SsfTransmitterMetadata::builder(self.issuer())
            .spec_version(SsfVersion::Ssf10)
            .jwks_uri(&self.endpoint(crate::endpoints::JWKS_PATH))
            .delivery_methods_supported(&settings.delivery_methods)
            .configuration_endpoint(&self.endpoint(crate::endpoints::CONFIGURATION_PATH))
            .status_endpoint(&self.endpoint(crate::endpoints::STATUS_PATH))
            .verification_endpoint(&self.endpoint(crate::endpoints::VERIFICATION_PATH))
            .authorization_schemes(&settings.authorization_schemes)
            .default_subjects(settings.default_subjects.value());
        // both are optional (SSF 1.0, section 7.1): a transmitter whose receivers do not manage
        // subjects names neither
        if settings.subject_management_enabled {
            metadata = metadata
                .add_subject_endpoint(&self.endpoint(crate::endpoints::ADD_SUBJECT_PATH))
                .remove_subject_endpoint(&self.endpoint(crate::endpoints::REMOVE_SUBJECT_PATH));
        }
        metadata.build()
    }

    /// The JWK Set with the keys the SETs are signed with.
    pub fn jwk_set(&self) -> Value {
        self.inner.signer.jwk_set()
    }

    // ---- streams

    /// How long a change waits for another before it is refused, to be tried again.
    const LOCK_WAIT: Duration = Duration::from_secs(10);
    /// After how long an instance that died while it changed streams lets the others go on.
    const LOCK_LEASE: Duration = Duration::from_secs(30);

    /// Takes the lock under which the streams of this transmitter are changed: the one of this
    /// process, then the one the instances of the application share. It is given back when what
    /// is returned is dropped.
    ///
    /// # Errors
    ///
    /// [`SsfTransmitterErrorReason::Conflict`] for a change that waits too long for another.
    async fn lock_streams(&self) -> Result<StreamsLock, SsfTransmitterError> {
        let being_changed = || {
            SsfTransmitterError::new(
                SsfTransmitterErrorReason::Conflict,
                "The streams of the transmitter are being changed, try again",
            )
        };
        let deadline = tokio::time::Instant::now() + Self::LOCK_WAIT;
        let local = tokio::time::timeout_at(deadline, self.inner.stream_changes.clone().lock_owned())
            .await
            .map_err(|_| being_changed())?;
        let name = streams_lock_of(self.issuer());
        let holder = uuid::Uuid::new_v4().to_string();
        while !self.inner.lock.try_acquire(&name, &holder, Self::LOCK_LEASE).await? {
            if tokio::time::Instant::now() >= deadline {
                return Err(being_changed());
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        Ok(StreamsLock {
            held: Some((self.inner.lock.clone(), name, holder, local)),
        })
    }

    /// How long a look through the outbox waits for the lock of the streams at most, to hand a
    /// SET over to the poll. Not at all would do, were the lock not given back in the background.
    const HAND_OVER_LOCK_WAIT: Duration = Duration::from_millis(200);

    /// How long a SET of a stream that is polled by now is put off, if it could not be handed
    /// over at once.
    const HAND_OVER_DELAY: Duration = Duration::from_secs(5);

    /// A look through the outbox found a SET that waits to be pushed for a stream that is polled
    /// by now: the stream was changed while the SET was being queued, so that the change did not
    /// see it, and the look came to it before its publisher looked at the stream again. What
    /// waits for the stream is put right as for any change of it, under the lock the streams are
    /// changed under and for the stream as it is then; the entry the look holds goes with the
    /// others. If the lock is not to be had, somebody is changing a stream: the SET is put off
    /// and the look comes here again. Returns whether it failed, a store that is away for
    /// instance: that is no attempt to push either.
    async fn hand_over(&self, stream_id: &str) -> bool {
        let handed_over = match tokio::time::timeout(Self::HAND_OVER_LOCK_WAIT, self.lock_streams()).await {
            Ok(Ok(_changing)) => self.reconcile(stream_id, true).await,
            Ok(Err(error)) => Err(error),
            Err(_) => return false,
        };
        if let Err(error) = &handed_over {
            tracing::warn!(stream = stream_id, %error, "Could not hand a SET over to the poll");
        }
        handed_over.is_err()
    }

    fn secret_of<'a>(&'a self, receiver: &'a str, stream_id: &'a str) -> SsfSecretContext<'a> {
        SsfSecretContext {
            issuer: self.issuer(),
            receiver,
            stream_id,
        }
    }

    /// Has a secret removed that no stream needs any more. That it could not be removed changes
    /// nothing for the stream.
    async fn forget(&self, receiver: &str, stream_id: &str, reference: Option<&str>) {
        let Some(reference) = reference else {
            return;
        };
        let context = self.secret_of(receiver, stream_id);
        if self.inner.secrets.delete(context, reference).await.is_err() {
            // not what the secret store said: a vault that is away may name its URL with a token
            tracing::warn!(
                stream = stream_id,
                receiver,
                "Could not remove the secret of a stream, the secret store failed"
            );
        }
    }

    /// The request with what stands for the `Authorization` header of its pushes in the place
    /// of the header, and that reference, if the request names a header.
    async fn put_secret_away(
        &self,
        receiver: &str,
        stream_id: &str,
        request: SsfStreamRequest,
    ) -> Result<(SsfStreamRequest, Option<String>), SsfTransmitterError> {
        let delivery = request.requested_delivery().cloned();
        let Some((delivery, header)) = delivery.and_then(|delivery| {
            delivery
                .authorization_header()
                .map(str::to_owned)
                .map(|h| (delivery, h))
        }) else {
            return Ok((request, None));
        };
        let reference = self
            .inner
            .secrets
            .store(self.secret_of(receiver, stream_id), &header)
            .await?;
        let request = request.delivery(delivery.with_authorization_header(Some(&reference)));
        Ok((request, Some(reference)))
    }

    async fn find(&self, stream_id: &str) -> Result<Option<SsfEventStream>, SsfTransmitterError> {
        Ok(self.inner.streams.find(self.issuer(), stream_id).await?)
    }

    async fn save(&self, stream: &SsfEventStream) -> Result<(), SsfTransmitterError> {
        Ok(self.inner.streams.save(self.issuer(), stream).await?)
    }

    /// The stream of a receiver. One that is another receiver's is not found.
    async fn owned(&self, receiver: &str, stream_id: Option<&str>) -> Result<SsfEventStream, SsfTransmitterError> {
        let Some(stream_id) = stream_id.filter(|id| !id.trim().is_empty()) else {
            return Err(SsfTransmitterError::invalid("stream_id is required"));
        };
        let stream = self
            .find(stream_id)
            .await?
            .filter(|stream| stream.receiver() == receiver)
            .ok_or_else(SsfTransmitterError::not_found)?;
        self.seen(&stream).await?;
        Ok(stream)
    }

    /// After how long without activity a stream of the receiver expires: what its registration
    /// says, zero there for never, or what the transmitter says for all receivers.
    fn inactivity_timeout_of(&self, registration: Option<&SsfReceiverRegistration>) -> Option<Duration> {
        match registration.and_then(SsfReceiverRegistration::registered_inactivity_timeout) {
            Some(own) => (!own.is_zero()).then_some(own),
            None => self.inner.settings.inactivity_timeout,
        }
    }

    /// Notes that the receiver of a stream was seen: it polled, or it called the stream
    /// management API for the stream, both of which come by here. That is what an inactivity
    /// timeout counts from (SSF 1.0, section 8.1.1). It is written a tenth of the timeout after
    /// it was written last at the earliest, so that a receiver that polls every second does not
    /// make the store write every second; and not at all for a receiver without a timeout.
    async fn seen(&self, stream: &SsfEventStream) -> Result<(), SsfTransmitterError> {
        let registration = self.receiver_registration(stream.receiver()).await?;
        let Some(timeout) = self.inactivity_timeout_of(registration.as_ref()) else {
            return Ok(());
        };
        let now = self.now();
        let quiet = now.duration_since(stream.last_activity_at()).unwrap_or_default();
        if quiet >= timeout / 10 {
            self.inner.streams.touch(self.issuer(), stream.stream_id(), now).await?;
        }
        Ok(())
    }

    /// Deletes a stream for the application, whoever its receiver is, with what waits for it and
    /// what its receiver registered. The receiver is not told: there is no event for it, its
    /// next request for the stream is answered with 404.
    pub async fn delete_event_stream(&self, stream_id: &str) -> Result<(), SsfTransmitterError> {
        self.authorize_for_stream(SsfTransmitterOperation::StreamDelete, stream_id)
            .await?;
        let stream = self.find(stream_id).await?.ok_or_else(SsfTransmitterError::not_found)?;
        self.delete_stream(stream.receiver(), Some(stream_id)).await
    }

    /// Pauses, disables or deletes the streams whose receiver was not seen for the inactivity
    /// timeout (SSF 1.0, section 8.1.1, `inactivity_timeout`), as the
    /// [settings](SsfTransmitterSettings::inactivity_action) say. A stream that is paused or
    /// disabled for it is told so with a stream updated event, as the specification asks. The
    /// background task of [`start`](Self::start) runs this every so often; it does nothing
    /// without a timeout. Returns the streams it acted on, as they were.
    pub async fn expire_inactive_streams(&self) -> Result<Vec<SsfEventStream>, SsfTransmitterError> {
        self.authorize(SsfTransmitterOperation::StreamExpire, None, None)
            .await?;
        // whoever may expire is not asked again for what that takes
        crate::authorizer::as_system(self.expire_inactive()).await
    }

    async fn expire_inactive(&self) -> Result<Vec<SsfEventStream>, SsfTransmitterError> {
        // the timeout of each receiver, looked up once: its own, or the transmitter's
        let mut timeouts: HashMap<String, Option<Duration>> = HashMap::new();
        let now = self.now();
        let action = self.inner.settings.inactivity_action;
        let mut expired = Vec::new();
        for stream in self.all_streams().await? {
            let timeout = match timeouts.get(stream.receiver()) {
                Some(timeout) => *timeout,
                None => {
                    let registration = self.receiver_registration(stream.receiver()).await?;
                    let timeout = self.inactivity_timeout_of(registration.as_ref());
                    timeouts.insert(stream.receiver().to_owned(), timeout);
                    timeout
                }
            };
            let quiet = now.duration_since(stream.last_activity_at()).unwrap_or_default();
            let Some(timeout) = timeout.filter(|timeout| quiet >= *timeout) else {
                continue;
            };
            let reason = format!("No activity of the receiver for {} seconds", timeout.as_secs());
            let stream_id = stream.stream_id();
            let acted = match action {
                // a stream its receiver paused or that is disabled stays as it is
                SsfInactivityAction::Pause if !stream.is_enabled() => continue,
                SsfInactivityAction::Disable if stream.is_disabled() => continue,
                SsfInactivityAction::Pause => self
                    .set_stream_status(stream_id, SsfStreamState::Paused, Some(&reason))
                    .await
                    .map(|_| ()),
                SsfInactivityAction::Disable => self
                    .set_stream_status(stream_id, SsfStreamState::Disabled, Some(&reason))
                    .await
                    .map(|_| ()),
                SsfInactivityAction::Delete => self.delete_event_stream(stream_id).await,
            };
            match acted {
                Ok(()) => {
                    tracing::info!(
                        stream = stream_id,
                        receiver = stream.receiver(),
                        action = ?action,
                        "Stream expired after {} seconds without activity",
                        timeout.as_secs()
                    );
                    expired.push(stream);
                }
                // another instance was faster: the stream is gone or has the status
                Err(error) if error.reason() != SsfTransmitterErrorReason::Unavailable => {
                    tracing::debug!(stream = stream_id, %error, "Stream was not expired");
                }
                Err(error) => return Err(error),
            }
        }
        Ok(expired)
    }

    /// The outbox as whoever operates the transmitter sees it: how much waits, which SETs were
    /// given up and why, and what to do about them.
    pub fn outbox(&self) -> SsfOutboxAdministration {
        SsfOutboxAdministration {
            transmitter: self.clone(),
        }
    }

    /// All streams, of all receivers, in the order they were created in: for the application,
    /// which administers them.
    ///
    /// # Errors
    ///
    /// [`SsfTransmitterErrorReason::Unavailable`] if the store fails, as for every method that
    /// reads or changes what the transmitter keeps.
    ///
    /// [`SsfTransmitterErrorReason::AccessDenied`] if the
    /// [authorizer](SsfTransmitterBuilder::authorizer) of the transmitter says that the caller
    /// may not, as for every method that is for whoever operates the transmitter.
    pub async fn event_streams(&self) -> Result<Vec<SsfEventStream>, SsfTransmitterError> {
        self.authorize(SsfTransmitterOperation::StreamRead, None, None).await?;
        self.all_streams().await
    }

    /// All streams, for the transmitter itself: nobody is asked.
    async fn all_streams(&self) -> Result<Vec<SsfEventStream>, SsfTransmitterError> {
        Ok(self.inner.streams.find_all(self.issuer()).await?)
    }

    /// Asks the authorizer, if there is one and the task does not run something of the
    /// application itself.
    async fn authorize(
        &self,
        operation: SsfTransmitterOperation,
        receiver: Option<&str>,
        stream_id: Option<&str>,
    ) -> Result<(), SsfTransmitterError> {
        let Some(authorizer) = self
            .inner
            .authorizer
            .as_ref()
            .filter(|_| !crate::authorizer::is_system())
        else {
            return Ok(());
        };
        let context = SsfTransmitterAuthorizerContext {
            issuer: self.issuer().to_owned(),
            receiver: receiver.map(str::to_owned),
            stream_id: stream_id.map(str::to_owned),
        };
        Ok(authorizer.authorize(operation, &context).await?)
    }

    /// Asks the authorizer about an operation on one stream, with the receiver of the stream if
    /// there is such a stream: whoever may not does not learn whether it is there.
    async fn authorize_for_stream(
        &self,
        operation: SsfTransmitterOperation,
        stream_id: &str,
    ) -> Result<(), SsfTransmitterError> {
        if self.inner.authorizer.is_none() || crate::authorizer::is_system() {
            return Ok(());
        }
        let stream = self.find(stream_id).await?;
        let receiver = stream.as_ref().map(SsfEventStream::receiver);
        self.authorize(operation, receiver, Some(stream_id)).await
    }

    /// The stream with the given identifier, whoever its receiver is: for the application.
    pub async fn event_stream(&self, stream_id: &str) -> Result<Option<SsfEventStream>, SsfTransmitterError> {
        let stream = self.find(stream_id).await?;
        // before the answer: whoever may not look does not learn whether it is there
        let receiver = stream.as_ref().map(SsfEventStream::receiver);
        self.authorize(SsfTransmitterOperation::StreamRead, receiver, Some(stream_id))
            .await?;
        Ok(stream)
    }

    /// The configurations of the streams of a receiver, none if it has none (SSF 1.0, section
    /// 8.1.1.2).
    pub async fn stream_configurations(
        &self,
        receiver: &str,
    ) -> Result<Vec<SsfStreamConfiguration>, SsfTransmitterError> {
        Ok(self
            .all_streams()
            .await?
            .iter()
            .filter(|stream| stream.receiver() == receiver)
            .map(|stream| stream.configuration().clone())
            .collect())
    }

    /// The configuration of a stream of a receiver.
    pub async fn stream_configuration(
        &self,
        receiver: &str,
        stream_id: Option<&str>,
    ) -> Result<SsfStreamConfiguration, SsfTransmitterError> {
        Ok(self.owned(receiver, stream_id).await?.configuration().clone())
    }

    /// What the transmitter knows of a receiver, `None` for one that is not registered and gets
    /// what every receiver gets.
    ///
    /// # Errors
    ///
    /// [`SsfTransmitterErrorReason::Unavailable`] if the store of the registrations fails.
    pub async fn receiver_registration(
        &self,
        receiver: &str,
    ) -> Result<Option<SsfReceiverRegistration>, SsfTransmitterError> {
        self.inner
            .registrations
            .find_by_name(self.issuer(), receiver)
            .await
            .map_err(|error| SsfTransmitterError::unavailable("Could not read the registration of a receiver", &*error))
    }

    /// Where the registrations of the receivers of the transmitter are kept, for what
    /// authenticates its receivers.
    pub fn receiver_registrations(&self) -> Arc<dyn SsfReceiverRegistrationStore> {
        Arc::clone(&self.inner.registrations)
    }

    /// The transmitter metadata of the legacy profile, published at
    /// `/.well-known/sse-configuration` followed by the path of the issuer: the metadata of SSF
    /// 1.0 without what the drafts did not have (`spec_version`, `status_endpoint`,
    /// `authorization_schemes`, `default_subjects`), with the delivery methods named as the
    /// drafts did. The same endpoints, so a receiver of either profile calls the same
    /// transmitter. `None` if this transmitter does not speak [`SsfProfile::SseCaep`].
    pub fn sse_metadata(&self) -> Option<Map<String, Value>> {
        let settings = &self.inner.settings;
        if !settings.speaks_legacy_profile() {
            return None;
        }
        let mut claims = self.metadata().claims().clone();
        for member in [
            "spec_version",
            "status_endpoint",
            "authorization_schemes",
            "default_subjects",
        ] {
            // in place: the other members stay where they were
            claims.shift_remove(member);
        }
        let methods: Vec<&str> = settings
            .delivery_methods
            .iter()
            .map(|method| method.legacy_uri())
            .collect();
        claims.insert("delivery_methods_supported".to_owned(), methods.into());
        Some(claims)
    }

    /// Whether a receiver is spoken with in the legacy profile: its registration says so, and
    /// the transmitter speaks it. Both, so that a transmitter of SSF 1.0 sends no SET without a
    /// `sub_id` whatever a registration says.
    fn speaks_legacy_profile_with(&self, registration: Option<&SsfReceiverRegistration>) -> bool {
        self.inner.settings.speaks_legacy_profile()
            && registration.is_some_and(|known| known.registered_profile() == SsfProfile::SseCaep)
    }

    /// The subject of an event of the legacy profile: the members of a complex subject side by
    /// side, and a simple subject as the `user`.
    fn sse_subject(subject_id: &Map<String, Value>) -> Map<String, Value> {
        if subject_id.get("format").and_then(Value::as_str) == Some("complex") {
            return subject_id
                .iter()
                .filter(|(member, _)| member.as_str() != "format")
                .map(|(member, value)| (member.clone(), value.clone()))
                .collect();
        }
        let mut subject = Map::new();
        subject.insert("user".to_owned(), Value::Object(subject_id.clone()));
        subject
    }

    /// Whether the transmitter delivers as the request asks, and pushes where it names.
    async fn check_delivery(
        &self,
        receiver: &str,
        registration: Option<&SsfReceiverRegistration>,
        request: &SsfStreamRequest,
    ) -> Result<(), SsfTransmitterError> {
        let settings = &self.inner.settings;
        // what the transmitter offers, and of that what this receiver may ask for
        let delivery_methods = match registration {
            Some(registration) => registration.delivery_methods_out_of(&settings.delivery_methods),
            None => settings.delivery_methods.clone(),
        };
        let offered = || {
            let uris: Vec<&str> = delivery_methods.iter().map(|method| method.uri()).collect();
            SsfTransmitterError::invalid(format!("delivery.method must be one of [{}]", uris.join(", ")))
        };
        let Some(delivery) = request.requested_delivery() else {
            // polled, unless the receiver says otherwise
            return match delivery_methods.contains(&SsfDeliveryMethod::Poll) {
                true => Ok(()),
                false if registration.is_some() => Err(offered()),
                false => Err(SsfTransmitterError::invalid("delivery is required")),
            };
        };
        // by the names of SSF 1.0: the names of the drafts are for receivers of the drafts, where
        // the transmitter speaks their profile
        let legacy = self.speaks_legacy_profile_with(registration);
        let method = delivery
            .delivery_method()
            .filter(|method| delivery_methods.contains(method) && (legacy || !delivery.has_legacy_method()))
            .ok_or_else(offered)?;
        if method != SsfDeliveryMethod::Push {
            return Ok(());
        }
        let https = || SsfTransmitterError::invalid("delivery.endpoint_url must be an https URL");
        let as_sent = delivery
            .claims()
            .get("endpoint_url")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let (Some(endpoint), Some(as_sent)) = (delivery.endpoint_url(), as_sent) else {
            return Err(https());
        };
        if let Some(refusal) = self
            .push_endpoint_refusal(endpoint, &as_sent, receiver, registration)
            .await
        {
            return Err(SsfTransmitterError::invalid(refusal));
        }
        Ok(())
    }

    /// Why the transmitter does not push to the URL for the receiver, `None` if it does: nothing
    /// but https (RFC 8935, section 5.1), unless the settings name http URLs the transmitter
    /// pushes to, and of those URLs the ones the registration of the receiver allows, which is
    /// every one if it names none.
    async fn push_endpoint_refusal(
        &self,
        endpoint: &Url,
        as_sent: &str,
        receiver: &str,
        registration: Option<&SsfReceiverRegistration>,
    ) -> Option<String> {
        if uris::has_user_information(endpoint) || uris::has_user_information_text(as_sent) {
            // nothing of SSF needs it, RFC 9110, section 4.2.4 deprecates it, and a password in
            // a URL ends up where URLs do: in the stream that is stored, and in a log
            return Some("delivery.endpoint_url must not have user information".to_owned());
        }
        if !self.inner.settings.allows_push_endpoint(endpoint, as_sent) {
            return Some("delivery.endpoint_url must be an https URL".to_owned());
        }
        // of all the places it could push to, the ones this receiver may name
        if registration.is_some_and(|known| !known.allows_push_endpoint(endpoint, as_sent)) {
            return Some("delivery.endpoint_url is not one this receiver may use".to_owned());
        }
        if let Some(refusal) = self
            .inner
            .push_endpoint_policy
            .as_ref()
            .and_then(|policy| policy(endpoint, receiver))
        {
            return Some(refusal);
        }
        // last, as it may look the host up
        if self.inner.settings.public_push_endpoints_only
            && crate::addresses::leads_into_a_private_network(endpoint, self.inner.push_host_resolver.as_ref()).await
        {
            return Some("delivery.endpoint_url must not lead into a private network".to_owned());
        }
        None
    }

    /// How often the receiver may ask for a verification: what its registration says, or the
    /// settings.
    fn min_verification_interval(&self, registration: Option<&SsfReceiverRegistration>) -> Duration {
        registration
            .and_then(SsfReceiverRegistration::registered_min_verification_interval)
            .unwrap_or(self.inner.settings.min_verification_interval)
    }

    fn configuration(
        &self,
        stream_id: &str,
        receiver: &str,
        registration: Option<&SsfReceiverRegistration>,
        request: &SsfStreamRequest,
        delivered: Option<&[String]>,
    ) -> SsfStreamConfiguration {
        let settings = &self.inner.settings;
        let audience = match registration.map(SsfReceiverRegistration::registered_audience) {
            Some(audience) if !audience.is_empty() => audience.to_vec(),
            _ if settings.audience.is_empty() => vec![receiver.to_owned()],
            _ => settings.audience.clone(),
        };
        // validated with the settings; of what the transmitter supports, what this receiver
        // may get
        let supported = settings.events_supported_uris().unwrap_or_default();
        let supported = match registration {
            Some(registration) => registration.events_out_of(&supported),
            None => supported,
        };
        let delivery = match request.requested_delivery() {
            Some(delivery) if delivery.is_push() => delivery.clone(),
            // the poll endpoint is this transmitter's, one per stream
            other => {
                let polled = other
                    .cloned()
                    .unwrap_or_else(easyssf_core::stream::SsfStreamDelivery::poll);
                // below the issuer, which has no user information
                let endpoint = self.endpoint(&format!("{}/{stream_id}", crate::endpoints::POLL_PATH));
                polled.clone().with_endpoint_url(Some(&endpoint)).unwrap_or(polled)
            }
        };
        let interval = self.min_verification_interval(registration);
        let mut configuration = SsfStreamConfiguration::builder(request.clone());
        // the event types the stream delivers: all it asks for that the transmitter supports
        // and the receiver may get, unless its other stream delivers some of them
        if let Some(delivered) = delivered {
            configuration = configuration.events_delivered(delivered);
        }
        configuration
            .inactivity_timeout(self.inactivity_timeout_of(registration))
            .stream_id(stream_id)
            .issuer(self.issuer())
            .audience(&audience)
            .events_supported(&supported)
            .min_verification_interval((!interval.is_zero()).then_some(interval))
            .delivery(delivery)
            .build()
            .expect("a stream id and an issuer")
    }

    async fn streams_of(&self, receiver: &str) -> Result<Vec<SsfEventStream>, SsfTransmitterError> {
        Ok(self
            .all_streams()
            .await?
            .into_iter()
            .filter(|stream| stream.receiver() == receiver)
            .collect())
    }

    /// A receiver has one stream, a second one is refused (SSF 1.0, section 8.1.1.1). With
    /// [`stream_per_delivery_method`](SsfTransmitterSettings::stream_per_delivery_method) it may
    /// have one that is pushed to and one it polls, which deliver different event types: each
    /// stream gets a SET of its own for an event, so an event type that two streams deliver
    /// would reach the receiver twice, under two `jti`s.
    ///
    /// A stream that is created must not ask for an event type the other stream delivers: a new
    /// stream does not take anything from one that exists. A stream that is changed may, see
    /// [`share_event_types`](Self::share_event_types).
    async fn check_other_streams(
        &self,
        receiver: &str,
        configuration: &SsfStreamConfiguration,
        created: bool,
    ) -> Result<(), SsfTransmitterError> {
        let conflict = |message: String| SsfTransmitterError::new(SsfTransmitterErrorReason::Conflict, message);
        let push = configuration.delivery_method() == Some(SsfDeliveryMethod::Push.uri());
        for other in self.streams_of(receiver).await? {
            if Some(other.stream_id()) == configuration.stream_id() {
                continue;
            }
            if !self.inner.settings.stream_per_delivery_method {
                return Err(conflict("The receiver has a stream already".to_owned()));
            }
            if other.is_push() == push {
                return Err(conflict(format!(
                    "The receiver has a stream that is {} already",
                    if push { "pushed to" } else { "polled" }
                )));
            }
            let theirs = other.configuration().events_delivered();
            let both: Vec<String> = configuration
                .events_delivered()
                .into_iter()
                .filter(|event_type| theirs.contains(event_type))
                .collect();
            if created && !both.is_empty() {
                return Err(conflict(format!(
                    "The other stream of the receiver delivers these event types already: {both:?}"
                )));
            }
        }
        Ok(())
    }

    /// Sees that the two streams of a receiver deliver different event types after one of them
    /// was changed, without an event type falling between them. What a stream delivers is for
    /// the transmitter to say, as a part of what the receiver asked for (SSF 1.0, section 8.1.1,
    /// `events_delivered`); what it asked for stays as it wrote it.
    ///
    /// - An event type the changed stream asks for *now* and the other stream delivers moves to
    ///   the changed stream: that is how a receiver has an event pushed that it fetched so far,
    ///   in one request and without missing an event.
    /// - An event type the changed stream asked for all along and the other stream delivers
    ///   stays with the other stream, so that changing something else about a stream does not
    ///   take events back.
    /// - An event type the other stream asks for and nobody delivers any more goes to the other
    ///   stream.
    ///
    /// SETs that wait for a stream are delivered by that stream whatever becomes of the event
    /// type. `asked` is what the changed stream asks for now and did not before; the changed
    /// stream as it is going to be is returned.
    async fn share_event_types(
        &self,
        receiver: &str,
        registration: Option<&SsfReceiverRegistration>,
        configuration: SsfStreamConfiguration,
        request: &SsfStreamRequest,
        asked: &[String],
    ) -> Result<SsfStreamConfiguration, SsfTransmitterError> {
        let stream_id = configuration.stream_id().unwrap_or_default().to_owned();
        let mut changed = configuration.clone();
        for other in self.streams_of(receiver).await? {
            if other.stream_id() == stream_id {
                continue;
            }
            // what the other stream keeps: all it delivers but what was just asked for
            let kept: Vec<String> = other
                .configuration()
                .events_delivered()
                .into_iter()
                .filter(|event_type| !asked.contains(event_type))
                .collect();
            let delivered: Vec<String> = configuration
                .events_delivered()
                .into_iter()
                .filter(|event_type| !kept.contains(event_type))
                .collect();
            changed = self.configuration(&stream_id, receiver, registration, request, Some(&delivered));
            // and what it gets: what it asks for and the changed stream does not deliver
            let others_now: Vec<String> = self
                .configuration(other.stream_id(), receiver, registration, other.request(), None)
                .events_delivered()
                .into_iter()
                .filter(|event_type| !delivered.contains(event_type))
                .collect();
            if others_now != other.configuration().events_delivered() {
                let configuration = self.configuration(
                    other.stream_id(),
                    receiver,
                    registration,
                    other.request(),
                    Some(&others_now),
                );
                tracing::info!(
                    stream = other.stream_id(),
                    receiver,
                    "Stream delivers {} event type(s) now, after its other stream was changed",
                    others_now.len()
                );
                let other = SsfEventStream {
                    configuration,
                    updated_at: self.now(),
                    ..other
                };
                self.save(&other).await?;
            }
        }
        Ok(changed)
    }

    /// Creates the stream of a receiver (SSF 1.0, section 8.1.1.1). A receiver has one stream; a
    /// second is refused with [`SsfTransmitterErrorReason::Conflict`], unless the transmitter
    /// lets it have [one for each delivery method](SsfTransmitterSettings::stream_per_delivery_method).
    /// The stream is enabled, unless the registration of its receiver says otherwise.
    pub async fn create_stream(
        &self,
        receiver: &str,
        request: &SsfStreamRequest,
    ) -> Result<SsfStreamConfiguration, SsfTransmitterError> {
        if receiver.trim().is_empty() {
            return Err(SsfTransmitterError::invalid("The receiver has no name"));
        }
        let registration = self.receiver_registration(receiver).await?;
        self.check_delivery(receiver, registration.as_ref(), request).await?;
        let changing = self.lock_streams().await?;
        let stream_id = uuid::Uuid::new_v4().to_string();
        let asked = self.configuration(&stream_id, receiver, registration.as_ref(), request, None);
        self.check_other_streams(receiver, &asked, true).await?;
        let now = self.now();
        // the stream is kept with what stands for the header of its pushes
        let (request, reference) = self.put_secret_away(receiver, &stream_id, request.clone()).await?;
        let stream = SsfEventStream {
            receiver: receiver.to_owned(),
            configuration: self.configuration(&stream_id, receiver, registration.as_ref(), &request, None),
            request,
            // enabled, unless the registration of the receiver says how its streams start
            status: SsfStreamStatus::of(
                &stream_id,
                registration
                    .as_ref()
                    .and_then(SsfReceiverRegistration::registered_default_stream_status)
                    .unwrap_or(SsfStreamState::Enabled),
                None,
            ),
            generation: 0,
            created_at: now,
            updated_at: now,
            verification_requested_at: None,
            last_activity_at: now,
        };
        if let Err(error) = self.save(&stream).await {
            // no stream, no secret
            self.forget(receiver, &stream_id, reference.as_deref()).await;
            return Err(error);
        }
        tracing::info!(
            stream = stream_id,
            receiver,
            delivery = stream.configuration().delivery_method().unwrap_or_default(),
            "Created stream"
        );
        drop(changing);
        let verifies = registration
            .as_ref()
            .and_then(SsfReceiverRegistration::registered_verify_stream_after_creation)
            .unwrap_or(self.inner.settings.verify_stream_after_creation);
        if verifies {
            // without a state, as nobody asked for it (SSF 1.0, section 8.1.4.1), and pushed a
            // moment later, when the receiver has the answer that tells it the stream. The
            // stream is there whether this works or not: the receiver can ask for a
            // verification itself
            let verification = SsfStreamEvent::verification(None);
            let delay = self.inner.settings.verify_stream_after_creation_delay;
            let subject = subjects::opaque(&stream_id);
            if let Err(error) = self
                .dispatch_after(
                    &stream,
                    verification.event_type(),
                    &subject,
                    verification.payload(),
                    delay,
                )
                .await
            {
                tracing::warn!(stream = stream_id, %error, "Could not verify the new stream");
            }
        }
        Ok(stream.configuration)
    }

    /// Updates the members of a stream the request names, the others are left as they are (SSF
    /// 1.0, section 8.1.1.3).
    pub async fn update_stream(
        &self,
        receiver: &str,
        stream_id: Option<&str>,
        changes: &SsfStreamRequest,
    ) -> Result<SsfStreamConfiguration, SsfTransmitterError> {
        self.change(receiver, stream_id, changes, true).await
    }

    /// Replaces what the receiver supplied for a stream (SSF 1.0, section 8.1.1.4).
    pub async fn replace_stream(
        &self,
        receiver: &str,
        stream_id: Option<&str>,
        replacement: &SsfStreamRequest,
    ) -> Result<SsfStreamConfiguration, SsfTransmitterError> {
        self.change(receiver, stream_id, replacement, false).await
    }

    async fn change(
        &self,
        receiver: &str,
        stream_id: Option<&str>,
        request: &SsfStreamRequest,
        merge: bool,
    ) -> Result<SsfStreamConfiguration, SsfTransmitterError> {
        let registration = self.receiver_registration(receiver).await?;
        let _changing = self.lock_streams().await?;
        let stream = self.owned(receiver, stream_id).await?;
        // a delivery the request names brings its header, or none; one that is kept is kept
        // with its header
        let supplied = if merge {
            stream.request().merge(request)
        } else {
            request.clone()
        };
        self.check_delivery(receiver, registration.as_ref(), &supplied).await?;
        // a delivery the request names brings its header, or none; one that is kept is kept
        // with what stands for its header
        let delivery_named = !merge || request.requested_delivery().is_some();
        let replaced = stream.push_authorization_header().map(str::to_owned);
        let (supplied, reference) = if delivery_named {
            self.put_secret_away(receiver, stream.stream_id(), supplied).await?
        } else {
            (supplied, None)
        };
        let stream_id = stream.stream_id().to_owned();
        let configuration = self.configuration(&stream_id, receiver, registration.as_ref(), &supplied, None);
        self.check_other_streams(receiver, &configuration, false).await?;
        // the event types it asks for now and did not ask for before are the ones it may take
        // from the other stream of its receiver
        let before = stream.request().requested_events().unwrap_or_default().to_vec();
        let asked: Vec<String> = supplied
            .requested_events()
            .unwrap_or_default()
            .iter()
            .filter(|event_type| !before.contains(event_type))
            .cloned()
            .collect();
        let configuration = self
            .share_event_types(receiver, registration.as_ref(), configuration, &supplied, &asked)
            .await?;
        let changed = SsfEventStream {
            configuration,
            request: supplied,
            updated_at: self.now(),
            ..stream
        };
        if let Err(error) = self.save(&changed).await {
            // the stream is as it was, with the secret it had
            if reference != replaced {
                self.forget(receiver, &stream_id, reference.as_deref()).await;
            }
            return Err(error);
        }
        // the header it had, unless it was written to the same place again
        if delivery_named && replaced != reference {
            self.forget(receiver, &stream_id, replaced.as_deref()).await;
        }
        // while the streams are locked, see set_status
        self.stream_changed(&changed).await?;
        tracing::info!(
            stream = changed.stream_id(),
            "{} stream",
            if merge { "Updated" } else { "Replaced" }
        );
        Ok(changed.configuration)
    }

    /// Deletes a stream of a receiver (SSF 1.0, section 8.1.1.5), with what waits for it and the
    /// subjects that were added to or removed from it.
    pub async fn delete_stream(&self, receiver: &str, stream_id: Option<&str>) -> Result<(), SsfTransmitterError> {
        let _changing = self.lock_streams().await?;
        let stream = self.owned(receiver, stream_id).await?;
        let issuer = self.issuer();
        self.inner.streams.delete(issuer, stream.stream_id()).await?;
        self.inner
            .outbox
            .discard_queued(issuer, stream.stream_id(), &[])
            .await?;
        // the other stream of the receiver gets the event types it asked for and left to this one
        let registration = self.receiver_registration(receiver).await?;
        for other in self.streams_of(receiver).await? {
            let alone = self.configuration(
                other.stream_id(),
                receiver,
                registration.as_ref(),
                other.request(),
                None,
            );
            if alone.events_delivered() != other.configuration().events_delivered() {
                let changed = SsfEventStream {
                    configuration: alone,
                    updated_at: self.now(),
                    ..other
                };
                self.save(&changed).await?;
            }
        }
        self.inner.subjects.clear(issuer, stream.stream_id()).await?;
        self.forget(receiver, stream.stream_id(), stream.push_authorization_header())
            .await;
        tracing::info!(stream = stream.stream_id(), receiver, "Deleted stream");
        Ok(())
    }

    /// The status of a stream of a receiver (SSF 1.0, section 8.1.2.1).
    pub async fn stream_status(
        &self,
        receiver: &str,
        stream_id: Option<&str>,
    ) -> Result<SsfStreamStatus, SsfTransmitterError> {
        Ok(self.owned(receiver, stream_id).await?.status().clone())
    }

    /// Sets the status of a stream as its receiver asks (SSF 1.0, section 8.1.2.2), also for a
    /// status the transmitter set, which the specification does not forbid. The receiver knows
    /// of it: no stream updated event is sent.
    pub async fn update_stream_status(
        &self,
        receiver: &str,
        stream_id: Option<&str>,
        status: Option<&str>,
        reason: Option<&str>,
    ) -> Result<SsfStreamStatus, SsfTransmitterError> {
        let stream_id = self.owned(receiver, stream_id).await?.stream_id().to_owned();
        let changed = self
            .set_status(&stream_id, status.unwrap_or_default(), reason, false)
            .await?;
        Ok(changed.status().clone())
    }

    /// Sets the status of a stream for the application, which the receiver is told with a
    /// stream updated event (SSF 1.0, section 8.1.5): the one event a paused or disabled stream
    /// still gets. A stream that has the status already is left as it is.
    pub async fn set_stream_status(
        &self,
        stream_id: &str,
        state: SsfStreamState,
        reason: Option<&str>,
    ) -> Result<SsfStreamStatus, SsfTransmitterError> {
        self.authorize_for_stream(SsfTransmitterOperation::StreamStatus, stream_id)
            .await?;
        if self.find(stream_id).await?.is_none() {
            return Err(SsfTransmitterError::not_found());
        }
        Ok(self
            .set_status(stream_id, state.value(), reason, true)
            .await?
            .status()
            .clone())
    }

    async fn set_status(
        &self,
        stream_id: &str,
        status: &str,
        reason: Option<&str>,
        by_transmitter: bool,
    ) -> Result<SsfEventStream, SsfTransmitterError> {
        let Some(state) = SsfStreamState::from_status(status) else {
            return Err(SsfTransmitterError::invalid(
                "status must be one of enabled, paused, disabled",
            ));
        };
        let changed = {
            let _changing = self.lock_streams().await?;
            let stream = self.find(stream_id).await?.ok_or_else(SsfTransmitterError::not_found)?;
            if by_transmitter && stream.state() == state {
                return Ok(stream);
            }
            let mut changed = stream.clone();
            changed.status = SsfStreamStatus::of(stream_id, state, reason);
            changed.updated_at = self.now();
            if state == SsfStreamState::Disabled && !stream.is_disabled() {
                // what is queued from here on for the stream as it was is told from what is
                // queued for the stream once it is enabled again, see SsfEventStream::generation
                changed.generation += 1;
            }
            if stream.is_disabled() && !changed.is_disabled() {
                // a disabled stream keeps nothing for later (SSF 1.0, section 8.1.2): what a
                // publisher queued since, which had read the stream before it was disabled and
                // has not looked again yet, is dropped as the stream leaves that status, and not
                // delivered by it. Before the stream is stored as it is now: whoever reads it
                // from then on publishes to a stream that is not disabled, and what it queues is
                // not to be dropped
                self.stream_changed(&stream).await?;
            }
            self.save(&changed).await?;
            // first what waits is held or dropped, then the event about it is sent. And while
            // the streams are locked: a change that is told to the delivery after a later one
            // was made would undo it, and drop for a stream that is enabled again what was
            // published since
            self.stream_changed(&changed).await?;
            changed
        };
        tracing::info!(stream = stream_id, status, "Stream has another status");
        if by_transmitter {
            let updated = SsfStreamEvent::updated(state, reason);
            let subject = subjects::opaque(stream_id);
            if let Err(error) = self
                .dispatch(&changed, updated.event_type(), &subject, updated.payload())
                .await
            {
                tracing::warn!(stream = stream_id, %error, "Could not tell the receiver of the status of its stream");
            }
        }
        Ok(changed)
    }

    /// Has the delivery put right what waits for a stream that changed: what waited under the
    /// other delivery method goes the way of the stream; a disabled stream keeps nothing, a
    /// paused one holds, an enabled one has what was held due again. The events about the stream
    /// itself are left alone: this is called for every change of the stream, and the event that
    /// says so may not have been fetched yet.
    async fn stream_changed(&self, stream: &SsfEventStream) -> Result<(), SsfTransmitterError> {
        self.put_right(stream, false).await
    }

    /// `held` for the entries somebody took to push going the way of the stream as well: for
    /// the look through the outbox that found one of its own to be of a stream that is not
    /// pushed to any more. For a change of the stream they stay, as a push may be under way
    /// for them.
    async fn put_right(&self, stream: &SsfEventStream, held: bool) -> Result<(), SsfTransmitterError> {
        let outbox = &self.inner.outbox;
        let issuer = self.issuer();
        let independent = self.independent_for(stream).await?;
        let delivery = if stream.is_push() {
            SsfDeliveryMethod::Push
        } else {
            SsfDeliveryMethod::Poll
        };
        match held {
            true => outbox.hand_over(issuer, stream.stream_id(), delivery).await?,
            false => {
                outbox
                    .change_delivery(issuer, stream.stream_id(), delivery, self.now())
                    .await?
            }
        }
        match stream.state() {
            SsfStreamState::Disabled => outbox.discard_queued(issuer, stream.stream_id(), &independent).await?,
            SsfStreamState::Paused => {
                outbox
                    .hold(issuer, stream.stream_id(), &independent, self.now())
                    .await?
            }
            SsfStreamState::Enabled => {
                outbox.release(issuer, stream.stream_id()).await?;
                if stream.is_push() {
                    self.inner.wake.notify_one();
                }
            }
        }
        Ok(())
    }

    // ---- subjects

    /// The subject as the application publishes it, for a subject a receiver names for its
    /// stream: one that is none of its own is answered as a stream that is not there.
    fn subject_of_receiver(
        &self,
        stream: &SsfEventStream,
        subject: &Map<String, Value>,
    ) -> Result<Map<String, Value>, SsfTransmitterError> {
        let Some(mapper) = self.inner.subject_mapper.as_deref() else {
            return Ok(subject.clone());
        };
        let context = SsfEventMappingContext::of(stream, None, None, Some(mapper));
        mapper
            .from_receiver(&context, subject)
            .ok_or_else(|| SsfTransmitterError::new(SsfTransmitterErrorReason::NotFound, "There is no such subject"))
    }

    fn check_subject(subject: &Map<String, Value>) -> Result<(), SsfTransmitterError> {
        let parsed = SsfSubject::from(Some(subject));
        if parsed.identifier().is_none() && parsed.members().next().is_none() {
            return Err(SsfTransmitterError::invalid("subject must be a subject identifier"));
        }
        Ok(())
    }

    /// Adds a subject to a stream (SSF 1.0, section 8.1.3.2): with `default_subjects` `NONE` the
    /// stream gets its events from now on; with `ALL` it gets them again if its receiver had
    /// removed it. The `verified` member of the request is not looked at.
    pub async fn add_subject(
        &self,
        receiver: &str,
        stream_id: Option<&str>,
        subject: &Map<String, Value>,
    ) -> Result<(), SsfTransmitterError> {
        Self::check_subject(subject)?;
        let stream = self.owned(receiver, stream_id).await?;
        let subject = &self.subject_of_receiver(&stream, subject)?;
        let subjects = &self.inner.subjects;
        match self.inner.settings.default_subjects {
            SsfDefaultSubjects::None => subjects.register(self.issuer(), stream.stream_id(), subject).await?,
            SsfDefaultSubjects::All => subjects.unregister(self.issuer(), stream.stream_id(), subject).await?,
        }
        Ok(())
    }

    /// Removes a subject from a stream (SSF 1.0, section 8.1.3.3).
    pub async fn remove_subject(
        &self,
        receiver: &str,
        stream_id: Option<&str>,
        subject: &Map<String, Value>,
    ) -> Result<(), SsfTransmitterError> {
        Self::check_subject(subject)?;
        let stream = self.owned(receiver, stream_id).await?;
        let subject = &self.subject_of_receiver(&stream, subject)?;
        let subjects = &self.inner.subjects;
        match self.inner.settings.default_subjects {
            SsfDefaultSubjects::None => subjects.unregister(self.issuer(), stream.stream_id(), subject).await?,
            SsfDefaultSubjects::All => subjects.register(self.issuer(), stream.stream_id(), subject).await?,
        }
        Ok(())
    }

    // ---- verification

    /// The event types a stream gets whatever its status is: the stream updated event, and a
    /// verification event where the registration of its receiver or the settings say so.
    async fn independent_for(&self, stream: &SsfEventStream) -> Result<Vec<&'static str>, SsfTransmitterError> {
        let regardless = self
            .receiver_registration(stream.receiver())
            .await?
            .and_then(|known| known.registered_verification_regardless_of_status())
            .unwrap_or(self.inner.settings.verification_regardless_of_status);
        Ok(SsfTransmitterSettings::status_independent_event_types_with(regardless))
    }

    async fn sends_verification(&self, stream: &SsfEventStream) -> Result<bool, SsfTransmitterError> {
        Ok(!stream.is_disabled()
            || self
                .independent_for(stream)
                .await?
                .contains(&event_types::SSF_STREAM_VERIFICATION))
    }

    /// Sends a verification event to a stream as its receiver asks (SSF 1.0, section 8.1.4.2),
    /// with the `state` of the request. A receiver may ask once in
    /// [`min_verification_interval`](SsfTransmitterSettings::min_verification_interval); a
    /// request that comes sooner is refused with
    /// [`SsfTransmitterErrorReason::TooManyRequests`] and when to ask again. A request for a
    /// disabled stream that gets none does nothing and is not counted for the interval.
    pub async fn request_verification(
        &self,
        receiver: &str,
        stream_id: Option<&str>,
        state: Option<&str>,
    ) -> Result<(), SsfTransmitterError> {
        let stream = self.owned(receiver, stream_id).await?;
        if !self.sends_verification(&stream).await? {
            tracing::debug!(
                stream = stream.stream_id(),
                "Verification requested for a disabled stream, which gets none"
            );
            return Ok(());
        }
        let registration = self.receiver_registration(receiver).await?;
        let interval = self.min_verification_interval(registration.as_ref());
        let stream = if interval.is_zero() {
            stream
        } else {
            let _changing = self.lock_streams().await?;
            let mut stream = self.owned(receiver, Some(stream.stream_id())).await?;
            let now = self.now();
            if let Some(requested_at) = stream.verification_requested_at {
                let next = requested_at + interval;
                if let Ok(wait) = next.duration_since(now)
                    && !wait.is_zero()
                {
                    self.inner.metrics.verification_refused(self.issuer(), receiver);
                    return Err(SsfTransmitterError::too_many(
                        format!("A verification can be requested once in {} seconds", interval.as_secs()),
                        wait,
                    ));
                }
            }
            // not a change of the stream: the time it was updated stays
            stream.verification_requested_at = Some(now);
            self.save(&stream).await?;
            stream
        };
        self.verify(&stream, state).await;
        Ok(())
    }

    /// Sends a verification event to a stream for the application: nobody asked for it, so it
    /// has no `state` (SSF 1.0, section 8.1.4), and it does not count for the interval.
    pub async fn send_verification(&self, stream_id: &str) -> Result<(), SsfTransmitterError> {
        self.authorize_for_stream(SsfTransmitterOperation::StreamVerify, stream_id)
            .await?;
        let stream = self.find(stream_id).await?.ok_or_else(SsfTransmitterError::not_found)?;
        self.verify(&stream, None).await;
        Ok(())
    }

    async fn verify(&self, stream: &SsfEventStream, state: Option<&str>) {
        let verification = SsfStreamEvent::verification(state);
        let subject = subjects::opaque(stream.stream_id());
        match self
            .dispatch(stream, verification.event_type(), &subject, verification.payload())
            .await
        {
            Ok(Some(jti)) => {
                self.inner
                    .metrics
                    .verification_requested(self.issuer(), stream.receiver());
                tracing::debug!(stream = stream.stream_id(), jti, "Verification event queued");
            }
            Ok(None) => tracing::debug!(
                stream = stream.stream_id(),
                "Verification event not sent, the stream is disabled"
            ),
            Err(error) => tracing::warn!(stream = stream.stream_id(), %error, "Could not send a verification event"),
        }
    }

    // ---- publishing

    /// Publishes an event about a subject: every stream that has the subject and delivers the
    /// event type gets a signed SET of its own, queued in the outbox. Returns the `jti` of each.
    ///
    /// A SET the outbox has taken for a stream is published, stream by stream: an event for
    /// several streams is not published to all or none; publishing it again under an
    /// [idempotency key](SsfPublication::idempotency_key) reaches the streams that were missed
    /// and passes over the ones that have it.
    ///
    /// The event and the subject are read before the future is returned, which holds neither:
    /// it is `Send` whatever the event is, for a handler of a web framework or a spawned task.
    pub fn publish(
        &self,
        event: &dyn SsfEvent,
        subject: &SsfSubject,
    ) -> impl Future<Output = Result<Vec<String>, SsfPublishError>> + Send + use<'_> {
        self.publish_with(SsfPublication::of(event, subject))
    }

    /// Publishes an event with what makes it the same event when it is published again, see
    /// [`SsfPublication`].
    pub async fn publish_with(&self, publication: SsfPublication) -> Result<Vec<String>, SsfPublishError> {
        let observed = SsfObservedPublication {
            issuer: self.issuer().to_owned(),
            event_type: event_types::resolve(&publication.event_type),
        };
        let span = self.inner.observations.publication(&observed);
        self.publish_observed(publication).instrument(span).await
    }

    async fn publish_observed(&self, publication: SsfPublication) -> Result<Vec<String>, SsfPublishError> {
        let event_type = event_types::resolve(&publication.event_type);
        if event_type.trim().is_empty() {
            return Err(SsfPublishError::InvalidEvent("The event has no type".to_owned()));
        }
        if publication.subject.is_empty() {
            return Err(SsfPublishError::InvalidEvent(
                "The event has no subject (SSF 1.0, section 4.1.2)".to_owned(),
            ));
        }
        let txn = publication
            .transaction_id
            .clone()
            .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let mut jtis = Vec::new();
        for stream in self.streams_for(&event_type, &publication.subject).await? {
            let jti = publication
                .idempotency_key
                .as_deref()
                .map(|key| idempotent_jti(stream.stream_id(), &event_type, key));
            if let Some(jti) = &jti
                && self
                    .inner
                    .outbox
                    .has(self.issuer(), stream.stream_id(), jti)
                    .await
                    .map_err(SsfPublishError::Store)?
            {
                // the SET it was the first time: nothing to sign, and no second event
                self.inner
                    .metrics
                    .event_suppressed(self.issuer(), stream.receiver(), SsfSuppressReason::Duplicate);
                jtis.push(jti.clone());
                continue;
            }
            // the subject and the payload as this receiver knows them
            let mapper = self.inner.subject_mapper.as_deref();
            let context = SsfEventMappingContext::of(&stream, Some(&event_type), Some(&publication.subject), mapper);
            let Some(subject_id) = context.to_receiver(&publication.subject).filter(|id| !id.is_empty()) else {
                // the receiver is not to hear about this subject
                self.inner
                    .metrics
                    .event_suppressed(self.issuer(), stream.receiver(), SsfSuppressReason::Subject);
                continue;
            };
            let payload = match &self.inner.event_mapper {
                Some(event_mapper) => event_mapper.to_receiver(&context, &publication.payload),
                None => Some(publication.payload.clone()),
            };
            let Some(payload) = payload else {
                self.inner
                    .metrics
                    .event_suppressed(self.issuer(), stream.receiver(), SsfSuppressReason::Filter);
                continue;
            };
            jtis.push(
                self.enqueue(&stream, &event_type, &subject_id, &payload, &txn, jti, Duration::ZERO)
                    .await?,
            );
        }
        tracing::debug!(
            event = event_types::alias_of(&event_type),
            streams = jtis.len(),
            "Event queued"
        );
        Ok(jtis)
    }

    /// The streams an event about a subject is for. SSF 1.0, section 7.1: a stream gets the
    /// events of the subjects it follows, or of all but the ones its receiver removed.
    async fn streams_for(
        &self,
        event_type: &str,
        subject: &SsfSubject,
    ) -> Result<Vec<SsfEventStream>, SsfTransmitterError> {
        let registered_only = self.inner.settings.default_subjects == SsfDefaultSubjects::None;
        let mut matching = matching(subject);
        // what stands for the subject besides itself, as the application says
        for matcher in &self.inner.subject_matchers {
            matching.extend(matcher.standing_for(subject));
        }
        let noted = self.inner.subjects.streams_with_any(self.issuer(), &matching).await?;
        let mut streams = Vec::new();
        for stream in self.all_streams().await? {
            let delivers = stream
                .configuration()
                .events_delivered()
                .iter()
                .any(|delivered| delivered == event_type);
            let suppressed = if stream.is_disabled() {
                Some(SsfSuppressReason::StreamDisabled)
            } else if !delivers {
                Some(SsfSuppressReason::EventNotRequested)
            } else if noted.contains(stream.stream_id()) != registered_only {
                Some(SsfSuppressReason::Subject)
            } else if self
                .inner
                .event_filter
                .as_ref()
                .is_some_and(|filter| !filter.accepts(&stream, event_type, subject))
            {
                Some(SsfSuppressReason::Filter)
            } else {
                None
            };
            match suppressed {
                Some(reason) => self
                    .inner
                    .metrics
                    .event_suppressed(self.issuer(), stream.receiver(), reason),
                None => streams.push(stream),
            }
        }
        Ok(streams)
    }

    /// Sends an event to one stream, whatever its subjects and event types are: the events about
    /// the stream itself go this way. `stream` is the stream as its publisher read it. Returns
    /// the `jti` of the SET, `None` for a disabled stream, which gets nothing but the event that
    /// says it was disabled, and a verification event if the transmitter sends them whatever the
    /// status.
    pub async fn dispatch(
        &self,
        stream: &SsfEventStream,
        event_type: &str,
        subject_id: &Map<String, Value>,
        payload: &Map<String, Value>,
    ) -> Result<Option<String>, SsfPublishError> {
        self.dispatch_after(stream, event_type, subject_id, payload, Duration::ZERO)
            .await
    }

    /// [`dispatch`](Self::dispatch), with a SET that is pushed after a while.
    async fn dispatch_after(
        &self,
        stream: &SsfEventStream,
        event_type: &str,
        subject_id: &Map<String, Value>,
        payload: &Map<String, Value>,
        delay: Duration,
    ) -> Result<Option<String>, SsfPublishError> {
        let event_type = event_types::resolve(event_type);
        let independent = self.independent_for(stream).await?;
        if stream.is_disabled() && !independent.contains(&event_type.as_str()) {
            return Ok(None);
        }
        // SSF 1.0, section 4.1.9 asks for a txn; such an event is a transaction of its own
        let txn = uuid::Uuid::new_v4().to_string();
        self.enqueue(stream, &event_type, subject_id, payload, &txn, None, delay)
            .await
            .map(Some)
    }

    /// Signs the SET of an event for a stream and hands it to the outbox.
    #[allow(clippy::too_many_arguments)]
    async fn enqueue(
        &self,
        stream: &SsfEventStream,
        event_type: &str,
        subject_id: &Map<String, Value>,
        payload: &Map<String, Value>,
        txn: &str,
        jti: Option<String>,
        delay: Duration,
    ) -> Result<String, SsfPublishError> {
        let settings = &self.inner.settings;
        let jti = jti.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let now = self.now();
        let mut claims = Map::new();
        claims.insert("iss".to_owned(), self.issuer().into());
        claims.insert("jti".to_owned(), jti.clone().into());
        // RFC 7519, section 2: a NumericDate is in seconds
        let issued_at = now.duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default().as_secs();
        claims.insert("iat".to_owned(), issued_at.into());
        match stream.configuration().audience().as_slice() {
            [] => {}
            [one] => {
                claims.insert("aud".to_owned(), one.clone().into());
            }
            many => {
                claims.insert("aud".to_owned(), many.to_vec().into());
            }
        }
        // the drafts had neither a transaction identifier nor a subject of the SET: the subject
        // is in the event
        let registration = self.receiver_registration(stream.receiver()).await?;
        let mut payload = payload.clone();
        if self.speaks_legacy_profile_with(registration.as_ref()) {
            payload.insert("subject".to_owned(), Value::Object(Self::sse_subject(subject_id)));
        } else {
            claims.insert("txn".to_owned(), txn.into());
            claims.insert("sub_id".to_owned(), Value::Object(subject_id.clone()));
        }
        let mut events = Map::new();
        events.insert(event_type.to_owned(), Value::Object(payload));
        claims.insert("events".to_owned(), Value::Object(events));
        let set = self.inner.signer.sign(&claims).map_err(SsfPublishError::Signing)?;
        // a JWS in compact serialization is ASCII: its length is its size in bytes
        if set.len() > settings.max_set_size {
            self.inner
                .metrics
                .event_suppressed(self.issuer(), stream.receiver(), SsfSuppressReason::TooLarge);
            return Err(SsfPublishError::TooLarge {
                event_type: event_type.to_owned(),
                stream_id: stream.stream_id().to_owned(),
                size: set.len(),
                max: settings.max_set_size,
            });
        }
        // queued by what the stream was when the event was published: held for a paused stream,
        // due for an enabled one, and for the events that go out whatever the status is
        let due = stream.is_enabled() || self.independent_for(stream).await?.contains(&event_type);
        let delivery = if stream.is_push() {
            SsfDeliveryMethod::Push
        } else {
            SsfDeliveryMethod::Poll
        };
        // a tracer hands over what it wants kept with the SET, to link its push to this moment
        let carried = self.inner.observations.queued(&SsfObservedSet {
            issuer: self.issuer().to_owned(),
            receiver: stream.receiver().to_owned(),
            stream_id: stream.stream_id().to_owned(),
            jti: jti.clone(),
            event_type: event_type.to_owned(),
        });
        let entry = SsfOutboxEntry {
            // sorts by when it was queued, also among the SETs of one millisecond
            id: uuid::Uuid::now_v7().to_string(),
            stream_id: stream.stream_id().to_owned(),
            delivery,
            jti: jti.clone(),
            event_type: event_type.to_owned(),
            set,
            status: if due {
                SsfOutboxStatus::Pending
            } else {
                SsfOutboxStatus::Held
            },
            attempts: 0,
            next_attempt_at: (!delay.is_zero()).then(|| now + delay),
            last_error: None,
            dead_letter_cause: None,
            generation: stream.generation(),
            carried,
            claim: None,
            queued_at: now,
            settled_at: None,
        };
        let queued = self
            .inner
            .outbox
            .enqueue_if_absent(self.issuer(), &entry)
            .await
            .map_err(SsfPublishError::Store)?;
        if queued {
            self.inner
                .metrics
                .event_queued(self.issuer(), stream.receiver(), delivery, event_type);
            if due && stream.is_push() {
                self.inner.wake.notify_one();
            }
            self.settle(stream).await?;
        }
        // not queued: published at the same moment under the same key, the stream has the SET
        Ok(jti)
    }

    /// Looks at the stream of a SET again once the SET is queued: if its status or its delivery
    /// changed in that moment, the delivery puts right what waits, under the lock the streams
    /// are changed under. A publisher that cannot have that lock in time returns all the same,
    /// and the look is made in the background: the SET is published, and publishing again would
    /// find it and look no further.
    async fn settle(&self, queued_for: &SsfEventStream) -> Result<(), SsfTransmitterError> {
        let changed = match self.find(queued_for.stream_id()).await? {
            None => true,
            Some(current) => current.state() != queued_for.state() || current.is_push() != queued_for.is_push(),
        };
        if !changed {
            return Ok(());
        }
        let stream_id = queued_for.stream_id().to_owned();
        match tokio::time::timeout(Self::STREAM_LOCK_WAIT, self.lock_streams()).await {
            Ok(changing) => {
                let _changing = changing?;
                self.reconcile(&stream_id, false).await
            }
            Err(_) => {
                let transmitter = self.clone();
                tokio::spawn(async move {
                    let reconciled = match transmitter.lock_streams().await {
                        Ok(_changing) => transmitter.reconcile(&stream_id, false).await,
                        Err(error) => Err(error),
                    };
                    if let Err(error) = reconciled {
                        tracing::warn!(stream = stream_id, %error, "Could not put right what waits for a stream");
                    }
                });
                Ok(())
            }
        }
    }

    /// Puts right what waits for a stream, by the stream as it is now. Called with the streams
    /// locked.
    async fn reconcile(&self, stream_id: &str, held: bool) -> Result<(), SsfTransmitterError> {
        match self.find(stream_id).await? {
            Some(stream) => self.put_right(&stream, held).await,
            // deleted: nothing waits for it
            None => Ok(self.inner.outbox.discard_queued(self.issuer(), stream_id, &[]).await?),
        }
    }

    /// Puts right what waits for every stream, for what a transmitter that stopped in between
    /// left: a SET that is held though its stream is enabled, or queued though it is disabled.
    /// [`start`](Self::start) does it.
    ///
    /// # Errors
    ///
    /// If a store fails; the streams before it are put right.
    pub async fn reconcile_streams(&self) -> Result<(), SsfTransmitterError> {
        let _changing = self.lock_streams().await?;
        for stream in self.all_streams().await? {
            self.stream_changed(&stream).await?;
        }
        Ok(())
    }

    // ---- poll delivery

    /// Answers a poll request of a receiver for a stream (RFC 8936), at once, also with
    /// `returnImmediately: false`: settles what the request acknowledges and reports, and hands
    /// out the SETs that wait, the oldest first.
    ///
    /// The whole request is read before any of it is acted on: a request that is refused has
    /// acknowledged nothing. A SET the receiver reports an error for is given up and not sent
    /// again. A paused or disabled stream hands out the event that says so and nothing else.
    ///
    /// A SET that was queued for the stream as it was before it was last disabled is dropped,
    /// not handed out. The poll then reads again for the places such SETs took, a bounded number
    /// of times, and its answer is of the last read only: the stream may have been disabled and
    /// enabled again since the read before.
    pub async fn poll(
        &self,
        receiver: &str,
        stream_id: &str,
        request: &Map<String, Value>,
    ) -> Result<Map<String, Value>, SsfTransmitterError> {
        let stream = self.owned(receiver, Some(stream_id)).await?;
        let not_polled = || SsfTransmitterError::new(SsfTransmitterErrorReason::NotFound, "The stream is not polled");
        if stream.is_push() {
            return Err(not_polled());
        }
        let acknowledged: Vec<String> = match request.get(protocol::ACK) {
            None | Some(Value::Null) => Vec::new(),
            Some(Value::Array(jtis)) if jtis.iter().all(Value::is_string) => {
                jtis.iter().filter_map(Value::as_str).map(str::to_owned).collect()
            }
            Some(_) => return Err(SsfTransmitterError::invalid("ack must be an array of strings")),
        };
        // the receiver would report the same error for the same SET again
        let reasons: HashMap<String, String> = match request.get(protocol::SET_ERRS) {
            None | Some(Value::Null) => HashMap::new(),
            Some(Value::Object(errors)) => errors
                .iter()
                .map(|(jti, error)| (jti.clone(), error.to_string()))
                .collect(),
            Some(_) => return Err(SsfTransmitterError::invalid("setErrs must be an object")),
        };
        let most = self.inner.settings.max_poll_events;
        let max_events = match request.get(protocol::MAX_EVENTS) {
            None | Some(Value::Null) => most,
            // as a number of any size: one that is too large for an integer would otherwise wrap
            // to one that looks good, and -0.5 would be cut to 0
            Some(asked) => match asked.as_f64() {
                Some(asked) if asked >= 0.0 && asked.fract() == 0.0 => {
                    if asked >= most as f64 {
                        most
                    } else {
                        asked as usize
                    }
                }
                _ => {
                    return Err(SsfTransmitterError::invalid(
                        "maxEvents must be an integer that is not negative",
                    ));
                }
            },
        };
        let outbox = &self.inner.outbox;
        let issuer = self.issuer();
        let now = self.now();
        let mut settled = 0;
        if !acknowledged.is_empty() {
            settled = outbox.acknowledge(issuer, stream_id, &acknowledged, now).await?;
        }
        let rejected = outbox.reject(issuer, stream_id, &reasons, now).await?;
        for refused in &rejected {
            self.inner.metrics.dead_lettered(
                issuer,
                Some(receiver),
                SsfDeliveryMethod::Poll,
                SsfDeadLetterCause::ReceiverError,
            );
            tracing::warn!(
                stream = stream_id,
                jti = refused.jti,
                reason = refused.last_error.as_deref().unwrap_or_default(),
                "The receiver reported an error for a SET; it is not sent again"
            );
        }
        let mut sets = Map::new();
        let mut current = stream;
        // read again where SETs of an earlier generation were dropped: they took places of the
        // answer that the SETs behind them are to have. No more often than this, so that one
        // poll does not clear an outbox of any size
        for _ in 0..Self::MAX_POLL_READS {
            let pending = outbox.pending_polls(issuer, stream_id, max_events).await?;
            // the stream as it is now that what waits for it is read, not as it was when the
            // poll began: disabled and enabled again meanwhile, it has another generation
            current = self.owned(receiver, Some(stream_id)).await?;
            // the answer is of this read alone
            sets.clear();
            if current.is_push() {
                // pushed to by now: what waited went that way with the change
                break;
            }
            let independent = self.independent_for(&current).await?;
            let earlier = Self::hand_out(&current, &independent, &pending, &mut sets);
            if earlier.is_empty() {
                break;
            }
            outbox.delete(issuer, &earlier).await?;
        }
        let more = current.is_enabled()
            && !current.is_push()
            && outbox.count_pending_polls(issuer, stream_id).await? > sets.len();
        self.inner
            .metrics
            .polled(issuer, receiver, sets.len(), settled, rejected.len());
        let mut response = Map::new();
        response.insert(protocol::SETS.to_owned(), Value::Object(sets));
        response.insert(protocol::MORE_AVAILABLE.to_owned(), Value::Bool(more));
        Ok(response)
    }

    /// Puts the SETs of a read that the stream hands out into the answer, and returns the ones
    /// of an earlier generation, which are dropped.
    fn hand_out(
        stream: &SsfEventStream,
        independent: &[&str],
        pending: &[SsfOutboxEntry],
        sets: &mut Map<String, Value>,
    ) -> Vec<String> {
        // a stream that is paused or disabled hands out the event that says so (SSF 1.0,
        // section 8.1.5), a verification event unless the transmitter holds it back, and
        // nothing else. The same events go out whatever the generation is
        let mut earlier = Vec::new();
        for entry in pending {
            let whatever = independent.contains(&entry.event_type.as_str());
            if entry.generation < stream.generation() && !whatever {
                // queued for the stream as it was before it was last disabled, by a publisher
                // that had read it before
                earlier.push(entry.id.clone());
                continue;
            }
            if stream.is_enabled() || whatever {
                sets.insert(entry.jti.clone(), Value::String(entry.set.clone()));
            }
        }
        earlier
    }

    // ---- push delivery

    /// Looks through the outbox once: gives up what waited too long, forgets what was settled
    /// long enough ago, and pushes the SETs that are due, one per request (RFC 8935), the SETs
    /// of one stream in the order they were queued. After a failure the other SETs of that
    /// stream are left for the next look: a receiver that is down is tried once per look, not
    /// once per SET. The background task of [`start`](Self::start) calls this when a SET is
    /// queued and at an interval; an application without that task calls it itself.
    pub async fn drain_now(&self) -> SsfDrainSummary {
        let _draining = self.inner.draining.lock().await;
        let mut summary = SsfDrainSummary::default();
        if let Err(error) = self.drain(&mut summary).await {
            // what was not looked at is there for the next look
            tracing::warn!(%error, "Could not look through the outbox");
        }
        summary
    }

    async fn drain(&self, summary: &mut SsfDrainSummary) -> Result<(), BoxError> {
        let settings = &self.inner.settings.outbox;
        let outbox = &self.inner.outbox;
        let issuer = self.issuer();
        outbox.tidy(issuer, settings, self.now()).await?;
        let mut failed: HashSet<String> = HashSet::new();
        // a SET this instance has for longer than a push and its bookkeeping take is one it
        // did not get to: another instance may have it then
        let lease = settings.claim_lease;
        let mut taken = outbox
            .claim_due_pushes(issuer, self.now(), settings.batch_size, lease)
            .await?
            .into_iter();
        // what this look took and does not get to
        let mut untouched: Vec<SsfOutboxEntry> = Vec::new();
        let mut looked = Ok(());
        for entry in taken.by_ref() {
            if failed.contains(&entry.stream_id) {
                untouched.push(entry);
                continue;
            }
            let started = std::time::Instant::now();
            let mut seen = PushSeen::default();
            let outcome = self.push(&entry, &mut seen).await;
            let took = started.elapsed();
            let receiver = seen.receiver.as_deref();
            let metrics = &self.inner.metrics;
            let now = self.now();
            let update = match outcome {
                Push::Delivered => {
                    summary.delivered += 1;
                    metrics.pushed(issuer, receiver, SsfPushOutcome::Delivered, took);
                    SsfOutboxUpdate::Delivered { at: now }
                }
                Push::GivenUp(cause, reason) => {
                    summary.given_up += 1;
                    let pushed = match cause {
                        SsfDeadLetterCause::Orphaned => SsfPushOutcome::Orphaned,
                        _ if seen.not_allowed => SsfPushOutcome::NotAllowed,
                        _ => SsfPushOutcome::Refused,
                    };
                    metrics.pushed(issuer, receiver, pushed, took);
                    metrics.dead_lettered(issuer, receiver, SsfDeliveryMethod::Push, cause);
                    tracing::warn!(stream = entry.stream_id, jti = entry.jti, reason, "Gave up a SET");
                    SsfOutboxUpdate::GivenUp {
                        cause,
                        reason,
                        attempts: entry.attempts,
                        at: now,
                    }
                }
                Push::Held => {
                    summary.held += 1;
                    SsfOutboxUpdate::Held
                }
                Push::NoLongerPushed => {
                    // moved to the poll with what else waits for the stream, so that putting it
                    // off changes nothing then; if it could not be moved, it is looked at again
                    // not by what a store said if it failed: that is kept with the entry
                    let error = match self.hand_over(&entry.stream_id).await {
                        false => "the stream is polled now, the SET is handed over",
                        true => "the stream is polled now, the SET could not be handed over",
                    };
                    summary.deferred += 1;
                    metrics.pushed(issuer, receiver, SsfPushOutcome::Deferred, took);
                    SsfOutboxUpdate::Retry {
                        attempts: entry.attempts,
                        next_attempt_at: now + Self::HAND_OVER_DELAY,
                        error: error.to_owned(),
                    }
                }
                Push::Deferred(wait, reason) => {
                    summary.deferred += 1;
                    metrics.pushed(issuer, receiver, SsfPushOutcome::Deferred, took);
                    failed.insert(entry.stream_id.clone());
                    SsfOutboxUpdate::Retry {
                        attempts: entry.attempts,
                        next_attempt_at: now + wait,
                        error: reason,
                    }
                }
                Push::Failed(reason) => {
                    failed.insert(entry.stream_id.clone());
                    metrics.pushed(issuer, receiver, SsfPushOutcome::Retry, took);
                    let attempts = entry.attempts + 1;
                    if attempts >= settings.max_attempts {
                        summary.given_up += 1;
                        metrics.dead_lettered(
                            issuer,
                            receiver,
                            SsfDeliveryMethod::Push,
                            SsfDeadLetterCause::AttemptsExhausted,
                        );
                        tracing::warn!(
                            stream = entry.stream_id,
                            jti = entry.jti,
                            reason,
                            attempts,
                            "Gave up a SET"
                        );
                        SsfOutboxUpdate::GivenUp {
                            cause: SsfDeadLetterCause::AttemptsExhausted,
                            reason,
                            attempts,
                            at: now,
                        }
                    } else {
                        summary.retried += 1;
                        SsfOutboxUpdate::Retry {
                            attempts,
                            next_attempt_at: now + settings.delay_after(attempts),
                            error: reason,
                        }
                    }
                }
            };
            if let Err(error) = outbox.update(issuer, &entry.id, entry.claim.as_deref(), &update).await {
                looked = Err(error);
                break;
            }
        }
        // handed back, so that the next look has them and not the one after the lease: they are
        // due as before. Also what is left when the store failed, if it takes that
        untouched.extend(taken);
        if let Some(claim) = untouched.first().and_then(|entry| entry.claim.clone()) {
            let ids: Vec<String> = untouched.into_iter().map(|entry| entry.id).collect();
            let released = outbox.release_claims(issuer, &ids, &claim).await;
            if looked.is_ok() {
                looked = released.map(|_| ());
            }
        }
        looked
    }

    /// Pushes one SET to where its stream points now.
    async fn push(&self, entry: &SsfOutboxEntry, seen: &mut PushSeen) -> Push {
        let orphaned = |reason: &str| Push::GivenUp(SsfDeadLetterCause::Orphaned, reason.to_owned());
        let stream = match self.find(&entry.stream_id).await {
            Ok(Some(stream)) => stream,
            Ok(None) => return orphaned("the stream is gone"),
            Err(_) => return Push::Failed("the stream could not be read".to_owned()),
        };
        seen.receiver = Some(stream.receiver().to_owned());
        // the event that tells of a status goes to a paused and a disabled stream too, and so
        // does a verification event unless the transmitter holds it back
        let earlier = entry.generation < stream.generation();
        let whatever = match self.independent_for(&stream).await {
            Ok(independent) => independent.contains(&entry.event_type.as_str()),
            Err(_) => return Push::Failed("the registration of the receiver could not be read".to_owned()),
        };
        let about_status = !stream.is_enabled() && whatever;
        if stream.is_disabled() && !about_status {
            return orphaned("the stream is disabled");
        }
        if earlier && !whatever {
            return orphaned("queued before the stream was disabled");
        }
        if !stream.is_push() {
            // not given up: the SET is one of the stream, which is polled by now
            return Push::NoLongerPushed;
        }
        if !stream.is_enabled() && !about_status {
            return Push::Held;
        }
        let Some((endpoint, as_sent)) = stream.push_endpoint() else {
            seen.not_allowed = true;
            return Push::GivenUp(
                SsfDeadLetterCause::Refused,
                "the stream has no push endpoint".to_owned(),
            );
        };
        let set = SsfObservedSet {
            issuer: self.issuer().to_owned(),
            receiver: stream.receiver().to_owned(),
            stream_id: stream.stream_id().to_owned(),
            jti: entry.jti.clone(),
            event_type: entry.event_type.clone(),
        };
        let observations = &self.inner.observations;
        let span = observations.push(&set, &entry.carried);
        let pushed = self
            .push_to(entry, seen, &stream, endpoint, as_sent, &set)
            .instrument(span.clone())
            .await;
        let pushed = self.unless_polled_now(entry, pushed).await;
        let outcome = match &pushed {
            Push::Delivered => "delivered",
            Push::GivenUp(..) => "dead_letter",
            Push::Held | Push::Deferred(..) | Push::NoLongerPushed => "defer",
            Push::Failed(_) => "retry",
        };
        observations.pushed(&set, &span, outcome);
        pushed
    }

    /// A push that failed is tried again by the rules of a push, and given up by them: after
    /// the last attempt, or when the receiver asked for more patience than a SET may wait. None
    /// of that is for a stream that became a polled one while the push was under way. A change
    /// of the stream leaves the entry of such a push to the look that has it, so the look reads
    /// the stream once more before it says that the push failed, and hands the SET over. A SET
    /// the receiver refused is given up all the same: the receiver has seen it (RFC 8935,
    /// section 2.3).
    async fn unless_polled_now(&self, entry: &SsfOutboxEntry, pushed: Push) -> Push {
        if !matches!(pushed, Push::Failed(_) | Push::Deferred(..)) {
            return pushed;
        }
        match self.find(&entry.stream_id).await {
            Ok(Some(stream)) if !stream.is_push() => Push::NoLongerPushed,
            Ok(_) => pushed,
            // not known: put off without an attempt counted, as the attempt that would be
            // counted may be the last one of a SET that is to be fetched. Not by what the store
            // said, which is kept with the entry
            Err(_) => Push::Deferred(
                Self::HAND_OVER_DELAY,
                "the push failed and the stream could not be read".to_owned(),
            ),
        }
    }

    /// The push itself, in the span of its observation.
    async fn push_to(
        &self,
        entry: &SsfOutboxEntry,
        seen: &mut PushSeen,
        stream: &SsfEventStream,
        endpoint: Url,
        as_sent: String,
        set: &SsfObservedSet,
    ) -> Push {
        let settings = &self.inner.settings;
        // asked again right before every push: a rule may have changed, and a host name may
        // lead somewhere else by now
        // with the registration of the receiver as it is now
        let registration = match self.receiver_registration(stream.receiver()).await {
            Ok(registration) => registration,
            Err(_) => return Push::Failed("the registration of the receiver could not be read".to_owned()),
        };
        if let Some(refusal) = self
            .push_endpoint_refusal(&endpoint, &as_sent, stream.receiver(), registration.as_ref())
            .await
        {
            seen.not_allowed = true;
            return Push::GivenUp(
                SsfDeadLetterCause::Refused,
                format!("the push endpoint is not allowed: {refusal}"),
            );
        }
        let Some(http) = &self.inner.http else {
            return Push::Failed("the transmitter has no HTTP client to push with".to_owned());
        };
        // RFC 8935, section 2: the SET is the body, typed application/secevent+jwt
        // without any authorization: that is the authorizer's
        let mut request = SsfHttpRequest::of("POST", endpoint.clone())
            .with_body(protocol::SET_MEDIA_TYPE, entry.set.clone())
            .with_header("Accept", "application/json")
            .with_timeout(settings.outbox.push_timeout);
        let mut trace_headers = BTreeMap::new();
        let agreed = registration
            .as_ref()
            .and_then(SsfReceiverRegistration::registered_trace_propagation)
            .unwrap_or(false);
        if agreed {
            // agreed with this receiver: its pushes carry the trace of the transmitter
            for (name, value) in self.inner.observations.send(set) {
                if crate::observation::is_trace_header(&name, &value, &request.headers) {
                    request = request.with_header(&name, &value);
                    trace_headers.insert(name, value);
                }
            }
        }
        let mut authorization_header = None;
        if let Some(reference) = stream.push_authorization_header() {
            // asked for right before the push, and for nothing else
            let context = self.secret_of(stream.receiver(), stream.stream_id());
            match self.inner.secrets.resolve(context, reference).await {
                Ok(header) => authorization_header = Some(header),
                Err(_) => {
                    // not what the secret store said: a vault that is away may name its URL with
                    // a token, and what is returned is kept with the entry of the outbox
                    tracing::warn!(
                        stream = stream.stream_id(),
                        "Could not read the secret of a stream, the secret store failed"
                    );
                    return Push::Failed("the Authorization header of the push could not be read".to_owned());
                }
            }
        }
        let context = SsfPushContext {
            issuer: self.issuer().to_owned(),
            receiver: stream.receiver().to_owned(),
            stream_id: stream.stream_id().to_owned(),
            registration,
            authorization_header,
            trace_headers,
        };
        let pushed = async {
            match self.inner.push_authorizer.push(request, &context, http).await {
                Ok(response) => Ok(response),
                // as `SsfHttpClient::send` has it
                Err(error) => Err(match error.downcast::<SsfHttpError>() {
                    Ok(said) => *said,
                    Err(other) => SsfHttpError::caused("The request failed", other),
                }),
            }
        };
        let response = match tokio::time::timeout(settings.outbox.push_timeout, pushed).await {
            Ok(Ok(response)) => response,
            // kept in the outbox and shown to whoever operates the transmitter: in the words of
            // an SsfHttpError. What another error of an HTTP client or of an authorizer says may
            // name the URL it called, and a receiver may have a token in that URL
            Ok(Err(error)) => return Push::Failed(error.to_string()),
            Err(_) => return Push::Failed("the receiver did not answer in time".to_owned()),
        };
        if response.is_successful() {
            return Push::Delivered;
        }
        // RFC 8935, section 2.3: the receiver refuses a SET with 400 and a JSON object; anything
        // else says nothing about the SET
        if response.status == 400 {
            let error: Map<String, Value> = serde_json::from_str(&response.body).unwrap_or_default();
            // kept with the entry of the outbox: the error code if it is one that is known, and
            // not the description, which is text of the receiver and may quote the push endpoint
            // with its query or the header of the push
            let code = error
                .get(protocol::ERR)
                .and_then(Value::as_str)
                .and_then(protocol::known_error_code)
                .unwrap_or(protocol::ERROR_INVALID_REQUEST);
            return Push::GivenUp(SsfDeadLetterCause::Refused, format!("HTTP 400 {code}"));
        }
        let reason = format!("HTTP {}", response.status);
        // RFC 9110, section 10.2.3, a number of seconds or a date: the receiver asks to wait,
        // and no attempt is counted
        let retry_after = response
            .header("Retry-After")
            .filter(|_| response.status == 429 || response.status == 503)
            .and_then(|value| match value.trim().parse::<u64>() {
                Ok(seconds) => Some(Duration::from_secs(seconds)),
                // a date that is over is no time to wait
                Err(_) => easyssf_core::http::parse_http_date(value)
                    .map(|until| until.duration_since(self.now()).unwrap_or_default()),
            });
        match retry_after {
            Some(wait) => Push::Deferred(wait.min(settings.outbox.max_retry_after), reason),
            None => Push::Failed(reason),
        }
    }

    /// The SETs the outbox has for a stream, whatever became of them: for whoever operates the
    /// transmitter, and for tests.
    pub async fn outbox_entries(&self, stream_id: &str) -> Result<Vec<SsfOutboxEntry>, SsfTransmitterError> {
        self.authorize_for_stream(SsfTransmitterOperation::OutboxRead, stream_id)
            .await?;
        Ok(self.inner.outbox.entries(self.issuer(), stream_id).await?)
    }

    // ---- background work

    /// Starts the delivery in the background: puts right what waits for the streams, then looks
    /// through the outbox when a SET is queued and at
    /// [an interval](crate::SsfOutboxSettings::interval). Needs a tokio runtime; does nothing
    /// if it runs already.
    pub fn start(&self) {
        let mut task = self.inner.task.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if task.is_some() {
            return;
        }
        let cancel = CancellationToken::new();
        let stopped = cancel.clone();
        let transmitter = self.clone();
        // what the transmitter does by itself: nobody calls, so no authorizer is asked
        let handle = tokio::spawn(crate::authorizer::as_system(async move {
            if let Err(error) = transmitter.reconcile_streams().await {
                tracing::warn!(%error, "Could not put right what waits for the streams");
            }
            let interval = transmitter.inner.settings.outbox.interval;
            // a tenth of the timeout, a second at least and a minute at most; a minute where
            // only a registration may have one
            let tenth = transmitter
                .inner
                .settings
                .inactivity_timeout
                .map(|timeout| timeout / 10);
            let look_for_inactive = tenth
                .unwrap_or(Duration::from_secs(60))
                .clamp(Duration::from_secs(1), Duration::from_secs(60));
            let mut looked = tokio::time::Instant::now();
            loop {
                tokio::select! {
                    _ = stopped.cancelled() => return,
                    _ = transmitter.drain_now() => {}
                }
                // for a gauge of what the outbox holds
                for delivery in [SsfDeliveryMethod::Push, SsfDeliveryMethod::Poll] {
                    if let Ok(counts) = transmitter.outbox().counts(delivery).await {
                        transmitter
                            .inner
                            .metrics
                            .outbox_counted(transmitter.issuer(), delivery, &counts);
                    }
                }
                if looked.elapsed() >= look_for_inactive {
                    looked = tokio::time::Instant::now();
                    tokio::select! {
                        _ = stopped.cancelled() => return,
                        expired = transmitter.expire_inactive() => {
                            if let Err(error) = expired {
                                tracing::warn!(%error, "Could not look for inactive streams");
                            }
                        }
                    }
                }
                tokio::select! {
                    _ = stopped.cancelled() => return,
                    _ = transmitter.inner.wake.notified() => {}
                    _ = tokio::time::sleep(interval) => {}
                }
            }
        }));
        *task = Some((cancel, handle));
    }

    /// Stops the delivery in the background and waits for it to end. What waits in the outbox
    /// stays there.
    pub async fn stop(&self) {
        let task = self
            .inner
            .task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take();
        if let Some((cancel, handle)) = task {
            cancel.cancel();
            let _ = handle.await;
        }
    }

    /// Whether the delivery runs in the background.
    pub fn is_running(&self) -> bool {
        self.inner
            .task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
    }
}

/// The outbox of one transmitter as whoever operates it sees it: how much waits, which SETs were
/// given up and why, and what to do about them. It looks at the entries of one issuer in an
/// outbox that several transmitters may share.
///
/// An entry is a signed SET, which may hold personal data: whatever shows entries to people
/// should leave the SET out. Who may call this is the application's to say; nothing of it is
/// behind the endpoints of the transmitter.
#[derive(Clone)]
pub struct SsfOutboxAdministration {
    transmitter: SsfTransmitter,
}

impl SsfOutboxAdministration {
    /// Asks the authorizer of the transmitter about an operation on its outbox as a whole.
    async fn authorize(&self, operation: SsfTransmitterOperation) -> Result<(), SsfTransmitterError> {
        self.transmitter.authorize(operation, None, None).await
    }

    fn store(&self) -> (&Arc<dyn SsfOutboxStore>, &str) {
        (&self.transmitter.inner.outbox, self.transmitter.issuer())
    }

    /// How many SETs of a delivery method the transmitter has in each status; a status without
    /// entries is missing.
    pub async fn counts(
        &self,
        delivery: SsfDeliveryMethod,
    ) -> Result<HashMap<SsfOutboxStatus, usize>, SsfTransmitterError> {
        self.authorize(SsfTransmitterOperation::OutboxRead).await?;
        let (outbox, issuer) = self.store();
        Ok(outbox.count_by_status(issuer, delivery).await?)
    }

    /// The SETs that were given up, the oldest first, each with the error of its last attempt.
    pub async fn dead_letters(
        &self,
        delivery: SsfDeliveryMethod,
        limit: usize,
    ) -> Result<Vec<SsfOutboxEntry>, SsfTransmitterError> {
        self.entries(delivery, SsfOutboxStatus::DeadLetter, limit).await
    }

    /// The SETs of the transmitter in a status, the oldest first.
    pub async fn entries(
        &self,
        delivery: SsfDeliveryMethod,
        status: SsfOutboxStatus,
        limit: usize,
    ) -> Result<Vec<SsfOutboxEntry>, SsfTransmitterError> {
        self.authorize(SsfTransmitterOperation::OutboxRead).await?;
        let (outbox, issuer) = self.store();
        Ok(outbox.find_by_status(issuer, delivery, status, limit).await?)
    }

    /// The entry with that identifier, `None` if the transmitter has none.
    pub async fn entry(&self, id: &str) -> Result<Option<SsfOutboxEntry>, SsfTransmitterError> {
        let (outbox, issuer) = self.store();
        let entry = outbox.find(issuer, id).await?;
        // before the answer: whoever may not look does not learn whether it is there
        if self.transmitter.inner.authorizer.is_some() && !crate::authorizer::is_system() {
            let stream_id = entry.as_ref().map(|entry| entry.stream_id.as_str());
            let stream = match stream_id {
                Some(stream_id) => self.transmitter.find(stream_id).await?,
                None => None,
            };
            self.transmitter
                .authorize(
                    SsfTransmitterOperation::OutboxRead,
                    stream.as_ref().map(SsfEventStream::receiver),
                    stream_id,
                )
                .await?;
        }
        Ok(entry)
    }

    /// Queues entries anew that were given up or delivered: they are tried as if they had just
    /// been queued, with all their attempts. What is pushed is pushed at once; what is polled
    /// is there for the next poll request. Entries of other transmitters are left alone.
    /// Returns how many were queued anew.
    pub async fn retry(&self, ids: &[String]) -> Result<usize, SsfTransmitterError> {
        self.authorize(SsfTransmitterOperation::OutboxRetry).await?;
        let (outbox, issuer) = self.store();
        let queued = outbox.requeue(issuer, ids).await?;
        if queued > 0 {
            self.transmitter.inner.wake.notify_one();
        }
        Ok(queued)
    }

    /// Removes entries for good, and says how many. Entries of other transmitters are left
    /// alone.
    pub async fn delete(&self, ids: &[String]) -> Result<usize, SsfTransmitterError> {
        self.authorize(SsfTransmitterOperation::OutboxDelete).await?;
        let (outbox, issuer) = self.store();
        Ok(outbox.delete(issuer, ids).await?)
    }
}

/// The shared lock, its name and its holder, and the lock of this process.
type HeldStreamsLock = (
    Arc<dyn SsfTransmitterLock>,
    String,
    String,
    tokio::sync::OwnedMutexGuard<()>,
);

/// The lock the streams are changed under, held: given back when it is dropped, the one the
/// instances share first, and then the one of this process, so that nobody in this process asks
/// for the shared one while it is still being given back.
struct StreamsLock {
    held: Option<HeldStreamsLock>,
}

impl Drop for StreamsLock {
    fn drop(&mut self) {
        let Some((lock, name, holder, local)) = self.held.take() else {
            return;
        };
        // giving back is asynchronous, dropping is not; without a runtime the lease ends it
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move {
                if let Err(error) = lock.release(&name, &holder).await {
                    tracing::warn!(%error, "Could not give back the lock of the streams; its lease ends it");
                }
                drop(local);
            });
        }
    }
}

/// What a push found out on its way, for the metrics.
#[derive(Default)]
struct PushSeen {
    /// The receiver of the stream, if the stream is there.
    receiver: Option<String>,
    /// Whether the transmitter does not push to the endpoint of the stream.
    not_allowed: bool,
}

/// What became of a push.
enum Push {
    Delivered,
    /// Not sent again: the cause and the reason.
    GivenUp(SsfDeadLetterCause, String),
    /// The stream is paused.
    Held,
    /// The stream is polled by now: the SET is handed over to the poll.
    NoLongerPushed,
    /// The receiver asked to wait.
    Deferred(Duration, String),
    /// To be tried again.
    Failed(String),
}

/// The `jti` of the SET of an event that is published under an idempotency key: the SHA-256 of
/// stream, event type and key in hexadecimal, each with its length, so that no two lists of
/// parts make the same input. As the Java library makes it.
fn idempotent_jti(stream_id: &str, event_type: &str, idempotency_key: &str) -> String {
    let mut input = String::new();
    for part in [stream_id, event_type, idempotency_key] {
        input.push_str(&format!("{}:{part}", part.encode_utf16().count()));
    }
    Sha256::digest(input.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jti_of_an_idempotency_key_tells_its_parts_apart() {
        let jti = idempotent_jti("s-1", "urn:example:event", "key");
        assert_eq!(jti.len(), 64);
        assert_eq!(jti, idempotent_jti("s-1", "urn:example:event", "key"));
        assert_ne!(jti, idempotent_jti("s-2", "urn:example:event", "key"));
        // the same text, cut elsewhere
        assert_ne!(idempotent_jti("a", "bc", "d"), idempotent_jti("ab", "c", "d"));
    }
}
