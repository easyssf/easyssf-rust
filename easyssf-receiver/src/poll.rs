//! Poll delivery (RFC 8936): the poller and the acknowledgements it owes the transmitter.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use easyssf_core::{SsfDeliveryMethod, unicode};
use serde_json::{Map, Value, json};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::http::{SsfHttpClient, SsfHttpRequest, SsfHttpResponse};
use crate::metrics::{NoopSsfReceiverMetrics, SsfReceiverMetrics, SsfSetOutcome};
use crate::set::{
    MAX_JTI_LENGTH, SsfErrorCode, SsfSetProcessingError, SsfSetProcessor, SsfSetVerificationError, jti_length,
    unverified_jti,
};
use crate::transmitter::{SsfTransmitterTokenProvider, SsfTransmitterUriPolicy};
use crate::{BoxError, Clock, system_clock};

/// What the poller owes the transmitter for a SET it fetched (RFC 8936, section 2.2): an
/// acknowledgement that the SET was received and handled, or an error that it was rejected, which
/// goes into the `setErrs` member of the next poll request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfPendingAck {
    /// The identifier of the SET.
    pub jti: String,
    /// The error code of a rejected SET (`invalid_request`, ...), `None` for an acknowledgement.
    pub error_code: Option<String>,
    /// A description of the error.
    pub error_description: Option<String>,
}

impl SsfPendingAck {
    /// The acknowledgement of a handled SET.
    pub fn ack(jti: impl Into<String>) -> Self {
        Self {
            jti: jti.into(),
            error_code: None,
            error_description: None,
        }
    }

    /// The report of a rejected SET.
    pub fn error(jti: impl Into<String>, error_code: impl Into<String>, error_description: Option<&str>) -> Self {
        Self {
            jti: jti.into(),
            error_code: Some(error_code.into()),
            error_description: error_description.map(str::to_owned),
        }
    }

    /// Whether this reports an error rather than acknowledging the SET.
    pub fn is_error(&self) -> bool {
        self.error_code.is_some()
    }
}

/// Keeps the acknowledgements and error reports the poller owes a transmitter until a poll
/// request has carried them (RFC 8936, section 2.4: they ride on the next request). The
/// [`InMemorySsfPollAckStore`] loses them when the application stops, so a SET handled but not
/// yet acknowledged is delivered again after a restart and skipped as a duplicate. A durable
/// implementation, such as the store of `easyssf-receiver-sqlx`, acknowledges it with the first
/// poll after the restart instead.
///
/// Entries are kept per transmitter, identified by its issuer, because a `jti` is only unique
/// per issuer and a store may serve several transmitters.
#[async_trait]
pub trait SsfPollAckStore: Send + Sync + 'static {
    /// Records an acknowledgement or error report. Recording the same `jti` again does nothing.
    async fn record(&self, issuer: &str, ack: SsfPendingAck) -> Result<(), BoxError>;

    /// The acknowledgements and error reports waiting for the transmitter, oldest first, at most
    /// `limit`.
    async fn pending(&self, issuer: &str, limit: usize) -> Result<Vec<SsfPendingAck>, BoxError>;

    /// Removes entries the transmitter has received.
    async fn remove(&self, issuer: &str, jtis: &[String]) -> Result<(), BoxError>;

    /// The number of entries waiting for the transmitter.
    async fn size(&self, issuer: &str) -> Result<usize, BoxError>;
}

#[async_trait]
impl<T: SsfPollAckStore> SsfPollAckStore for Arc<T> {
    async fn record(&self, issuer: &str, ack: SsfPendingAck) -> Result<(), BoxError> {
        (**self).record(issuer, ack).await
    }

    async fn pending(&self, issuer: &str, limit: usize) -> Result<Vec<SsfPendingAck>, BoxError> {
        (**self).pending(issuer, limit).await
    }

    async fn remove(&self, issuer: &str, jtis: &[String]) -> Result<(), BoxError> {
        (**self).remove(issuer, jtis).await
    }

    async fn size(&self, issuer: &str) -> Result<usize, BoxError> {
        (**self).size(issuer).await
    }
}

/// [`SsfPollAckStore`] that keeps the pending acknowledgements in memory, in the order they were
/// recorded. Lost when the application stops, the default of the poller.
#[derive(Debug, Default)]
pub struct InMemorySsfPollAckStore {
    pending: Mutex<HashMap<String, Vec<SsfPendingAck>>>,
}

#[async_trait]
impl SsfPollAckStore for InMemorySsfPollAckStore {
    async fn record(&self, issuer: &str, ack: SsfPendingAck) -> Result<(), BoxError> {
        let mut pending = self.pending.lock().unwrap();
        let acks = pending.entry(issuer.to_owned()).or_default();
        if !acks.iter().any(|existing| existing.jti == ack.jti) {
            acks.push(ack);
        }
        Ok(())
    }

    async fn pending(&self, issuer: &str, limit: usize) -> Result<Vec<SsfPendingAck>, BoxError> {
        let pending = self.pending.lock().unwrap();
        Ok(pending
            .get(issuer)
            .map(|acks| acks.iter().take(limit).cloned().collect())
            .unwrap_or_default())
    }

    async fn remove(&self, issuer: &str, jtis: &[String]) -> Result<(), BoxError> {
        let mut pending = self.pending.lock().unwrap();
        if let Some(acks) = pending.get_mut(issuer) {
            acks.retain(|ack| !jtis.contains(&ack.jti));
        }
        Ok(())
    }

    async fn size(&self, issuer: &str) -> Result<usize, BoxError> {
        Ok(self.pending.lock().unwrap().get(issuer).map(Vec::len).unwrap_or(0))
    }
}

/// Supplies the poll endpoint, `None` as long as it is not known.
pub type PollEndpoint = Arc<dyn Fn() -> Option<Url> + Send + Sync>;

/// How an [`SsfPoller`] polls. Read when the poller works, so configure the options before
/// [`SsfPoller::start`].
#[derive(Clone)]
pub struct SsfPollerOptions {
    /// Keeps the acknowledgements until a poll request carried them; an
    /// [`InMemorySsfPollAckStore`] by default.
    pub ack_store: Arc<dyn SsfPollAckStore>,
    /// The most acknowledgements and error reports one request carries, the rest goes with the
    /// next one; 1000 by default.
    pub max_ack_batch: usize,
    /// Records the polls. Records nothing by default.
    pub metrics: Arc<dyn SsfReceiverMetrics>,
    /// The time between two polls, 30 seconds by default. With long polling, the pause after a
    /// failed request or after a transmitter answered an empty long poll at once.
    pub interval: Duration,
    /// How long [`SsfPoller::start`] waits before the first poll, nothing by default.
    pub initial_delay: Duration,
    /// How soon the poller looks again while the poll endpoint of the stream is not known yet,
    /// one second by default; never longer than the interval.
    pub endpoint_retry: Duration,
    /// Switches to long polling (RFC 8936, section 2.5) when set: the first request of a poll
    /// asks the transmitter to hold it until SETs are available (`returnImmediately: false`), and
    /// a running poller sends the next request as soon as a response was handled. The value is
    /// how long the transmitter holds a request, part of the agreement with it (section 2.2);
    /// the request waits that long plus a margin for the response. `None`, the default, is short
    /// polling.
    pub long_polling_hold: Option<Duration>,
    /// Whether [`SsfPoller::stop`] sends the pending acknowledgements with last requests, so
    /// that the transmitter does not deliver the SETs again after a restart; `true` by default.
    pub flush_on_stop: bool,
    /// How long [`SsfPoller::stop`] goes on sending pending acknowledgements, batch after batch,
    /// and the most one of its requests waits for the response; 5 seconds by default. The flush as
    /// a whole is cut off after it, whatever it waits for: the acknowledgement store, a new access
    /// token or the transmitter.
    pub flush_timeout: Duration,
    /// Whether an answer with an empty body or a JSON object without `sets` counts as a poll
    /// response without SETs; `false` by default. A poll response is a JSON object with a `sets`
    /// member, which is an empty JSON object if there are no SETs (RFC 8936, section 2.3), and
    /// any other answer fails the poll. Set it for a transmitter that answers a poll without
    /// SETs that way, against the RFC; the first such answer is logged with a warning. A `sets`
    /// member that is not a JSON object fails the poll all the same.
    pub allow_empty_response: bool,
    /// The maximum number of SETs fetched with one request, 100 by default.
    pub max_events: usize,
    /// The issuer of the transmitter that is polled, for the metrics and as the key of its
    /// acknowledgements in the [`ack_store`](Self::ack_store); the poll endpoint if `None`.
    pub transmitter: Option<String>,
    /// How long to pause polling after a `429 Too Many Requests` without a `Retry-After` header;
    /// `None`, the default, to poll again at the regular interval.
    pub rate_limit_fallback: Option<Duration>,
    /// The longest pause a `Retry-After` header or the rate limit fallback can cause, 5 minutes
    /// by default.
    pub max_pause: Duration,
    /// What the poll endpoint must look like before the access token is sent to it, the
    /// [default](SsfTransmitterUriPolicy::DEFAULT) unless set: `https`, or `http` on loopback
    /// addresses only. [`INSECURE`](SsfTransmitterUriPolicy::INSECURE) for a transmitter without
    /// TLS in a test setup.
    pub uri_policy: SsfTransmitterUriPolicy,
    /// The clock the pauses the transmitter asks for are measured by.
    pub clock: Clock,
}

impl Default for SsfPollerOptions {
    fn default() -> Self {
        Self {
            ack_store: Arc::new(InMemorySsfPollAckStore::default()),
            max_ack_batch: 1000,
            metrics: Arc::new(NoopSsfReceiverMetrics),
            interval: Duration::from_secs(30),
            initial_delay: Duration::ZERO,
            endpoint_retry: Duration::from_secs(1),
            long_polling_hold: None,
            flush_on_stop: true,
            flush_timeout: Duration::from_secs(5),
            allow_empty_response: false,
            max_events: 100,
            transmitter: None,
            rate_limit_fallback: None,
            max_pause: Duration::from_secs(300),
            uri_policy: SsfTransmitterUriPolicy::DEFAULT,
            clock: system_clock(),
        }
    }
}

/// A poll request failed. What it says are the words of the poller, which name no URL of the
/// transmitter and quote nothing somebody else said, an HTTP client, a store or a token provider:
/// it is what is logged and kept as the [last error](SsfPoller::last_poll_error) of a poll.
/// Whatever was underneath is the [source](std::error::Error::source).
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct SsfPollError {
    message: String,
    #[source]
    source: Option<BoxError>,
}

impl SsfPollError {
    fn new(message: impl Into<String>, source: Option<BoxError>) -> Self {
        Self {
            message: message.into(),
            source,
        }
    }
}

struct PollerTask {
    cancel: CancellationToken,
    handle: tokio::task::JoinHandle<()>,
}

struct PollerState {
    paused_until: Option<SystemTime>,
    last_poll_at: Option<SystemTime>,
    last_successful_poll_at: Option<SystemTime>,
    last_poll_error: Option<String>,
}

struct Inner {
    http: Arc<dyn SsfHttpClient>,
    token_provider: Arc<dyn SsfTransmitterTokenProvider>,
    endpoint: PollEndpoint,
    processor: Arc<SsfSetProcessor>,
    options: SsfPollerOptions,
    state: Mutex<PollerState>,
    polling: tokio::sync::Mutex<()>,
    task: Mutex<Option<PollerTask>>,
    wake_requested: AtomicBool,
    woken: Notify,
    /// The endpoint the URI policy last accepted, so that it is checked once, not per poll.
    checked_endpoint: Mutex<Option<Url>>,
    /// Whether the warning about an answer that is taken for an empty poll response was logged.
    empty_response_seen: AtomicBool,
    /// What waits for the transmitter and is not in the store, oldest first, each with the key
    /// its acknowledgements are kept under in the store: the issuer of the transmitter or the
    /// poll endpoint. See [`SsfPoller::record`].
    unstored_acks: Mutex<Vec<UnstoredAck>>,
}

/// An acknowledgement or error report the poller keeps itself.
struct UnstoredAck {
    /// The key its transmitter's acknowledgements are kept under in the store.
    key: String,
    ack: SsfPendingAck,
    /// Whether the `jti` stands for text that is not Unicode, see [`unicode::readable_json`],
    /// and is written back as it came.
    not_unicode: bool,
}

/// A poll response (RFC 8936, section 2.3).
struct PollResponse {
    members: Map<String, Value>,
    /// Whether the response held text that is not Unicode and was made readable.
    made_readable: bool,
}

impl PollResponse {
    fn sets(&self) -> Vec<(String, Value)> {
        match self.members.get("sets") {
            Some(Value::Object(sets)) => sets.iter().map(|(jti, set)| (jti.clone(), set.clone())).collect(),
            _ => Vec::new(),
        }
    }

    fn more_available(&self) -> bool {
        self.members.get("moreAvailable") == Some(&Value::Bool(true))
    }
}

#[derive(Clone, Copy)]
struct PollResult {
    /// The number of SETs the transmitter returned.
    fetched: usize,
    /// The number of them that were acknowledged or reported as invalid.
    settled: usize,
    skipped: bool,
    endpoint_unknown: bool,
}

impl PollResult {
    const SKIPPED: Self = Self {
        fetched: 0,
        settled: 0,
        skipped: true,
        endpoint_unknown: false,
    };
    const NO_ENDPOINT: Self = Self {
        fetched: 0,
        settled: 0,
        skipped: true,
        endpoint_unknown: true,
    };
}

/// What a round of poll requests did, see [`PollResult`]; `failure` is what kept a SET from being
/// processed that is not one of the expected reasons, the first one.
struct PollOutcome {
    fetched: usize,
    settled: usize,
    failure: Option<String>,
}

/// What happened to a polled SET.
enum Processed {
    /// Acknowledged or reported as invalid: the transmitter does not deliver it again.
    Settled,
    /// Left for a redelivery, for an expected reason: a handler failed, another instance is on
    /// it, the keys of the transmitter are not available.
    Left,
    /// Left for a redelivery for a reason nobody expected, a failing store for instance.
    Failed(String),
}

/// Fetches SETs from the poll endpoint of the transmitter (RFC 8936).
///
/// A SET is acknowledged once it was handled. An invalid SET is reported as an error to the
/// transmitter. A SET that could not be handled is neither acknowledged nor reported, the
/// transmitter delivers it again with a later poll. Acknowledgements and error reports ride on
/// the next poll request (section 2.4) and wait in the [`SsfPollAckStore`] until that request
/// succeeded. A SET that fails for a reason nobody expected, a store that fails for instance,
/// does not fail the poll: it is left unacknowledged and shown by
/// [`last_poll_error`](Self::last_poll_error), and the SETs that came with it are processed.
///
/// The answer of the poll endpoint has to be a poll response: a JSON object with a `sets` member
/// that is a JSON object (RFC 8936, section 2.3). Anything else fails the poll, see
/// [`allow_empty_response`](SsfPollerOptions::allow_empty_response) for the transmitters that
/// answer a poll without SETs with less.
///
/// By default the poller polls at a fixed [interval](SsfPollerOptions::interval) and asks the
/// transmitter to answer right away (`returnImmediately: true`, short polling). With
/// [long polling](SsfPollerOptions::long_polling_hold) it keeps one request outstanding instead.
/// A backlog is fetched with immediate requests in both modes.
///
/// The poll request carries the access token, so the poll endpoint is held to the
/// [URI policy](SsfPollerOptions::uri_policy) of the transmitter's metadata endpoints before the
/// first request goes out: `https`, or `http` on loopback addresses only, whether the endpoint was
/// configured or taken from the stream configuration the transmitter returned.
///
/// Until the poll endpoint of the stream is known, typically because the `SsfStreamRegistrar` is
/// still registering the stream when the poller starts, the poller looks again every
/// [endpoint retry](SsfPollerOptions::endpoint_retry) rather than waiting the interval.
/// [`wake_up`](Self::wake_up) ends the pause between two polls altogether; `SsfTransmitter`
/// calls it when the stream is registered, so that the first poll follows the registration at
/// once.
///
/// The poller is cheap to clone; clones share the state.
#[derive(Clone)]
pub struct SsfPoller {
    inner: Arc<Inner>,
}

impl SsfPoller {
    const MAX_REQUESTS_PER_POLL: usize = 100;
    /// How much longer than the hold time of the transmitter a long poll waits for the response.
    const LONG_POLL_MARGIN: Duration = Duration::from_secs(10);
    /// A long poll that comes back empty faster than this was not held: the transmitter does not
    /// support long polling, and the poller waits the interval before the next request.
    const MIN_HOLD: Duration = Duration::from_secs(1);
    /// How many acknowledgements and error reports the poller keeps itself, for SETs whose `jti`
    /// is longer than a store keeps, see [`record`](Self::record). A transmitter that sends such
    /// identifiers is broken or hostile, so what is kept for it is bounded.
    const MAX_UNSTORED_ACKS: usize = 100;
    /// The longest `jti` that is sent back to the transmitter, in characters. A SET with a longer
    /// one is not reported.
    const MAX_REPORTED_JTI_LENGTH: usize = 8192;

    /// A poller that fetches from `endpoint` (which supplies `None` as long as the endpoint is not
    /// known), authenticates with `token_provider` and processes the SETs with `processor`.
    ///
    /// # Panics
    ///
    /// If an option is out of range: interval, max events, max ack batch, max pause, the flush
    /// timeout and a long polling hold must be positive.
    pub fn new(
        http: impl SsfHttpClient,
        token_provider: impl SsfTransmitterTokenProvider,
        endpoint: PollEndpoint,
        processor: Arc<SsfSetProcessor>,
        options: SsfPollerOptions,
    ) -> Self {
        assert!(!options.interval.is_zero(), "interval must be positive");
        assert!(options.max_events > 0, "max_events must be positive");
        assert!(options.max_ack_batch > 0, "max_ack_batch must be positive");
        assert!(!options.max_pause.is_zero(), "max_pause must be positive");
        assert!(!options.endpoint_retry.is_zero(), "endpoint_retry must be positive");
        assert!(!options.flush_timeout.is_zero(), "flush_timeout must be positive");
        assert!(
            options.long_polling_hold.is_none_or(|h| !h.is_zero()),
            "long_polling_hold must be positive"
        );
        Self {
            inner: Arc::new(Inner {
                http: Arc::new(http),
                token_provider: Arc::new(token_provider),
                endpoint,
                processor,
                options,
                state: Mutex::new(PollerState {
                    paused_until: None,
                    last_poll_at: None,
                    last_successful_poll_at: None,
                    last_poll_error: None,
                }),
                polling: tokio::sync::Mutex::new(()),
                task: Mutex::new(None),
                wake_requested: AtomicBool::new(false),
                woken: Notify::new(),
                checked_endpoint: Mutex::new(None),
                empty_response_seen: AtomicBool::new(false),
                unstored_acks: Mutex::new(Vec::new()),
            }),
        }
    }

    /// Whether the poller long polls.
    pub fn is_long_polling(&self) -> bool {
        self.inner.options.long_polling_hold.is_some()
    }

    /// Starts polling the transmitter on a task of its own: periodically, or with one request
    /// always outstanding when long polling. Without it, SETs are only fetched by calling
    /// [`poll_now`](Self::poll_now). Needs a tokio runtime. Calling it again while running has no
    /// effect.
    pub fn start(&self) {
        let mut task = self.inner.task.lock().unwrap();
        if task.is_some() {
            return;
        }
        let cancel = CancellationToken::new();
        let poller = self.clone();
        let token = cancel.clone();
        let handle = tokio::spawn(async move { poller.run(token).await });
        *task = Some(PollerTask { cancel, handle });
    }

    /// Stops polling: ends the polling task, cancelling an outstanding long poll, and sends the
    /// pending acknowledgements, in as many requests as their number takes and for the
    /// [flush timeout](SsfPollerOptions::flush_timeout) at most, unless
    /// [`flush_on_stop`](SsfPollerOptions::flush_on_stop) says otherwise. Neither a transmitter,
    /// a token provider or an acknowledgement store that does not answer nor a store that fails,
    /// a database that is shutting down for instance, keeps the poller from stopping.
    pub async fn stop(&self) {
        let task = self.inner.task.lock().unwrap().take();
        let Some(task) = task else {
            return;
        };
        task.cancel.cancel();
        if tokio::time::timeout(Duration::from_secs(5), task.handle).await.is_err() {
            // the task ends at its next await, a handler that blocks the thread holds it up
            tracing::warn!("The polling task is still handling a SET; it ends after the handlers return");
        }
        let options = &self.inner.options;
        // the flush as a whole, not only its requests: an acknowledgement store or a token
        // provider that does not answer must not hold the shutdown up either. What a flush that
        // is cut off was about to send stays pending
        if options.flush_on_stop
            && tokio::time::timeout(options.flush_timeout, self.flush_acks())
                .await
                .is_err()
        {
            tracing::debug!(
                timeout = ?options.flush_timeout,
                "Gave up acknowledging the pending SETs before stopping, they are sent with the next poll"
            );
        }
    }

    /// Whether the polling task runs.
    pub fn is_running(&self) -> bool {
        self.inner.task.lock().unwrap().is_some()
    }

    /// Ends the pause between two polls, so that the next poll runs now, on the poller's task and
    /// with its error handling. Does nothing while the poller is not running;
    /// [`poll_now`](Self::poll_now) polls on the caller's task regardless.
    pub fn wake_up(&self) {
        if self.is_running() {
            self.inner.wake_requested.store(true, Ordering::SeqCst);
            self.inner.woken.notify_waiters();
        }
    }

    /// When the transmitter was last polled, `None` if it was not polled yet.
    pub fn last_poll_at(&self) -> Option<SystemTime> {
        self.inner.state.lock().unwrap().last_poll_at
    }

    /// When the transmitter was last polled successfully, `None` if never.
    pub fn last_successful_poll_at(&self) -> Option<SystemTime> {
        self.inner.state.lock().unwrap().last_successful_poll_at
    }

    /// Why the last poll failed or, if it succeeded, why a SET it fetched could not be processed
    /// for a reason nobody expected, a failing store for instance; `None` if neither or no poll
    /// was made yet.
    pub fn last_poll_error(&self) -> Option<String> {
        self.inner.state.lock().unwrap().last_poll_error.clone()
    }

    /// Until when the transmitter asked not to be polled, `None` if it did not.
    pub fn paused_until(&self) -> Option<SystemTime> {
        let state = self.inner.state.lock().unwrap();
        state.paused_until.filter(|until| *until > (self.inner.options.clock)())
    }

    /// The number of acknowledgements and error reports waiting for the next poll request.
    pub async fn pending_ack_count(&self) -> usize {
        match self.ack_key() {
            Some(key) => self.pending_acks(&key).await,
            None => 0,
        }
    }

    /// Fetches and processes the SETs that are available at the transmitter and acknowledges
    /// them, with the request answered immediately whether or not long polling is on. One poll
    /// runs at a time: a call while another is in progress returns right away.
    ///
    /// Returns the number of SETs fetched, `0` as well if the poll endpoint is not known yet,
    /// the transmitter asked to slow down or a poll is in progress. A SET that could not be
    /// processed does not make it an error, see [`last_poll_error`](Self::last_poll_error).
    pub async fn poll_now(&self) -> Result<usize, SsfPollError> {
        let Ok(_polling) = self.inner.polling.try_lock() else {
            tracing::debug!("Not polling, a poll is in progress");
            return Ok(0);
        };
        self.poll(false).await.map(|result| result.fetched)
    }

    async fn run(self, cancel: CancellationToken) {
        let options = &self.inner.options;
        if !options.initial_delay.is_zero() {
            tokio::select! {
                _ = tokio::time::sleep(options.initial_delay) => {}
                _ = cancel.cancelled() => return,
            }
        }
        loop {
            if cancel.is_cancelled() {
                return;
            }
            // a wake-up during a poll is not kept: a registration that completes meanwhile is
            // picked up by the endpoint retry
            self.inner.wake_requested.store(false, Ordering::SeqCst);
            let started = tokio::time::Instant::now();
            let outcome = tokio::select! {
                outcome = self.poll_locked() => outcome,
                _ = cancel.cancelled() => return,
            };
            let mut pause = options.interval;
            match outcome {
                Ok(result) if result.endpoint_unknown => {
                    // the stream is still being registered: look again soon
                    pause = options.endpoint_retry.min(options.interval);
                }
                Ok(result) if result.skipped => pause = self.pause_while_skipped(),
                Ok(result) if self.is_long_polling() => {
                    // a SET that was neither acknowledged nor reported, as a handler failed on
                    // it, is returned at once by the next request: without a pause the
                    // transmitter and the handler would be called back to back until the handler
                    // recovers
                    let held = result.settled > 0 || started.elapsed() >= Self::MIN_HOLD;
                    pause = if held { Duration::ZERO } else { options.interval };
                }
                Ok(_) => {}
                Err(error) => tracing::warn!(%error, "Could not poll the SSF transmitter"),
            }
            if !pause.is_zero() {
                tokio::select! {
                    _ = self.pause(pause) => {}
                    _ = cancel.cancelled() => return,
                }
            }
        }
    }

    /// Waits the pause, unless [`wake_up`](Self::wake_up) ends it earlier.
    async fn pause(&self, pause: Duration) {
        let deadline = tokio::time::Instant::now() + pause;
        loop {
            let notified = self.inner.woken.notified();
            tokio::pin!(notified);
            if self.inner.wake_requested.load(Ordering::SeqCst) {
                return;
            }
            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep_until(deadline) => return,
            }
        }
    }

    async fn poll_locked(&self) -> Result<PollResult, SsfPollError> {
        let Ok(_polling) = self.inner.polling.try_lock() else {
            return Ok(PollResult::SKIPPED);
        };
        self.poll(self.is_long_polling()).await
    }

    fn pause_while_skipped(&self) -> Duration {
        let options = &self.inner.options;
        let until_resume = self
            .paused_until()
            .and_then(|until| until.duration_since((options.clock)()).ok())
            .unwrap_or(Duration::ZERO);
        if until_resume > options.interval {
            until_resume
        } else {
            options.interval
        }
    }

    async fn poll(&self, hold: bool) -> Result<PollResult, SsfPollError> {
        let options = &self.inner.options;
        let Some(endpoint) = (self.inner.endpoint)() else {
            tracing::debug!("Not polling, the poll endpoint of the SSF stream is not known yet");
            return Ok(PollResult::NO_ENDPOINT);
        };
        if let Some(until) = self.paused_until() {
            tracing::debug!(until = ?until, "Not polling, the SSF transmitter asked to wait");
            return Ok(PollResult::SKIPPED);
        }
        self.inner.state.lock().unwrap().last_poll_at = Some((options.clock)());
        let key = self.ack_key_for(&endpoint);
        let result = self.poll_requests(&endpoint, &key, hold).await;
        let mut state = self.inner.state.lock().unwrap();
        match result {
            Ok(outcome) => {
                state.last_successful_poll_at = Some((options.clock)());
                // the poll itself succeeded; a SET that could not be processed for a reason
                // nobody expected still shows, in the health for instance
                state.last_poll_error = outcome.failure;
                Ok(PollResult {
                    fetched: outcome.fetched,
                    settled: outcome.settled,
                    skipped: false,
                    endpoint_unknown: false,
                })
            }
            Err(error) => {
                // shown by the health: what the poller says itself, see SsfPollError
                state.last_poll_error = Some(error.to_string());
                Err(error)
            }
        }
    }

    async fn poll_requests(&self, endpoint: &Url, key: &str, hold: bool) -> Result<PollOutcome, SsfPollError> {
        let options = &self.inner.options;
        let mut outcome = PollOutcome {
            fetched: 0,
            settled: 0,
            failure: None,
        };
        let mut more_available = true;
        let mut request = 0;
        while more_available && request < Self::MAX_REQUESTS_PER_POLL {
            // only the first request of a poll is held, a backlog is fetched right away
            let response = self
                .request(endpoint, key, options.max_events, !(hold && request == 0), None)
                .await?;
            let settled = self.process_all(key, &response, &mut outcome).await;
            // more is asked for only after a response of which a SET was settled: the
            // transmitter returns the ones that were not with the next request, and would do so
            // request after request
            more_available = response.more_available() && settled > 0;
            request += 1;
        }
        if !hold && self.pending_acks(key).await > 0 {
            // acknowledge right away instead of with the next poll; a long poll sends its next
            // request at once anyway
            let response = self.request(endpoint, key, 0, true, None).await?;
            self.process_all(key, &response, &mut outcome).await;
        }
        Ok(outcome)
    }

    /// Processes the SETs of a response and returns how many of them were settled: acknowledged
    /// or reported as invalid, so that the transmitter does not deliver them again.
    async fn process_all(&self, key: &str, response: &PollResponse, outcome: &mut PollOutcome) -> usize {
        let sets = response.sets();
        let mut settled = 0;
        for (jti, set) in &sets {
            // a key that is not Unicode is reported as it came (RFC 8259, section 8.2)
            let not_unicode = response.made_readable && unicode::is_protected(jti);
            match self.process(key, jti, set, not_unicode).await {
                Processed::Settled => settled += 1,
                Processed::Left => {}
                Processed::Failed(failure) => {
                    // not acknowledged, and the SETs that came with it are processed all the same
                    outcome.failure.get_or_insert(failure);
                }
            }
        }
        outcome.fetched += sets.len();
        outcome.settled += settled;
        settled
    }

    async fn process(&self, key: &str, jti: &str, encoded_set: &Value, not_unicode: bool) -> Processed {
        let encoded_set = match encoded_set {
            Value::String(set) => set.clone(),
            other => other.to_string(),
        };
        // the key of a SET in the response is its jti (RFC 8936, section 2.4). A SET listed under
        // another key would be acknowledged under a key that is not its own, so it is reported
        // under that key instead of handled; one that does not parse is left to the verifier,
        // which rejects it the same way
        if let Some(set_jti) = unverified_jti(&encoded_set)
            && set_jti != jti
        {
            let description = format!(
                "The SET has the jti '{}' but is listed under '{}'",
                abbreviate(&set_jti),
                abbreviate(jti)
            );
            tracing::warn!(jti = %abbreviate(jti), description, "Rejecting polled SET");
            let options = &self.inner.options;
            options.metrics.set_received(
                options.transmitter.as_deref(),
                SsfDeliveryMethod::Poll,
                SsfSetOutcome::Invalid,
            );
            let ack = SsfPendingAck::error(jti, SsfErrorCode::InvalidRequest.as_str(), Some(&description));
            return self.record(key, jti, ack, not_unicode).await;
        }
        let ack = match self
            .inner
            .processor
            .process(&encoded_set, SsfDeliveryMethod::Poll)
            .await
        {
            Ok(_) => SsfPendingAck::ack(jti),
            Err(SsfSetProcessingError::Verification(SsfSetVerificationError::Rejected { code, description })) => {
                tracing::warn!(jti = %abbreviate(jti), code = code.as_str(), description, "Rejecting polled SET");
                SsfPendingAck::error(jti, code.as_str(), Some(&description))
            }
            Err(SsfSetProcessingError::InProgress) => {
                // another instance is on it, the transmitter delivers the SET again
                tracing::debug!(jti = %abbreviate(jti), "Not acknowledging polled SET, another instance is handling it");
                return Processed::Left;
            }
            Err(SsfSetProcessingError::Store(_)) => {
                // not acknowledged, the transmitter delivers the SET again. Not what the store
                // said: a store of the application may name what it was asked for
                tracing::warn!(jti = %abbreviate(jti), "Could not process polled SET, the dedup store failed");
                return Processed::Failed(format!(
                    "Could not process SET {}: the dedup store failed",
                    abbreviate(jti)
                ));
            }
            Err(error) => {
                // not acknowledged, the transmitter delivers the SET again
                tracing::warn!(jti = %abbreviate(jti), %error, "Could not process polled SET");
                return Processed::Left;
            }
        };
        self.record(key, jti, ack, not_unicode).await
    }

    /// Keeps the acknowledgement or error report for the next request. A store that fails leaves
    /// the SET unsettled: the transmitter delivers it again.
    ///
    /// One whose `jti` is longer than [`MAX_JTI_LENGTH`] is not given to the store: the database
    /// store keeps the `jti` in a column of that length and fails on it, and a SET that is neither
    /// acknowledged nor reported is delivered again for good. The poller keeps it itself until a
    /// request carried it. A restart loses it: the transmitter delivers the SET once more, and it
    /// is reported then. As a rule these are error reports, the verifier rejects such a SET; the
    /// key of a SET in the response, under which a SET with another `jti` is reported, is
    /// whatever the transmitter sent. A `jti` longer than
    /// [`MAX_REPORTED_JTI_LENGTH`](Self::MAX_REPORTED_JTI_LENGTH), or one more than
    /// [`MAX_UNSTORED_ACKS`](Self::MAX_UNSTORED_ACKS) waiting, is not kept: the SET is not
    /// settled then, as the transmitter is not told and delivers it again.
    async fn record(&self, key: &str, jti: &str, mut ack: SsfPendingAck, not_unicode: bool) -> Processed {
        // text for a person, which may quote what the transmitter sent: a database does not keep
        // U+0000, and what is not Unicode cannot be written at all
        if let Some(description) = &ack.error_description
            && let std::borrow::Cow::Owned(storable) = unicode::storable(description)
        {
            ack.error_description = Some(storable);
        }
        let length = jti_length(jti);
        // what a store can keep: PostgreSQL takes U+0000 in no text column, text that is not
        // Unicode is no text for a database at all, and Oracle Database takes an empty string
        // for NULL, which the column of the jti does not allow
        if !jti.is_empty() && length <= MAX_JTI_LENGTH && !jti.contains('\0') && !not_unicode {
            if self.inner.options.ack_store.record(key, ack).await.is_err() {
                // not what the store said: it is asked under a key that may be the poll
                // endpoint, and may name it
                tracing::warn!(
                    jti,
                    "Could not record the acknowledgement of the polled SET, the acknowledgement store failed"
                );
                return Processed::Failed(format!("Could not process SET {jti}: the acknowledgement store failed"));
            }
            self.report_pending(key).await;
            return Processed::Settled;
        }
        if length > Self::MAX_REPORTED_JTI_LENGTH {
            tracing::warn!(
                jti = %abbreviate(jti),
                "Not reporting polled SET to the transmitter, which will deliver it again: its jti has more \
                 than {} characters",
                Self::MAX_REPORTED_JTI_LENGTH
            );
            return Processed::Left;
        }
        {
            let mut unstored = self.inner.unstored_acks.lock().unwrap();
            // per key, like the store: a jti is only unique per transmitter
            let known = unstored
                .iter()
                .position(|kept| kept.key == key && kept.ack.jti == jti && kept.not_unicode == not_unicode);
            if known.is_none() && unstored.len() >= Self::MAX_UNSTORED_ACKS {
                // the bound holds for all keys together. What waits for another key makes room,
                // the oldest first: with an endpoint that changes it may wait for a transmitter
                // that is not polled any more
                let Some(other) = unstored.iter().position(|kept| kept.key != key) else {
                    tracing::warn!(
                        jti = %abbreviate(jti),
                        "Not reporting polled SET to the transmitter, which will deliver it again: {} SETs with \
                         a jti the store does not keep wait to be reported",
                        Self::MAX_UNSTORED_ACKS
                    );
                    return Processed::Left;
                };
                let other = unstored.remove(other);
                tracing::warn!(
                    jti = %abbreviate(&other.ack.jti),
                    "Not reporting polled SET to another transmitter or endpoint, which will deliver it again: {} \
                     SETs with a jti the store does not keep wait to be reported, and the one that is polled now \
                     comes first",
                    Self::MAX_UNSTORED_ACKS
                );
            }
            let kept = UnstoredAck {
                key: key.to_owned(),
                ack,
                not_unicode,
            };
            match known {
                Some(index) => unstored[index] = kept,
                None => unstored.push(kept),
            }
        }
        self.report_pending(key).await;
        Processed::Settled
    }

    /// The number of acknowledgements and error reports waiting for the transmitter with the
    /// given key: in the store, none if the store fails, and the ones the poller keeps itself.
    async fn pending_acks(&self, key: &str) -> usize {
        let stored = self.inner.options.ack_store.size(key).await.unwrap_or(0);
        stored + self.unstored_ack_count(key)
    }

    /// The number of acknowledgements and error reports the poller keeps itself for the given
    /// key.
    fn unstored_ack_count(&self, key: &str) -> usize {
        let unstored = self.inner.unstored_acks.lock().unwrap();
        unstored.iter().filter(|kept| kept.key == key).count()
    }

    /// What the poller keeps itself for the given key, oldest first, at most `limit`. What it
    /// keeps for another key, the poll endpoint the stream had before for instance, stays where
    /// it is: it is not for this transmitter.
    fn unstored_acks(&self, key: &str, limit: usize) -> Vec<(SsfPendingAck, bool)> {
        let unstored = self.inner.unstored_acks.lock().unwrap();
        unstored
            .iter()
            .filter(|kept| kept.key == key)
            .map(|kept| (kept.ack.clone(), kept.not_unicode))
            .take(limit)
            .collect()
    }

    async fn report_pending(&self, key: &str) {
        let options = &self.inner.options;
        if let Ok(size) = options.ack_store.size(key).await {
            let unstored = self.unstored_ack_count(key);
            options
                .metrics
                .pending_acks_changed(options.transmitter.as_deref(), size + unstored);
        }
    }

    /// The access token goes to the endpoint, so the endpoint is held to the URI policy first.
    /// Checked once per endpoint: the supplier returns the same one request after request, and a
    /// changed one is checked again. The poll fails if the endpoint does not pass, and is tried
    /// again at the interval.
    fn check_endpoint(&self, endpoint: &Url) -> Result<(), SsfPollError> {
        let mut checked = self.inner.checked_endpoint.lock().unwrap();
        if checked.as_ref() == Some(endpoint) {
            return Ok(());
        }
        self.inner
            .options
            .uri_policy
            .check_endpoint(endpoint, "The poll endpoint")
            .map_err(|message| SsfPollError::new(message, None))?;
        *checked = Some(endpoint.clone());
        Ok(())
    }

    /// The one method that sends a poll request, for a poll as well as for the acknowledgements
    /// flushed on [`stop`](Self::stop): the endpoint is checked here, so that no path sends the
    /// access token around the policy.
    async fn request(
        &self,
        endpoint: &Url,
        key: &str,
        max_events: usize,
        return_immediately: bool,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<PollResponse, SsfPollError> {
        self.check_endpoint(endpoint)?;
        let options = &self.inner.options;
        // what the poller keeps itself first, as a restart loses it; both count for the batch
        let unstored = self.unstored_acks(key, options.max_ack_batch);
        let pending = if unstored.len() < options.max_ack_batch {
            options
                .ack_store
                .pending(key, options.max_ack_batch - unstored.len())
                .await
                .map_err(|e| {
                    SsfPollError::new(
                        "Could not read the pending acknowledgements: the acknowledgement store failed",
                        Some(e),
                    )
                })?
        } else {
            Vec::new()
        };
        // written by hand: a jti that is not Unicode goes back as the escape it came as, which
        // no JSON writer produces
        let mut acks: Vec<String> = Vec::new();
        let mut errors: Vec<String> = Vec::new();
        let stored = pending.iter().map(|ack| (ack, false));
        for (ack, not_unicode) in unstored
            .iter()
            .map(|(ack, not_unicode)| (ack, *not_unicode))
            .chain(stored)
        {
            let jti = unicode::json_string(&ack.jti, not_unicode);
            match &ack.error_code {
                Some(code) => {
                    let mut error = Map::new();
                    error.insert("err".to_owned(), Value::String(code.clone()));
                    if let Some(description) = &ack.error_description {
                        error.insert("description".to_owned(), Value::String(description.clone()));
                    }
                    errors.push(format!("{jti}:{}", Value::Object(error)));
                }
                None => acks.push(jti),
            }
        }
        let mut body = format!(
            "{{\"maxEvents\":{},\"returnImmediately\":{return_immediately}",
            json!(max_events)
        );
        if !acks.is_empty() {
            body.push_str(&format!(",\"ack\":[{}]", acks.join(",")));
        }
        if !errors.is_empty() {
            body.push_str(&format!(",\"setErrs\":{{{}}}", errors.join(",")));
        }
        body.push('}');
        let started = tokio::time::Instant::now();
        let transmitter = options.transmitter.as_deref();
        // without the endpoint, which is a URL of the transmitter and may hold a token: the
        // message is logged and shown as the last poll error
        let response = match self.exchange(endpoint, &body, return_immediately, deadline).await {
            Ok(response) => response,
            Err(error) => {
                options.metrics.poll_completed(transmitter, started.elapsed(), false);
                return Err(error);
            }
        };
        if !response.is_successful() {
            options.metrics.poll_completed(transmitter, started.elapsed(), false);
            self.pause_if_asked(&response);
            return Err(SsfPollError::new(
                format!("Poll request failed with status {}", response.status),
                None,
            ));
        }
        let parsed = match self.poll_response(&response.body) {
            Ok(parsed) => parsed,
            Err(reason) => {
                options.metrics.poll_completed(transmitter, started.elapsed(), false);
                return Err(SsfPollError::new(format!("Poll request failed: {reason}"), None));
            }
        };
        // only a poll response tells that the transmitter took the acknowledgements: after any
        // other answer they stay pending and are sent again, which does no harm
        if !unstored.is_empty() {
            // forgets what the request carried, unless it was recorded anew meanwhile
            self.inner
                .unstored_acks
                .lock()
                .unwrap()
                .retain(|kept| kept.key != key || !unstored.contains(&(kept.ack.clone(), kept.not_unicode)));
        }
        if !pending.is_empty() {
            let jtis: Vec<String> = pending.iter().map(|ack| ack.jti.clone()).collect();
            if options.ack_store.remove(key, &jtis).await.is_err() {
                // not what the store said, see above
                tracing::warn!("Could not remove the delivered acknowledgements, the acknowledgement store failed");
            }
        }
        if !unstored.is_empty() || !pending.is_empty() {
            self.report_pending(key).await;
        }
        options.metrics.poll_completed(transmitter, started.elapsed(), true);
        Ok(parsed)
    }

    /// RFC 8936, section 2.3: the response to a poll request is a JSON document with the member
    /// `sets`, a JSON object that is empty if there are no SETs. Anything else is not the answer
    /// of a poll endpoint: taken for "no SETs" it would let a transmitter that does not deliver
    /// look like one that has nothing to deliver. An empty body and a JSON object without `sets`
    /// are taken for that only where the receiver
    /// [was told to](SsfPollerOptions::allow_empty_response).
    fn poll_response(&self, body: &str) -> Result<PollResponse, &'static str> {
        let empty = body.trim().is_empty();
        // a jti that is not Unicode, an escaped surrogate without its pair (RFC 8259, section
        // 8.2), must not make the SETs next to it unreadable: its SET is rejected and reported
        // under the key it came with
        let readable = unicode::readable_json(body);
        let response = if empty {
            Map::new()
        } else {
            match serde_json::from_str::<Value>(readable.as_deref().unwrap_or(body)) {
                Ok(Value::Object(response)) => response,
                _ => return Err("the response is not a JSON object (RFC 8936, section 2.3)"),
            }
        };
        let response = PollResponse {
            members: response,
            made_readable: readable.is_some(),
        };
        match response.members.get("sets") {
            Some(Value::Object(_)) => Ok(response),
            Some(_) => Err("the 'sets' member of the response is not a JSON object (RFC 8936, section 2.3)"),
            None if !self.inner.options.allow_empty_response => Err(if empty {
                "the response has no body (RFC 8936, section 2.3)"
            } else {
                "the response has no 'sets' member (RFC 8936, section 2.3)"
            }),
            None => {
                if !self.inner.empty_response_seen.swap(true, Ordering::SeqCst) {
                    tracing::warn!(
                        answer = if empty {
                            "without a body"
                        } else {
                            "without a 'sets' member"
                        },
                        "The poll endpoint answered with less than a poll response, which is taken for a response \
                         without SETs as configured. RFC 8936, section 2.3 requires an empty 'sets' object; this is \
                         logged once"
                    );
                }
                Ok(response)
            }
        }
    }

    /// Sends the request, and once more if the transmitter refused the access token and the
    /// provider has another one.
    async fn exchange(
        &self,
        endpoint: &Url,
        body: &str,
        return_immediately: bool,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<SsfHttpResponse, SsfPollError> {
        let token = self.access_token().await?;
        let response = self
            .send(endpoint, body, return_immediately, token.as_deref(), deadline)
            .await?;
        if response.status != 401 {
            return Ok(response);
        }
        // the access token expired or was revoked: try once more with a new one. A provider that
        // has no other token, a configured one for example, is not asked the same question twice
        self.inner.token_provider.invalidate().await;
        let new_token = self.access_token().await?;
        if new_token == token {
            return Ok(response);
        }
        self.send(endpoint, body, return_immediately, new_token.as_deref(), deadline)
            .await
    }

    /// The access token of the provider, which may be one of the application: what it failed
    /// with is said as the provider says it may be, see
    /// [`SsfTransmitterTokenProvider::reason_of`].
    async fn access_token(&self) -> Result<Option<String>, SsfPollError> {
        let provider = &self.inner.token_provider;
        provider.access_token().await.map_err(|e| {
            SsfPollError::new(
                format!("Poll request failed: {}", provider.reason_of(&e)),
                Some(e.into()),
            )
        })
    }

    async fn send(
        &self,
        endpoint: &Url,
        body: &str,
        return_immediately: bool,
        access_token: Option<&str>,
        deadline: Option<tokio::time::Instant>,
    ) -> Result<SsfHttpResponse, SsfPollError> {
        // in the words of an SsfHttpError: what another error of an HTTP client says may quote
        // the URL it called
        let failed = |e: easyssf_core::http::SsfHttpError| {
            SsfPollError::new(format!("Poll request failed: {e}"), Some(e.into()))
        };
        let mut request = SsfHttpRequest::of("POST", endpoint.clone())
            .with_header("Accept", "application/json")
            .with_bearer_token(access_token)
            .with_json_body(body.to_owned());
        let Some(deadline) = deadline else {
            if let (false, Some(hold)) = (return_immediately, self.inner.options.long_polling_hold) {
                request = request.with_timeout(hold + Self::LONG_POLL_MARGIN);
            }
            return self.inner.http.send(request).await.map_err(failed);
        };
        // the time the flush on stop has left, so that a transmitter that does not answer holds
        // the shutdown up no longer than that; an HTTP client that does not take a timeout per
        // request is cut off all the same
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return Err(SsfPollError::new(
                "Poll request failed: no time left for the request",
                None,
            ));
        }
        match tokio::time::timeout(remaining, self.inner.http.send(request.with_timeout(remaining))).await {
            Ok(response) => response.map_err(failed),
            Err(_) => Err(SsfPollError::new(
                "Poll request failed: the transmitter did not answer in the time left for the request",
                None,
            )),
        }
    }

    /// Sends the pending acknowledgements with requests that ask for no SETs, best effort: a
    /// request carries [a batch](SsfPollerOptions::max_ack_batch), so there are as many as it
    /// takes, until one fails, one leaves as many pending as there were or the
    /// [flush timeout](SsfPollerOptions::flush_timeout) is over, which is also the most a request
    /// waits for its response. What is left is sent with the next poll, by a store that outlives
    /// the process, or delivered again by the transmitter.
    async fn flush_acks(&self) {
        let Some(endpoint) = (self.inner.endpoint)() else {
            return;
        };
        let key = self.ack_key_for(&endpoint);
        let options = &self.inner.options;
        // a store that fails, a database that is shutting down for instance, has nothing to send
        let mut pending = self.pending_acks(&key).await;
        if pending == 0 {
            return;
        }
        let Ok(_polling) = self.inner.polling.try_lock() else {
            return;
        };
        let deadline = tokio::time::Instant::now() + options.flush_timeout;
        while pending > 0 && tokio::time::Instant::now() < deadline {
            // also a poller that stops keeps to what the transmitter asked for with Retry-After
            // (RFC 9110, section 10.2.3): the acknowledgements stay pending
            if let Some(until) = self.paused_until() {
                tracing::debug!(until = ?until, "Not acknowledging, the SSF transmitter asked to wait");
                break;
            }
            if let Err(error) = self.request(&endpoint, &key, 0, true, Some(deadline)).await {
                tracing::debug!(%error, "Could not acknowledge the pending SETs before stopping, they are sent with the next poll");
                return;
            }
            let left = self.pending_acks(&key).await;
            if left >= pending {
                break;
            }
            pending = left;
        }
        if pending > 0 {
            tracing::debug!(
                pending,
                "Stopping with pending acknowledgements, they are sent with the next poll"
            );
        } else {
            tracing::debug!("Acknowledged the pending SETs before stopping");
        }
    }

    fn ack_key(&self) -> Option<String> {
        if let Some(transmitter) = &self.inner.options.transmitter {
            return Some(transmitter.clone());
        }
        (self.inner.endpoint)().map(|endpoint| endpoint.to_string())
    }

    fn ack_key_for(&self, endpoint: &Url) -> String {
        self.inner
            .options
            .transmitter
            .clone()
            .unwrap_or_else(|| endpoint.to_string())
    }

    fn pause_if_asked(&self, response: &SsfHttpResponse) {
        let options = &self.inner.options;
        let status = response.status;
        let retry_after = response
            .header("Retry-After")
            .and_then(|value| value.trim().parse::<u64>().ok());
        let mut pause = None;
        if (status == 429 || status == 503) && retry_after.is_some() {
            pause = retry_after.map(Duration::from_secs);
        }
        if pause.is_none() && status == 429 {
            pause = options.rate_limit_fallback;
        }
        if let Some(pause) = pause {
            let pause = pause.min(options.max_pause);
            self.inner.state.lock().unwrap().paused_until = Some((options.clock)() + pause);
        }
    }
}

/// A `jti` for a log message or an error description: the transmitter decides how long it is,
/// and it may hold what a log or a database does not keep.
fn abbreviate(jti: &str) -> std::borrow::Cow<'_, str> {
    let length = jti_length(jti);
    if length <= MAX_JTI_LENGTH {
        return unicode::storable(jti);
    }
    let start: String = jti.chars().take(64).collect();
    format!("{}... ({length} characters)", unicode::storable(&start)).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn keeps_acknowledgements_and_errors_in_order_per_issuer() {
        let store = InMemorySsfPollAckStore::default();
        store.record("a", SsfPendingAck::ack("1")).await.unwrap();
        store
            .record("a", SsfPendingAck::error("2", "invalid_request", Some("bad")))
            .await
            .unwrap();
        store.record("b", SsfPendingAck::ack("3")).await.unwrap();
        let pending = store.pending("a", 10).await.unwrap();
        assert_eq!(pending.iter().map(|a| a.jti.as_str()).collect::<Vec<_>>(), ["1", "2"]);
        assert!(pending[1].is_error());
        assert_eq!(store.pending("a", 1).await.unwrap().len(), 1);
        assert_eq!(store.size("b").await.unwrap(), 1);
        assert_eq!(store.size("c").await.unwrap(), 0);
    }

    #[tokio::test]
    async fn recording_the_same_set_again_changes_nothing() {
        let store = InMemorySsfPollAckStore::default();
        store.record("a", SsfPendingAck::ack("1")).await.unwrap();
        store
            .record("a", SsfPendingAck::error("1", "invalid_request", None))
            .await
            .unwrap();
        assert_eq!(store.size("a").await.unwrap(), 1);
        assert!(!store.pending("a", 10).await.unwrap()[0].is_error());
    }

    #[tokio::test]
    async fn removes_what_the_transmitter_received() {
        let store = InMemorySsfPollAckStore::default();
        store.record("a", SsfPendingAck::ack("1")).await.unwrap();
        store.record("a", SsfPendingAck::ack("2")).await.unwrap();
        store.remove("a", &["1".to_owned(), "x".to_owned()]).await.unwrap();
        assert_eq!(store.pending("a", 10).await.unwrap()[0].jti, "2");
        store.remove("unknown", &["1".to_owned()]).await.unwrap();
    }

    #[test]
    fn pending_ack_tells_errors_from_acknowledgements() {
        assert!(!SsfPendingAck::ack("1").is_error());
        let error = SsfPendingAck::error("1", "invalid_key", None);
        assert!(error.is_error());
        assert_eq!(error.error_description, None);
    }
}
