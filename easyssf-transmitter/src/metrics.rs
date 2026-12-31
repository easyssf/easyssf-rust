//! What a transmitter does, counted and timed.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use easyssf_core::SsfDeliveryMethod;

use crate::outbox::{SsfDeadLetterCause, SsfOutboxStatus};

/// Why a stream did not get an event that was published.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SsfSuppressReason {
    /// The stream is disabled (SSF 1.0, section 8.1.2).
    StreamDisabled,
    /// The stream does not deliver the event type.
    EventNotRequested,
    /// What the receiver registered about the subject rules the event out (SSF 1.0, section
    /// 8.1.3).
    Subject,
    /// The filter or a mapper of the application kept the event from the stream.
    Filter,
    /// The event was published before under the same idempotency key, and the stream has its
    /// SET from then.
    Duplicate,
    /// The SET of the event is larger than the transmitter allows; publishing the event failed.
    TooLarge,
}

impl SsfSuppressReason {
    /// The value of the `reason` tag.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StreamDisabled => "stream_disabled",
            Self::EventNotRequested => "event_not_requested",
            Self::Subject => "subject",
            Self::Filter => "filter",
            Self::Duplicate => "duplicate",
            Self::TooLarge => "too_large",
        }
    }
}

/// What became of one push request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SsfPushOutcome {
    /// The receiver took the SET.
    Delivered,
    /// The receiver refused the SET (RFC 8935, section 2.3); it is not sent again.
    Refused,
    /// The receiver asked for patience (`Retry-After`).
    Deferred,
    /// The push failed and is tried again, unless it was the last attempt.
    Retry,
    /// Nothing was sent: the stream of the SET is gone, disabled or no longer pushed to.
    Orphaned,
    /// Nothing was sent: the transmitter does not push to the endpoint of the stream (any more).
    NotAllowed,
}

impl SsfPushOutcome {
    /// The value of the `outcome` tag.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::Refused => "refused",
            Self::Deferred => "deferred",
            Self::Retry => "retry",
            Self::Orphaned => "orphaned",
            Self::NotAllowed => "not_allowed",
        }
    }
}

/// Is told what a transmitter does, to count and time it. Every method does nothing by default;
/// `MetricsSsfTransmitterMetrics` records with the `metrics` facade (feature `metrics`).
///
/// A transmitter is named by its issuer and a receiver by its name, which become labels: the
/// number of series grows with the number of receivers. A receiver is known where a stream is:
/// `None` for a SET whose stream is gone.
pub trait SsfTransmitterMetrics: Send + Sync + 'static {
    /// A SET was made for a stream and handed to the delivery. `event_type` is a URI.
    fn event_queued(&self, issuer: &str, receiver: &str, delivery: SsfDeliveryMethod, event_type: &str) {
        let _ = (issuer, receiver, delivery, event_type);
    }

    /// A stream did not get an event that was published.
    fn event_suppressed(&self, issuer: &str, receiver: &str, reason: SsfSuppressReason) {
        let _ = (issuer, receiver, reason);
    }

    /// A SET was pushed, or found to have nowhere to go. `duration` is how long that took, the
    /// answer of the receiver included.
    fn pushed(&self, issuer: &str, receiver: Option<&str>, outcome: SsfPushOutcome, duration: Duration) {
        let _ = (issuer, receiver, outcome, duration);
    }

    /// A SET was given up.
    fn dead_lettered(
        &self,
        issuer: &str,
        receiver: Option<&str>,
        delivery: SsfDeliveryMethod,
        cause: SsfDeadLetterCause,
    ) {
        let _ = (issuer, receiver, delivery, cause);
    }

    /// A poll request was answered (RFC 8936): how many SETs the response carried, and how many
    /// the request acknowledged and reported an error for.
    fn polled(&self, issuer: &str, receiver: &str, served: usize, acknowledged: usize, rejected: usize) {
        let _ = (issuer, receiver, served, acknowledged, rejected);
    }

    /// A verification event was queued for a stream (SSF 1.0, section 8.1.4).
    fn verification_requested(&self, issuer: &str, receiver: &str) {
        let _ = (issuer, receiver);
    }

    /// A verification request of a receiver was refused with 429: it came sooner after the one
    /// before than `min_verification_interval` allows (SSF 1.0, section 8.1.4.2). Many of them
    /// tell of a receiver that asks in a loop.
    fn verification_refused(&self, issuer: &str, receiver: &str) {
        let _ = (issuer, receiver);
    }

    /// How many SETs of a delivery method the outbox has in each status right now, for a gauge:
    /// told after every look through the outbox of the background task. A status without
    /// entries is missing.
    fn outbox_counted(&self, issuer: &str, delivery: SsfDeliveryMethod, counts: &HashMap<SsfOutboxStatus, usize>) {
        let _ = (issuer, delivery, counts);
    }
}

/// Records nothing.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopSsfTransmitterMetrics;

impl SsfTransmitterMetrics for NoopSsfTransmitterMetrics {}

impl<T: SsfTransmitterMetrics> SsfTransmitterMetrics for Arc<T> {
    fn event_queued(&self, issuer: &str, receiver: &str, delivery: SsfDeliveryMethod, event_type: &str) {
        (**self).event_queued(issuer, receiver, delivery, event_type);
    }

    fn event_suppressed(&self, issuer: &str, receiver: &str, reason: SsfSuppressReason) {
        (**self).event_suppressed(issuer, receiver, reason);
    }

    fn pushed(&self, issuer: &str, receiver: Option<&str>, outcome: SsfPushOutcome, duration: Duration) {
        (**self).pushed(issuer, receiver, outcome, duration);
    }

    fn dead_lettered(
        &self,
        issuer: &str,
        receiver: Option<&str>,
        delivery: SsfDeliveryMethod,
        cause: SsfDeadLetterCause,
    ) {
        (**self).dead_lettered(issuer, receiver, delivery, cause);
    }

    fn polled(&self, issuer: &str, receiver: &str, served: usize, acknowledged: usize, rejected: usize) {
        (**self).polled(issuer, receiver, served, acknowledged, rejected);
    }

    fn verification_requested(&self, issuer: &str, receiver: &str) {
        (**self).verification_requested(issuer, receiver);
    }

    fn verification_refused(&self, issuer: &str, receiver: &str) {
        (**self).verification_refused(issuer, receiver);
    }

    fn outbox_counted(&self, issuer: &str, delivery: SsfDeliveryMethod, counts: &HashMap<SsfOutboxStatus, usize>) {
        (**self).outbox_counted(issuer, delivery, counts);
    }
}

#[cfg(feature = "metrics")]
fn delivery_tag(delivery: SsfDeliveryMethod) -> &'static str {
    match delivery {
        SsfDeliveryMethod::Push => "push",
        SsfDeliveryMethod::Poll => "poll",
    }
}

/// [`SsfTransmitterMetrics`] on the [`metrics`] facade, under the names the Java library records
/// with Micrometer, each with the tag `transmitter`:
///
/// | Metric | Counts | Tags besides `transmitter` |
/// |---|---|---|
/// | `easyssf.transmitter.events` | SETs made for a stream | `receiver`, `delivery`, `event` |
/// | `easyssf.transmitter.events.suppressed` | events a stream did not get | `receiver`, `reason` |
/// | `easyssf.transmitter.push` (histogram, seconds) | push requests and how long receivers took | `receiver`, `outcome` |
/// | `easyssf.transmitter.dead.letters` | SETs that were given up | `receiver`, `delivery`, `cause` |
/// | `easyssf.transmitter.poll.requests`, `.poll.served`, `.poll.acknowledged`, `.poll.rejected` | poll requests, and the SETs they fetched, acknowledged and reported an error for | `receiver` |
/// | `easyssf.transmitter.verifications` | verification events, and requests for one that were refused | `receiver`, `outcome` |
/// | `easyssf.transmitter.outbox.entries` (gauge) | entries of the outbox | `delivery`, `status` |
///
/// The name of a receiver is a tag as it is: it is the application that names receivers, or the
/// authorization server that names its clients, and not whoever calls.
#[cfg(feature = "metrics")]
pub struct MetricsSsfTransmitterMetrics {
    transmitter_labels: Arc<dyn Fn(&str) -> String + Send + Sync>,
}

#[cfg(feature = "metrics")]
impl MetricsSsfTransmitterMetrics {
    /// Records with the issuer as the `transmitter` tag.
    pub fn new() -> Self {
        Self {
            transmitter_labels: Arc::new(|issuer| issuer.to_owned()),
        }
    }

    /// Sets the value of the `transmitter` tag for the issuer of a transmitter, the name of a
    /// tenant for example, as issuers are long.
    pub fn with_transmitter_labels(mut self, labels: impl Fn(&str) -> String + Send + Sync + 'static) -> Self {
        self.transmitter_labels = Arc::new(labels);
        self
    }

    fn transmitter(&self, issuer: &str) -> String {
        (self.transmitter_labels)(issuer)
    }
}

#[cfg(feature = "metrics")]
impl Default for MetricsSsfTransmitterMetrics {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "metrics")]
impl SsfTransmitterMetrics for MetricsSsfTransmitterMetrics {
    fn event_queued(&self, issuer: &str, receiver: &str, delivery: SsfDeliveryMethod, event_type: &str) {
        metrics::counter!(
            "easyssf.transmitter.events",
            "transmitter" => self.transmitter(issuer),
            "receiver" => receiver.to_owned(),
            "delivery" => delivery_tag(delivery),
            "event" => easyssf_core::event_types::alias_of(event_type)
        )
        .increment(1);
    }

    fn event_suppressed(&self, issuer: &str, receiver: &str, reason: SsfSuppressReason) {
        metrics::counter!(
            "easyssf.transmitter.events.suppressed",
            "transmitter" => self.transmitter(issuer),
            "receiver" => receiver.to_owned(),
            "reason" => reason.as_str()
        )
        .increment(1);
    }

    fn pushed(&self, issuer: &str, receiver: Option<&str>, outcome: SsfPushOutcome, duration: Duration) {
        metrics::histogram!(
            "easyssf.transmitter.push",
            "transmitter" => self.transmitter(issuer),
            "receiver" => receiver.unwrap_or("unknown").to_owned(),
            "outcome" => outcome.as_str()
        )
        .record(duration.as_secs_f64());
    }

    fn dead_lettered(
        &self,
        issuer: &str,
        receiver: Option<&str>,
        delivery: SsfDeliveryMethod,
        cause: SsfDeadLetterCause,
    ) {
        metrics::counter!(
            "easyssf.transmitter.dead.letters",
            "transmitter" => self.transmitter(issuer),
            "receiver" => receiver.unwrap_or("unknown").to_owned(),
            "delivery" => delivery_tag(delivery),
            "cause" => cause.value().to_ascii_lowercase()
        )
        .increment(1);
    }

    fn polled(&self, issuer: &str, receiver: &str, served: usize, acknowledged: usize, rejected: usize) {
        for (what, amount) in [
            ("easyssf.transmitter.poll.requests", 1),
            ("easyssf.transmitter.poll.served", served),
            ("easyssf.transmitter.poll.acknowledged", acknowledged),
            ("easyssf.transmitter.poll.rejected", rejected),
        ] {
            metrics::counter!(
                what,
                "transmitter" => self.transmitter(issuer),
                "receiver" => receiver.to_owned()
            )
            .increment(amount as u64);
        }
    }

    fn verification_requested(&self, issuer: &str, receiver: &str) {
        metrics::counter!(
            "easyssf.transmitter.verifications",
            "transmitter" => self.transmitter(issuer),
            "receiver" => receiver.to_owned(),
            "outcome" => "sent"
        )
        .increment(1);
    }

    fn verification_refused(&self, issuer: &str, receiver: &str) {
        metrics::counter!(
            "easyssf.transmitter.verifications",
            "transmitter" => self.transmitter(issuer),
            "receiver" => receiver.to_owned(),
            "outcome" => "rate_limited"
        )
        .increment(1);
    }

    fn outbox_counted(&self, issuer: &str, delivery: SsfDeliveryMethod, counts: &HashMap<SsfOutboxStatus, usize>) {
        // every status, also one without entries: a gauge keeps the value it had
        for status in [
            SsfOutboxStatus::Pending,
            SsfOutboxStatus::Held,
            SsfOutboxStatus::Delivered,
            SsfOutboxStatus::DeadLetter,
        ] {
            metrics::gauge!(
                "easyssf.transmitter.outbox.entries",
                "transmitter" => self.transmitter(issuer),
                "delivery" => delivery_tag(delivery),
                "status" => status.value().to_ascii_lowercase()
            )
            .set(counts.get(&status).copied().unwrap_or_default() as f64);
        }
    }
}
