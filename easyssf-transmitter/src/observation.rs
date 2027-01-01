//! Lets a tracer follow an event through a transmitter (`SsfTransmitterObservations` of the Java
//! library).

use std::collections::BTreeMap;
use std::sync::Arc;

use tracing::Span;

/// An event the application publishes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfObservedPublication {
    /// The issuer of the transmitter.
    pub issuer: String,
    /// The event type, as a URI.
    pub event_type: String,
}

/// A SET of a stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfObservedSet {
    /// The issuer of the transmitter.
    pub issuer: String,
    /// The name of the receiver of the stream.
    pub receiver: String,
    /// The identifier of the stream.
    pub stream_id: String,
    /// The `jti` of the SET.
    pub jti: String,
    /// The event type of the SET, as a URI.
    pub event_type: String,
}

/// Lets a tracer follow an event through a transmitter: from where the application publishes
/// it, over the SET that is queued for each stream, to the push that delivers that SET, which
/// may happen later and in another process. Every method does nothing by default, and a
/// transmitter observes nothing unless it is given an implementation
/// ([`SsfTransmitterBuilder::observations`](crate::SsfTransmitterBuilder::observations)).
///
/// The trait knows the spans of `tracing` and no tracer. An application that traces with
/// OpenTelemetry returns spans its `tracing` layer exports, of kind internal for a publication
/// and consumer for a push, and writes and reads the trace context with its propagator.
///
/// What links a push to its publication is a small map a tracer writes when a SET is queued
/// ([`queued`](Self::queued)) and reads when it is pushed ([`push`](Self::push)): the headers of
/// W3C Trace Context, `traceparent` and `tracestate`, for most tracers. The transmitter keeps
/// the map with the SET in its outbox and does not look into it.
///
/// A receiver is told nothing of a trace, unless its registration says that its pushes carry
/// the trace context
/// ([`SsfReceiverRegistration::trace_propagation`](crate::SsfReceiverRegistration::trace_propagation)):
/// then the request of a push gets the headers [`send`](Self::send) hands out.
///
/// Where the Java library hands an observation the action to run, this one asks for the span
/// the action runs in: a future is instrumented with a span, and not run by somebody else.
pub trait SsfTransmitterObservations: Send + Sync + 'static {
    /// The span the publication of an event runs in: finding its streams, and signing and
    /// queueing a SET for each. Not a push, which follows by itself.
    fn publication(&self, publication: &SsfObservedPublication) -> Span {
        let _ = publication;
        Span::none()
    }

    /// A SET is about to be queued: called in the span of [`publication`](Self::publication) if
    /// the event was published by the application; a SET about a stream itself, such as a
    /// verification event, is queued without. Returns what a push of the SET is linked to this
    /// moment by, which is kept with the SET: empty if nothing is traced, names and values
    /// short strings, as HTTP headers are.
    fn queued(&self, set: &SsfObservedSet) -> BTreeMap<String, String> {
        let _ = set;
        BTreeMap::new()
    }

    /// The span one push of a SET runs in, with what [`queued`](Self::queued) returned for the
    /// SET, empty if nothing.
    fn push(&self, set: &SsfObservedSet, carried: &BTreeMap<String, String>) -> Span {
        let _ = (set, carried);
        Span::none()
    }

    /// The trace context as the receiver reads it, `traceparent` and `tracestate` for most
    /// tracers: called in the span of [`push`](Self::push), right before the request is sent,
    /// and only where the registration of the receiver says that its pushes carry the trace
    /// context. A header the transmitter sets itself is not replaced, and a name or a value no
    /// header may have is left out.
    fn send(&self, set: &SsfObservedSet) -> BTreeMap<String, String> {
        let _ = set;
        BTreeMap::new()
    }

    /// A push is over: `outcome` names what became of it, `delivered`, `retry`, `defer` or
    /// `dead_letter`, for the span [`push`](Self::push) returned.
    fn pushed(&self, set: &SsfObservedSet, span: &Span, outcome: &str) {
        let _ = (set, span, outcome);
    }
}

impl<T: SsfTransmitterObservations> SsfTransmitterObservations for Arc<T> {
    fn publication(&self, publication: &SsfObservedPublication) -> Span {
        (**self).publication(publication)
    }

    fn queued(&self, set: &SsfObservedSet) -> BTreeMap<String, String> {
        (**self).queued(set)
    }

    fn push(&self, set: &SsfObservedSet, carried: &BTreeMap<String, String>) -> Span {
        (**self).push(set, carried)
    }

    fn send(&self, set: &SsfObservedSet) -> BTreeMap<String, String> {
        (**self).send(set)
    }

    fn pushed(&self, set: &SsfObservedSet, span: &Span, outcome: &str) {
        (**self).pushed(set, span, outcome);
    }
}

impl SsfTransmitterObservations for Arc<dyn SsfTransmitterObservations> {
    fn publication(&self, publication: &SsfObservedPublication) -> Span {
        (**self).publication(publication)
    }

    fn queued(&self, set: &SsfObservedSet) -> BTreeMap<String, String> {
        (**self).queued(set)
    }

    fn push(&self, set: &SsfObservedSet, carried: &BTreeMap<String, String>) -> Span {
        (**self).push(set, carried)
    }

    fn send(&self, set: &SsfObservedSet) -> BTreeMap<String, String> {
        (**self).send(set)
    }

    fn pushed(&self, set: &SsfObservedSet, span: &Span, outcome: &str) {
        (**self).pushed(set, span, outcome);
    }
}

/// Observes nothing: what a transmitter has unless it is given another.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopSsfTransmitterObservations;

impl SsfTransmitterObservations for NoopSsfTransmitterObservations {}

/// Whether a header of the trace context may go onto the request of a push: a name that is a
/// token and a value without control characters (RFC 9110, sections 5.1 and 5.5), and not a
/// header the transmitter sets.
pub(crate) fn is_trace_header(name: &str, value: &str, taken: &[(String, String)]) -> bool {
    let token = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    let text = value.bytes().all(|b| b == b'\t' || (b >= 0x20 && b != 0x7f));
    let reserved = [
        "authorization",
        "content-type",
        "content-length",
        "accept",
        "host",
        "dpop",
    ];
    token
        && text
        && !reserved.contains(&name.to_ascii_lowercase().as_str())
        && !taken.iter().any(|(set, _)| set.eq_ignore_ascii_case(name))
}
