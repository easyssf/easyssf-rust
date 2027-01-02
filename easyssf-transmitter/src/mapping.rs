//! What a receiver gets of an event: whether its stream gets it at all, and how it knows the
//! subject and the payload.

use easyssf_core::SsfSubject;
use serde_json::{Map, Value};

use crate::stream::SsfEventStream;

/// Decides whether an event about a subject is one for a stream at all. SSF 1.0 leaves to the
/// transmitter which subjects are "appropriate for the stream" (section 7.1,
/// `default_subjects`), and only the application knows: whether the receiver of the stream may
/// learn about this user, whether the subject belongs to the customer the receiver serves,
/// whether this kind of event is meant for it.
///
/// The transmitter asks for every stream that would otherwise get the event: one that is not
/// disabled, delivers the event type and, by what its receiver registered, follows the subject
/// or did not leave it out. A stream the filter refuses does not get the event, whatever its
/// receiver registered. The events about a stream itself are not asked for. A closure is a
/// filter.
pub trait SsfStreamEventFilter: Send + Sync + 'static {
    /// Whether the stream gets the event. `event_type` is a URI.
    fn accepts(&self, stream: &SsfEventStream, event_type: &str, subject: &SsfSubject) -> bool;
}

impl<F> SsfStreamEventFilter for F
where
    F: Fn(&SsfEventStream, &str, &SsfSubject) -> bool + Send + Sync + 'static,
{
    fn accepts(&self, stream: &SsfEventStream, event_type: &str, subject: &SsfSubject) -> bool {
        self(stream, event_type, subject)
    }
}

/// What a subject or a payload is mapped for: the stream and its receiver, and the event.
#[derive(Clone, Copy)]
pub struct SsfEventMappingContext<'a> {
    stream: &'a SsfEventStream,
    event_type: Option<&'a str>,
    subject: Option<&'a SsfSubject>,
    subject_mapper: Option<&'a dyn SsfSubjectMapper>,
}

impl<'a> SsfEventMappingContext<'a> {
    pub(crate) fn of(
        stream: &'a SsfEventStream,
        event_type: Option<&'a str>,
        subject: Option<&'a SsfSubject>,
        subject_mapper: Option<&'a dyn SsfSubjectMapper>,
    ) -> Self {
        Self {
            stream,
            event_type,
            subject,
            subject_mapper,
        }
    }

    /// The stream the SET is for, with the receiver it belongs to.
    pub fn stream(&self) -> &'a SsfEventStream {
        self.stream
    }

    /// The name of the receiver of the stream.
    pub fn receiver(&self) -> &'a str {
        self.stream.receiver()
    }

    /// The event type, as a URI; `None` where a subject is mapped that a receiver named for its
    /// stream, which is about no event.
    pub fn event_type(&self) -> Option<&'a str> {
        self.event_type
    }

    /// The subject of the event as the application published it, where a payload is mapped.
    pub fn subject(&self) -> Option<&'a SsfSubject> {
        self.subject
    }

    /// A subject of the application as this receiver knows it, by the subject mapper of the
    /// transmitter: for a member of a payload that names a subject, so that the receiver finds
    /// the same identifier there as in `sub_id`. `None` if the receiver is not to hear about
    /// the subject.
    pub fn to_receiver(&self, subject: &SsfSubject) -> Option<Map<String, Value>> {
        match self.subject_mapper {
            Some(mapper) => mapper.to_receiver(self, subject),
            None => Some(subject.raw().clone()),
        }
    }
}

/// Says how a receiver knows a subject. An application publishes an event about a subject as it
/// knows it itself; by default every receiver gets that subject as it is. An application whose
/// receivers know its subjects by other identifiers plugs this in: pairwise identifiers, where
/// every receiver has an identifier of its own for a user so that two receivers cannot tell that
/// they hear about the same one; an identifier in another format for a receiver that asks for
/// one; or nothing at all for a receiver that has no business with the subject.
///
/// It works in both directions, and the two have to fit: [`to_receiver`](Self::to_receiver)
/// gives the subject identifier of a SET for a stream, and
/// [`from_receiver`](Self::from_receiver) takes a subject a receiver names when it adds or
/// removes one (SSF 1.0, section 8.1.3) back to the one the application publishes, which is
/// what the streams are asked for when an event comes.
pub trait SsfSubjectMapper: Send + Sync + 'static {
    /// The subject identifier a receiver gets for a subject of the application: the `sub_id` of
    /// a SET (SSF 1.0, section 4.1.2). `None` or empty if the receiver is not to hear about this
    /// subject: for the subject of an event the stream gets no SET then.
    fn to_receiver(&self, context: &SsfEventMappingContext<'_>, subject: &SsfSubject) -> Option<Map<String, Value>>;

    /// The subject as the application publishes it, for a subject a receiver names when it adds
    /// one to its stream or removes one from it. By default the subject as it is. `None` if the
    /// receiver names a subject that is none of its own, which is answered with 404.
    // the name of the Java library, next to `to_receiver`
    #[allow(clippy::wrong_self_convention)]
    fn from_receiver(
        &self,
        context: &SsfEventMappingContext<'_>,
        subject: &Map<String, Value>,
    ) -> Option<Map<String, Value>> {
        let _ = context;
        Some(subject.clone())
    }
}

/// Says what the payload of an event is for a receiver. The subject of a SET is mapped by the
/// [`SsfSubjectMapper`]; this is for what the payload of an event says besides: a member that
/// names a subject too and has to name it as the receiver knows it
/// ([`SsfEventMappingContext::to_receiver`]), or a member one receiver gets and another does
/// not. It is not asked for the events about a stream itself, the verification and the stream
/// updated event (SSF 1.0, sections 8.1.4.1 and 8.1.5). A closure is a mapper.
pub trait SsfEventMapper: Send + Sync + 'static {
    /// The payload of an event in the SET a stream gets, which may be empty; `None` if the
    /// receiver is not to get the event, and the stream gets no SET then.
    fn to_receiver(
        &self,
        context: &SsfEventMappingContext<'_>,
        payload: &Map<String, Value>,
    ) -> Option<Map<String, Value>>;
}

impl<F> SsfEventMapper for F
where
    F: for<'a> Fn(&SsfEventMappingContext<'a>, &Map<String, Value>) -> Option<Map<String, Value>>
        + Send
        + Sync
        + 'static,
{
    fn to_receiver(
        &self,
        context: &SsfEventMappingContext<'_>,
        payload: &Map<String, Value>,
    ) -> Option<Map<String, Value>> {
        self(context, payload)
    }
}
