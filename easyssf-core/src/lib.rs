//! The vocabulary of the OpenID Shared Signals Framework (SSF 1.0), shared by receivers and
//! (later) transmitters: Security Event Tokens, subjects, event types, the typed CAEP, RISC and
//! SCIM events, stream configuration and transmitter metadata.
//!
//! Raw claims stay [`serde_json::Value`]s, typed accessors sit on top, as `JsonElement` does in
//! the .NET port. Values are immutable once built and cheap to clone where a receiver passes them
//! around ([`SsfEventToken`] holds an `Arc`).
//!
//! A port of `easyssf-core` of the Java library; the Java code and the specifications are the
//! reference for protocol behaviour.

pub mod caep;
pub mod event;
pub mod event_types;
pub mod events;
pub mod http;
pub mod metadata;
pub mod protocol;
pub mod risc;
pub mod scim;
pub mod settings;
#[cfg(feature = "sql")]
pub mod sql;
pub mod stream;
pub(crate) mod support;
pub mod unicode;
pub mod uris;

/// A clock: the time now. Tests replace it.
pub type Clock = std::sync::Arc<dyn Fn() -> std::time::SystemTime + Send + Sync>;

/// The system clock.
pub fn system_clock() -> Clock {
    std::sync::Arc::new(std::time::SystemTime::now)
}

/// The error a handler, a store or an HTTP client returns.
pub type BoxError = Box<dyn std::error::Error + Send + Sync + 'static>;

pub use event::{SsfEventToken, SsfSubject, SsfSubjectIdentifier, SubjectCompatibilityMode};
pub use events::{SsfAnyEvent, SsfEvent, SsfFamilyEvent, SsfGenericEvent, SsfGenericEventBuilder, SsfInitiatingEntity};

/// How SETs get from the transmitter to the receiver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SsfDeliveryMethod {
    /// The transmitter sends SETs to an endpoint of the receiver (RFC 8935).
    Push,
    /// The receiver fetches SETs from an endpoint of the transmitter (RFC 8936).
    Poll,
}

impl SsfDeliveryMethod {
    /// The identifier of the delivery method in a stream configuration.
    pub fn uri(self) -> &'static str {
        match self {
            Self::Push => "urn:ietf:rfc:8935",
            Self::Poll => "urn:ietf:rfc:8936",
        }
    }

    /// The name of the delivery method in the drafts before SSF 1.0 (the SSE framework,
    /// [`SsfProfile::SseCaep`]), which took it from RISC.
    pub fn legacy_uri(self) -> &'static str {
        match self {
            Self::Push => "https://schemas.openid.net/secevent/risc/delivery-method/push",
            Self::Poll => "https://schemas.openid.net/secevent/risc/delivery-method/poll",
        }
    }

    /// The delivery method with the given identifier, of SSF 1.0 or of the drafts before it;
    /// `None` if it is neither.
    pub fn from_uri(uri: &str) -> Option<Self> {
        [Self::Push, Self::Poll]
            .into_iter()
            .find(|method| method.uri() == uri || method.legacy_uri() == uri)
    }

    /// The lowercase name, for logs and metric tags: `push` or `poll`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Push => "push",
            Self::Poll => "poll",
        }
    }
}

/// The version of the protocol a receiver and a transmitter speak with each other: what the
/// transmitter metadata, a stream configuration and a SET look like.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum SsfProfile {
    /// OpenID Shared Signals Framework 1.0.
    #[default]
    Ssf10,
    /// The legacy profile of the drafts that were published as the Shared Signals and Events
    /// Framework (SSE), with CAEP events. Receivers that were built against it and never moved on
    /// need it: Apple Business Manager and Apple School Manager do.
    ///
    /// What differs from SSF 1.0: the transmitter metadata is at `/.well-known/sse-configuration`
    /// and has neither `spec_version`, `status_endpoint`, `authorization_schemes` nor
    /// `default_subjects`; the delivery methods are named by [`SsfDeliveryMethod::legacy_uri`];
    /// and a SET has no `sub_id` and no `txn`, but a `subject` in each of its events.
    SseCaep,
}

/// The versions of the specification a transmitter names as its `spec_version` (SSF 1.0, section
/// 7.1): the final one and the implementer's drafts before it.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SsfVersion {
    /// The first implementer's draft, `1_0-ID1`: what a transmitter that names no version
    /// implements.
    Ssf10Id1,
    /// The second implementer's draft, `1_0-ID2`.
    Ssf10Id2,
    /// The third implementer's draft, `1_0-ID3`.
    Ssf10Id3,
    /// OpenID Shared Signals Framework 1.0, `1_0`.
    Ssf10,
}

impl SsfVersion {
    /// The versions, oldest first.
    pub const ALL: [Self; 4] = [Self::Ssf10Id1, Self::Ssf10Id2, Self::Ssf10Id3, Self::Ssf10];

    /// The value of `spec_version`.
    pub fn value(self) -> &'static str {
        match self {
            Self::Ssf10Id1 => "1_0-ID1",
            Self::Ssf10Id2 => "1_0-ID2",
            Self::Ssf10Id3 => "1_0-ID3",
            Self::Ssf10 => "1_0",
        }
    }

    /// Whether the version is an implementer's draft.
    pub fn is_draft(self) -> bool {
        self != Self::Ssf10
    }

    /// The version a `spec_version` names: the first draft if a transmitter names none (SSF 1.0,
    /// section 7.1), `None` for a version easyssf does not know.
    pub fn from_spec_version(spec_version: Option<&str>) -> Option<Self> {
        match spec_version {
            None => Some(Self::Ssf10Id1),
            Some(value) => Self::ALL.into_iter().find(|version| version.value() == value),
        }
    }
}

impl std::fmt::Display for SsfVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.value())
    }
}

impl std::fmt::Display for SsfDeliveryMethod {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}
