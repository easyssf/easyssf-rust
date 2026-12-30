//! What the events of all families have in common, and the events of a SET as the types of their
//! families.

use serde_json::{Map, Value};

use crate::caep::SsfCaepEvent;
use crate::event::{SsfEventToken, SsfSubject};
use crate::event_types;
use crate::risc::SsfRiscEvent;
use crate::scim::{SsfScimEvent, SsfScimSubject};
use crate::stream::SsfStreamEvent;

/// What the events of all families have in common: a type and a payload. [`SsfCaepEvent`],
/// [`SsfRiscEvent`], [`SsfScimEvent`], [`SsfStreamEvent`] and [`SsfGenericEvent`] are events, and
/// [`SsfAnyEvent`] is one of them.
pub trait SsfEvent {
    /// The event type URI.
    fn event_type(&self) -> &str;

    /// The members of the event, as received or as they are sent.
    fn payload(&self) -> &Map<String, Value>;

    /// The alias of the event type, `CaepSessionRevoked` for instance, `None` if it has none.
    fn alias(&self) -> Option<String> {
        let alias = event_types::alias_of(self.event_type());
        (alias != self.event_type()).then_some(alias)
    }

    /// The `initiating_entity` of the event, who invoked it (CAEP 1.0, section 2), `None` if the
    /// event names none or one that CAEP does not define.
    fn initiator(&self) -> Option<SsfInitiatingEntity> {
        self.payload()
            .get(SsfInitiatingEntity::CLAIM)
            .and_then(Value::as_str)
            .and_then(SsfInitiatingEntity::from_value)
    }
}

/// Who invoked an event, its `initiating_entity` (CAEP 1.0, section 2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SsfInitiatingEntity {
    /// An administrator.
    Admin,
    /// The end user.
    User,
    /// A policy evaluation.
    Policy,
    /// A system or platform assertion.
    System,
}

impl SsfInitiatingEntity {
    /// The name of the claim.
    pub const CLAIM: &'static str = "initiating_entity";

    /// The value of the claim: `admin`, `user`, `policy` or `system`.
    pub fn value(self) -> &'static str {
        match self {
            Self::Admin => "admin",
            Self::User => "user",
            Self::Policy => "policy",
            Self::System => "system",
        }
    }

    /// The entity of a value of the claim, `None` for any other text.
    pub fn from_value(value: &str) -> Option<Self> {
        [Self::Admin, Self::User, Self::Policy, Self::System]
            .into_iter()
            .find(|entity| entity.value() == value)
    }
}

impl std::fmt::Display for SsfInitiatingEntity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.value())
    }
}

/// An event of any type, for the types easyssf has no model of: the events of an application or
/// of a profile that is not known here. It has a type and members, and no accessors for them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfGenericEvent {
    event_type: String,
    payload: Map<String, Value>,
}

impl SsfGenericEvent {
    /// An event of the type, a URI or an alias that is registered, with the given members.
    /// `None` if the event type is empty.
    pub fn of(event_type: &str, payload: Option<&Map<String, Value>>) -> Option<Self> {
        if event_type.trim().is_empty() {
            return None;
        }
        Some(Self {
            event_type: event_types::resolve(event_type),
            payload: payload.cloned().unwrap_or_default(),
        })
    }
}

impl SsfEvent for SsfGenericEvent {
    fn event_type(&self) -> &str {
        &self.event_type
    }

    fn payload(&self) -> &Map<String, Value> {
        &self.payload
    }
}

/// An event of a SET as the type of its family. Families may be added: match with a wildcard, or
/// ask for the events of one type with [`SsfAnyEvent::in_token_of`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsfAnyEvent {
    /// An event of CAEP 1.0.
    Caep(SsfCaepEvent),
    /// An event of RISC 1.0.
    Risc(SsfRiscEvent),
    /// An event of SCIM Events (RFC 9967).
    Scim(SsfScimEvent),
    /// An event about the stream itself: verification or stream updated.
    Stream(SsfStreamEvent),
    /// An event of a type easyssf has no model of.
    Generic(SsfGenericEvent),
}

impl SsfAnyEvent {
    /// The event of an event type with the given members, as the type of its family. `subject`
    /// is the subject of the SET, which a SCIM event reads its resource from. `None` if the event
    /// type is empty.
    pub fn of(event_type: &str, subject: &SsfSubject, payload: Option<&Map<String, Value>>) -> Option<Self> {
        if let Some(caep) = SsfCaepEvent::of(event_type, payload) {
            return Some(Self::Caep(caep));
        }
        if let Some(risc) = SsfRiscEvent::of(event_type, payload) {
            return Some(Self::Risc(risc));
        }
        if let Some(scim) = SsfScimEvent::of(event_type, SsfScimSubject::from(subject), payload) {
            return Some(Self::Scim(scim));
        }
        if let Some(stream) = SsfStreamEvent::of(event_type, payload) {
            return Some(Self::Stream(stream));
        }
        SsfGenericEvent::of(event_type, payload).map(Self::Generic)
    }

    /// The events of a SET as the types of their families, in the order of its `events` claim.
    pub fn in_token(event_token: &SsfEventToken) -> Vec<Self> {
        let subject = SsfSubject::from(event_token.subject_id());
        event_token
            .events()
            .iter()
            .filter_map(|(event_type, payload)| Self::of(event_type, &subject, payload.as_object()))
            .collect()
    }

    /// The events of one type of a SET: `SsfAnyEvent::in_token_of::<SsfCaepEvent>(&token)`.
    pub fn in_token_of<T: SsfFamilyEvent>(event_token: &SsfEventToken) -> Vec<T> {
        Self::in_token(event_token)
            .into_iter()
            .filter_map(T::from_any)
            .collect()
    }

    /// The event as an [`SsfEvent`], whatever its family.
    pub fn as_event(&self) -> &dyn SsfEvent {
        match self {
            Self::Caep(event) => event,
            Self::Risc(event) => event,
            Self::Scim(event) => event,
            Self::Stream(event) => event,
            Self::Generic(event) => event,
        }
    }
}

impl SsfEvent for SsfAnyEvent {
    fn event_type(&self) -> &str {
        self.as_event().event_type()
    }

    fn payload(&self) -> &Map<String, Value> {
        self.as_event().payload()
    }
}

/// One of the types an [`SsfAnyEvent`] is: the events of a family, or all of them.
pub trait SsfFamilyEvent: SsfEvent + Sized + Send + 'static {
    /// The event as this type, `None` if it is of another.
    fn from_any(event: SsfAnyEvent) -> Option<Self>;
}

impl SsfFamilyEvent for SsfAnyEvent {
    fn from_any(event: SsfAnyEvent) -> Option<Self> {
        Some(event)
    }
}

macro_rules! family_event {
    ($type:ty, $variant:ident) => {
        impl SsfFamilyEvent for $type {
            fn from_any(event: SsfAnyEvent) -> Option<Self> {
                match event {
                    SsfAnyEvent::$variant(event) => Some(event),
                    _ => None,
                }
            }
        }
    };
}

family_event!(SsfCaepEvent, Caep);
family_event!(SsfRiscEvent, Risc);
family_event!(SsfScimEvent, Scim);
family_event!(SsfStreamEvent, Stream);
family_event!(SsfGenericEvent, Generic);

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn token(claims: Value) -> SsfEventToken {
        SsfEventToken::from_claims(claims.as_object().unwrap().clone()).unwrap()
    }

    #[test]
    fn events_of_a_set_are_the_types_of_their_families() {
        let token = token(json!({
            "iss": "https://t.example", "jti": "1", "iat": 1,
            "sub_id": { "format": "scim", "uri": "/Users/1" },
            "events": {
                "https://schemas.openid.net/secevent/caep/event-type/session-revoked": { "initiating_entity": "policy" },
                "https://schemas.openid.net/secevent/risc/event-type/account-disabled": { "reason": "hijacking" },
                "urn:ietf:params:scim:event:prov:delete": {},
                "https://schemas.openid.net/secevent/ssf/event-type/verification": { "state": "s" },
                "https://events.acme.example/no-alias": { "initiating_entity": "robot" },
                // a later event of CAEP that easyssf has no kind for is a CAEP event all the same
                "https://schemas.openid.net/secevent/caep/event-type/later": 1
            }
        }));
        let events = SsfAnyEvent::in_token(&token);
        assert_eq!(events.len(), 6);
        assert!(matches!(events[0], SsfAnyEvent::Caep(_)));
        assert!(matches!(events[1], SsfAnyEvent::Risc(_)));
        assert!(matches!(events[2], SsfAnyEvent::Scim(_)));
        assert!(matches!(events[3], SsfAnyEvent::Stream(_)));
        assert!(matches!(events[4], SsfAnyEvent::Generic(_)));
        assert_eq!(events[0].alias().as_deref(), Some("CaepSessionRevoked"));
        assert_eq!(events[0].initiator(), Some(SsfInitiatingEntity::Policy));
        assert_eq!(events[1].payload()["reason"], "hijacking");
        assert_eq!(events[4].event_type(), "https://events.acme.example/no-alias");
        assert_eq!(events[4].alias(), None);
        // an initiating entity CAEP does not define is none
        assert_eq!(events[4].initiator(), None);
        // a payload that is no object is an event without members
        assert!(events[5].payload().is_empty());

        assert_eq!(SsfAnyEvent::in_token_of::<SsfCaepEvent>(&token).len(), 2);
        assert_eq!(SsfAnyEvent::in_token_of::<SsfScimEvent>(&token).len(), 1);
        let stream = SsfAnyEvent::in_token_of::<SsfStreamEvent>(&token);
        assert_eq!(stream[0].state(), Some("s"));
        assert_eq!(SsfAnyEvent::in_token_of::<SsfGenericEvent>(&token).len(), 1);
        assert_eq!(SsfAnyEvent::in_token_of::<SsfAnyEvent>(&token).len(), 6);
    }

    #[test]
    fn initiating_entity_is_one_of_four() {
        for entity in [
            SsfInitiatingEntity::Admin,
            SsfInitiatingEntity::User,
            SsfInitiatingEntity::Policy,
            SsfInitiatingEntity::System,
        ] {
            assert_eq!(SsfInitiatingEntity::from_value(entity.value()), Some(entity));
            assert_eq!(entity.to_string(), entity.value());
        }
        assert_eq!(SsfInitiatingEntity::from_value("Admin"), None);
    }

    #[test]
    fn generic_event_needs_a_type() {
        assert!(SsfGenericEvent::of(" ", None).is_none());
        let event = SsfGenericEvent::of("CaepSessionRevoked", None).unwrap();
        assert_eq!(
            event.event_type(),
            "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
        );
    }
}
