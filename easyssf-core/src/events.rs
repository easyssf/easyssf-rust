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

impl SsfGenericEvent {
    /// Builds an event of a type easyssf has no model of, member by member. `event_type` is the
    /// event type, as URI or as an alias that is registered.
    pub fn builder(event_type: &str) -> SsfGenericEventBuilder {
        SsfGenericEventBuilder {
            event_type: event_types::resolve(event_type),
            payload: Map::new(),
        }
    }
}

/// Builds a [`SsfGenericEvent`]. Besides [`member`](Self::member) for any member it has the
/// members CAEP 1.0, section 2 defines for all its events, which other profiles take over for
/// theirs: when the event happened, who caused it, and why, for administrators and for users.
#[derive(Debug, Clone)]
pub struct SsfGenericEventBuilder {
    event_type: String,
    payload: Map<String, Value>,
}

impl SsfGenericEventBuilder {
    /// When the event happened (`event_timestamp`), which is written in seconds since the epoch;
    /// a time before the epoch is written as a negative number.
    pub fn event_timestamp(self, event_timestamp: std::time::SystemTime) -> Self {
        let seconds = match event_timestamp.duration_since(std::time::UNIX_EPOCH) {
            Ok(since) => since.as_secs() as i64,
            // towards the earlier second, as a time after the epoch loses its fraction
            Err(before) => {
                let before = before.duration();
                -(before.as_secs() as i64) - i64::from(before.subsec_nanos() > 0)
            }
        };
        self.member("event_timestamp", seconds)
    }

    /// Who invoked the event (`initiating_entity`).
    pub fn initiating_entity(self, initiating_entity: SsfInitiatingEntity) -> Self {
        self.member(SsfInitiatingEntity::CLAIM, initiating_entity.value())
    }

    /// Adds the reason for administrators in a language (`reason_admin`); call it once per
    /// language. `language_tag` is a BCP 47 language tag, such as `en`.
    pub fn reason_admin(self, language_tag: &str, reason: &str) -> Self {
        self.localized("reason_admin", language_tag, reason)
    }

    /// Adds the reason for display to the end user in a language (`reason_user`); call it once
    /// per language. `language_tag` is a BCP 47 language tag, such as `en`.
    pub fn reason_user(self, language_tag: &str, reason: &str) -> Self {
        self.localized("reason_user", language_tag, reason)
    }

    /// A member of the event by its name, with its value as JSON has it; JSON `null` takes the
    /// member out. A member without a name is not added.
    pub fn member(mut self, name: &str, value: impl Into<Value>) -> Self {
        if name.trim().is_empty() {
            return self;
        }
        match value.into() {
            Value::Null => {
                self.payload.remove(name);
            }
            value => {
                self.payload.insert(name.to_owned(), value);
            }
        }
        self
    }

    /// Members of the event by their names, added to the ones given before.
    pub fn members(mut self, members: &Map<String, Value>) -> Self {
        for (name, value) in members {
            self = self.member(name, value.clone());
        }
        self
    }

    fn localized(mut self, name: &str, language_tag: &str, reason: &str) -> Self {
        if language_tag.trim().is_empty() || reason.trim().is_empty() {
            return self;
        }
        let mut by_language = match self.payload.get(name) {
            Some(Value::Object(by_language)) => by_language.clone(),
            _ => Map::new(),
        };
        by_language.insert(language_tag.to_owned(), Value::String(reason.to_owned()));
        self.payload.insert(name.to_owned(), Value::Object(by_language));
        self
    }

    /// The event.
    pub fn build(self) -> SsfGenericEvent {
        SsfGenericEvent {
            event_type: self.event_type,
            payload: self.payload,
        }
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

    #[test]
    fn event_without_a_model_is_built_member_by_member() {
        use std::time::{Duration, UNIX_EPOCH};
        let event = SsfGenericEvent::builder("urn:example:built:thing-happened")
            .event_timestamp(UNIX_EPOCH + Duration::new(1_700_000_000, 999_000_000))
            .initiating_entity(SsfInitiatingEntity::Policy)
            .reason_admin("en", "Because")
            .reason_admin("de", "Darum")
            .reason_user("en", "Sorry")
            .member("credential_type", "wit")
            .member("gone", "x")
            .member("gone", Value::Null)
            // without a name or a reason there is nothing to add
            .member(" ", "x")
            .reason_user("fr", "")
            .members(json!({ "severity": "high" }).as_object().unwrap())
            .build();
        assert_eq!(event.event_type(), "urn:example:built:thing-happened");
        assert_eq!(
            Value::Object(event.payload().clone()),
            json!({
                "event_timestamp": 1_700_000_000_i64,
                "initiating_entity": "policy",
                "reason_admin": { "en": "Because", "de": "Darum" },
                "reason_user": { "en": "Sorry" },
                "credential_type": "wit",
                "severity": "high",
            })
        );
        assert_eq!(event.initiator(), Some(SsfInitiatingEntity::Policy));
        // a moment before the epoch is in the second before it
        let before = SsfGenericEvent::builder("urn:example:built:thing-happened")
            .event_timestamp(UNIX_EPOCH - Duration::from_millis(500))
            .build();
        assert_eq!(before.payload()["event_timestamp"], json!(-1));
        // by an alias as well
        event_types::register_alias("BuiltThingHappened", "urn:example:built:thing-happened").unwrap();
        assert_eq!(
            SsfGenericEvent::builder("BuiltThingHappened").build().event_type(),
            "urn:example:built:thing-happened"
        );
    }

    #[test]
    fn adding_a_language_adds_to_the_reasons_given_as_a_member() {
        let reasons = json!({ "reason_user": { "en": "Hello" }, "reason_admin": { "en": "Done" } });
        let event = SsfGenericEvent::builder("urn:example:localized")
            .members(reasons.as_object().unwrap())
            .reason_user("fr", "Bonjour")
            .reason_admin("fr", "Fini")
            .build();
        assert_eq!(reasons["reason_user"], json!({ "en": "Hello" }));
        assert_eq!(
            event.payload()["reason_user"],
            json!({ "en": "Hello", "fr": "Bonjour" })
        );
        assert_eq!(event.payload()["reason_admin"], json!({ "en": "Done", "fr": "Fini" }));
    }
}
