//! Event streams (SSF 1.0, section 8.1): what a receiver asks of one, the configuration a
//! transmitter answers with, their status and the events about a stream itself.

use std::collections::BTreeSet;
use std::time::Duration;

use serde_json::{Map, Value};
use subtle::ConstantTimeEq;
use url::Url;

use crate::SsfDeliveryMethod;
use crate::event::SsfEventToken;
use crate::event_types;
use crate::events::SsfEvent;
use crate::support::{object_member, strings, strings_member};

/// What a receiver supplied for a stream cannot be read: a member is missing or of the wrong
/// type. A transmitter answers with `400 Bad Request` (SSF 1.0, section 8.1.1.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfStreamRequestError {
    member: String,
    message: String,
}

impl SsfStreamRequestError {
    /// An error about a member, `delivery.endpoint_url` for instance, with what is wrong with it.
    pub fn new(member: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            member: member.into(),
            message: message.into(),
        }
    }

    /// The member that is wrong, e.g. `delivery.endpoint_url`.
    pub fn member(&self) -> &str {
        &self.member
    }
}

impl std::fmt::Display for SsfStreamRequestError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.member, self.message)
    }
}

impl std::error::Error for SsfStreamRequestError {}

/// How the SETs of a stream are delivered: the `delivery` member of a stream configuration (SSF
/// 1.0, sections 6.1 and 8.1.1).
#[derive(Clone, PartialEq, Eq)]
pub struct SsfStreamDelivery {
    method: String,
    endpoint_url: Option<Url>,
    /// The endpoint as it was received or given, which is what is sent: a URL that was parsed
    /// and written again is not always the same text
    endpoint_url_text: Option<String>,
    authorization_header: Option<String>,
    additional_properties: Map<String, Value>,
}

impl SsfStreamDelivery {
    const KNOWN_PROPERTIES: [&'static str; 3] = ["method", "endpoint_url", "authorization_header"];

    fn of(method: &str, endpoint_url: Option<(Url, String)>, authorization_header: Option<String>) -> Self {
        let (endpoint_url, endpoint_url_text) = endpoint_url.unzip();
        Self {
            method: method.to_owned(),
            endpoint_url,
            endpoint_url_text,
            authorization_header,
            additional_properties: Map::new(),
        }
    }

    /// The receiver polls (RFC 8936); the transmitter supplies the endpoint.
    pub fn poll() -> Self {
        Self::of(SsfDeliveryMethod::Poll.uri(), None, None)
    }

    /// The transmitter pushes (RFC 8935) to an endpoint of the receiver, as the transmitter
    /// reaches it.
    ///
    /// # Errors
    ///
    /// For `delivery.endpoint_url`, if the endpoint has user information: a push is authorized
    /// with the `authorization_header` of the stream (SSF 1.0, section 6.1.1), not with a
    /// password in the URL, which RFC 9110, section 4.2.4 deprecates and which ends up wherever
    /// the URL of a stream does.
    pub fn push(endpoint_url: &Url) -> Result<Self, SsfStreamRequestError> {
        Self::without_user_information(endpoint_url)?;
        Ok(Self::of(
            SsfDeliveryMethod::Push.uri(),
            Some((endpoint_url.clone(), endpoint_url.to_string())),
            None,
        ))
    }

    fn without_user_information(endpoint_url: &Url) -> Result<(), SsfStreamRequestError> {
        if crate::uris::has_user_information(endpoint_url) {
            return Err(SsfStreamRequestError::new(
                "delivery.endpoint_url",
                "must not have user information",
            ));
        }
        Ok(())
    }

    /// Whether the endpoint has user information, as it is parsed or as it was written. Only
    /// what was [read leniently](Self::from) can have it.
    fn has_user_information(&self) -> bool {
        self.endpoint_url
            .as_ref()
            .is_some_and(crate::uris::has_user_information)
            || self
                .endpoint_url_text
                .as_deref()
                .is_some_and(crate::uris::has_user_information_text)
    }

    /// This delivery without an endpoint that has user information, which no request is made
    /// with.
    fn without_endpoint_with_user_information(mut self) -> Self {
        if self.has_user_information() {
            self.endpoint_url = None;
            self.endpoint_url_text = None;
        }
        self
    }

    /// Reads a `delivery` member a peer sent, leniently: `None` if the value is not an object
    /// with a `method`; an `endpoint_url` that is not a URL is left out. Members the
    /// specification does not define are not read, see
    /// [`SsfStreamConfiguration::satisfies`] for how they are compared.
    pub fn from(delivery: Option<&Value>) -> Option<Self> {
        let claims = delivery?.as_object()?;
        let method = claims
            .get("method")?
            .as_str()
            .filter(|method| !method.trim().is_empty())?;
        let endpoint_url = claims
            .get("endpoint_url")
            .and_then(Value::as_str)
            .filter(|url| !url.trim().is_empty())
            .and_then(|text| Url::parse(text).ok().map(|url| (url, text.to_owned())));
        let header = claims.get("authorization_header").and_then(Value::as_str);
        Some(Self::of(method, endpoint_url, header.map(str::to_owned)))
    }

    /// Reads the `delivery` member of a request of a receiver, strictly.
    ///
    /// # Errors
    ///
    /// If it is not an object, has no `method`, an `endpoint_url` that is not an absolute URL
    /// with a host or has user information, none although the transmitter is to push, or an
    /// `authorization_header` that is not a string. JSON `null` is a member that is not there.
    pub fn parse(delivery: &Value) -> Result<Self, SsfStreamRequestError> {
        let Some(claims) = delivery.as_object() else {
            return Err(SsfStreamRequestError::new("delivery", "must be an object"));
        };
        let Some(method) = claims
            .get("method")
            .and_then(Value::as_str)
            .filter(|method| !method.trim().is_empty())
        else {
            return Err(SsfStreamRequestError::new("delivery.method", "is required"));
        };
        let endpoint_url = match claims.get("endpoint_url") {
            None | Some(Value::Null) => {
                // by either of its names: a stream that is to be pushed to needs the endpoint
                if SsfDeliveryMethod::from_uri(method) == Some(SsfDeliveryMethod::Push) {
                    return Err(SsfStreamRequestError::new(
                        "delivery.endpoint_url",
                        "is required for push delivery",
                    ));
                }
                None
            }
            Some(url) => {
                let (url, text) = url
                    .as_str()
                    .and_then(|text| Url::parse(text).ok().map(|url| (url, text.to_owned())))
                    .filter(|(url, _)| url.has_host())
                    .ok_or_else(|| SsfStreamRequestError::new("delivery.endpoint_url", "must be an absolute URL"))?;
                // the authorization_header is what a push is authorized with; as it is written
                // as well, a parser drops user information that is empty
                Self::without_user_information(&url)?;
                if crate::uris::has_user_information_text(&text) {
                    return Err(SsfStreamRequestError::new(
                        "delivery.endpoint_url",
                        "must not have user information",
                    ));
                }
                Some((url, text))
            }
        };
        let header = match claims.get("authorization_header") {
            None | Some(Value::Null) => None,
            Some(Value::String(header)) => Some(header.clone()),
            Some(_) => {
                return Err(SsfStreamRequestError::new(
                    "delivery.authorization_header",
                    "must be a string",
                ));
            }
        };
        Ok(Self::of(method, endpoint_url, header))
    }

    /// The identifier of the delivery method, see [`SsfDeliveryMethod::uri`]; a transmitter may
    /// offer one this library does not know.
    pub fn method(&self) -> &str {
        &self.method
    }

    /// The push endpoint of the receiver, set by the receiver, or the poll endpoint of the
    /// transmitter, set by the transmitter; `None` if not known.
    pub fn endpoint_url(&self) -> Option<&Url> {
        self.endpoint_url.as_ref()
    }

    /// The `Authorization` header the transmitter sends with every push (SSF 1.0, section
    /// 6.1.1), a secret; `None` if the receiver asks for none or the transmitter does not return
    /// it.
    pub fn authorization_header(&self) -> Option<&str> {
        self.authorization_header.as_deref()
    }

    /// Members of the delivery this library does not know, which a transmitter defines for
    /// itself, by their names; sent as they are, see [`with_property`](Self::with_property).
    pub fn additional_properties(&self) -> &Map<String, Value> {
        &self.additional_properties
    }

    /// This delivery with another endpoint, `None` for none.
    ///
    /// # Errors
    ///
    /// For `delivery.endpoint_url`, if the endpoint has user information, as with
    /// [`push`](Self::push).
    pub fn with_endpoint_url(mut self, endpoint_url: Option<&Url>) -> Result<Self, SsfStreamRequestError> {
        if let Some(endpoint_url) = endpoint_url {
            Self::without_user_information(endpoint_url)?;
        }
        self.endpoint_url_text = endpoint_url.map(Url::to_string);
        self.endpoint_url = endpoint_url.cloned();
        Ok(self)
    }

    /// This delivery with the `Authorization` header the transmitter has to send, `None` for
    /// none.
    pub fn with_authorization_header(mut self, authorization_header: Option<&str>) -> Self {
        self.authorization_header = authorization_header.map(str::to_owned);
        self
    }

    /// The delivery as a transmitter that keeps the header to itself returns it.
    pub fn without_authorization_header(self) -> Self {
        self.with_authorization_header(None)
    }

    /// This delivery with a member the specification does not define, an option of the delivery
    /// a transmitter offers for itself. It is sent as it is; what a peer sent is read without
    /// such members, see [`from`](Self::from). A value of JSON `null` takes the member out: SSF
    /// gives `null` no meaning, so a member that is `null` is one that is not there.
    ///
    /// # Errors
    ///
    /// If the name is empty or one the specification defines.
    pub fn with_property(mut self, name: &str, value: impl Into<Value>) -> Result<Self, SsfStreamRequestError> {
        if name.trim().is_empty() || Self::KNOWN_PROPERTIES.contains(&name) {
            return Err(SsfStreamRequestError::new(
                format!("delivery.{name}"),
                "is no additional property of a delivery",
            ));
        }
        match value.into() {
            Value::Null => {
                self.additional_properties.remove(name);
            }
            value => {
                self.additional_properties.insert(name.to_owned(), value);
            }
        }
        Ok(self)
    }

    /// The delivery method, `None` if it is not one this library knows.
    pub fn delivery_method(&self) -> Option<SsfDeliveryMethod> {
        SsfDeliveryMethod::from_uri(&self.method)
    }

    /// Whether the transmitter pushes, by the name of SSF 1.0 or of the drafts before it.
    pub fn is_push(&self) -> bool {
        self.delivery_method() == Some(SsfDeliveryMethod::Push)
    }

    /// Whether the receiver polls, by the name of SSF 1.0 or of the drafts before it.
    pub fn is_poll(&self) -> bool {
        self.delivery_method() == Some(SsfDeliveryMethod::Poll)
    }

    /// Whether the method is named as the drafts before SSF 1.0 named it, see
    /// [`SsfDeliveryMethod::legacy_uri`].
    pub fn has_legacy_method(&self) -> bool {
        self.delivery_method()
            .is_some_and(|method| method.legacy_uri() == self.method)
    }

    /// Whether the SETs go the same way: by the same method and, pushed, to the same endpoint.
    /// The poll endpoint is the transmitter's to choose and not compared, nor is the
    /// `Authorization` header.
    pub fn has_same_target_as(&self, other: Option<&SsfStreamDelivery>) -> bool {
        let Some(other) = other else {
            return false;
        };
        self.method == other.method && (self.is_poll() || self.endpoint_url == other.endpoint_url)
    }

    /// The `delivery` member as it is sent.
    pub fn claims(&self) -> Map<String, Value> {
        let mut claims = Map::new();
        claims.insert("method".to_owned(), Value::String(self.method.clone()));
        if let Some(endpoint_url) = &self.endpoint_url_text {
            claims.insert("endpoint_url".to_owned(), Value::String(endpoint_url.clone()));
        }
        if let Some(header) = &self.authorization_header {
            claims.insert("authorization_header".to_owned(), Value::String(header.clone()));
        }
        for (name, value) in &self.additional_properties {
            claims.insert(name.clone(), value.clone());
        }
        claims
    }
}

/// Without the `Authorization` header, which is a secret, and with the names of the additional
/// members only, which may be secrets too.
impl std::fmt::Debug for SsfStreamDelivery {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsfStreamDelivery")
            .field("method", &self.method)
            .field("endpoint_url", &self.endpoint_url_text)
            .field(
                "authorization_header",
                &if self.authorization_header.is_some() {
                    "(set)"
                } else {
                    "(none)"
                },
            )
            .field(
                "additional_properties",
                &self.additional_properties.keys().collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// What a receiver asks of a stream: the members of a stream configuration a receiver supplies
/// (SSF 1.0, section 8.1.1), in a create, an update and a replace. What a transmitter answers
/// with is a [`SsfStreamConfiguration`]. A member that is not named is not sent, and left as it is
/// by an update.
///
/// A receiver [builds](Self::builder) one; a transmitter reads one strictly with
/// [`parse`](Self::parse), which names the member it refuses.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SsfStreamRequest {
    delivery: Option<SsfStreamDelivery>,
    events_requested: Option<Vec<String>>,
    description: Option<String>,
    additional_properties: Map<String, Value>,
}

impl SsfStreamRequest {
    const KNOWN_PROPERTIES: [&'static str; 10] = [
        "stream_id",
        "iss",
        "aud",
        "events_supported",
        "events_requested",
        "events_delivered",
        "delivery",
        "min_verification_interval",
        "inactivity_timeout",
        "description",
    ];

    /// A request that names nothing yet.
    pub fn builder() -> Self {
        Self::default()
    }

    /// A stream the transmitter pushes events to.
    ///
    /// `endpoint_url` is the push endpoint of the receiver as the transmitter reaches it,
    /// `authorization_header` the `Authorization` header the transmitter has to send,
    /// `events_requested` the requested event types, as
    /// [`events_requested`](Self::events_requested) takes them.
    ///
    /// # Errors
    ///
    /// As [`events_requested`](Self::events_requested), and for an endpoint with user
    /// information, see [`SsfStreamDelivery::push`].
    pub fn push(
        endpoint_url: &Url,
        authorization_header: Option<&str>,
        events_requested: &[String],
        description: Option<&str>,
    ) -> Result<Self, SsfStreamRequestError> {
        let mut request = Self::builder()
            .delivery(SsfStreamDelivery::push(endpoint_url)?.with_authorization_header(authorization_header))
            .events_requested(events_requested)?;
        request.description = description.map(str::to_owned);
        Ok(request)
    }

    /// A stream the receiver polls events from.
    ///
    /// # Errors
    ///
    /// As [`events_requested`](Self::events_requested).
    pub fn poll(events_requested: &[String], description: Option<&str>) -> Result<Self, SsfStreamRequestError> {
        let mut request = Self::builder()
            .delivery(SsfStreamDelivery::poll())
            .events_requested(events_requested)?;
        request.description = description.map(str::to_owned);
        Ok(request)
    }

    /// The event types a peer named, as it sent them: an alias is the event type it stands for,
    /// as it always was, and the name of an event family is no event type. Families are for what
    /// an application says, see [`events_requested`](Self::events_requested).
    fn as_sent<S: AsRef<str>>(events_requested: &[S]) -> Vec<String> {
        let mut events: Vec<String> = Vec::new();
        for event_type in events_requested {
            let resolved = event_types::resolve(event_type.as_ref());
            if !events.contains(&resolved) {
                events.push(resolved);
            }
        }
        events
    }

    /// Reads the body of a create, update or replace request of a receiver, strictly: for a
    /// transmitter. Members a transmitter supplies (`iss`, `aud`, ...) and members the
    /// specification does not define are not read. JSON `null` is a member that is not there.
    ///
    /// # Errors
    ///
    /// Names the member that is refused: a `delivery` that
    /// [cannot be read](SsfStreamDelivery::parse), `events_requested` that is no array of
    /// strings, a `description` that is no string.
    pub fn parse(claims: &Map<String, Value>) -> Result<Self, SsfStreamRequestError> {
        let mut request = Self::builder();
        match claims.get("delivery") {
            None | Some(Value::Null) => {}
            Some(delivery) => request.delivery = Some(SsfStreamDelivery::parse(delivery)?),
        }
        match claims.get("events_requested") {
            None | Some(Value::Null) => {}
            Some(Value::Array(events)) if events.iter().all(Value::is_string) => {
                let events: Vec<String> = events.iter().filter_map(Value::as_str).map(str::to_owned).collect();
                request.events_requested = Some(Self::as_sent(&events));
            }
            Some(_) => {
                return Err(SsfStreamRequestError::new(
                    "events_requested",
                    "must be an array of strings",
                ));
            }
        }
        match claims.get("description") {
            None | Some(Value::Null) => {}
            Some(Value::String(description)) => request.description = Some(description.clone()),
            Some(_) => return Err(SsfStreamRequestError::new("description", "must be a string")),
        }
        Ok(request)
    }

    /// Reads what a receiver supplied from the members of a stream configuration, leniently: a
    /// member that is missing or of another type reads as not named. So does the endpoint of a
    /// delivery that has user information, which no request is made with, see
    /// [`SsfStreamDelivery::push`]: a transmitter may have kept such a stream from before that
    /// was so, and reads its streams with this.
    pub fn from(claims: &Map<String, Value>) -> Self {
        let mut request = Self::builder();
        request.delivery = SsfStreamDelivery::from(claims.get("delivery"))
            .map(SsfStreamDelivery::without_endpoint_with_user_information);
        if let Some(Value::Array(_)) = claims.get("events_requested") {
            request.events_requested = Some(Self::as_sent(&strings_member(claims, "events_requested")));
        }
        request.description = claims.get("description").and_then(Value::as_str).map(str::to_owned);
        request
    }

    /// This request with the given delivery. An endpoint with user information is left out:
    /// only a delivery that was [read from what a peer sent](SsfStreamDelivery::from) can have
    /// one, [`SsfStreamDelivery::push`] and [`SsfStreamDelivery::parse`] refuse it, and no
    /// request is made with it.
    pub fn delivery(mut self, delivery: SsfStreamDelivery) -> Self {
        self.delivery = Some(delivery.without_endpoint_with_user_information());
        self
    }

    /// This request with the given event types, each once: an alias, a URI, or the name of an
    /// [event family](event_types::SsfEventFamily) for all its event types, see
    /// [`event_types::resolve_all`].
    ///
    /// # Errors
    ///
    /// For `events_requested`, if a name is no event type, alias or family, or if a family is
    /// named that has no event types known by name.
    pub fn events_requested<S: AsRef<str>>(mut self, events_requested: &[S]) -> Result<Self, SsfStreamRequestError> {
        let events = event_types::resolve_all(events_requested)
            .map_err(|e| SsfStreamRequestError::new("events_requested", e.to_string()))?;
        self.events_requested = Some(events);
        Ok(self)
    }

    /// This request with the given description.
    pub fn description(mut self, description: &str) -> Self {
        self.description = Some(description.to_owned());
        self
    }

    /// This request with a member the specification does not define, which a transmitter defines
    /// for itself. It is sent as it is with a create, an update and a replace, and
    /// [`SsfStreamConfiguration::satisfies`] compares it. A value of JSON `null` takes the
    /// member out: SSF gives `null` no meaning, so a member that is `null` is one that is not
    /// there.
    ///
    /// # Errors
    ///
    /// If the name is empty or the one of a member of a stream configuration.
    pub fn property(mut self, name: &str, value: impl Into<Value>) -> Result<Self, SsfStreamRequestError> {
        if name.trim().is_empty() || Self::KNOWN_PROPERTIES.contains(&name) {
            return Err(SsfStreamRequestError::new(
                name,
                "is a property of a stream configuration, no additional one",
            ));
        }
        match value.into() {
            Value::Null => {
                self.additional_properties.remove(name);
            }
            value => {
                self.additional_properties.insert(name.to_owned(), value);
            }
        }
        Ok(self)
    }

    /// How the SETs are to be delivered, `None` if the request does not say.
    pub fn requested_delivery(&self) -> Option<&SsfStreamDelivery> {
        self.delivery.as_ref()
    }

    /// The event types asked for, as URIs, `None` if the request does not say; an empty list
    /// asks for none.
    pub fn requested_events(&self) -> Option<&[String]> {
        self.events_requested.as_deref()
    }

    /// The description, `None` if the request does not say.
    pub fn requested_description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// The members the specification does not define, by their names.
    pub fn additional_properties(&self) -> &Map<String, Value> {
        &self.additional_properties
    }

    /// This request with what the changes name in place of what it named: for a transmitter
    /// that applies an update (SSF 1.0, section 8.1.1.3).
    pub fn merge(&self, changes: &SsfStreamRequest) -> Self {
        let mut additional_properties = self.additional_properties.clone();
        for (name, value) in &changes.additional_properties {
            additional_properties.insert(name.clone(), value.clone());
        }
        Self {
            delivery: changes.delivery.clone().or_else(|| self.delivery.clone()),
            events_requested: changes
                .events_requested
                .clone()
                .or_else(|| self.events_requested.clone()),
            description: changes.description.clone().or_else(|| self.description.clone()),
            additional_properties,
        }
    }

    /// The members as they are sent.
    pub fn claims(&self) -> Map<String, Value> {
        let mut claims = Map::new();
        if let Some(delivery) = &self.delivery {
            claims.insert("delivery".to_owned(), Value::Object(delivery.claims()));
        }
        if let Some(events) = &self.events_requested {
            claims.insert(
                "events_requested".to_owned(),
                Value::Array(events.iter().cloned().map(Value::String).collect()),
            );
        }
        if let Some(description) = &self.description {
            claims.insert("description".to_owned(), Value::String(description.clone()));
        }
        for (name, value) in &self.additional_properties {
            claims.insert(name.clone(), value.clone());
        }
        claims
    }
}

/// With the names of the additional members only, which may be secrets.
impl std::fmt::Debug for SsfStreamRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsfStreamRequest")
            .field("delivery", &self.delivery)
            .field("events_requested", &self.events_requested)
            .field("description", &self.description)
            .field(
                "additional_properties",
                &self.additional_properties.keys().collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// The configuration of an event stream (SSF 1.0, section 8.1.1) as a transmitter returns it:
/// what the transmitter supplies (`stream_id`, `iss`, `aud`, `events_supported`,
/// `events_delivered`, ...) together with what the receiver asked for, see
/// [`request`](Self::request).
///
/// A receiver reads one, leniently. A transmitter [builds](Self::builder) one from the
/// [`SsfStreamRequest`] of the receiver.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SsfStreamConfiguration {
    claims: Map<String, Value>,
}

impl SsfStreamConfiguration {
    /// A stream configuration with the given members. Nothing is checked: a member that is
    /// missing or of another type reads as absent.
    pub fn new(claims: Map<String, Value>) -> Self {
        Self { claims }
    }

    /// What a receiver asks of a stream the transmitter pushes events to.
    #[deprecated(
        since = "0.10.0",
        note = "what a receiver asks for is a `SsfStreamRequest`: use `SsfStreamRequest::push`"
    )]
    pub fn push(
        endpoint_url: &Url,
        authorization_header: Option<&str>,
        events_requested: &[String],
        description: Option<&str>,
    ) -> Self {
        // an endpoint with user information is left out, which `SsfStreamRequest::push` refuses
        let mut delivery = SsfStreamDelivery::of(
            SsfDeliveryMethod::Push.uri(),
            Some((endpoint_url.clone(), endpoint_url.to_string())),
            None,
        );
        delivery = delivery
            .without_endpoint_with_user_information()
            .with_authorization_header(authorization_header);
        let mut request = SsfStreamRequest::builder().delivery(delivery);
        // as it always was: an alias or a URI, and no name of a family
        request.events_requested = Some(SsfStreamRequest::as_sent(events_requested));
        request.description = description.map(str::to_owned);
        Self::new(request.claims())
    }

    /// What a receiver asks of a stream it polls events from.
    #[deprecated(
        since = "0.10.0",
        note = "what a receiver asks for is a `SsfStreamRequest`: use `SsfStreamRequest::poll`"
    )]
    pub fn poll(events_requested: &[String], description: Option<&str>) -> Self {
        let mut request = SsfStreamRequest::builder().delivery(SsfStreamDelivery::poll());
        request.events_requested = Some(SsfStreamRequest::as_sent(events_requested));
        request.description = description.map(str::to_owned);
        Self::new(request.claims())
    }

    /// Starts the configuration of a stream a transmitter creates or changes for the request of
    /// a receiver.
    pub fn builder(request: SsfStreamRequest) -> SsfStreamConfigurationBuilder {
        SsfStreamConfigurationBuilder {
            delivery: request.delivery.clone().unwrap_or_else(SsfStreamDelivery::poll),
            request,
            stream_id: String::new(),
            issuer: String::new(),
            audience: Vec::new(),
            events_supported: Vec::new(),
            events_delivered: None,
            min_verification_interval: None,
            inactivity_timeout: None,
        }
    }

    /// The members of the stream configuration.
    pub fn claims(&self) -> &Map<String, Value> {
        &self.claims
    }

    /// The `stream_id`.
    pub fn stream_id(&self) -> Option<&str> {
        self.claims.get("stream_id").and_then(Value::as_str)
    }

    /// The `iss`, the issuer of the SETs of this stream.
    pub fn issuer(&self) -> Option<&str> {
        self.claims.get("iss").and_then(Value::as_str)
    }

    /// The audiences of the SETs of this stream, empty if unknown.
    pub fn audience(&self) -> Vec<String> {
        match self.claims.get("aud") {
            Some(Value::String(value)) => vec![value.clone()],
            other => strings(other),
        }
    }

    /// The `events_supported` of the transmitter.
    pub fn events_supported(&self) -> Vec<String> {
        strings_member(&self.claims, "events_supported")
    }

    /// The `events_requested` by the receiver.
    pub fn events_requested(&self) -> Vec<String> {
        strings_member(&self.claims, "events_requested")
    }

    /// The `events_delivered` on this stream.
    pub fn events_delivered(&self) -> Vec<String> {
        strings_member(&self.claims, "events_delivered")
    }

    /// The `description`.
    pub fn description(&self) -> Option<&str> {
        self.claims.get("description").and_then(Value::as_str)
    }

    /// How the SETs are delivered, `None` if the configuration does not say.
    pub fn delivery(&self) -> Option<SsfStreamDelivery> {
        SsfStreamDelivery::from(self.claims.get("delivery"))
    }

    /// The identifier of the delivery method, see [`SsfDeliveryMethod::uri`].
    pub fn delivery_method(&self) -> Option<&str> {
        object_member(&self.claims, "delivery")
            .and_then(|delivery| delivery.get("method"))
            .and_then(Value::as_str)
            .filter(|method| !method.trim().is_empty())
    }

    /// The push endpoint of the receiver or the poll endpoint of the transmitter; `None` as
    /// well for an `endpoint_url` that is not a URL.
    pub fn delivery_endpoint_url(&self) -> Option<Url> {
        self.delivery().and_then(|delivery| delivery.endpoint_url)
    }

    /// How long a receiver has to wait between two verification requests
    /// (`min_verification_interval`, in seconds), `None` if the transmitter does not say.
    pub fn min_verification_interval(&self) -> Option<Duration> {
        self.seconds("min_verification_interval")
    }

    /// After how long without activity of the receiver the transmitter may pause, disable or
    /// delete the stream (`inactivity_timeout`, in seconds), `None` if the transmitter does not
    /// say.
    pub fn inactivity_timeout(&self) -> Option<Duration> {
        self.seconds("inactivity_timeout")
    }

    fn seconds(&self, name: &str) -> Option<Duration> {
        self.claims.get(name).and_then(Value::as_u64).map(Duration::from_secs)
    }

    /// The part of this configuration a receiver supplied.
    pub fn request(&self) -> SsfStreamRequest {
        SsfStreamRequest::from(&self.claims)
    }

    /// Whether this stream is what the receiver asks for, so that there is nothing to update: the
    /// SETs go the [same way](SsfStreamDelivery::has_same_target_as), the same events are
    /// requested and the transmitter is known to send the `Authorization` header the receiver
    /// expects, which is compared in constant time, as the push endpoint does with the header of
    /// a request. A transmitter that does not return the header, as it is a secret, leaves that
    /// open, and the stream does not satisfy a request that names one: a header that was changed
    /// since the stream was created would otherwise never reach the transmitter. The same holds
    /// for the [additional properties](SsfStreamRequest::additional_properties) of the request
    /// and of its delivery: each has to be there with the value that is asked for, numbers
    /// compared as JSON numbers (`10` is `10.0`), and a transmitter that does not return one, or
    /// returns `null`, leaves the stream unsatisfied. The description is not compared.
    ///
    /// What the request does not name is not compared.
    pub fn satisfies(&self, request: &SsfStreamRequest) -> bool {
        if let Some(requested) = request.requested_delivery() {
            let delivery = self.delivery();
            if !requested.has_same_target_as(delivery.as_ref()) {
                return false;
            }
            // a secret: compared without saying how much of it is the same by the time it takes
            if let Some(header) = requested.authorization_header()
                && !same_secret(
                    header,
                    delivery.as_ref().and_then(SsfStreamDelivery::authorization_header),
                )
            {
                return false;
            }
            let returned = object_member(&self.claims, "delivery");
            if !holds(returned, requested.additional_properties()) {
                return false;
            }
        }
        if !holds(Some(&self.claims), request.additional_properties()) {
            return false;
        }
        match request.requested_events() {
            Some(events) => event_type_set(events) == event_type_set(&self.events_requested()),
            None => true,
        }
    }

    /// Compares the members a transmitter supplies that the given claims hold with the ones of
    /// this configuration: `iss`, `aud`, `events_supported` and `events_delivered`. A receiver
    /// may send them back with an update or replace, but they have to match (SSF 1.0, sections
    /// 8.1.1.3 and 8.1.1.4). Returns the name of the first member that does not match, `None` if
    /// all do.
    pub fn mismatch_of_transmitter_supplied(&self, claims: &Map<String, Value>) -> Option<&'static str> {
        let other = Self::new(claims.clone());
        if claims.contains_key("iss") && self.issuer() != other.issuer() {
            return Some("iss");
        }
        if claims.contains_key("aud") && self.audience() != other.audience() {
            return Some("aud");
        }
        if claims.contains_key("events_supported") && self.events_supported() != other.events_supported() {
            return Some("events_supported");
        }
        if claims.contains_key("events_delivered") && self.events_delivered() != other.events_delivered() {
            return Some("events_delivered");
        }
        None
    }
}

/// Without the `Authorization` header of the delivery, which is a secret, and without members
/// the specification does not define, which may be secrets too.
impl std::fmt::Debug for SsfStreamConfiguration {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsfStreamConfiguration")
            .field("stream_id", &self.stream_id())
            .field("issuer", &self.issuer())
            .field("audience", &self.audience())
            .field("delivery", &self.delivery())
            .field("events_delivered", &self.events_delivered())
            .finish()
    }
}

/// Whether the members hold each of the expected ones with its value. What is asked for is never
/// `null`, so a member the transmitter leaves out or returns as `null` is another value.
/// Whether a secret is the one that is expected, in constant time for two of the same length.
fn same_secret(expected: &str, actual: Option<&str>) -> bool {
    actual.is_some_and(|actual| bool::from(expected.as_bytes().ct_eq(actual.as_bytes())))
}

fn holds(members: Option<&Map<String, Value>>, expected: &Map<String, Value>) -> bool {
    expected.iter().all(|(name, value)| {
        members
            .and_then(|members| members.get(name))
            .is_some_and(|actual| same_json(value, actual))
    })
}

/// Whether two values are the same in JSON: a number that was sent as `10` may come back as
/// `10.0`.
fn same_json(expected: &Value, actual: &Value) -> bool {
    match (expected, actual) {
        (Value::Number(first), Value::Number(second)) => {
            if let (Some(first), Some(second)) = (first.as_i64(), second.as_i64()) {
                return first == second;
            }
            if let (Some(first), Some(second)) = (first.as_u64(), second.as_u64()) {
                return first == second;
            }
            first.as_f64() == second.as_f64()
        }
        (Value::Object(first), Value::Object(second)) => {
            first.len() == second.len()
                && first
                    .iter()
                    .all(|(name, value)| second.get(name).is_some_and(|other| same_json(value, other)))
        }
        (Value::Array(first), Value::Array(second)) => {
            first.len() == second.len() && first.iter().zip(second).all(|(one, other)| same_json(one, other))
        }
        _ => expected == actual,
    }
}

fn event_type_set(event_types: &[String]) -> BTreeSet<String> {
    event_types
        .iter()
        .map(|event_type| event_types::resolve(event_type))
        .collect()
}

/// Builds the configuration of a stream from the request of a receiver and what the transmitter
/// supplies.
#[derive(Debug, Clone)]
pub struct SsfStreamConfigurationBuilder {
    request: SsfStreamRequest,
    stream_id: String,
    issuer: String,
    audience: Vec<String>,
    events_supported: Vec<String>,
    events_delivered: Option<Vec<String>>,
    delivery: SsfStreamDelivery,
    min_verification_interval: Option<Duration>,
    inactivity_timeout: Option<Duration>,
}

impl SsfStreamConfigurationBuilder {
    /// The identifier of the stream. Required.
    pub fn stream_id(mut self, stream_id: &str) -> Self {
        self.stream_id = stream_id.to_owned();
        self
    }

    /// The issuer of the transmitter. Required.
    pub fn issuer(mut self, issuer: &str) -> Self {
        self.issuer = issuer.to_owned();
        self
    }

    /// The audiences of the SETs of the stream.
    pub fn audience<S: AsRef<str>>(mut self, audience: &[S]) -> Self {
        self.audience = audience.iter().map(|aud| aud.as_ref().to_owned()).collect();
        self
    }

    /// The event types the transmitter can send (alias or URI).
    pub fn events_supported<S: AsRef<str>>(mut self, events_supported: &[S]) -> Self {
        self.events_supported = resolved_once(events_supported);
        self
    }

    /// The event types the stream delivers (alias or URI). By default those of the requested
    /// ones the transmitter supports, and all it supports for a request that names none.
    pub fn events_delivered<S: AsRef<str>>(mut self, events_delivered: &[S]) -> Self {
        self.events_delivered = Some(resolved_once(events_delivered));
        self
    }

    /// The delivery of the stream, in place of the one the receiver asked for: with the poll
    /// endpoint of the transmitter. By default what the receiver asked for, polling if it did
    /// not say.
    pub fn delivery(mut self, delivery: SsfStreamDelivery) -> Self {
        self.delivery = delivery;
        self
    }

    /// How long a receiver has to wait between two verification requests.
    pub fn min_verification_interval(mut self, interval: Option<Duration>) -> Self {
        self.min_verification_interval = interval;
        self
    }

    /// After how long without activity of the receiver the stream may be paused, disabled or
    /// deleted.
    pub fn inactivity_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.inactivity_timeout = timeout;
        self
    }

    /// The configuration as the transmitter returns it, `None` without a stream id or an
    /// issuer. The `Authorization` header of a push delivery is a secret of the receiver and
    /// left out; the transmitter keeps it with the request.
    pub fn build(self) -> Option<SsfStreamConfiguration> {
        if self.stream_id.trim().is_empty() || self.issuer.trim().is_empty() {
            return None;
        }
        let strings = |values: &[String]| Value::Array(values.iter().cloned().map(Value::String).collect());
        let requested = self.request.requested_events();
        let delivered = match (&self.events_delivered, requested) {
            (Some(delivered), _) => delivered.clone(),
            (None, Some(requested)) => requested
                .iter()
                .filter(|event_type| self.events_supported.contains(event_type))
                .cloned()
                .collect(),
            (None, None) => self.events_supported.clone(),
        };
        let mut claims = Map::new();
        claims.insert("stream_id".to_owned(), Value::String(self.stream_id));
        claims.insert("iss".to_owned(), Value::String(self.issuer));
        claims.insert("aud".to_owned(), strings(&self.audience));
        claims.insert(
            "delivery".to_owned(),
            Value::Object(self.delivery.without_authorization_header().claims()),
        );
        claims.insert("events_supported".to_owned(), strings(&self.events_supported));
        if let Some(requested) = requested {
            claims.insert("events_requested".to_owned(), strings(requested));
        }
        claims.insert("events_delivered".to_owned(), strings(&delivered));
        if let Some(description) = self.request.requested_description() {
            claims.insert("description".to_owned(), Value::String(description.to_owned()));
        }
        if let Some(interval) = self.min_verification_interval {
            claims.insert("min_verification_interval".to_owned(), interval.as_secs().into());
        }
        if let Some(timeout) = self.inactivity_timeout {
            claims.insert("inactivity_timeout".to_owned(), timeout.as_secs().into());
        }
        Some(SsfStreamConfiguration::new(claims))
    }
}

fn resolved_once<S: AsRef<str>>(event_types: &[S]) -> Vec<String> {
    let mut resolved: Vec<String> = Vec::new();
    for event_type in event_types {
        let uri = event_types::resolve(event_type.as_ref());
        if !resolved.contains(&uri) {
            resolved.push(uri);
        }
    }
    resolved
}

/// The values the status of an event stream has in SSF 1.0, section 8.1.2. The
/// [status](SsfStreamStatus::status) itself is text, as a receiver reads it from its transmitter
/// and has to be able to tell what it read; this is that text as one of the values the
/// specification defines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SsfStreamState {
    /// The transmitter transmits events over the stream.
    Enabled,
    /// The transmitter transmits no events over the stream and holds them for when it is enabled
    /// again.
    Paused,
    /// The transmitter transmits no events over the stream and holds none.
    Disabled,
}

impl SsfStreamState {
    /// The states, in the order of the specification.
    pub const ALL: [Self; 3] = [Self::Enabled, Self::Paused, Self::Disabled];

    /// The value as a stream status carries it: `enabled`, `paused` or `disabled`.
    pub fn value(self) -> &'static str {
        match self {
            Self::Enabled => SsfStreamStatus::ENABLED,
            Self::Paused => SsfStreamStatus::PAUSED,
            Self::Disabled => SsfStreamStatus::DISABLED,
        }
    }

    /// The state of that name, `None` if it is none of SSF 1.0. The names are case-sensitive, as
    /// the specification writes them.
    pub fn from_status(status: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|state| state.value() == status)
    }
}

impl std::fmt::Display for SsfStreamState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.value())
    }
}

/// The status of an event stream (SSF 1.0, section 8.1.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfStreamStatus {
    /// The identifier of the stream.
    pub stream_id: String,
    /// `enabled`, `paused` or `disabled`; text, so that a receiver can tell what its transmitter
    /// said also when it is none of the three. See [`state`](Self::state).
    pub status: String,
    /// Why the stream has that status.
    pub reason: Option<String>,
}

impl SsfStreamStatus {
    /// The stream delivers events.
    pub const ENABLED: &'static str = "enabled";
    /// The stream holds events back and delivers them when enabled again.
    pub const PAUSED: &'static str = "paused";
    /// The stream delivers no events and drops them.
    pub const DISABLED: &'static str = "disabled";

    /// A status of one of the states of SSF 1.0.
    pub fn of(stream_id: &str, state: SsfStreamState, reason: Option<&str>) -> Self {
        Self {
            stream_id: stream_id.to_owned(),
            status: state.value().to_owned(),
            reason: reason.map(str::to_owned),
        }
    }

    /// The status a response of the status endpoint says (SSF 1.0, section 8.1.2.1). Each member
    /// is read if it is a string and is empty or `None` otherwise; nothing is checked, a status
    /// that is none of the specification included, see [`state`](Self::state).
    pub fn from_claims(claims: &Map<String, Value>) -> Self {
        let string = |name: &str| claims.get(name).and_then(Value::as_str).map(str::to_owned);
        Self {
            stream_id: string("stream_id").unwrap_or_default(),
            status: string("status").unwrap_or_default(),
            reason: string("reason"),
        }
    }

    /// The status as the members of a response of the status endpoint, the mirror of
    /// [`from_claims`](Self::from_claims): `stream_id` and `status`, and `reason` if there is
    /// one.
    pub fn claims(&self) -> Map<String, Value> {
        let mut claims = Map::new();
        claims.insert("stream_id".to_owned(), Value::String(self.stream_id.clone()));
        claims.insert("status".to_owned(), Value::String(self.status.clone()));
        if let Some(reason) = &self.reason {
            claims.insert("reason".to_owned(), Value::String(reason.clone()));
        }
        claims
    }

    /// The status as one of the values of SSF 1.0, `None` if it is none of them.
    pub fn state(&self) -> Option<SsfStreamState> {
        SsfStreamState::from_status(&self.status)
    }

    /// Whether the transmitter transmits events over the stream.
    pub fn is_enabled(&self) -> bool {
        self.state() == Some(SsfStreamState::Enabled)
    }

    /// Whether the transmitter holds the events of the stream back.
    pub fn is_paused(&self) -> bool {
        self.state() == Some(SsfStreamState::Paused)
    }

    /// Whether the transmitter transmits no events over the stream and holds none.
    pub fn is_disabled(&self) -> bool {
        self.state() == Some(SsfStreamState::Disabled)
    }
}

/// An event about a stream itself: the verification event (SSF 1.0, section 8.1.4.1) or the
/// stream updated event (section 8.1.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfStreamEvent {
    event_type: String,
    payload: Map<String, Value>,
}

impl SsfStreamEvent {
    /// The event of an event type URI or alias, `None` if the event type is neither the
    /// verification nor the stream updated event.
    pub fn of(event_type: &str, payload: Option<&Map<String, Value>>) -> Option<Self> {
        let event_type = event_types::resolve(event_type);
        (event_type == event_types::SSF_STREAM_VERIFICATION || event_type == event_types::SSF_STREAM_UPDATED).then(
            || Self {
                event_type,
                payload: payload.cloned().unwrap_or_default(),
            },
        )
    }

    /// A verification event with the state the receiver asked for, `None` for one the
    /// transmitter sends on its own.
    pub fn verification(state: Option<&str>) -> Self {
        let mut payload = Map::new();
        if let Some(state) = state {
            payload.insert("state".to_owned(), Value::String(state.to_owned()));
        }
        Self {
            event_type: event_types::SSF_STREAM_VERIFICATION.to_owned(),
            payload,
        }
    }

    /// A stream updated event: the status the stream has now and why.
    pub fn updated(state: SsfStreamState, reason: Option<&str>) -> Self {
        let mut payload = Map::new();
        payload.insert("status".to_owned(), Value::String(state.value().to_owned()));
        if let Some(reason) = reason {
            payload.insert("reason".to_owned(), Value::String(reason.to_owned()));
        }
        Self {
            event_type: event_types::SSF_STREAM_UPDATED.to_owned(),
            payload,
        }
    }

    /// The events about the stream of a SET, in the order of its `events` claim.
    pub fn in_token(event_token: &SsfEventToken) -> Vec<Self> {
        event_token
            .events()
            .iter()
            .filter_map(|(event_type, payload)| Self::of(event_type, payload.as_object()))
            .collect()
    }

    /// Whether this is the verification event.
    pub fn is_verification(&self) -> bool {
        self.event_type == event_types::SSF_STREAM_VERIFICATION
    }

    /// Whether this is the stream updated event.
    pub fn is_updated(&self) -> bool {
        self.event_type == event_types::SSF_STREAM_UPDATED
    }

    /// The `state` of a verification event, `None` if it has none.
    pub fn state(&self) -> Option<&str> {
        self.payload.get("state").and_then(Value::as_str)
    }

    /// The `status` of a stream updated event, as text.
    pub fn status(&self) -> Option<&str> {
        self.payload.get("status").and_then(Value::as_str)
    }

    /// The `reason` of a stream updated event.
    pub fn reason(&self) -> Option<&str> {
        self.payload.get("reason").and_then(Value::as_str)
    }
}

impl SsfEvent for SsfStreamEvent {
    fn event_type(&self) -> &str {
        &self.event_type
    }

    fn payload(&self) -> &Map<String, Value> {
        &self.payload
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn object(value: Value) -> Map<String, Value> {
        value.as_object().unwrap().clone()
    }

    fn url(text: &str) -> Url {
        Url::parse(text).unwrap()
    }

    fn parse_error(claims: Value) -> SsfStreamRequestError {
        SsfStreamRequest::parse(&object(claims)).unwrap_err()
    }

    #[test]
    fn strict_parser_names_the_member_it_refuses() {
        assert_eq!(parse_error(json!({ "delivery": "push" })).member(), "delivery");
        assert_eq!(parse_error(json!({ "delivery": {} })).member(), "delivery.method");
        assert_eq!(
            parse_error(json!({ "delivery": { "method": " " } })).member(),
            "delivery.method"
        );
        assert_eq!(
            parse_error(json!({ "delivery": { "method": 1 } })).member(),
            "delivery.method"
        );
        // push without an endpoint, by the name of SSF 1.0 and by the one of the drafts
        for method in [SsfDeliveryMethod::Push.uri(), SsfDeliveryMethod::Push.legacy_uri()] {
            let error = parse_error(json!({ "delivery": { "method": method } }));
            assert_eq!(error.member(), "delivery.endpoint_url");
            assert_eq!(error.to_string(), "delivery.endpoint_url is required for push delivery");
            // null is a member that is not there
            let error = parse_error(json!({ "delivery": { "method": method, "endpoint_url": null } }));
            assert_eq!(error.member(), "delivery.endpoint_url");
        }
        for endpoint in [
            json!("/relative"),
            json!("not a url"),
            json!(1),
            json!("mailto:a@b.example"),
            json!(""),
        ] {
            let error = parse_error(
                json!({ "delivery": { "method": SsfDeliveryMethod::Push.uri(), "endpoint_url": endpoint } }),
            );
            assert_eq!(error.member(), "delivery.endpoint_url", "{endpoint}");
        }
        let header = json!({ "delivery": {
            "method": SsfDeliveryMethod::Push.uri(), "endpoint_url": "https://rx.example/push", "authorization_header": 1 } });
        assert_eq!(parse_error(header).member(), "delivery.authorization_header");
        assert_eq!(
            parse_error(json!({ "events_requested": "CaepSessionRevoked" })).member(),
            "events_requested"
        );
        assert_eq!(
            parse_error(json!({ "events_requested": ["a", 1] })).member(),
            "events_requested"
        );
        assert_eq!(parse_error(json!({ "description": 1 })).member(), "description");
    }

    #[test]
    fn strict_parser_reads_what_a_receiver_supplies() {
        let request = SsfStreamRequest::parse(&object(json!({
            "delivery": { "method": SsfDeliveryMethod::Push.uri(), "endpoint_url": "https://rx.example",
                "authorization_header": "Bearer s3cr3t", "vendor_option": true },
            "events_requested": ["CaepSessionRevoked", event_types::CAEP_SESSION_REVOKED, "https://events.example/x"],
            "description": "mine",
            // supplied by the transmitter, and members of nobody: not read
            "iss": "https://tx.example", "stream_id": "s-1", "vendor": 1
        })))
        .unwrap();
        let delivery = request.requested_delivery().unwrap();
        assert!(delivery.is_push());
        assert_eq!(delivery.authorization_header(), Some("Bearer s3cr3t"));
        // the endpoint goes back as it came, not as a URL parser writes it
        assert_eq!(delivery.claims()["endpoint_url"], "https://rx.example");
        assert_eq!(delivery.endpoint_url().unwrap().as_str(), "https://rx.example/");
        assert!(delivery.additional_properties().is_empty());
        assert_eq!(
            request.requested_events().unwrap(),
            [event_types::CAEP_SESSION_REVOKED, "https://events.example/x"]
        );
        assert_eq!(request.requested_description(), Some("mine"));
        assert!(request.additional_properties().is_empty());

        // nothing named: nothing asked for, which is not the same as no events
        let empty = SsfStreamRequest::parse(&Map::new()).unwrap();
        assert!(empty.requested_delivery().is_none());
        assert!(empty.requested_events().is_none());
        assert!(empty.claims().is_empty());
        let none = SsfStreamRequest::parse(&object(json!({ "events_requested": [], "delivery": null }))).unwrap();
        assert_eq!(none.requested_events(), Some(&[][..]));
        assert!(none.requested_delivery().is_none());
        // a poll delivery needs no endpoint
        let poll = SsfStreamRequest::parse(&object(
            json!({ "delivery": { "method": SsfDeliveryMethod::Poll.uri() } }),
        ));
        assert!(poll.unwrap().requested_delivery().unwrap().is_poll());
    }

    #[test]
    fn push_request_names_the_endpoint_header_and_events() {
        let request = SsfStreamRequest::push(
            &url("https://app.example/ssf/push"),
            Some("Bearer s3cr3t"),
            &[
                "CaepSessionRevoked".to_owned(),
                event_types::CAEP_CREDENTIAL_CHANGE.to_owned(),
            ],
            Some("my stream"),
        )
        .unwrap();
        let claims = request.claims();
        assert_eq!(claims["delivery"]["method"], "urn:ietf:rfc:8935");
        assert_eq!(claims["delivery"]["endpoint_url"], "https://app.example/ssf/push");
        assert_eq!(claims["delivery"]["authorization_header"], "Bearer s3cr3t");
        assert_eq!(
            claims["events_requested"],
            json!([event_types::CAEP_SESSION_REVOKED, event_types::CAEP_CREDENTIAL_CHANGE])
        );
        assert_eq!(claims["description"], "my stream");
        // the header is a secret
        assert!(!format!("{request:?}").contains("s3cr3t"));
        #[allow(deprecated)]
        let configuration =
            SsfStreamConfiguration::push(&url("https://app.example/ssf/push"), Some("Bearer s3cr3t"), &[], None);
        assert_eq!(configuration.delivery_method(), Some("urn:ietf:rfc:8935"));
        assert!(!format!("{configuration:?}").contains("s3cr3t"));
    }

    #[test]
    fn poll_request_has_no_endpoint_until_the_transmitter_assigns_one() {
        let request = SsfStreamRequest::poll(&["CaepSessionRevoked".to_owned()], None).unwrap();
        let delivery = request.requested_delivery().unwrap();
        assert_eq!(delivery.method(), "urn:ietf:rfc:8936");
        assert!(delivery.endpoint_url().is_none());
        assert!(request.requested_description().is_none());
        assert!(!request.claims().contains_key("description"));
    }

    #[test]
    fn property_that_is_null_is_one_that_is_not_there() {
        let request = SsfStreamRequest::builder()
            .property("vendor_filter", json!({ "tenant": "a" }))
            .unwrap()
            .property("vendor_flag", true)
            .unwrap()
            .property("vendor_flag", Value::Null)
            .unwrap()
            .property("never_there", Value::Null)
            .unwrap();
        assert_eq!(request.claims(), object(json!({ "vendor_filter": { "tenant": "a" } })));
        let delivery = SsfStreamDelivery::poll()
            .with_property("vendor_batch", 10)
            .unwrap()
            .with_property("vendor_gone", "x")
            .unwrap()
            .with_property("vendor_gone", Value::Null)
            .unwrap();
        assert_eq!(
            delivery.claims(),
            object(json!({ "method": "urn:ietf:rfc:8936", "vendor_batch": 10 }))
        );
        // the names of the specification are no additional properties
        assert!(SsfStreamRequest::builder().property("delivery", 1).is_err());
        assert!(SsfStreamRequest::builder().property("events_requested", 1).is_err());
        assert!(SsfStreamRequest::builder().property(" ", 1).is_err());
        assert!(SsfStreamDelivery::poll().with_property("method", "x").is_err());
        assert!(
            SsfStreamDelivery::poll()
                .with_property("authorization_header", "x")
                .is_err()
        );
        // names only, the values may be secrets
        let secret = SsfStreamRequest::builder()
            .property("vendor_secret", "hunter2")
            .unwrap();
        assert!(!format!("{secret:?}").contains("hunter2"));
    }

    #[test]
    fn stream_configuration_reads_what_the_transmitter_returns() {
        let stream = SsfStreamConfiguration::new(object(json!({
            "stream_id": "s-1", "iss": "https://t.example", "aud": "receiver/s-1",
            "events_supported": ["a", "b"], "events_requested": ["a"], "events_delivered": ["a"],
            "delivery": { "method": "urn:ietf:rfc:8936", "endpoint_url": "https://t.example/poll" },
            "min_verification_interval": 60, "inactivity_timeout": -1
        })));
        assert_eq!(stream.stream_id(), Some("s-1"));
        assert_eq!(stream.issuer(), Some("https://t.example"));
        assert_eq!(stream.audience(), ["receiver/s-1"]);
        assert_eq!(stream.events_supported(), ["a", "b"]);
        assert_eq!(stream.events_delivered(), ["a"]);
        assert_eq!(
            stream.delivery_endpoint_url().unwrap().as_str(),
            "https://t.example/poll"
        );
        assert_eq!(stream.min_verification_interval(), Some(Duration::from_secs(60)));
        assert_eq!(stream.inactivity_timeout(), None);
        assert_eq!(stream.request().requested_events().unwrap(), ["a"]);
        let list_aud = SsfStreamConfiguration::new(object(json!({ "aud": ["x", "y"] })));
        assert_eq!(list_aud.audience(), ["x", "y"]);
        assert!(SsfStreamConfiguration::default().audience().is_empty());
        // an endpoint that is no URL is none
        let broken = SsfStreamConfiguration::new(object(
            json!({ "delivery": { "method": "urn:ietf:rfc:8936", "endpoint_url": "not a url" } }),
        ));
        assert_eq!(broken.delivery_method(), Some("urn:ietf:rfc:8936"));
        assert!(broken.delivery_endpoint_url().is_none());
    }

    #[test]
    fn legacy_delivery_method_names_are_push_and_poll() {
        let push = "https://schemas.openid.net/secevent/risc/delivery-method/push";
        let poll = "https://schemas.openid.net/secevent/risc/delivery-method/poll";
        assert_eq!(SsfDeliveryMethod::from_uri(push), Some(SsfDeliveryMethod::Push));
        assert_eq!(SsfDeliveryMethod::from_uri(poll), Some(SsfDeliveryMethod::Poll));
        assert_eq!(SsfDeliveryMethod::Push.legacy_uri(), push);
        assert_eq!(SsfDeliveryMethod::from_uri("urn:example:other"), None);
        let delivery = SsfStreamDelivery::from(Some(&json!({ "method": poll }))).unwrap();
        assert!(delivery.is_poll() && !delivery.is_push());
        assert!(delivery.has_legacy_method());
        assert!(!SsfStreamDelivery::poll().has_legacy_method());
        let other = SsfStreamDelivery::from(Some(&json!({ "method": "urn:example:other" }))).unwrap();
        assert!(!other.is_poll() && !other.is_push() && other.delivery_method().is_none());
    }

    fn returned(delivery: Value, extra: Value) -> SsfStreamConfiguration {
        let mut claims = object(json!({
            "stream_id": "s-1", "iss": "https://t.example",
            "events_requested": [event_types::CAEP_SESSION_REVOKED],
            "delivery": delivery
        }));
        claims.extend(object(extra));
        SsfStreamConfiguration::new(claims)
    }

    #[test]
    fn stream_does_not_satisfy_a_request_that_asks_for_something_else() {
        let events = ["CaepSessionRevoked".to_owned()];
        let endpoint = url("https://rx.example/push");
        let push = json!({ "method": "urn:ietf:rfc:8935", "endpoint_url": "https://rx.example/push" });
        let stream = returned(push.clone(), json!({}));
        // another endpoint, another method, other events
        assert!(
            !stream.satisfies(&SsfStreamRequest::push(&url("https://rx.example/other"), None, &events, None).unwrap())
        );
        assert!(!stream.satisfies(&SsfStreamRequest::poll(&events, None).unwrap()));
        assert!(!stream.satisfies(&SsfStreamRequest::push(&endpoint, None, &[], None).unwrap()));
        assert!(
            !stream.satisfies(
                &SsfStreamRequest::push(&endpoint, None, &["CaepCredentialChange".to_owned()], None).unwrap()
            )
        );
        // a header the transmitter does not return leaves it open
        assert!(!stream.satisfies(&SsfStreamRequest::push(&endpoint, Some("Bearer a"), &events, None).unwrap()));
        let with_header = returned(
            json!({ "method": "urn:ietf:rfc:8935", "endpoint_url": "https://rx.example/push", "authorization_header": "Bearer b" }),
            json!({}),
        );
        assert!(!with_header.satisfies(&SsfStreamRequest::push(&endpoint, Some("Bearer a"), &events, None).unwrap()));
        assert!(with_header.satisfies(&SsfStreamRequest::push(&endpoint, Some("Bearer b"), &events, None).unwrap()));
        // or sends another one than the receiver asks for, of the same length or not
        let authorized = returned(
            json!({ "method": "urn:ietf:rfc:8935", "endpoint_url": "https://rx.example/push", "authorization_header": "Bearer secret" }),
            json!({}),
        );
        for other in ["Bearer secreT", "Bearer secret2", "Bearer", "Bearer s\u{e9}cret"] {
            assert!(
                !authorized.satisfies(&SsfStreamRequest::push(&endpoint, Some(other), &events, None).unwrap()),
                "{other}"
            );
        }
        assert!(
            authorized.satisfies(&SsfStreamRequest::push(&endpoint, Some("Bearer secret"), &events, None).unwrap())
        );
        // a stream without a delivery satisfies no request that names one
        let bare = SsfStreamConfiguration::new(object(json!({ "stream_id": "s-1" })));
        assert!(!bare.satisfies(&SsfStreamRequest::poll(&[], None).unwrap()));

        // what is asked for and there
        assert!(stream.satisfies(&SsfStreamRequest::push(&endpoint, None, &events, Some("not compared")).unwrap()));
        assert!(stream.satisfies(&SsfStreamRequest::builder()));
        // the poll endpoint is the transmitter's
        let polled = returned(
            json!({ "method": "urn:ietf:rfc:8936", "endpoint_url": "https://t.example/poll/1" }),
            json!({}),
        );
        assert!(polled.satisfies(&SsfStreamRequest::poll(&events, None).unwrap()));
    }

    #[test]
    fn additional_properties_are_compared_as_json() {
        let events = ["CaepSessionRevoked".to_owned()];
        let request = |name: &str, value: Value| {
            SsfStreamRequest::poll(&events, None)
                .unwrap()
                .property(name, value)
                .unwrap()
        };
        let poll = json!({ "method": "urn:ietf:rfc:8936" });
        // not returned, returned as null, returned with another value
        assert!(!returned(poll.clone(), json!({})).satisfies(&request("vendor_batch", json!(10))));
        assert!(
            !returned(poll.clone(), json!({ "vendor_batch": null })).satisfies(&request("vendor_batch", json!(10)))
        );
        assert!(!returned(poll.clone(), json!({ "vendor_batch": 11 })).satisfies(&request("vendor_batch", json!(10))));
        assert!(
            !returned(poll.clone(), json!({ "vendor_batch": "10" })).satisfies(&request("vendor_batch", json!(10)))
        );
        assert!(
            !returned(poll.clone(), json!({ "vendor": { "a": 1, "b": 2 } }))
                .satisfies(&request("vendor", json!({ "a": 1 })))
        );
        assert!(!returned(poll.clone(), json!({ "vendor": [1, 2] })).satisfies(&request("vendor", json!([2, 1]))));
        // numbers as JSON numbers, also inside of objects and arrays
        assert!(returned(poll.clone(), json!({ "vendor_batch": 10.0 })).satisfies(&request("vendor_batch", json!(10))));
        assert!(returned(poll.clone(), json!({ "vendor_batch": 10 })).satisfies(&request("vendor_batch", json!(10.0))));
        assert!(
            returned(poll.clone(), json!({ "vendor": { "n": [1.0, { "m": 2 }] } }))
                .satisfies(&request("vendor", json!({ "n": [1, { "m": 2.0 }] })))
        );
        assert!(
            returned(poll.clone(), json!({ "vendor": 18446744073709551615u64 }))
                .satisfies(&request("vendor", json!(18446744073709551615u64)))
        );
        // what the transmitter has besides is not compared
        assert!(
            returned(poll.clone(), json!({ "vendor_other": 1 }))
                .satisfies(&SsfStreamRequest::poll(&events, None).unwrap())
        );

        // on the delivery
        let delivery = |value: Value| {
            SsfStreamRequest::builder()
                .delivery(SsfStreamDelivery::poll().with_property("vendor_hold", value).unwrap())
                .events_requested(&events)
                .unwrap()
        };
        assert!(!returned(poll.clone(), json!({})).satisfies(&delivery(json!(30))));
        assert!(!returned(poll.clone(), json!({ "vendor_hold": 30 })).satisfies(&delivery(json!(30))));
        let held = json!({ "method": "urn:ietf:rfc:8936", "vendor_hold": 30.0 });
        assert!(returned(held.clone(), json!({})).satisfies(&delivery(json!(30))));
        assert!(!returned(held, json!({})).satisfies(&delivery(json!(31))));
        // a property of null asks for nothing
        assert!(returned(poll, json!({})).satisfies(&delivery(Value::Null)));
    }

    #[test]
    fn transmitter_builds_the_configuration_of_a_request() {
        let request = SsfStreamRequest::push(
            &url("https://rx.example/push"),
            Some("Bearer s3cr3t"),
            &["CaepSessionRevoked".to_owned(), "RiscAccountDisabled".to_owned()],
            Some("mine"),
        )
        .unwrap();
        let stream = SsfStreamConfiguration::builder(request.clone())
            .stream_id("s-1")
            .issuer("https://tx.example")
            .audience(&["rx"])
            .events_supported(&["CaepSessionRevoked", "CaepCredentialChange", "CaepSessionRevoked"])
            .min_verification_interval(Some(Duration::from_secs(60)))
            .build()
            .unwrap();
        assert_eq!(stream.stream_id(), Some("s-1"));
        assert_eq!(stream.audience(), ["rx"]);
        assert_eq!(
            stream.events_supported(),
            [event_types::CAEP_SESSION_REVOKED, event_types::CAEP_CREDENTIAL_CHANGE]
        );
        // of the requested ones, those the transmitter supports
        assert_eq!(stream.events_delivered(), [event_types::CAEP_SESSION_REVOKED]);
        assert_eq!(stream.events_requested().len(), 2);
        assert_eq!(stream.description(), Some("mine"));
        assert_eq!(stream.min_verification_interval(), Some(Duration::from_secs(60)));
        // the header is the receiver's secret and not returned
        assert!(
            !stream.claims()["delivery"]
                .as_object()
                .unwrap()
                .contains_key("authorization_header")
        );
        assert!(!stream.satisfies(&request));
        // a request that names no events gets all, and one without a delivery polls
        let all = SsfStreamConfiguration::builder(SsfStreamRequest::builder())
            .stream_id("s-2")
            .issuer("https://tx.example")
            .events_supported(&["CaepSessionRevoked"])
            .build()
            .unwrap();
        assert_eq!(all.events_delivered(), [event_types::CAEP_SESSION_REVOKED]);
        assert!(all.delivery().unwrap().is_poll());
        assert!(!all.claims().contains_key("events_requested"));
        assert!(
            SsfStreamConfiguration::builder(SsfStreamRequest::builder())
                .build()
                .is_none()
        );

        assert_eq!(
            stream.mismatch_of_transmitter_supplied(&object(json!({ "iss": "https://other.example" }))),
            Some("iss")
        );
        assert_eq!(
            stream.mismatch_of_transmitter_supplied(&object(json!({ "aud": ["other"] }))),
            Some("aud")
        );
        assert_eq!(
            stream.mismatch_of_transmitter_supplied(&object(json!({ "events_delivered": [] }))),
            Some("events_delivered")
        );
        assert_eq!(
            stream.mismatch_of_transmitter_supplied(&object(json!({ "iss": "https://tx.example", "aud": "rx" }))),
            None
        );
    }

    #[test]
    fn update_changes_what_it_names_only() {
        let stream = SsfStreamRequest::push(
            &url("https://rx.example/push"),
            Some("Bearer a"),
            &["CaepSessionRevoked".to_owned()],
            Some("first"),
        )
        .unwrap()
        .property("vendor", 1)
        .unwrap();
        let merged = stream.merge(
            &SsfStreamRequest::builder()
                .description("second")
                .property("other", 2)
                .unwrap(),
        );
        assert_eq!(merged.requested_description(), Some("second"));
        assert_eq!(merged.requested_delivery(), stream.requested_delivery());
        assert_eq!(merged.requested_events(), stream.requested_events());
        assert_eq!(merged.additional_properties().len(), 2);
        let none = stream.merge(&SsfStreamRequest::builder().events_requested::<&str>(&[]).unwrap());
        assert_eq!(none.requested_events(), Some(&[][..]));
    }

    #[test]
    fn status_is_one_of_three_states_or_still_readable() {
        let status = SsfStreamStatus::from_claims(&object(
            json!({ "stream_id": "s-1", "status": "paused", "reason": "maintenance" }),
        ));
        assert_eq!(status.state(), Some(SsfStreamState::Paused));
        assert!(status.is_paused() && !status.is_enabled() && !status.is_disabled());
        assert_eq!(SsfStreamStatus::from_claims(&status.claims()), status);
        // a status that is none of the three is still text
        let other = SsfStreamStatus::from_claims(&object(json!({ "stream_id": "s-1", "status": "Enabled" })));
        assert_eq!(other.status, "Enabled");
        assert_eq!(other.state(), None);
        assert!(!other.is_enabled() && !other.is_paused() && !other.is_disabled());
        assert!(!other.claims().contains_key("reason"));
        let nothing = SsfStreamStatus::from_claims(&object(json!({ "status": 1 })));
        assert_eq!(nothing.status, "");
        assert_eq!(nothing.state(), None);
        assert_eq!(
            SsfStreamState::ALL.map(SsfStreamState::value),
            ["enabled", "paused", "disabled"]
        );
        assert_eq!(
            SsfStreamStatus::of("s", SsfStreamState::Disabled, None).status,
            "disabled"
        );
    }

    #[test]
    fn stream_events_are_verification_and_stream_updated() {
        let verification = SsfStreamEvent::verification(Some("state-1"));
        assert!(verification.is_verification());
        assert_eq!(verification.state(), Some("state-1"));
        assert!(SsfStreamEvent::verification(None).payload().is_empty());
        let updated = SsfStreamEvent::updated(SsfStreamState::Paused, Some("maintenance"));
        assert!(updated.is_updated());
        assert_eq!(updated.status(), Some("paused"));
        assert_eq!(updated.reason(), Some("maintenance"));
        assert_eq!(updated.alias().as_deref(), Some("SsfStreamUpdated"));
        assert!(SsfStreamEvent::of("CaepSessionRevoked", None).is_none());
    }

    #[test]
    fn name_of_an_event_family_asks_for_all_its_event_types_and_is_no_event_type_from_a_peer() {
        use crate::event_types::SsfEventFamily;
        // a family nobody named event types of would ask for nothing
        SsfEventFamily::register("stream-request-empty", "urn:example:stream-request-empty:").unwrap();
        let error = SsfStreamRequest::builder()
            .events_requested(&["stream-request-empty"])
            .unwrap_err();
        assert_eq!(error.member(), "events_requested");
        assert!(error.to_string().contains("stream-request-empty"), "{error}");
        assert!(SsfStreamRequest::poll(&["stream-request-empty".to_owned()], None).is_err());

        // what an application asks for
        let request = SsfStreamRequest::builder()
            .events_requested(&["risc", "CaepSessionRevoked"])
            .unwrap();
        let requested = request.requested_events().unwrap();
        for event_type in event_types::event_types_of(&SsfEventFamily::RISC) {
            assert!(requested.contains(&event_type), "{event_type}");
        }
        assert!(requested.contains(&event_types::CAEP_SESSION_REVOKED.to_owned()));
        assert!(!requested.contains(&"risc".to_owned()));

        // what a peer sent is event types: the name of a family is not expanded
        let claims = json!({
            "delivery": { "method": SsfDeliveryMethod::Poll.uri() },
            "events_requested": ["risc", "CaepSessionRevoked"],
        });
        let claims = claims.as_object().unwrap();
        let as_sent = ["risc", event_types::CAEP_SESSION_REVOKED];
        assert_eq!(
            SsfStreamRequest::parse(claims).unwrap().requested_events().unwrap(),
            as_sent
        );
        assert_eq!(SsfStreamRequest::from(claims).requested_events().unwrap(), as_sent);
        #[allow(deprecated)]
        let configuration = SsfStreamConfiguration::poll(&["risc".to_owned()], None);
        assert_eq!(configuration.events_requested(), ["risc"]);
    }

    /// A push is authorized with the authorization_header of the stream (SSF 1.0, section
    /// 6.1.1). A password in the URL of the push endpoint is refused, from a receiver and where
    /// an application builds the request.
    #[test]
    fn push_endpoint_with_user_information_is_refused() {
        let secret = Url::parse("https://user:pw0rd@receiver.example/push").unwrap();
        let refused = |error: SsfStreamRequestError| {
            assert_eq!(error.member(), "delivery.endpoint_url");
            assert!(error.to_string().contains("user information"), "{error}");
            assert!(!error.to_string().contains("pw0rd"), "{error}");
        };
        for written in [
            "https://user:pw0rd@receiver.example/push",
            "https://pw0rd@receiver.example/push",
            // no user information for a parser, and written all the same
            "https://@receiver.example/push",
        ] {
            refused(
                SsfStreamDelivery::parse(&json!({ "method": SsfDeliveryMethod::Push.uri(), "endpoint_url": written }))
                    .unwrap_err(),
            );
        }
        refused(SsfStreamDelivery::push(&secret).unwrap_err());
        let plain = Url::parse("https://receiver.example/push").unwrap();
        refused(
            SsfStreamDelivery::push(&plain)
                .unwrap()
                .with_endpoint_url(Some(&secret))
                .unwrap_err(),
        );
        refused(SsfStreamRequest::push(&secret, None, &[], None).unwrap_err());
        // an @ elsewhere is none
        let path = Url::parse("https://receiver.example/push/a@b?c=d@e").unwrap();
        assert_eq!(SsfStreamDelivery::push(&path).unwrap().endpoint_url(), Some(&path));
    }

    /// What was read of a peer is the one delivery that can have user information.
    #[test]
    fn delivery_read_of_a_peer_cannot_send_user_information_in_a_request() {
        let read = SsfStreamDelivery::from(Some(&json!({
            "method": SsfDeliveryMethod::Push.uri(),
            "endpoint_url": "https://user:push-secret@receiver.example/push",
        })))
        .unwrap();
        // what a transmitter returns is read as it is
        assert!(read.endpoint_url().is_some());
        let request = SsfStreamRequest::builder().delivery(read);
        assert!(!Value::Object(request.claims()).to_string().contains("push-secret"));
        assert!(request.requested_delivery().unwrap().endpoint_url().is_none());
    }

    /// A transmitter reads the streams it keeps leniently. One of before user information was
    /// refused must not keep it from reading the others: its endpoint counts as not named, and
    /// the rest of the request is read.
    #[test]
    fn endpoint_with_user_information_counts_as_not_named_when_read_leniently() {
        let claims = json!({
            "delivery": {
                "method": SsfDeliveryMethod::Push.uri(),
                "endpoint_url": "https://user:pw0rd@receiver.example/push",
                "authorization_header": "Bearer kept",
            },
            "description": "from before",
        });
        let read = SsfStreamRequest::from(claims.as_object().unwrap());
        let delivery = read.requested_delivery().unwrap();
        assert!(delivery.is_push());
        assert!(delivery.endpoint_url().is_none());
        assert_eq!(delivery.authorization_header(), Some("Bearer kept"));
        assert_eq!(read.requested_description(), Some("from before"));
        assert!(!Value::Object(read.claims()).to_string().contains("pw0rd"));
        let configuration = SsfStreamConfiguration::new(claims.as_object().unwrap().clone());
        assert!(
            configuration
                .request()
                .requested_delivery()
                .unwrap()
                .endpoint_url()
                .is_none()
        );
    }
}
