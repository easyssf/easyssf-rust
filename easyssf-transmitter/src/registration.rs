//! What a transmitter knows of a receiver, and where that is kept.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use easyssf_core::stream::SsfStreamState;
use easyssf_core::{BoxError, SsfDeliveryMethod, SsfProfile, event_types};
use serde_json::{Map, Value};
use url::Url;

use crate::auth::SsfReceiverAccess;
use crate::patterns;

/// What a transmitter knows of a receiver besides its name, and what limits it: the client it
/// is, the audience of its SETs, the event types it may get, how they may be delivered to it and
/// where. A receiver without a registration gets what every receiver gets.
///
/// Of what the Java library has here, the propagation of a trace is not: this transmitter has
/// none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfReceiverRegistration {
    name: String,
    client_id: Option<String>,
    description: Option<String>,
    audience: Vec<String>,
    events: Option<Vec<String>>,
    delivery_methods: Option<Vec<SsfDeliveryMethod>>,
    access: SsfReceiverAccess,
    push_endpoint_patterns: Vec<String>,
    min_verification_interval: Option<Duration>,
    inactivity_timeout: Option<Duration>,
    default_stream_status: Option<SsfStreamState>,
    verify_stream_after_creation: Option<bool>,
    verification_regardless_of_status: Option<bool>,
    trace_propagation: Option<bool>,
    profile: SsfProfile,
    attributes: Map<String, Value>,
}

impl SsfReceiverRegistration {
    /// Starts the registration of the receiver of that name, which may do everything, get every
    /// event type and be delivered to in every way the transmitter offers.
    ///
    /// # Panics
    ///
    /// If the name is empty.
    pub fn builder(name: &str) -> Self {
        assert!(!name.trim().is_empty(), "name must not be empty");
        Self {
            name: name.to_owned(),
            client_id: None,
            description: None,
            audience: Vec::new(),
            events: None,
            delivery_methods: None,
            access: SsfReceiverAccess::Manage,
            push_endpoint_patterns: Vec::new(),
            min_verification_interval: None,
            inactivity_timeout: None,
            default_stream_status: None,
            verify_stream_after_creation: None,
            verification_regardless_of_status: None,
            trace_propagation: None,
            profile: SsfProfile::Ssf10,
            attributes: Map::new(),
        }
    }

    /// The profile the receiver speaks, SSF 1.0 by default. A receiver of the legacy profile
    /// ([`SsfProfile::SseCaep`]) names the delivery methods as the drafts did and gets SETs
    /// without `sub_id` and `txn`, with a `subject` in their event, where the transmitter
    /// [speaks that profile](crate::SsfTransmitterSettings::profiles) as well.
    pub fn profile(mut self, profile: SsfProfile) -> Self {
        self.profile = profile;
        self
    }

    /// The OAuth 2.0 client the receiver is: a token of that client is one of this receiver. A
    /// blank identifier is none.
    pub fn client_id(mut self, client_id: &str) -> Self {
        self.client_id = (!client_id.trim().is_empty()).then(|| client_id.to_owned());
        self
    }

    /// What the receiver is, for whoever operates the transmitter.
    pub fn description(mut self, description: &str) -> Self {
        self.description = Some(description.to_owned());
        self
    }

    /// The audience of the SETs of the receiver, in place of the one of the transmitter.
    pub fn audience<S: AsRef<str>>(mut self, audience: &[S]) -> Self {
        self.audience = audience.iter().map(|audience| audience.as_ref().to_owned()).collect();
        self
    }

    /// The event types the receiver may get, of the ones the transmitter supports: aliases,
    /// URIs, and the name of an event family for all its event types.
    ///
    /// # Errors
    ///
    /// If a family is named that has no event types known by name.
    pub fn events<S: AsRef<str>>(mut self, events: &[S]) -> Result<Self, event_types::SsfEventTypeError> {
        self.events = Some(event_types::resolve_all(events)?);
        Ok(self)
    }

    /// How SETs may be delivered to the receiver, of the methods the transmitter offers.
    pub fn delivery_methods(mut self, delivery_methods: &[SsfDeliveryMethod]) -> Self {
        let mut methods: Vec<SsfDeliveryMethod> = Vec::new();
        for method in delivery_methods {
            if !methods.contains(method) {
                methods.push(*method);
            }
        }
        self.delivery_methods = Some(methods);
        self
    }

    /// The most the receiver may do, whatever its credentials allow. Everything by default.
    pub fn access(mut self, access: SsfReceiverAccess) -> Self {
        self.access = access;
        self
    }

    /// Where the receiver may be pushed to, of the URLs the transmitter pushes to at all, as
    /// [patterns]: `https://receiver.example/ssf/*`. None, the default, for every such URL.
    ///
    /// # Errors
    ///
    /// Names the pattern that is none, or that no URL fits.
    pub fn push_endpoint_patterns<S: AsRef<str>>(mut self, patterns: &[S]) -> Result<Self, String> {
        patterns::validate(patterns)?;
        self.push_endpoint_patterns = patterns.iter().map(|pattern| pattern.as_ref().to_owned()).collect();
        Ok(self)
    }

    /// How often the receiver may ask for a verification, in place of what the transmitter says;
    /// zero for no limit.
    pub fn min_verification_interval(mut self, interval: Duration) -> Self {
        self.min_verification_interval = Some(interval);
        self
    }

    /// After how long without the receiver being seen its streams expire, in place of what the
    /// transmitter says; zero for never. Less than a second is a second.
    pub fn inactivity_timeout(mut self, timeout: Duration) -> Self {
        self.inactivity_timeout = Some(if timeout.is_zero() {
            timeout
        } else {
            timeout.max(Duration::from_secs(1))
        });
        self
    }

    /// The status the streams of the receiver start with, in place of enabled: paused for a
    /// receiver whose streams somebody enables once they are looked at, for instance.
    pub fn default_stream_status(mut self, status: SsfStreamState) -> Self {
        self.default_stream_status = Some(status);
        self
    }

    /// Whether a stream of the receiver gets a verification event when it is created, in place
    /// of what the transmitter says.
    pub fn verify_stream_after_creation(mut self, verify: bool) -> Self {
        self.verify_stream_after_creation = Some(verify);
        self
    }

    /// Whether a verification event goes to a paused or disabled stream of the receiver too, in
    /// place of what the transmitter says.
    pub fn verification_regardless_of_status(mut self, regardless: bool) -> Self {
        self.verification_regardless_of_status = Some(regardless);
        self
    }

    /// What the application keeps with the receiver; the transmitter does not look at it.
    pub fn attributes(mut self, attributes: Map<String, Value>) -> Self {
        self.attributes = attributes;
        self
    }

    /// The name of the receiver, which its streams are kept under.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The OAuth 2.0 client the receiver is, if it is one.
    pub fn registered_client_id(&self) -> Option<&str> {
        self.client_id.as_deref()
    }

    /// What the receiver is, if the registration says.
    pub fn registered_description(&self) -> Option<&str> {
        self.description.as_deref()
    }

    /// The audience of the SETs of the receiver; empty for the one of the transmitter.
    pub fn registered_audience(&self) -> &[String] {
        &self.audience
    }

    /// The event types the receiver may get, as URIs; `None` for all the transmitter supports.
    pub fn registered_events(&self) -> Option<&[String]> {
        self.events.as_deref()
    }

    /// How SETs may be delivered to the receiver; `None` for every way the transmitter offers.
    pub fn registered_delivery_methods(&self) -> Option<&[SsfDeliveryMethod]> {
        self.delivery_methods.as_deref()
    }

    /// The most the receiver may do.
    pub fn registered_access(&self) -> SsfReceiverAccess {
        self.access
    }

    /// Where the receiver may be pushed to; empty for everywhere the transmitter pushes.
    pub fn registered_push_endpoint_patterns(&self) -> &[String] {
        &self.push_endpoint_patterns
    }

    /// How often the receiver may ask for a verification, if the registration says.
    pub fn registered_min_verification_interval(&self) -> Option<Duration> {
        self.min_verification_interval
    }

    /// After how long its streams expire, if the registration says; zero for never.
    pub fn registered_inactivity_timeout(&self) -> Option<Duration> {
        self.inactivity_timeout
    }

    /// The status the streams of the receiver start with, if the registration says.
    pub fn registered_default_stream_status(&self) -> Option<SsfStreamState> {
        self.default_stream_status
    }

    /// Whether a stream of the receiver is verified after its creation, if the registration
    /// says.
    pub fn registered_verify_stream_after_creation(&self) -> Option<bool> {
        self.verify_stream_after_creation
    }

    /// Whether a verification goes out whatever the status, if the registration says.
    pub fn registered_verification_regardless_of_status(&self) -> Option<bool> {
        self.verification_regardless_of_status
    }

    /// Whether the pushes to this receiver carry the trace context of the transmitter, `None`
    /// if the registration does not say: they do not then.
    pub fn registered_trace_propagation(&self) -> Option<bool> {
        self.trace_propagation
    }

    /// Whether the pushes to this receiver carry the trace context of the transmitter (W3C
    /// Trace Context, `traceparent` and `tracestate`), so that what the receiver does with a SET
    /// shows in the same trace as its publication. It tells the receiver the identifiers of
    /// the traces of the transmitter, which is why it is said for each receiver and nothing is
    /// sent unless it is: for a receiver of the same organisation, usually.
    pub fn trace_propagation(mut self, propagated: bool) -> Self {
        self.trace_propagation = Some(propagated);
        self
    }

    /// What the application keeps with the receiver.
    pub fn registered_attributes(&self) -> &Map<String, Value> {
        &self.attributes
    }

    /// The profile the receiver speaks.
    pub fn registered_profile(&self) -> SsfProfile {
        self.profile
    }

    /// The registration as JSON, for a store that keeps it as text; [`from_claims`](Self::from_claims)
    /// reads it back.
    pub fn claims(&self) -> Map<String, Value> {
        let mut claims = Map::new();
        claims.insert("name".to_owned(), self.name.clone().into());
        if let Some(client_id) = &self.client_id {
            claims.insert("client_id".to_owned(), client_id.clone().into());
        }
        if let Some(description) = &self.description {
            claims.insert("description".to_owned(), description.clone().into());
        }
        if !self.audience.is_empty() {
            claims.insert("audience".to_owned(), self.audience.clone().into());
        }
        if let Some(events) = &self.events {
            claims.insert("events".to_owned(), events.clone().into());
        }
        if let Some(methods) = &self.delivery_methods {
            let uris: Vec<&str> = methods.iter().map(|method| method.uri()).collect();
            claims.insert("delivery_methods".to_owned(), uris.into());
        }
        let access = match self.access {
            SsfReceiverAccess::None => "none",
            SsfReceiverAccess::Read => "read",
            SsfReceiverAccess::Manage => "manage",
        };
        claims.insert("access".to_owned(), access.into());
        if !self.push_endpoint_patterns.is_empty() {
            claims.insert(
                "push_endpoint_patterns".to_owned(),
                self.push_endpoint_patterns.clone().into(),
            );
        }
        if let Some(interval) = self.min_verification_interval {
            claims.insert("min_verification_interval".to_owned(), interval.as_secs().into());
        }
        if let Some(timeout) = self.inactivity_timeout {
            claims.insert("inactivity_timeout".to_owned(), timeout.as_secs().into());
        }
        if let Some(status) = self.default_stream_status {
            claims.insert("default_stream_status".to_owned(), status.value().into());
        }
        if let Some(verify) = self.verify_stream_after_creation {
            claims.insert("verify_stream_after_creation".to_owned(), verify.into());
        }
        if let Some(regardless) = self.verification_regardless_of_status {
            claims.insert("verification_regardless_of_status".to_owned(), regardless.into());
        }
        if let Some(propagated) = self.trace_propagation {
            claims.insert("trace_propagation".to_owned(), propagated.into());
        }
        // by the names the Java library keeps it with; SSF 1.0 is what a registration without
        // the member speaks
        if self.profile == SsfProfile::SseCaep {
            claims.insert("profile".to_owned(), "SSE_CAEP".into());
        }
        if !self.attributes.is_empty() {
            claims.insert("attributes".to_owned(), Value::Object(self.attributes.clone()));
        }
        claims
    }

    /// A registration from the JSON [`claims`](Self::claims) made of it. `None` for what is none:
    /// without a name, with an access or a delivery method that is not known, or with a push
    /// endpoint pattern that is none. A registration that cannot be read limits nothing, so it
    /// is not read in part.
    pub fn from_claims(claims: &Map<String, Value>) -> Option<Self> {
        let text = |name: &str| claims.get(name).and_then(Value::as_str);
        let texts = |name: &str| -> Option<Vec<String>> {
            match claims.get(name) {
                None | Some(Value::Null) => Some(Vec::new()),
                Some(Value::Array(values)) => values.iter().map(|value| value.as_str().map(str::to_owned)).collect(),
                Some(_) => None,
            }
        };
        let mut registration = Self::builder(text("name").filter(|name| !name.trim().is_empty())?);
        registration.client_id = text("client_id").map(str::to_owned);
        registration.description = text("description").map(str::to_owned);
        registration.audience = texts("audience")?;
        // as URIs: they were resolved when the registration was made
        registration.events = claims.contains_key("events").then(|| texts("events")).flatten();
        if claims.contains_key("events") && registration.events.is_none() {
            return None;
        }
        if claims.contains_key("delivery_methods") {
            let methods: Option<Vec<SsfDeliveryMethod>> = texts("delivery_methods")?
                .iter()
                .map(|uri| {
                    [SsfDeliveryMethod::Push, SsfDeliveryMethod::Poll]
                        .into_iter()
                        .find(|method| method.uri() == uri)
                })
                .collect();
            registration.delivery_methods = Some(methods?);
        }
        registration.access = match text("access")? {
            "none" => SsfReceiverAccess::None,
            "read" => SsfReceiverAccess::Read,
            "manage" => SsfReceiverAccess::Manage,
            _ => return None,
        };
        registration = registration
            .push_endpoint_patterns(&texts("push_endpoint_patterns")?)
            .ok()?;
        registration.min_verification_interval = match claims.get("min_verification_interval") {
            None | Some(Value::Null) => None,
            Some(seconds) => Some(Duration::from_secs(seconds.as_u64()?)),
        };
        registration.inactivity_timeout = match claims.get("inactivity_timeout") {
            None | Some(Value::Null) => None,
            Some(seconds) => Some(Duration::from_secs(seconds.as_u64()?)),
        };
        registration.default_stream_status = match claims.get("default_stream_status") {
            None | Some(Value::Null) => None,
            Some(status) => Some(SsfStreamState::from_status(status.as_str()?)?),
        };
        let flag = |name: &str| match claims.get(name) {
            None | Some(Value::Null) => Some(None),
            Some(Value::Bool(flag)) => Some(Some(*flag)),
            Some(_) => None,
        };
        registration.verify_stream_after_creation = flag("verify_stream_after_creation")?;
        registration.verification_regardless_of_status = flag("verification_regardless_of_status")?;
        registration.trace_propagation = flag("trace_propagation")?;
        // a profile that is not known is not taken for SSF 1.0: the SETs would have another shape
        // than the receiver reads
        registration.profile = match claims.get("profile") {
            None | Some(Value::Null) => SsfProfile::Ssf10,
            Some(Value::String(profile)) if profile == "SSF_1_0" => SsfProfile::Ssf10,
            Some(Value::String(profile)) if profile == "SSE_CAEP" => SsfProfile::SseCaep,
            Some(_) => return None,
        };
        registration.attributes = match claims.get("attributes") {
            None | Some(Value::Null) => Map::new(),
            Some(Value::Object(attributes)) => attributes.clone(),
            Some(_) => return None,
        };
        Some(registration)
    }

    /// Whether the receiver may be pushed to at the URL: every URL if the registration names no
    /// pattern. `as_sent` is the URL as the receiver wrote it.
    pub fn allows_push_endpoint(&self, endpoint: &Url, as_sent: &str) -> bool {
        self.push_endpoint_patterns.is_empty() || patterns::matches(&self.push_endpoint_patterns, endpoint, as_sent)
    }

    /// Of the event types a transmitter supports, the ones this receiver may get, in the order
    /// of the transmitter.
    pub fn events_out_of(&self, supported: &[String]) -> Vec<String> {
        match &self.events {
            Some(events) => supported
                .iter()
                .filter(|event| events.contains(event))
                .cloned()
                .collect(),
            None => supported.to_vec(),
        }
    }

    /// Of the delivery methods a transmitter offers, the ones this receiver may ask for.
    pub fn delivery_methods_out_of(&self, offered: &[SsfDeliveryMethod]) -> Vec<SsfDeliveryMethod> {
        match &self.delivery_methods {
            Some(methods) => offered
                .iter()
                .filter(|method| methods.contains(method))
                .copied()
                .collect(),
            None => offered.to_vec(),
        }
    }
}

/// Where the registrations of receivers are kept, for one transmitter or for several: every
/// operation names the issuer of the transmitter, and the name of a receiver and the identifier
/// of a client are unique for that transmitter only.
///
/// It is asked from two sides. What authenticates a request asks with what the credentials say,
/// the client an access token was issued to for example, and learns which receiver that is. The
/// transmitter asks with the name of the receiver, and learns what its streams may have.
#[async_trait]
pub trait SsfReceiverRegistrationStore: Send + Sync + 'static {
    /// The registration of the receiver of that name, `None` if it has none.
    async fn find_by_name(&self, issuer: &str, name: &str) -> Result<Option<SsfReceiverRegistration>, BoxError>;

    /// The registration of the receiver that is the OAuth 2.0 client, `None` if none is.
    async fn find_by_client_id(
        &self,
        issuer: &str,
        client_id: &str,
    ) -> Result<Option<SsfReceiverRegistration>, BoxError>;

    /// The registrations of the receivers of a transmitter.
    async fn find_all(&self, issuer: &str) -> Result<Vec<SsfReceiverRegistration>, BoxError>;

    /// Adds a registration, or replaces the one of that name.
    ///
    /// # Errors
    ///
    /// If another receiver of the transmitter is the client of this registration already.
    async fn save(&self, issuer: &str, registration: SsfReceiverRegistration) -> Result<(), BoxError>;

    /// Removes a registration, and says whether there was one. The streams of the receiver stay:
    /// it is a receiver as every one that is not registered from then on.
    async fn delete(&self, issuer: &str, name: &str) -> Result<bool, BoxError>;
}

#[async_trait]
impl<T: SsfReceiverRegistrationStore> SsfReceiverRegistrationStore for Arc<T> {
    async fn find_by_name(&self, issuer: &str, name: &str) -> Result<Option<SsfReceiverRegistration>, BoxError> {
        (**self).find_by_name(issuer, name).await
    }

    async fn find_by_client_id(
        &self,
        issuer: &str,
        client_id: &str,
    ) -> Result<Option<SsfReceiverRegistration>, BoxError> {
        (**self).find_by_client_id(issuer, client_id).await
    }

    async fn find_all(&self, issuer: &str) -> Result<Vec<SsfReceiverRegistration>, BoxError> {
        (**self).find_all(issuer).await
    }

    async fn save(&self, issuer: &str, registration: SsfReceiverRegistration) -> Result<(), BoxError> {
        (**self).save(issuer, registration).await
    }

    async fn delete(&self, issuer: &str, name: &str) -> Result<bool, BoxError> {
        (**self).delete(issuer, name).await
    }
}

#[async_trait]
impl SsfReceiverRegistrationStore for Arc<dyn SsfReceiverRegistrationStore> {
    async fn find_by_name(&self, issuer: &str, name: &str) -> Result<Option<SsfReceiverRegistration>, BoxError> {
        (**self).find_by_name(issuer, name).await
    }

    async fn find_by_client_id(
        &self,
        issuer: &str,
        client_id: &str,
    ) -> Result<Option<SsfReceiverRegistration>, BoxError> {
        (**self).find_by_client_id(issuer, client_id).await
    }

    async fn find_all(&self, issuer: &str) -> Result<Vec<SsfReceiverRegistration>, BoxError> {
        (**self).find_all(issuer).await
    }

    async fn save(&self, issuer: &str, registration: SsfReceiverRegistration) -> Result<(), BoxError> {
        (**self).save(issuer, registration).await
    }

    async fn delete(&self, issuer: &str, name: &str) -> Result<bool, BoxError> {
        (**self).delete(issuer, name).await
    }
}

/// [`SsfReceiverRegistrationStore`] in memory: the registrations by issuer, in the order they
/// were added.
#[derive(Default)]
pub struct InMemorySsfReceiverRegistrationStore {
    registrations: Mutex<HashMap<String, Vec<SsfReceiverRegistration>>>,
}

impl InMemorySsfReceiverRegistrationStore {
    /// A store without a registration.
    pub fn new() -> Self {
        Self::default()
    }

    /// A store with the registrations of one transmitter.
    ///
    /// # Errors
    ///
    /// If two of them are the same client.
    pub fn of(
        issuer: &str,
        registrations: impl IntoIterator<Item = SsfReceiverRegistration>,
    ) -> Result<Self, BoxError> {
        let store = Self::default();
        for registration in registrations {
            store.put(issuer, registration)?;
        }
        Ok(store)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Vec<SsfReceiverRegistration>>> {
        self.registrations
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn put(&self, issuer: &str, registration: SsfReceiverRegistration) -> Result<(), BoxError> {
        if issuer.trim().is_empty() {
            return Err("issuer must not be empty".into());
        }
        let mut registrations = self.lock();
        let of_issuer = registrations.entry(issuer.to_owned()).or_default();
        if let Some(client_id) = &registration.client_id
            && let Some(other) = of_issuer
                .iter()
                .find(|other| other.name != registration.name && other.client_id.as_ref() == Some(client_id))
        {
            return Err(format!("The client {client_id} is the receiver {} already", other.name).into());
        }
        match of_issuer.iter_mut().find(|known| known.name == registration.name) {
            Some(known) => *known = registration,
            None => of_issuer.push(registration),
        }
        Ok(())
    }
}

#[async_trait]
impl SsfReceiverRegistrationStore for InMemorySsfReceiverRegistrationStore {
    async fn find_by_name(&self, issuer: &str, name: &str) -> Result<Option<SsfReceiverRegistration>, BoxError> {
        Ok(self
            .lock()
            .get(issuer)
            .and_then(|of_issuer| of_issuer.iter().find(|known| known.name == name).cloned()))
    }

    async fn find_by_client_id(
        &self,
        issuer: &str,
        client_id: &str,
    ) -> Result<Option<SsfReceiverRegistration>, BoxError> {
        Ok(self.lock().get(issuer).and_then(|of_issuer| {
            of_issuer
                .iter()
                .find(|known| known.client_id.as_deref() == Some(client_id))
                .cloned()
        }))
    }

    async fn find_all(&self, issuer: &str) -> Result<Vec<SsfReceiverRegistration>, BoxError> {
        Ok(self.lock().get(issuer).cloned().unwrap_or_default())
    }

    async fn save(&self, issuer: &str, registration: SsfReceiverRegistration) -> Result<(), BoxError> {
        self.put(issuer, registration)
    }

    async fn delete(&self, issuer: &str, name: &str) -> Result<bool, BoxError> {
        let mut registrations = self.lock();
        let Some(of_issuer) = registrations.get_mut(issuer) else {
            return Ok(false);
        };
        let before = of_issuer.len();
        of_issuer.retain(|known| known.name != name);
        Ok(of_issuer.len() < before)
    }
}
