//! What the transmitter examples share. `easyssf-transmitter` is a proof of concept without a
//! configuration of its own and without a crate for a web framework, so the examples bring both:
//! [`TransmitterConfig`] is the `[transmitter]` table of their `config.toml`, with the names the
//! Spring Boot starter of the Java library has at `easyssf.transmitter`, and [`router`] hands
//! the requests of axum to [`SsfTransmitterEndpoints`].

use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::response::Response;
use easyssf_core::BoxError;
use easyssf_core::http::ReqwestSsfHttpClient;
use easyssf_core::settings::SsfSettings;
use easyssf_transmitter::{
    FixedTokenSsfReceiverAuthenticator, InMemorySsfReceiverRegistrationStore, JwtSsfSetSigner, SsfDefaultSubjects,
    SsfEndpointRequest, SsfReceiverRegistration, SsfTransmitter, SsfTransmitterEndpoints, SsfTransmitterSettings,
    SsfUriOriginSubjectMatcher,
};
use http::{HeaderName, HeaderValue, StatusCode, header};
use serde::Deserialize;
use url::Url;

/// The `[transmitter]` table of an example: what makes its transmitter, and the one receiver it
/// knows.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case", default)]
pub struct TransmitterConfig {
    /// Where the receivers reach the application; http is accepted for a loopback address only.
    pub issuer: String,
    /// The event types the transmitter can send: aliases, URIs, and the name of an event family
    /// for all its event types. Empty for those of CAEP, RISC and SCIM Events.
    pub events_supported: Vec<String>,
    /// `all` or `none`: which subjects a stream gets the events of before its receiver says so.
    pub default_subjects: String,
    /// Whether a `uri` subject without a path, a trust domain, stands for every `uri` subject
    /// under it, its workloads: a receiver that added `wimse://trust.example.com` gets the
    /// events of `wimse://trust.example.com/workload/...`.
    pub match_subjects_by_origin: bool,
    /// The `http` URLs SETs are pushed to, as patterns; none, and a transmitter pushes over
    /// https only.
    pub insecure_push_endpoint_urls: Vec<String>,
    /// The receiver, known by a token.
    pub receiver: ReceiverConfig,
    /// How a push that failed is tried again.
    pub outbox: OutboxConfig,
}

impl Default for TransmitterConfig {
    fn default() -> Self {
        Self {
            issuer: String::new(),
            events_supported: Vec::new(),
            default_subjects: "all".to_owned(),
            match_subjects_by_origin: false,
            insecure_push_endpoint_urls: Vec::new(),
            receiver: ReceiverConfig::default(),
            outbox: OutboxConfig::default(),
        }
    }
}

/// The one receiver of an example.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case", default)]
pub struct ReceiverConfig {
    /// The name of the receiver, which is the audience of its SETs.
    pub name: String,
    /// The token it calls the transmitter with.
    pub access_token: String,
    /// The event types the receiver may get, of the ones the transmitter supports: aliases,
    /// URIs and names of event families. Empty for all of them.
    pub events: Vec<String>,
}

impl Default for ReceiverConfig {
    fn default() -> Self {
        Self {
            name: "demo".to_owned(),
            access_token: "demo-token".to_owned(),
            events: Vec::new(),
        }
    }
}

/// The `[transmitter.outbox]` table.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case", default)]
pub struct OutboxConfig {
    /// After how many failed attempts a push is given up; the default of the library if absent.
    pub max_attempts: Option<u32>,
    /// How long a failed push waits for its next attempt, `["2s", "10s", "1m"]`; the default of
    /// the library if empty.
    pub backoff: Vec<Delay>,
}

/// A duration as a configuration writes it: `"2s"`, `"1m"`.
#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(transparent)]
pub struct Delay(#[serde(with = "humantime_serde")] pub Duration);

impl TransmitterConfig {
    /// The settings of the transmitter.
    ///
    /// # Errors
    ///
    /// If `default-subjects` is neither `all` nor `none`.
    pub fn settings(&self) -> Result<SsfTransmitterSettings, BoxError> {
        let mut settings = SsfTransmitterSettings::new(&self.issuer);
        if !self.events_supported.is_empty() {
            settings.events_supported = self.events_supported.clone();
        }
        settings.default_subjects = match self.default_subjects.to_ascii_lowercase().as_str() {
            "all" => SsfDefaultSubjects::All,
            "none" => SsfDefaultSubjects::None,
            other => return Err(format!("transmitter.default-subjects is all or none, not {other}").into()),
        };
        settings.insecure_push_endpoint_patterns = self.insecure_push_endpoint_urls.clone();
        if let Some(max_attempts) = self.outbox.max_attempts {
            settings.outbox.max_attempts = max_attempts;
        }
        if !self.outbox.backoff.is_empty() {
            settings.outbox.backoff = self.outbox.backoff.iter().map(|delay| delay.0).collect();
        }
        Ok(settings)
    }

    /// The transmitter of the configuration, with a signing key it generates and the endpoints
    /// its receiver calls. Nothing is started: [`SsfTransmitter::start`] delivers in the
    /// background.
    ///
    /// # Errors
    ///
    /// If the settings are not usable, a family among `events-supported` that has no event types
    /// for instance.
    pub fn build(&self) -> Result<SsfTransmitterEndpoints, BoxError> {
        // a key of its own with every start: streams and SETs are in memory as well
        let mut registration = SsfReceiverRegistration::builder(&self.receiver.name);
        if !self.receiver.events.is_empty() {
            registration = registration.events(&self.receiver.events)?;
        }
        let registrations = InMemorySsfReceiverRegistrationStore::of(&self.settings()?.issuer, [registration])?;
        let mut transmitter = SsfTransmitter::builder(self.settings()?, JwtSsfSetSigner::generate())
            .http_client(ReqwestSsfHttpClient::new())
            .receiver_registration_store(registrations);
        if self.match_subjects_by_origin {
            transmitter = transmitter.subject_matcher(SsfUriOriginSubjectMatcher);
        }
        let transmitter = transmitter.build()?;
        Ok(SsfTransmitterEndpoints::new(
            transmitter,
            FixedTokenSsfReceiverAuthenticator::new(&self.receiver.name, &self.receiver.access_token),
        ))
    }
}

/// The `[easyssf]` table of an example that is a transmitter only: the event families of the
/// application with their event types. An application with a receiver binds the same table with
/// `SsfConfig` of `easyssf-receiver`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case", default)]
pub struct SharedConfig {
    /// The families by their name.
    pub event_families: std::collections::BTreeMap<String, EventFamilyConfig>,
}

/// A family of event types: its namespace and the names of its event types.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub struct EventFamilyConfig {
    /// What the URIs of the event types of the family start with.
    pub namespace: String,
    /// The event types, each by what follows the namespace in its URI.
    #[serde(default)]
    pub event_types: Vec<String>,
}

impl SharedConfig {
    /// Registers the families and their event types, before anything names one.
    ///
    /// # Errors
    ///
    /// Names the family that is refused.
    pub fn apply(&self) -> Result<(), BoxError> {
        let mut settings = SsfSettings::builder();
        for (name, family) in &self.event_families {
            settings =
                settings.event_family_with_event_types(name, &family.namespace, family.event_types.iter().cloned());
        }
        settings
            .build()
            .apply()
            .map_err(|e| format!("easyssf.event-families.{}: {e}", e.name()).into())
    }
}

/// The endpoints of a transmitter as an axum router: every request no other route takes is
/// handed to [`SsfTransmitterEndpoints::handle`], which answers 404 for what is none of its own.
/// Merge it into the router of the application.
pub fn router(endpoints: SsfTransmitterEndpoints) -> Router {
    Router::new().fallback(handle).with_state(endpoints)
}

async fn handle(State(endpoints): State<SsfTransmitterEndpoints>, request: Request) -> Response {
    let transmitter = endpoints.transmitter();
    let (parts, body) = request.into_parts();
    // the endpoints are below the issuer, wherever the request was sent to: behind a proxy the
    // Host header is not the one the receiver called
    let path = parts.uri.path_and_query().map_or("/", |path| path.as_str());
    let url = Url::parse(transmitter.issuer())
        .ok()
        .map(|issuer| issuer.origin().ascii_serialization())
        .and_then(|origin| Url::parse(&format!("{origin}{path}")).ok());
    let Some(url) = url.filter(|url| endpoints.handles(url)) else {
        return status(StatusCode::NOT_FOUND);
    };
    let Ok(body) = axum::body::to_bytes(body, transmitter.settings().max_request_size).await else {
        return status(StatusCode::PAYLOAD_TOO_LARGE);
    };
    let Ok(body) = String::from_utf8(body.to_vec()) else {
        return status(StatusCode::BAD_REQUEST);
    };
    let authorization = parts
        .headers
        .get(header::AUTHORIZATION)
        .and_then(|value| value.to_str().ok());
    // the proof of a token that is bound to a key (RFC 9449); several are none
    let proofs: Vec<&str> = parts
        .headers
        .get_all("dpop")
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    let proof = (!proofs.is_empty()).then(|| proofs.join(","));
    let mut request = SsfEndpointRequest::new(parts.method.as_str(), url);
    // for the metadata and the JWK Set, which a page of another origin may read (CORS)
    for name in [
        "Origin",
        "Access-Control-Request-Method",
        "Access-Control-Request-Headers",
    ] {
        if let Some(value) = parts.headers.get(name).and_then(|value| value.to_str().ok()) {
            request = request.with_header(name, value);
        }
    }
    let request = request
        .with_authorization(authorization)
        .with_dpop(proof.as_deref())
        .with_body((!body.is_empty()).then_some(body.as_str()));
    let answer = endpoints.handle(request).await;
    let mut response = Response::new(Body::from(answer.body.unwrap_or_default()));
    *response.status_mut() = StatusCode::from_u16(answer.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
    for (name, value) in answer.headers {
        if let (Ok(name), Ok(value)) = (HeaderName::try_from(name), HeaderValue::try_from(value)) {
            response.headers_mut().insert(name, value);
        }
    }
    response
}

fn status(status: StatusCode) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = status;
    response
}
