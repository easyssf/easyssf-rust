//! The configuration of a transmitter as an application writes it, bound from
//! `easyssf.transmitter` with the names the Spring Boot starter of the Java library has there:
//! [`SsfTransmitterConfig`] becomes the [settings](SsfTransmitterConfig::to_settings) of the
//! transmitter, the [registrations](SsfTransmitterConfig::registrations) of its receivers and
//! what [authenticates](SsfTransmitterConfig::authenticator) them.
//!
//! ```
//! # use easyssf_transmitter::config::SsfTransmitterConfig;
//! # use easyssf_transmitter::JwtSsfSetSigner;
//! # fn example(
//! #     http: impl easyssf_core::http::SsfHttpClient + Clone,
//! # ) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
//! let config: SsfTransmitterConfig = toml::from_str(
//!     r#"
//!     issuer = "https://idp.example"
//!     events-supported = ["caep"]
//!
//!     [receivers.acme]
//!     access-token = "a-secret-of-acme"
//!     events = ["CaepSessionRevoked"]
//!     push-endpoint-urls = ["https://acme.example/*"]
//!
//!     [outbox]
//!     max-attempts = 4
//!     backoff = ["2s", "10s", "1m"]
//!     "#,
//! )?;
//! let transmitter = config
//!     .builder(JwtSsfSetSigner::generate())?     // settings, registrations, subject matcher
//!     .http_client(http.clone())                 // what the SETs are pushed with
//!     .build()?;
//! let endpoints = config.endpoints(transmitter.clone(), http)?; // who may call
//! # Ok(()) }
//! ```
//!
//! A key the configuration does not know is refused and not passed over: a setting that is
//! misspelled, or one the Java starter has and this transmitter has not, would otherwise look as
//! if it held. What is not here: `jdbc` (the stores are applied by `easyssf-transmitter-sqlx`), `administration`,
//! `authorization-server`, `metrics`, `observations`, and `client-registration` of a receiver.

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use easyssf_core::http::SsfHttpClient;
use easyssf_core::settings::{SsfSetting, SsfSettings};
use easyssf_core::stream::SsfStreamState;
use easyssf_core::uris;
use easyssf_core::{SsfDeliveryMethod, SsfProfile};
use serde::Deserialize;
use url::Url;

use crate::auth::{
    AnyOfSsfReceiverAuthenticator, FixedTokenSsfReceiverAuthenticator, JwtSsfReceiverAuthenticator, SsfAccessScopes,
    SsfReceiverAccess, SsfReceiverAuthenticator, allows_url,
};
use crate::dpop::JwtSsfDpopProofVerifier;
use crate::endpoints::SsfTransmitterEndpoints;
use crate::introspection::{
    HttpSsfTokenIntrospector, IntrospectionSsfReceiverAuthenticator, SsfIntrospectionClientAuthentication,
};
use crate::patterns;
use crate::registration::{
    InMemorySsfReceiverRegistrationStore, SsfReceiverRegistration, SsfReceiverRegistrationStore,
};
use crate::settings::{SsfDefaultSubjects, SsfInactivityAction, SsfTransmitterSettings};
use crate::signer::{JwtSsfSetSigner, SsfSetSigner};
use crate::subjects::SsfUriOriginSubjectMatcher;
use crate::transmitter::{SsfTransmitter, SsfTransmitterBuilder};

/// Where the configuration of the transmitter is: `easyssf.transmitter`.
pub const CONFIGURATION_SECTION: &str = "easyssf.transmitter";

/// Where the configuration is that a receiver and a transmitter of an application share:
/// `easyssf`.
pub const SHARED_CONFIGURATION_SECTION: &str = "easyssf";

/// A setting the transmitter cannot work with, named by its key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{property}: {message}")]
pub struct SsfTransmitterConfigError {
    property: String,
    message: String,
}

impl SsfTransmitterConfigError {
    fn at(property: impl Into<String>, message: impl fmt::Display) -> Self {
        Self {
            property: property.into(),
            message: message.to_string(),
        }
    }

    /// The key of the setting, `easyssf.transmitter.receivers.acme.events` for instance.
    pub fn property(&self) -> &str {
        &self.property
    }

    /// What is wrong with it. The value is not repeated: it may be a secret.
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// Configuration at `easyssf.*`: the [settings](SsfSettings) of the library that are the same for
/// the receiver and the transmitter of an application, the event types of the application so
/// far. `easyssf-receiver` binds the same keys with a type of its own, so that neither side needs
/// the other; what is applied twice with the same value is left as it is.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case", default)]
pub struct SsfConfig {
    /// Families of event types of the application, or of a profile that is still a draft, by
    /// the name they are referred to with: the namespace alone, or a table with `namespace` and
    /// `event-types`.
    #[serde(deserialize_with = "in_order")]
    pub event_families: Vec<(String, SsfEventFamilyConfig)>,
    /// Aliases for event type URIs, usable wherever an event type is named. They add to the
    /// built-in aliases and cannot redefine one.
    #[serde(deserialize_with = "in_order")]
    pub event_aliases: Vec<(String, String)>,
}

/// A family of event types: `namespace` and `event-types`, or the namespace alone as the value
/// of the family.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SsfEventFamilyConfig {
    /// What the URIs of the event types of the family start with, ending in `/` or `:`.
    pub namespace: String,
    /// The event types of the family, each by what follows the namespace in its URI.
    pub event_types: Vec<String>,
}

impl<'de> Deserialize<'de> for SsfEventFamilyConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(rename_all = "kebab-case", deny_unknown_fields)]
        struct Table {
            namespace: String,
            #[serde(default)]
            event_types: Vec<String>,
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Written {
            Namespace(String),
            Table(Table),
        }
        Ok(match Written::deserialize(deserializer)? {
            Written::Namespace(namespace) => Self {
                namespace,
                event_types: Vec::new(),
            },
            Written::Table(table) => Self {
                namespace: table.namespace,
                event_types: table.event_types,
            },
        })
    }
}

impl SsfConfig {
    /// This configuration as the settings of the library.
    pub fn to_settings(&self) -> SsfSettings {
        let mut settings = SsfSettings::builder().event_aliases(self.event_aliases.iter().cloned());
        for (name, family) in &self.event_families {
            settings =
                settings.event_family_with_event_types(name, &family.namespace, family.event_types.iter().cloned());
        }
        settings.build()
    }

    /// [Applies](SsfSettings::apply) the settings, which has to happen before anything resolves
    /// an event type or reads a setting that names a family: before
    /// [`SsfTransmitterConfig::to_settings`].
    ///
    /// # Errors
    ///
    /// For what the library refuses, said with the key of its setting.
    pub fn apply(&self) -> Result<(), SsfTransmitterConfigError> {
        self.to_settings().apply().map_err(|e| {
            let key = match e.setting() {
                SsfSetting::EventFamily => "event-families",
                SsfSetting::EventAlias => "event-aliases",
            };
            SsfTransmitterConfigError::at(format!("{SHARED_CONFIGURATION_SECTION}.{key}.{}", e.name()), &e)
        })
    }
}

/// Configuration of the transmitter, bound from `easyssf.transmitter`. What is left out has the
/// default of the library, see [`SsfTransmitterSettings`].
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case", default, deny_unknown_fields)]
pub struct SsfTransmitterConfig {
    /// Where the receivers reach the transmitter: the `iss` of its SETs, and what its endpoints
    /// are below. An https URL; http is accepted for a loopback address only.
    pub issuer: String,
    /// The event types the transmitter can send: aliases, URIs, and the name of an event family
    /// for all its event types. Empty for those of CAEP, RISC and SCIM Events.
    pub events_supported: Vec<String>,
    /// The delivery methods the transmitter offers, `push` and `poll`. Empty for both.
    pub delivery_methods: Vec<SsfDeliveryMethodConfig>,
    /// The profiles the transmitter speaks: `ssf-1-0` and, for receivers of the drafts,
    /// `sse-caep`. Empty for SSF 1.0.
    pub profiles: Vec<SsfProfileConfig>,
    /// Which subjects a stream gets the events of before its receiver says so: `all`, the
    /// default, or `none`.
    pub default_subjects: Option<SsfDefaultSubjectsConfig>,
    /// Whether receivers can add and remove subjects. On by default.
    pub subject_management_enabled: Option<bool>,
    /// Whether a `uri` subject without a path, a trust domain, stands for every `uri` subject
    /// under it. Off by default.
    pub match_subjects_by_origin: bool,
    /// How a receiver is authorized, as the metadata names it (`authorization_schemes`).
    pub authorization_schemes: Vec<String>,
    /// The most SETs a poll hands out.
    pub max_poll_events: Option<usize>,
    /// The most bytes a SET may have: a number of bytes, or `64KB`.
    #[serde(deserialize_with = "data_size")]
    pub max_set_size: Option<usize>,
    /// How soon a receiver may ask for another verification event.
    #[serde(with = "humantime_serde::option")]
    pub min_verification_interval: Option<Duration>,
    /// Whether a stream is sent a verification event when it was created. Off by default.
    pub verify_stream_after_creation: Option<bool>,
    /// How long after its creation a stream is sent that verification event.
    #[serde(with = "humantime_serde::option")]
    pub verify_stream_after_creation_delay: Option<Duration>,
    /// Whether a receiver may have one stream for each delivery method instead of one stream.
    /// Off by default.
    pub stream_per_delivery_method: Option<bool>,
    /// After how long without a sign of its receiver a stream is dealt with as
    /// `inactivity-action` says. Never, by default.
    #[serde(with = "humantime_serde::option")]
    pub inactivity_timeout: Option<Duration>,
    /// What happens to a stream whose receiver was not heard of for `inactivity-timeout`:
    /// `pause`, the default, `disable` or `delete`.
    pub inactivity_action: Option<SsfInactivityActionConfig>,
    /// The `http` URLs SETs are pushed to, as patterns; none, and the transmitter pushes over
    /// https only. For development.
    pub insecure_push_endpoint_urls: Vec<String>,
    /// Whether SETs are pushed to public addresses only: an endpoint whose host is, or leads to,
    /// a loopback, private or link-local address is refused, when a stream is created and
    /// before every push. Off by default.
    pub public_push_endpoints_only: Option<bool>,
    /// The receivers that may call the transmitter, by their names: the audience of their SETs.
    #[serde(deserialize_with = "in_order")]
    pub receivers: Vec<(String, SsfTransmitterReceiverConfig)>,
    /// The endpoints the receivers call.
    pub endpoints: SsfEndpointsConfig,
    /// How the outbox delivers.
    pub outbox: SsfOutboxConfig,
    /// What holds for the receivers that are OAuth 2.0 clients.
    pub oauth2: SsfTransmitterOAuth2Config,
    /// The key the transmitter signs its SETs with.
    pub signing: SsfSigningConfig,
}

/// The key the transmitter signs its SETs with, at `easyssf.transmitter.signing`: one of the
/// two, or neither for a key the application has or generates.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case", default, deny_unknown_fields)]
pub struct SsfSigningConfig {
    /// The file of the private key as a JWK (RFC 7517) in JSON, RSA or EC, with its `kid` and,
    /// to sign with another algorithm than RS256 or the one of its curve, its `alg`.
    pub jwk_location: Option<String>,
    /// The file of the keys as a JWK Set (RFC 7517, section 5), in place of `jwk-location`:
    /// the first private key signs, and all keys are published. To change the key, put the new
    /// one first and leave the one before in the set until the SETs signed with it are
    /// delivered; all instances get the same file.
    pub jwk_set_location: Option<String>,
}

/// A delivery method as a configuration names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SsfDeliveryMethodConfig {
    /// The transmitter sends SETs to the receiver (RFC 8935).
    Push,
    /// The receiver fetches SETs from the transmitter (RFC 8936).
    Poll,
}

impl From<SsfDeliveryMethodConfig> for SsfDeliveryMethod {
    fn from(method: SsfDeliveryMethodConfig) -> Self {
        match method {
            SsfDeliveryMethodConfig::Push => Self::Push,
            SsfDeliveryMethodConfig::Poll => Self::Poll,
        }
    }
}

/// A profile as a configuration names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum SsfProfileConfig {
    /// OpenID Shared Signals Framework 1.0.
    #[serde(rename = "ssf-1-0", alias = "SSF_1_0")]
    Ssf10,
    /// The legacy profile of the drafts, with CAEP events.
    #[serde(rename = "sse-caep", alias = "SSE_CAEP")]
    SseCaep,
}

impl From<SsfProfileConfig> for SsfProfile {
    fn from(profile: SsfProfileConfig) -> Self {
        match profile {
            SsfProfileConfig::Ssf10 => Self::Ssf10,
            SsfProfileConfig::SseCaep => Self::SseCaep,
        }
    }
}

/// [`SsfDefaultSubjects`] as a configuration names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SsfDefaultSubjectsConfig {
    /// The events of every subject, until the receiver removes one.
    All,
    /// The events of no subject, until the receiver adds one.
    None,
}

/// [`SsfInactivityAction`] as a configuration names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SsfInactivityActionConfig {
    /// The stream is paused: its SETs are kept for when the receiver is back.
    Pause,
    /// The stream is disabled: its SETs are dropped.
    Disable,
    /// The stream is deleted.
    Delete,
}

/// The status of a stream as a configuration names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SsfStreamStatusConfig {
    /// SETs are delivered.
    Enabled,
    /// SETs are kept and not delivered.
    Paused,
    /// SETs are dropped.
    Disabled,
}

/// What a receiver may do, as a configuration names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SsfReceiverAccessConfig {
    /// Reading the configuration and the status of its streams, and polling them.
    Read,
    /// Everything.
    Manage,
}

/// A receiver that may call the transmitter, at `easyssf.transmitter.receivers.<name>`: known by
/// a fixed token (`access-token`), or as an OAuth 2.0 client of an authorization server
/// (`issuer-uri`). There is no authorization server in the transmitter, so a receiver is one or
/// the other.
#[derive(Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case", default, deny_unknown_fields)]
pub struct SsfTransmitterReceiverConfig {
    /// The bearer token the receiver authenticates with (RFC 6750). It is a secret: keep it out
    /// of the sources.
    pub access_token: Option<String>,
    /// The OAuth 2.0 client that is this receiver at the authorization server of `issuer-uri`.
    /// The name of the receiver, by default.
    pub client_id: Option<String>,
    /// The issuer of the authorization server the receiver is a client of, the `iss` of the
    /// access tokens it calls with. Its keys are read from its metadata unless `jwk-set-uri`
    /// is set.
    pub issuer_uri: Option<String>,
    /// Where the keys of the authorization server of `issuer-uri` are, if they are not to be
    /// read from its metadata.
    pub jwk_set_uri: Option<String>,
    /// For an authorization server that is asked about every access token (RFC 7662), which
    /// allows opaque tokens and refuses revoked ones. It holds for all receivers of that
    /// `issuer-uri`.
    pub introspection: SsfIntrospectionConfig,
    /// The event types the receiver may get, of the ones the transmitter supports: aliases, URIs
    /// and names of event families. Empty for all of them.
    pub events: Vec<String>,
    /// The delivery methods the receiver may ask for, of the ones the transmitter offers. Empty
    /// for all of them.
    pub delivery_methods: Vec<SsfDeliveryMethodConfig>,
    /// Where the receiver may be pushed to, as patterns. Empty for wherever the transmitter
    /// pushes to.
    pub push_endpoint_urls: Vec<String>,
    /// How soon this receiver may ask for another verification event.
    #[serde(with = "humantime_serde::option")]
    pub min_verification_interval: Option<Duration>,
    /// After how long without a sign of this receiver its streams are dealt with.
    #[serde(with = "humantime_serde::option")]
    pub inactivity_timeout: Option<Duration>,
    /// The status a stream of the receiver has when it was created.
    pub default_stream_status: Option<SsfStreamStatusConfig>,
    /// Whether a stream of this receiver is sent a verification event when it was created.
    pub verify_stream_after_creation: Option<bool>,
    /// Whether a stream of this receiver gets its verification events also while it is paused
    /// or disabled.
    pub verification_regardless_of_status: Option<bool>,
    /// Whether the pushes to this receiver carry the trace context of the transmitter
    /// (`traceparent`, `tracestate`). Not by default: it tells the receiver the identifiers of
    /// the traces of the transmitter.
    pub trace_propagation: Option<bool>,
    /// The profile the receiver speaks: `ssf-1-0`, the default, or `sse-caep` for a receiver of
    /// the drafts, which the transmitter has to speak as well (`profiles`).
    pub profile: Option<SsfProfileConfig>,
    /// The audience of the SETs of the receiver. Its name, by default.
    pub audience: Vec<String>,
    /// What the receiver may do at most: `manage`, the default, or `read`.
    pub access: Option<SsfReceiverAccessConfig>,
}

impl fmt::Debug for SsfTransmitterReceiverConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // without the token
        f.debug_struct("SsfTransmitterReceiverConfig")
            .field("access_token", &self.access_token.as_ref().map(|_| "***"))
            .field("client_id", &self.client_id)
            .field("issuer_uri", &self.issuer_uri)
            .field("jwk_set_uri", &self.jwk_set_uri)
            .field("introspection", &self.introspection)
            .field("events", &self.events)
            .field("delivery_methods", &self.delivery_methods)
            .field("push_endpoint_urls", &self.push_endpoint_urls)
            .field("profile", &self.profile)
            .field("audience", &self.audience)
            .field("access", &self.access)
            .finish_non_exhaustive()
    }
}

impl SsfTransmitterReceiverConfig {
    fn text(value: Option<&String>) -> Option<&str> {
        value.map(String::as_str).filter(|value| !value.trim().is_empty())
    }

    /// Whether the receiver is an OAuth 2.0 client: it has no access token of its own.
    pub fn is_client(&self) -> bool {
        Self::text(self.access_token.as_ref()).is_none()
    }
}

/// How the access tokens of an authorization server are introspected (RFC 7662), at
/// `easyssf.transmitter.receivers.<name>.introspection`.
#[derive(Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case", default, deny_unknown_fields)]
pub struct SsfIntrospectionConfig {
    /// The introspection endpoint of the authorization server.
    pub uri: Option<String>,
    /// The client the transmitter calls the introspection endpoint as.
    pub client_id: Option<String>,
    /// The secret of that client. Keep it out of the sources.
    pub client_secret: Option<String>,
    /// How that client authenticates: `client-secret-basic`, the default,
    /// `client-secret-post` or `client-secret-jwt`.
    pub client_authentication: Option<SsfIntrospectionAuthenticationConfig>,
    /// Whom the JWT of `client-secret-jwt` is for: the issuer of the authorization server
    /// unless it is named otherwise here (RFC 7523, section 3 leaves it open).
    pub client_assertion_audience: Option<String>,
}

impl fmt::Debug for SsfIntrospectionConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // without the secret
        f.debug_struct("SsfIntrospectionConfig")
            .field("uri", &self.uri)
            .field("client_id", &self.client_id)
            .field("client_secret", &self.client_secret.as_ref().map(|_| "***"))
            .field("client_authentication", &self.client_authentication)
            .field("client_assertion_audience", &self.client_assertion_audience)
            .finish()
    }
}

/// How the transmitter authenticates at an introspection endpoint (RFC 6749, section 2.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SsfIntrospectionAuthenticationConfig {
    /// With the `Authorization` header.
    ClientSecretBasic,
    /// In the body of the request.
    ClientSecretPost,
    /// With a JWT signed with the secret, which is not sent then (RFC 7523, section 2.2).
    ClientSecretJwt,
}

/// The endpoints the receivers call, at `easyssf.transmitter.endpoints`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case", default, deny_unknown_fields)]
pub struct SsfEndpointsConfig {
    /// The most bytes the body of a request may have: a number of bytes, or `256KB`.
    #[serde(deserialize_with = "data_size")]
    pub max_request_size: Option<usize>,
    /// Whether a page of another origin may read the metadata and the JWK Set.
    pub cors: SsfCorsConfig,
}

/// `easyssf.transmitter.endpoints.cors`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case", default, deny_unknown_fields)]
pub struct SsfCorsConfig {
    /// On by default: the two documents are public (SSF 1.0, section 7.2).
    pub enabled: Option<bool>,
}

/// How the outbox delivers, at `easyssf.transmitter.outbox`; see
/// [`SsfOutboxSettings`](crate::SsfOutboxSettings) for the defaults.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case", default, deny_unknown_fields)]
pub struct SsfOutboxConfig {
    /// How often the outbox is looked through for SETs to push.
    #[serde(with = "humantime_serde::option")]
    pub interval: Option<Duration>,
    /// The most entries one look through the outbox pushes.
    pub batch_size: Option<usize>,
    /// After how many failed attempts a push is given up.
    pub max_attempts: Option<u32>,
    /// How long a failed push waits for its next attempt, `["2s", "10s", "1m"]`.
    #[serde(deserialize_with = "durations")]
    pub backoff: Vec<Duration>,
    /// The longest a receiver can put a push off with `Retry-After`.
    #[serde(with = "humantime_serde::option")]
    pub max_retry_after: Option<Duration>,
    /// How long a push may take.
    #[serde(with = "humantime_serde::option")]
    pub push_timeout: Option<Duration>,
    /// How long a SET may wait before it is given up.
    #[serde(with = "humantime_serde::option")]
    pub pending_max_age: Option<Duration>,
    /// How long a delivered SET is kept.
    #[serde(with = "humantime_serde::option")]
    pub delivered_retention: Option<Duration>,
    /// How long a SET that was given up is kept.
    #[serde(with = "humantime_serde::option")]
    pub dead_letter_retention: Option<Duration>,
    /// How long an instance may hold the SETs it took before another instance takes them;
    /// longer than a push takes.
    #[serde(with = "humantime_serde::option")]
    pub claim_lease: Option<Duration>,
    /// How long the SETs of a stream that is polled are kept.
    pub poll: SsfPollOutboxConfig,
}

/// How long the SETs a receiver fetches are kept, at `easyssf.transmitter.outbox.poll`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case", default, deny_unknown_fields)]
pub struct SsfPollOutboxConfig {
    /// How long a SET may wait to be fetched before it is given up.
    #[serde(with = "humantime_serde::option")]
    pub pending_max_age: Option<Duration>,
    /// How long a SET that was acknowledged is kept.
    #[serde(with = "humantime_serde::option")]
    pub delivered_retention: Option<Duration>,
    /// How long a SET that was given up is kept.
    #[serde(with = "humantime_serde::option")]
    pub dead_letter_retention: Option<Duration>,
}

/// What holds for the receivers that are OAuth 2.0 clients, at `easyssf.transmitter.oauth2`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "kebab-case", default, deny_unknown_fields)]
pub struct SsfTransmitterOAuth2Config {
    /// The scope of an access token that allows everything: also to create, change and delete
    /// streams and to ask for verification (CAEP Interoperability Profile 1.0, section 2.7).
    /// `ssf.manage` by default.
    pub manage_scope: Option<String>,
    /// The scope of an access token that allows to read the configuration and the status of
    /// streams, and to poll them. `ssf.read` by default.
    pub read_scope: Option<String>,
    /// The claims the client of an access token is read from, the first that is there. Empty
    /// for `client_id` and `azp`.
    pub client_id_claims: Vec<String>,
    /// Whether only a token a client got for itself is taken, one of the client credentials
    /// grant. On by default.
    pub client_credentials_only: Option<bool>,
    /// What the `aud` of an access token has to name one of. Empty for the issuer of the
    /// transmitter.
    pub audiences: Vec<String>,
    /// How long the answer of an introspection endpoint for an active token is kept; it is
    /// also how long a revoked token is still accepted. Not at all, by default.
    #[serde(with = "humantime_serde::option")]
    pub introspection_cache_duration: Option<Duration>,
    /// The `http` URLs of authorization servers the transmitter may call, as patterns. For
    /// development.
    pub insecure_urls: Vec<String>,
    /// Which claims tell that a client got its token for itself, each with the value it has
    /// then: `preferred_username = "service-account-{client_id:lowercase}"` for Keycloak. Empty
    /// for `sub = "{client_id}"` (RFC 9068, section 2.2).
    #[serde(deserialize_with = "in_order")]
    pub client_token_claims: Vec<(String, String)>,
}

impl SsfTransmitterConfig {
    fn key(path: &str) -> String {
        format!("{CONFIGURATION_SECTION}.{path}")
    }

    fn receiver_key(name: &str, setting: &str) -> String {
        format!("{CONFIGURATION_SECTION}.receivers.{name}.{setting}")
    }

    /// The settings of the transmitter. The event families of the application have to be
    /// [applied](SsfConfig::apply) before, where `events-supported` names one.
    ///
    /// # Errors
    ///
    /// Names the setting the transmitter cannot work with.
    pub fn to_settings(&self) -> Result<SsfTransmitterSettings, SsfTransmitterConfigError> {
        if self.issuer.trim().is_empty() {
            return Err(SsfTransmitterConfigError::at(
                Self::key("issuer"),
                "The transmitter needs an issuer",
            ));
        }
        let mut settings = SsfTransmitterSettings::new(&self.issuer);
        if !self.events_supported.is_empty() {
            settings.events_supported = self.events_supported.clone();
        }
        settings
            .events_supported_uris()
            .map(drop)
            .map_err(|e| SsfTransmitterConfigError::at(Self::key("events-supported"), e))?;
        if !self.delivery_methods.is_empty() {
            settings.delivery_methods = methods(&self.delivery_methods);
        }
        if !self.profiles.is_empty() {
            settings.profiles = Vec::new();
            for profile in &self.profiles {
                let profile = SsfProfile::from(*profile);
                if !settings.profiles.contains(&profile) {
                    settings.profiles.push(profile);
                }
            }
        }
        if let Some(default_subjects) = self.default_subjects {
            settings.default_subjects = match default_subjects {
                SsfDefaultSubjectsConfig::All => SsfDefaultSubjects::All,
                SsfDefaultSubjectsConfig::None => SsfDefaultSubjects::None,
            };
        }
        if let Some(inactivity_action) = self.inactivity_action {
            settings.inactivity_action = match inactivity_action {
                SsfInactivityActionConfig::Pause => SsfInactivityAction::Pause,
                SsfInactivityActionConfig::Disable => SsfInactivityAction::Disable,
                SsfInactivityActionConfig::Delete => SsfInactivityAction::Delete,
            };
        }
        if !self.authorization_schemes.is_empty() {
            settings.authorization_schemes = self.authorization_schemes.clone();
        }
        insecure_patterns(&self.insecure_push_endpoint_urls)
            .map_err(|e| SsfTransmitterConfigError::at(Self::key("insecure-push-endpoint-urls"), e))?;
        if !self.insecure_push_endpoint_urls.is_empty() {
            tracing::warn!(
                patterns = ?shown(&self.insecure_push_endpoint_urls),
                "The SSF transmitter pushes SETs without TLS (easyssf.transmitter.insecure-push-endpoint-urls), \
                 which is for development only"
            );
        }
        settings.insecure_push_endpoint_patterns = self.insecure_push_endpoint_urls.clone();
        settings.inactivity_timeout = self.inactivity_timeout;
        set(
            &mut settings.subject_management_enabled,
            self.subject_management_enabled,
        );
        set(&mut settings.max_poll_events, self.max_poll_events);
        set(&mut settings.max_set_size, self.max_set_size);
        set(&mut settings.max_request_size, self.endpoints.max_request_size);
        set(&mut settings.min_verification_interval, self.min_verification_interval);
        set(
            &mut settings.verify_stream_after_creation,
            self.verify_stream_after_creation,
        );
        set(
            &mut settings.verify_stream_after_creation_delay,
            self.verify_stream_after_creation_delay,
        );
        set(
            &mut settings.stream_per_delivery_method,
            self.stream_per_delivery_method,
        );
        set(
            &mut settings.public_push_endpoints_only,
            self.public_push_endpoints_only,
        );
        let outbox = &self.outbox;
        set(&mut settings.outbox.interval, outbox.interval);
        set(&mut settings.outbox.batch_size, outbox.batch_size);
        set(&mut settings.outbox.max_attempts, outbox.max_attempts);
        set(&mut settings.outbox.max_retry_after, outbox.max_retry_after);
        set(&mut settings.outbox.push_timeout, outbox.push_timeout);
        set(&mut settings.outbox.pending_max_age, outbox.pending_max_age);
        set(&mut settings.outbox.delivered_retention, outbox.delivered_retention);
        set(&mut settings.outbox.dead_letter_retention, outbox.dead_letter_retention);
        set(&mut settings.outbox.claim_lease, outbox.claim_lease);
        set(&mut settings.outbox.poll.pending_max_age, outbox.poll.pending_max_age);
        set(
            &mut settings.outbox.poll.delivered_retention,
            outbox.poll.delivered_retention,
        );
        set(
            &mut settings.outbox.poll.dead_letter_retention,
            outbox.poll.dead_letter_retention,
        );
        if !outbox.backoff.is_empty() {
            settings.outbox.backoff = outbox.backoff.clone();
        }
        settings
            .validate()
            .map_err(|e| SsfTransmitterConfigError::at(CONFIGURATION_SECTION, e))?;
        Ok(settings)
    }

    /// The registrations of the receivers: what each of them may get, how, and where.
    ///
    /// # Errors
    ///
    /// Names the setting of the receiver that cannot be used: an event type that is none, a
    /// pattern no push endpoint fits, a receiver that is neither known by a token nor a client
    /// of an authorization server, or both.
    pub fn registrations(&self) -> Result<Vec<SsfReceiverRegistration>, SsfTransmitterConfigError> {
        let mut registrations = Vec::new();
        for (name, receiver) in &self.receivers {
            if name.trim().is_empty() {
                return Err(SsfTransmitterConfigError::at(
                    Self::key("receivers"),
                    "A receiver needs a name",
                ));
            }
            self.check_credentials(name, receiver)?;
            let mut registration = SsfReceiverRegistration::builder(name);
            if receiver.is_client() {
                // a client of another authorization server is named by its identifier there
                let client_id = SsfTransmitterReceiverConfig::text(receiver.client_id.as_ref()).unwrap_or(name);
                registration = registration.client_id(client_id);
            }
            if !receiver.events.is_empty() {
                registration = registration
                    .events(&receiver.events)
                    .map_err(|e| SsfTransmitterConfigError::at(Self::receiver_key(name, "events"), e))?;
            }
            if !receiver.delivery_methods.is_empty() {
                registration = registration.delivery_methods(&methods(&receiver.delivery_methods));
            }
            if !receiver.push_endpoint_urls.is_empty() {
                registration = registration
                    .push_endpoint_patterns(&receiver.push_endpoint_urls)
                    .map_err(|e| SsfTransmitterConfigError::at(Self::receiver_key(name, "push-endpoint-urls"), e))?;
            }
            if let Some(profile) = receiver.profile {
                // a receiver of a profile the transmitter does not speak would be spoken with in
                // another one than it reads
                let spoken = match self.profiles.as_slice() {
                    [] => profile == SsfProfileConfig::Ssf10,
                    profiles => profiles.contains(&profile),
                };
                if !spoken {
                    return Err(SsfTransmitterConfigError::at(
                        Self::receiver_key(name, "profile"),
                        "The transmitter does not speak this profile: name it among easyssf.transmitter.profiles",
                    ));
                }
                registration = registration.profile(profile.into());
            }
            if !receiver.audience.is_empty() {
                registration = registration.audience(&receiver.audience);
            }
            registration = registration.access(access(receiver.access));
            if let Some(interval) = receiver.min_verification_interval {
                registration = registration.min_verification_interval(interval);
            }
            if let Some(timeout) = receiver.inactivity_timeout {
                registration = registration.inactivity_timeout(timeout);
            }
            if let Some(status) = receiver.default_stream_status {
                registration = registration.default_stream_status(match status {
                    SsfStreamStatusConfig::Enabled => SsfStreamState::Enabled,
                    SsfStreamStatusConfig::Paused => SsfStreamState::Paused,
                    SsfStreamStatusConfig::Disabled => SsfStreamState::Disabled,
                });
            }
            if let Some(verify) = receiver.verify_stream_after_creation {
                registration = registration.verify_stream_after_creation(verify);
            }
            if let Some(regardless) = receiver.verification_regardless_of_status {
                registration = registration.verification_regardless_of_status(regardless);
            }
            if let Some(propagated) = receiver.trace_propagation {
                registration = registration.trace_propagation(propagated);
            }
            registrations.push(registration);
        }
        Ok(registrations)
    }

    /// A receiver is known by a token or is a client of an authorization server that is named.
    fn check_credentials(
        &self,
        name: &str,
        receiver: &SsfTransmitterReceiverConfig,
    ) -> Result<(), SsfTransmitterConfigError> {
        let text = SsfTransmitterReceiverConfig::text;
        let introspection = &receiver.introspection;
        let introspected = text(introspection.uri.as_ref()).is_some();
        if receiver.is_client() {
            if text(receiver.issuer_uri.as_ref()).is_none() {
                return Err(SsfTransmitterConfigError::at(
                    Self::receiver_key(name, "issuer-uri"),
                    "The receiver has no access-token, so it is a client of an authorization server: name its \
                     issuer. There is no authorization server in the transmitter",
                ));
            }
            if !introspected && *introspection != SsfIntrospectionConfig::default() {
                return Err(SsfTransmitterConfigError::at(
                    Self::receiver_key(name, "introspection.uri"),
                    "The introspection endpoint is not set",
                ));
            }
            return Ok(());
        }
        // a token of its own: what is said of a client would be read by nobody
        for (setting, set) in [
            ("client-id", text(receiver.client_id.as_ref()).is_some()),
            ("issuer-uri", text(receiver.issuer_uri.as_ref()).is_some()),
            ("jwk-set-uri", text(receiver.jwk_set_uri.as_ref()).is_some()),
            ("introspection", *introspection != SsfIntrospectionConfig::default()),
        ] {
            if set {
                return Err(SsfTransmitterConfigError::at(
                    Self::receiver_key(name, setting),
                    "The receiver has an access-token: it is known by that token and is no client of an \
                     authorization server. Leave one of the two out",
                ));
            }
        }
        Ok(())
    }

    /// The signer with the key or the keys `signing` names, `None` if it names none: the
    /// application hands the transmitter a signer of its own then, or one with a key that is
    /// [generated](JwtSsfSetSigner::generate), which every instance and every start has another
    /// of.
    ///
    /// # Errors
    ///
    /// If both are named, or a file cannot be read or holds no key to sign with. Neither the
    /// file nor anything in it is repeated.
    pub fn signer(&self) -> Result<Option<JwtSsfSetSigner>, SsfTransmitterConfigError> {
        let location = |set: &Option<String>| SsfTransmitterReceiverConfig::text(set.as_ref()).map(str::to_owned);
        let (key, keys) = (
            location(&self.signing.jwk_location),
            location(&self.signing.jwk_set_location),
        );
        let (setting, location, a_set) = match (key, keys) {
            (Some(_), Some(_)) => {
                return Err(SsfTransmitterConfigError::at(
                    Self::key("signing.jwk-set-location"),
                    "Set either jwk-location, for one key, or jwk-set-location, for several, not both",
                ));
            }
            (None, None) => return Ok(None),
            (Some(key), None) => ("signing.jwk-location", key, false),
            (None, Some(keys)) => ("signing.jwk-set-location", keys, true),
        };
        let refused = |why: &str| SsfTransmitterConfigError::at(Self::key(setting), why);
        // as a Spring resource names a file
        let path = location.strip_prefix("file:").unwrap_or(&location);
        // not what the file system said, which names the file
        let content = std::fs::read_to_string(path).map_err(|_| refused("The file could not be read"))?;
        let signer = match a_set {
            true => JwtSsfSetSigner::of_jwk_set(&content),
            false => JwtSsfSetSigner::of_jwk(&content),
        }
        .map_err(|why| refused(&why))?;
        tracing::info!(
            key = signer.key_id(),
            published = ?signer.published_key_ids(),
            "The transmitter signs with a key of its configuration"
        );
        Ok(Some(signer))
    }

    /// The builder of the transmitter of this configuration, with its settings, the
    /// registrations of its receivers in memory and, with `match-subjects-by-origin`, the
    /// matcher of subjects. The rest is said at the builder: the HTTP client it pushes with,
    /// its stores.
    ///
    /// # Errors
    ///
    /// As [`to_settings`](Self::to_settings) and [`registrations`](Self::registrations).
    pub fn builder(&self, signer: impl SsfSetSigner) -> Result<SsfTransmitterBuilder, SsfTransmitterConfigError> {
        let settings = self.to_settings()?;
        let registrations = InMemorySsfReceiverRegistrationStore::of(&settings.issuer, self.registrations()?)
            .map_err(|e| SsfTransmitterConfigError::at(Self::key("receivers"), e))?;
        let mut builder = SsfTransmitter::builder(settings, signer).receiver_registration_store(registrations);
        if self.match_subjects_by_origin {
            builder = builder.subject_matcher(SsfUriOriginSubjectMatcher);
        }
        Ok(builder)
    }

    /// What authenticates the receivers of this configuration: each receiver with an
    /// `access-token` by that token, and the clients of each authorization server by its access
    /// tokens, which are JWTs (RFC 9068) or, with `introspection`, asked about (RFC 7662). A
    /// token that is bound to a key is taken with its DPoP proof (RFC 9449).
    ///
    /// `registrations` is where the transmitter keeps the registrations of its receivers
    /// ([`SsfTransmitter::receiver_registrations`]): a client has at most the access of its
    /// registration. `http` calls the authorization servers. Nothing is called here: the
    /// metadata and the keys of an authorization server are read when its first token comes.
    ///
    /// # Errors
    ///
    /// Names the setting that cannot be used: two receivers with the same token or the same
    /// client, a URL the transmitter may not call, an authorization server two receivers say
    /// different things of, or two authorization servers that are to be introspected.
    pub fn authenticator(
        &self,
        registrations: Arc<dyn SsfReceiverRegistrationStore>,
        http: Arc<dyn SsfHttpClient>,
    ) -> Result<Arc<dyn SsfReceiverAuthenticator>, SsfTransmitterConfigError> {
        let text = SsfTransmitterReceiverConfig::text;
        let oauth2 = &self.oauth2;
        insecure_patterns(&oauth2.insecure_urls)
            .map_err(|e| SsfTransmitterConfigError::at(Self::key("oauth2.insecure-urls"), e))?;
        if !oauth2.insecure_urls.is_empty() {
            tracing::warn!(
                patterns = ?shown(&oauth2.insecure_urls),
                "The SSF transmitter calls authorization servers without TLS \
                 (easyssf.transmitter.oauth2.insecure-urls), which is for development only"
            );
        }
        let mut authenticators: Vec<Arc<dyn SsfReceiverAuthenticator>> = Vec::new();
        let mut tokens = HashSet::new();
        // the clients of each authorization server, in the order of the configuration
        let mut issuers: Vec<Issuer<'_>> = Vec::new();
        let mut client_ids: HashMap<&str, &str> = HashMap::new();
        for (name, receiver) in &self.receivers {
            self.check_credentials(name, receiver)?;
            if let Some(token) = text(receiver.access_token.as_ref()) {
                if !tokens.insert(token) {
                    return Err(SsfTransmitterConfigError::at(
                        Self::receiver_key(name, "access-token"),
                        "Another receiver has the same access token: who calls could not be told",
                    ));
                }
                authenticators.push(Arc::new(
                    FixedTokenSsfReceiverAuthenticator::new(name, token).with_access(access(receiver.access)),
                ));
                continue;
            }
            let issuer_uri = text(receiver.issuer_uri.as_ref()).unwrap_or_default();
            let client_id = text(receiver.client_id.as_ref()).unwrap_or(name);
            // stricter than a client per authorization server: the registration of a receiver
            // names its client without the authorization server, and is found by it
            if let Some(other) = client_ids.insert(client_id, name) {
                return Err(SsfTransmitterConfigError::at(
                    Self::receiver_key(name, "client-id"),
                    format!("The receiver {other} is the client {client_id} already"),
                ));
            }
            let index = match issuers.iter().position(|issuer| issuer.uri == issuer_uri) {
                Some(index) => index,
                None => {
                    // what is wrong with an issuer itself, which no setting for development
                    // would put right: of every issuer, also one whose keys are named or whose
                    // tokens are asked about, for which the metadata of the issuer is not read
                    crate::auth::SsfAuthorizationServerMetadata::check_issuer(issuer_uri)
                        .map_err(|e| SsfTransmitterConfigError::at(Self::receiver_key(name, "issuer-uri"), e))?;
                    issuers.push(Issuer {
                        uri: issuer_uri,
                        named_by: name,
                        clients: Vec::new(),
                        jwk_set_uri: None,
                        introspection: None,
                    });
                    issuers.len() - 1
                }
            };
            let issuer = &mut issuers[index];
            issuer.clients.push((client_id, name));
            if let Some(jwk_set_uri) = text(receiver.jwk_set_uri.as_ref()) {
                // one authorization server has its keys in one place
                if issuer.jwk_set_uri.is_some_and(|other| other != jwk_set_uri) {
                    return Err(SsfTransmitterConfigError::at(
                        Self::receiver_key(name, "jwk-set-uri"),
                        format!(
                            "Another receiver of {} names another JWK Set URI for it: say it at one of them",
                            uris::for_message_text(issuer_uri)
                        ),
                    ));
                }
                issuer.jwk_set_uri = Some(jwk_set_uri);
            }
            if text(receiver.introspection.uri.as_ref()).is_some() {
                // one authorization server is asked in one way
                if issuer
                    .introspection
                    .is_some_and(|(_, other)| *other != receiver.introspection)
                {
                    return Err(SsfTransmitterConfigError::at(
                        Self::receiver_key(name, "introspection.uri"),
                        format!(
                            "Another receiver of {} names another introspection endpoint or client for it: say it \
                             at one of them",
                            uris::for_message_text(issuer_uri)
                        ),
                    ));
                }
                issuer.introspection = Some((name, &receiver.introspection));
            }
        }
        let introspected: Vec<&str> = issuers
            .iter()
            .filter(|issuer| issuer.introspection.is_some())
            .map(|issuer| issuer.uri)
            .collect();
        if introspected.len() > 1 {
            // RFC 7662, section 4: an opaque token does not say whose it is, and with two
            // authorization servers to ask the token of the one would be shown to the other
            return Err(SsfTransmitterConfigError::at(
                Self::key("receivers"),
                format!(
                    "The access tokens of more than one authorization server are to be introspected: {}. An \
                     opaque token does not say which of them issued it and would be shown to all of them. \
                     Introspect at one, and have the others issue JWTs",
                    shown(
                        &introspected
                            .iter()
                            .map(|issuer| (*issuer).to_owned())
                            .collect::<Vec<_>>()
                    )
                    .join(", ")
                ),
            ));
        }
        let dpop_proofs = Arc::new(JwtSsfDpopProofVerifier::new());
        let own_token_claims = oauth2.client_token_claims.clone();
        // as they are written: a scope that is set and empty is no scope, not the default
        let scope = |set: &Option<String>, default: &str| set.clone().unwrap_or_else(|| default.to_owned());
        let manage_scope = scope(&oauth2.manage_scope, SsfReceiverAccess::MANAGE_SCOPE);
        let read_scope = scope(&oauth2.read_scope, SsfReceiverAccess::READ_SCOPE);
        for (set, scope) in [
            ("oauth2.manage-scope", &manage_scope),
            ("oauth2.read-scope", &read_scope),
        ] {
            SsfAccessScopes::check(scope).map_err(|e| SsfTransmitterConfigError::at(Self::key(set), e))?;
        }
        let no_scope = |e: String| SsfTransmitterConfigError::at(Self::key("oauth2"), e);
        if oauth2.client_id_claims.iter().any(|claim| claim.trim().is_empty()) {
            return Err(SsfTransmitterConfigError::at(
                Self::key("oauth2.client-id-claims"),
                "A claim the client of an access token is read from has no name",
            ));
        }
        let tokens_of_users = oauth2.client_credentials_only == Some(false);
        for issuer in issuers {
            let clients = issuer.clients.iter().map(|(client, name)| (*client, *name));
            let authenticator: Arc<dyn SsfReceiverAuthenticator> = match issuer.introspection {
                Some((named_by, introspection)) => {
                    let key = |setting: &str| Self::receiver_key(named_by, &format!("introspection.{setting}"));
                    let uri = text(introspection.uri.as_ref()).unwrap_or_default();
                    let url = Url::parse(uri)
                        .map_err(|e| SsfTransmitterConfigError::at(key("uri"), format!("No URL: {e}")))?;
                    let Some(client_id) = text(introspection.client_id.as_ref()) else {
                        return Err(SsfTransmitterConfigError::at(
                            key("client-id"),
                            "The client the transmitter calls the introspection endpoint as is not set",
                        ));
                    };
                    let Some(client_secret) = text(introspection.client_secret.as_ref()) else {
                        return Err(SsfTransmitterConfigError::at(
                            key("client-secret"),
                            "The secret of the client the transmitter calls the introspection endpoint as is not set",
                        ));
                    };
                    let introspector = HttpSsfTokenIntrospector::new(
                        url,
                        client_id,
                        client_secret,
                        http.clone(),
                        &oauth2.insecure_urls,
                    )
                    .map_err(|e| SsfTransmitterConfigError::at(key("uri"), e))?;
                    let introspector = match introspection.client_authentication {
                        Some(SsfIntrospectionAuthenticationConfig::ClientSecretPost) => {
                            introspector.with_authentication(SsfIntrospectionClientAuthentication::Post)
                        }
                        Some(SsfIntrospectionAuthenticationConfig::ClientSecretJwt) => introspector
                            .with_client_assertion(
                                text(introspection.client_assertion_audience.as_ref()).unwrap_or(issuer.uri),
                            )
                            .map_err(|e| SsfTransmitterConfigError::at(key("client-secret"), e))?,
                        _ => introspector.with_authentication(SsfIntrospectionClientAuthentication::Basic),
                    };
                    let mut authenticator =
                        IntrospectionSsfReceiverAuthenticator::new(issuer.uri, clients, introspector)
                            .with_audiences(oauth2.audiences.clone())
                            .with_cache_duration(oauth2.introspection_cache_duration.unwrap_or_default())
                            .with_dpop_proof_verifier(dpop_proofs.clone())
                            .with_receiver_registrations(registrations.clone())
                            .with_client_id_claims(oauth2.client_id_claims.clone())
                            .with_scopes(&manage_scope, &read_scope)
                            .map_err(no_scope)?;
                    if !own_token_claims.is_empty() {
                        authenticator = authenticator.with_own_token_claims(own_token_claims.clone());
                    }
                    if tokens_of_users {
                        authenticator = authenticator.allowing_tokens_of_users();
                    }
                    tracing::info!(
                        issuer = uris::for_message_text(issuer.uri),
                        endpoint = uris::for_message_text(uri),
                        "The access tokens of an authorization server are introspected"
                    );
                    Arc::new(authenticator)
                }
                None => {
                    let verifier = match issuer.jwk_set_uri {
                        Some(jwk_set_uri) => {
                            let key = Self::receiver_key(issuer.named_by, "jwk-set-uri");
                            let url = Url::parse(jwk_set_uri)
                                .ok()
                                // as it is written, not only as it is read
                                .filter(|url| allows_url(url, jwk_set_uri, &oauth2.insecure_urls))
                                .ok_or_else(|| {
                                    SsfTransmitterConfigError::at(
                                        &key,
                                        "The JWK Set URI has to be an https URL, or an http one of this machine or \
                                         one that is allowed for development",
                                    )
                                })?;
                            JwtSsfReceiverAuthenticator::with_jwk_set_uri(
                                issuer.uri,
                                url,
                                http.clone(),
                                &oauth2.insecure_urls,
                            )
                            .map_err(|e| SsfTransmitterConfigError::at(key, e))?
                        }
                        None => JwtSsfReceiverAuthenticator::with_issuer_metadata(
                            issuer.uri,
                            http.clone(),
                            &oauth2.insecure_urls,
                        )
                        .map_err(|e| {
                            SsfTransmitterConfigError::at(Self::receiver_key(issuer.named_by, "issuer-uri"), e)
                        })?,
                    };
                    let mut authenticator = verifier
                        .with_receivers(clients)
                        .with_audiences(oauth2.audiences.clone())
                        .with_dpop_proof_verifier(dpop_proofs.clone())
                        .with_receiver_registrations(registrations.clone())
                        .with_client_id_claims(oauth2.client_id_claims.clone())
                        .with_scopes(&manage_scope, &read_scope)
                        .map_err(no_scope)?;
                    if !own_token_claims.is_empty() {
                        authenticator = authenticator.with_own_token_claims(own_token_claims.clone());
                    }
                    if tokens_of_users {
                        authenticator = authenticator.allowing_tokens_of_users();
                    }
                    Arc::new(authenticator)
                }
            };
            authenticators.push(authenticator);
        }
        Ok(match authenticators.len() {
            1 => authenticators.remove(0),
            // none: nobody is let in
            _ => Arc::new(AnyOfSsfReceiverAuthenticator::new(authenticators)),
        })
    }

    /// The endpoints of a transmitter of this configuration: what
    /// [authenticates](Self::authenticator) its receivers, with the registrations the
    /// transmitter keeps, and whether a page of another origin may read its public documents.
    ///
    /// # Errors
    ///
    /// As [`authenticator`](Self::authenticator).
    pub fn endpoints(
        &self,
        transmitter: SsfTransmitter,
        http: impl SsfHttpClient,
    ) -> Result<SsfTransmitterEndpoints, SsfTransmitterConfigError> {
        let authenticator = self.authenticator(transmitter.receiver_registrations(), Arc::new(http))?;
        Ok(SsfTransmitterEndpoints::new(transmitter, authenticator)
            .with_cors_enabled(self.endpoints.cors.enabled.unwrap_or(true)))
    }
}

/// An authorization server with the receivers that are its clients.
struct Issuer<'a> {
    uri: &'a str,
    /// The receiver that named it first: where what is wrong with it is said.
    named_by: &'a str,
    /// Client identifier and name of each receiver.
    clients: Vec<(&'a str, &'a str)>,
    jwk_set_uri: Option<&'a str>,
    /// With the receiver that said so.
    introspection: Option<(&'a str, &'a SsfIntrospectionConfig)>,
}

/// URLs or patterns of a configuration as a log line has them: without what may be a secret.
fn shown(urls: &[String]) -> Vec<String> {
    urls.iter().map(|url| uris::for_message_text(url)).collect()
}

/// Patterns for URLs that are called without TLS: a pattern for https URLs allows nothing that
/// is not allowed already, and is a misunderstanding.
fn insecure_patterns(configured: &[String]) -> Result<(), String> {
    patterns::validate(configured)?;
    match configured.iter().find(|pattern| !pattern.starts_with("http://")) {
        Some(pattern) => Err(format!(
            "{} is no pattern for http URLs: https URLs need none",
            uris::for_message_text(pattern)
        )),
        None => Ok(()),
    }
}

fn set<T>(setting: &mut T, configured: Option<T>) {
    if let Some(configured) = configured {
        *setting = configured;
    }
}

fn methods(configured: &[SsfDeliveryMethodConfig]) -> Vec<SsfDeliveryMethod> {
    let mut methods: Vec<SsfDeliveryMethod> = Vec::new();
    for method in configured {
        let method = SsfDeliveryMethod::from(*method);
        if !methods.contains(&method) {
            methods.push(method);
        }
    }
    methods
}

fn access(configured: Option<SsfReceiverAccessConfig>) -> SsfReceiverAccess {
    match configured {
        Some(SsfReceiverAccessConfig::Read) => SsfReceiverAccess::Read,
        Some(SsfReceiverAccessConfig::Manage) | None => SsfReceiverAccess::Manage,
    }
}

/// A table as the entries it has, in the order they are written in.
fn in_order<'de, D: serde::Deserializer<'de>, V: Deserialize<'de>>(
    deserializer: D,
) -> Result<Vec<(String, V)>, D::Error> {
    struct Entries<V>(std::marker::PhantomData<V>);
    impl<'de, V: Deserialize<'de>> serde::de::Visitor<'de> for Entries<V> {
        type Value = Vec<(String, V)>;

        fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
            formatter.write_str("a table of names")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut entries = Vec::new();
            while let Some(entry) = map.next_entry::<String, V>()? {
                entries.push(entry);
            }
            Ok(entries)
        }
    }
    deserializer.deserialize_map(Entries(std::marker::PhantomData))
}

fn durations<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Vec<Duration>, D::Error> {
    #[derive(Deserialize)]
    struct Humantime(#[serde(with = "humantime_serde")] Duration);
    Ok(Vec::<Humantime>::deserialize(deserializer)?
        .into_iter()
        .map(|duration| duration.0)
        .collect())
}

/// A number of bytes, or a number with `B`, `KB` or `MB` (of 1024) as Spring Boot writes a
/// `DataSize`.
fn data_size<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<usize>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Written {
        Bytes(usize),
        Text(String),
    }
    let Some(written) = Option::<Written>::deserialize(deserializer)? else {
        return Ok(None);
    };
    let text = match written {
        Written::Bytes(bytes) => return Ok(Some(bytes)),
        Written::Text(text) => text,
    };
    let trimmed = text.trim();
    let digits = trimmed.trim_end_matches(|c: char| c.is_ascii_alphabetic());
    let unit: usize = match trimmed[digits.len()..].to_ascii_uppercase().as_str() {
        "" | "B" => 1,
        "KB" => 1024,
        "MB" => 1024 * 1024,
        _ => {
            return Err(serde::de::Error::custom(format!(
                "{text} is no size: a number of bytes, or one with B, KB or MB"
            )));
        }
    };
    digits
        .trim()
        .parse::<usize>()
        .ok()
        .and_then(|number| number.checked_mul(unit))
        .map(Some)
        .ok_or_else(|| {
            serde::de::Error::custom(format!("{text} is no size: a number of bytes, or one with B, KB or MB"))
        })
}
