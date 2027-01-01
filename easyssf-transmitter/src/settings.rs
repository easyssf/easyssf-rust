//! What makes one transmitter differ from another.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use easyssf_core::{SsfDeliveryMethod, SsfProfile, event_types, uris};
use url::Url;

use crate::patterns;

/// A clock: the time now. Tests replace it. The same type as the clock of `easyssf-receiver`.
pub use easyssf_core::Clock;

/// Which subjects a stream gets the events of before its receiver says so (SSF 1.0, section
/// 7.1, `default_subjects`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SsfDefaultSubjects {
    /// All subjects, but the ones the receiver removed.
    #[default]
    All,
    /// No subject, but the ones the receiver added.
    None,
}

impl SsfDefaultSubjects {
    /// The value of `default_subjects`: `ALL` or `NONE`.
    pub fn value(self) -> &'static str {
        match self {
            Self::All => "ALL",
            Self::None => "NONE",
        }
    }
}

/// What a transmitter does with a stream whose receiver went quiet. The specification leaves the
/// choice to the transmitter (SSF 1.0, section 8.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SsfInactivityAction {
    /// The stream is paused: its events are kept, and delivered when the receiver enables it
    /// again. The receiver is told with a stream updated event.
    #[default]
    Pause,
    /// The stream is disabled: what waits is dropped and nothing is kept for it. The receiver is
    /// told with a stream updated event.
    Disable,
    /// The stream is deleted, with what waits for it. The receiver is not told: there is no
    /// event for it.
    Delete,
}

/// How the outbox delivers: how often it looks, how often it tries, how long it keeps what is
/// settled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfOutboxSettings {
    /// How often the outbox is looked through for SETs to push, besides when one is queued. 5
    /// seconds by default.
    pub interval: Duration,
    /// After how many failed attempts a push is given up. 9 by default: one more than there are
    /// delays, so that the last delay is waited as well.
    pub max_attempts: u32,
    /// How long a failed push waits for its next attempt, by the number of attempts so far; the
    /// last one for every attempt beyond. 1 s, 5 s, 30 s, 2 min, 10 min, 1 h, 6 h and 24 h by
    /// default: about 31 hours, so that an outage of a receiver over a night and a working day is
    /// waited out.
    pub backoff: Vec<Duration>,
    /// The longest a receiver can put a push off with `Retry-After`. An hour by default.
    pub max_retry_after: Duration,
    /// The most entries one look through the outbox pushes. 100 by default.
    pub batch_size: usize,
    /// How long a SET may wait to be pushed before it is given up; longer than the backoff
    /// takes. 3 days by default.
    pub pending_max_age: Duration,
    /// How long a SET that was pushed is kept, so that the same SET is not queued twice. An hour
    /// by default.
    pub delivered_retention: Duration,
    /// How long a SET that was to be pushed and was given up is kept for whoever operates the
    /// transmitter. A week by default.
    pub dead_letter_retention: Duration,
    /// How long a push may take, the response included. 10 seconds by default.
    pub push_timeout: Duration,
    /// How long an instance may hold the SETs it took before another instance takes them;
    /// longer than a push takes. 5 minutes by default.
    pub claim_lease: Duration,
    /// How long the SETs of a stream that is polled are kept.
    pub poll: SsfPollOutboxSettings,
}

/// How long the SETs a receiver fetches are kept: a receiver that polls comes when it likes, so
/// they wait longer than the ones that are pushed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfPollOutboxSettings {
    /// How long a SET may wait to be fetched before it is given up. A week by default.
    pub pending_max_age: Duration,
    /// How long a SET that was acknowledged is kept, so that the same SET is not queued twice.
    /// An hour by default.
    pub delivered_retention: Duration,
    /// How long a SET that was given up is kept for whoever operates the transmitter. Two
    /// weeks by default.
    pub dead_letter_retention: Duration,
}

impl Default for SsfPollOutboxSettings {
    fn default() -> Self {
        let days = |days: u64| Duration::from_secs(days * 24 * 3600);
        Self {
            pending_max_age: days(7),
            delivered_retention: Duration::from_secs(3600),
            dead_letter_retention: days(14),
        }
    }
}

impl Default for SsfOutboxSettings {
    fn default() -> Self {
        let seconds = Duration::from_secs;
        Self {
            interval: seconds(5),
            max_attempts: 9,
            backoff: vec![
                seconds(1),
                seconds(5),
                seconds(30),
                seconds(120),
                seconds(600),
                seconds(3600),
                seconds(6 * 3600),
                seconds(24 * 3600),
            ],
            max_retry_after: seconds(3600),
            batch_size: 100,
            pending_max_age: seconds(3 * 24 * 3600),
            delivered_retention: seconds(3600),
            dead_letter_retention: seconds(7 * 24 * 3600),
            push_timeout: seconds(10),
            claim_lease: seconds(300),
            poll: SsfPollOutboxSettings::default(),
        }
    }
}

impl SsfOutboxSettings {
    /// How long a SET that is delivered in the given way may wait, how long it is kept once it
    /// is delivered and how long once it is given up.
    pub fn retention(&self, delivery: easyssf_core::SsfDeliveryMethod) -> (Duration, Duration, Duration) {
        match delivery {
            easyssf_core::SsfDeliveryMethod::Push => (
                self.pending_max_age,
                self.delivered_retention,
                self.dead_letter_retention,
            ),
            easyssf_core::SsfDeliveryMethod::Poll => (
                self.poll.pending_max_age,
                self.poll.delivered_retention,
                self.poll.dead_letter_retention,
            ),
        }
    }

    /// How long a push waits after the given number of failed attempts.
    pub fn delay_after(&self, attempts: u32) -> Duration {
        let index = (attempts.max(1) as usize - 1).min(self.backoff.len().saturating_sub(1));
        self.backoff.get(index).copied().unwrap_or(Duration::from_secs(1))
    }
}

/// What makes one transmitter differ from another: its issuer, the events it supports, the
/// delivery methods it offers, which subjects a stream gets by default, the audience of its SETs.
/// Both the metadata it publishes and how it behaves follow from them. Fill it with
/// `..SsfTransmitterSettings::new(issuer)`.
#[derive(Clone)]
pub struct SsfTransmitterSettings {
    /// The issuer of the transmitter, an https URL without query and fragment (SSF 1.0, section
    /// 7.1), or an http URL of a loopback address for a transmitter on the machine of a
    /// developer; its endpoints are below it. A slash at its end is left out.
    pub issuer: String,
    /// The event types the transmitter can send (alias or URI): those of CAEP, RISC and SCIM
    /// Events easyssf has a constant for by default.
    pub events_supported: Vec<String>,
    /// The profiles the transmitter speaks: SSF 1.0, which is the default, and for receivers
    /// that were built against the drafts and never moved on [`SsfProfile::SseCaep`]. A
    /// transmitter that speaks the legacy profile publishes the metadata of the drafts as well,
    /// and a receiver whose [registration](crate::SsfReceiverRegistration::profile) says so
    /// names the delivery methods as the drafts did and gets its SETs in their shape.
    pub profiles: Vec<SsfProfile>,
    /// The delivery methods it offers, push and poll by default.
    pub delivery_methods: Vec<SsfDeliveryMethod>,
    /// Which subjects a stream gets the events of by default, all of them by default.
    pub default_subjects: SsfDefaultSubjects,
    /// Whether receivers add and remove subjects themselves (SSF 1.0, section 8.1.3). Without,
    /// the metadata names neither endpoint, which are optional, and a request to them is
    /// answered with 404. On by default.
    pub subject_management_enabled: bool,
    /// The audience of the SETs of a stream, the same for every receiver; the name of the
    /// receiver if empty, the default.
    pub audience: Vec<String>,
    /// The most SETs a poll hands out, whatever the receiver asks for. 100 by default.
    pub max_poll_events: usize,
    /// The most bytes a SET may have, in JWS compact serialization. 65 535 by default.
    pub max_set_size: usize,
    /// The most bytes the body of a request may have. 256 KiB by default.
    pub max_request_size: usize,
    /// How often a receiver may ask for a verification (SSF 1.0, sections 8.1.1 and 8.1.4.2),
    /// told as `min_verification_interval`: once a minute by default, zero for no limit.
    pub min_verification_interval: Duration,
    /// Whether a verification event is sent to a paused and a disabled stream too, as SSF 1.0,
    /// section 8.1.4 lets a transmitter send one at any time. Off by default: section 8.1.2 says
    /// a paused or disabled stream transmits no events and exempts none.
    pub verification_regardless_of_status: bool,
    /// Whether a stream gets a verification event when it is created, without a `state` as
    /// nobody asked for it (SSF 1.0, section 8.1.4.1), so that its receiver sees that delivery
    /// works. Off by default.
    pub verify_stream_after_creation: bool,
    /// Whether a receiver may have two streams, one that is pushed to and one it polls, which
    /// deliver different event types: an event type a receiver asks for with a change of the
    /// one stream moves there from the other. Off by default: a receiver has one stream (SSF
    /// 1.0, section 8.1.1.1).
    pub stream_per_delivery_method: bool,
    /// After how long without its receiver being seen a stream expires (SSF 1.0, section 8.1.1,
    /// `inactivity_timeout`), a second at least: its receiver polled, or called the stream
    /// management API for it. `None`, the default, for never. A registration may say otherwise
    /// for its receiver.
    pub inactivity_timeout: Option<Duration>,
    /// What becomes of a stream that expires; it is paused by default.
    pub inactivity_action: SsfInactivityAction,
    /// How long after its creation such an event is pushed: when the receiver has the answer
    /// that tells it the stream. 1.5 seconds by default.
    pub verify_stream_after_creation_delay: Duration,
    /// The `http` URLs the transmitter pushes to, none by default: a transmitter pushes over
    /// https and nothing else (RFC 8935, section 5.1). `http://localhost:9001/ssf/*` for one
    /// receiver, `http://*` for any, for development, see [`patterns`].
    pub insecure_push_endpoint_patterns: Vec<String>,
    /// Whether the transmitter pushes to public addresses only: a push endpoint whose host is, or
    /// leads to, an address that is [not public](crate::is_public_address) is refused, when a
    /// stream is created and again before every push, as a host name may lead somewhere else by
    /// then. What is left open is a name that changes between that look and the connection,
    /// which looks the name up once more. Off by default: a transmitter may well push to
    /// receivers next to it.
    pub public_push_endpoints_only: bool,
    /// How a receiver is authorized at the endpoints of the transmitter, as the metadata names
    /// it (`authorization_schemes`, SSF 1.0, section 7.1): bearer tokens, `urn:ietf:rfc:6750`, by
    /// default. The CAEP Interoperability Profile 1.0 (section 2.3.7) asks for
    /// `urn:ietf:rfc:6749`.
    pub authorization_schemes: Vec<String>,
    /// How the outbox delivers.
    pub outbox: SsfOutboxSettings,
    /// The clock.
    pub clock: Clock,
}

impl SsfTransmitterSettings {
    /// The settings of a transmitter with the given issuer and the defaults.
    pub fn new(issuer: &str) -> Self {
        Self {
            issuer: issuer.strip_suffix('/').unwrap_or(issuer).to_owned(),
            events_supported: event_types::deliverable_event_types(),
            profiles: vec![SsfProfile::Ssf10],
            delivery_methods: vec![SsfDeliveryMethod::Push, SsfDeliveryMethod::Poll],
            default_subjects: SsfDefaultSubjects::All,
            subject_management_enabled: true,
            audience: Vec::new(),
            max_poll_events: 100,
            max_set_size: 65_535,
            max_request_size: 256 * 1024,
            min_verification_interval: Duration::from_secs(60),
            verification_regardless_of_status: false,
            verify_stream_after_creation: false,
            verify_stream_after_creation_delay: Duration::from_millis(1500),
            stream_per_delivery_method: false,
            inactivity_timeout: None,
            inactivity_action: SsfInactivityAction::Pause,
            insecure_push_endpoint_patterns: Vec::new(),
            public_push_endpoints_only: false,
            authorization_schemes: vec!["urn:ietf:rfc:6750".to_owned()],
            outbox: SsfOutboxSettings::default(),
            clock: Arc::new(SystemTime::now),
        }
    }

    /// Checks the settings, as a transmitter does when it is built.
    ///
    /// # Errors
    ///
    /// If the issuer is no https URL, or http URL of a loopback address, with a host and without
    /// query, fragment and user information; if a pattern is none; or if a number is zero.
    pub fn validate(&self) -> Result<Url, String> {
        // not in the words of the parser: the message is logged and shown
        let issuer = Url::parse(&self.issuer).map_err(|_| "The issuer is no URL".to_owned())?;
        // as it is written: the url crate reads `https:/host/path` as `https://host/path`, and
        // the endpoints would be below another issuer than the one that is configured
        let authority = self
            .issuer
            .split_once(':')
            .and_then(|(_, rest)| rest.strip_prefix("//"));
        if authority.is_none_or(|authority| authority.is_empty() || authority.starts_with('/')) {
            return Err("The issuer must be a URL with a host, as in https://host/path".to_owned());
        }
        let secure = issuer.scheme() == "https" || (issuer.scheme() == "http" && uris::is_loopback(&issuer));
        if !issuer.has_host() || !secure {
            return Err("The issuer must be an https URL, or an http URL of a loopback address".to_owned());
        }
        if issuer.query().is_some() || issuer.fragment().is_some() || self.issuer.contains(['?', '#']) {
            return Err("The issuer must not have a query or fragment".to_owned());
        }
        if uris::has_user_information(&issuer) || uris::has_user_information_text(&self.issuer) {
            // it is the iss of every SET and the address of the metadata: nothing to log in with
            return Err("The issuer must not have user information".to_owned());
        }
        if self.inactivity_timeout.is_some_and(|timeout| timeout.as_secs() == 0) {
            return Err("The inactivity timeout must be a second at least".to_owned());
        }
        patterns::validate(&self.insecure_push_endpoint_patterns)?;
        self.events_supported_uris()?;
        if self
            .insecure_push_endpoint_patterns
            .iter()
            .any(|pattern| !pattern.starts_with("http://"))
        {
            return Err("An insecure push endpoint pattern is one for http URLs".to_owned());
        }
        if self.outbox.claim_lease <= self.outbox.push_timeout {
            // another instance would take a SET while this one still pushes it
            return Err("The claim lease of the outbox must be longer than a push may take".to_owned());
        }
        if self.delivery_methods.is_empty() {
            return Err("The transmitter must offer a delivery method".to_owned());
        }
        if self.profiles.is_empty() {
            return Err("The transmitter must speak a profile".to_owned());
        }
        if self.max_poll_events == 0 || self.max_set_size == 0 || self.max_request_size == 0 {
            return Err("max_poll_events, max_set_size and max_request_size must be positive".to_owned());
        }
        if self.outbox.max_attempts == 0 || self.outbox.batch_size == 0 || self.outbox.interval.is_zero() {
            return Err("The attempts, the batch size and the interval of the outbox must be positive".to_owned());
        }
        Ok(issuer)
    }

    /// Whether the transmitter speaks the legacy profile of the drafts, [`SsfProfile::SseCaep`].
    pub fn speaks_legacy_profile(&self) -> bool {
        self.profiles.contains(&SsfProfile::SseCaep)
    }

    /// The event types the transmitter can send, as URIs, each once: an alias or a URI of
    /// [`events_supported`](Self::events_supported) is its event type, and the name of an event
    /// family (`caep`, or one an application registered) is all its event types that are known
    /// by name, see [`event_types::resolve_all`].
    ///
    /// # Errors
    ///
    /// If a family is named that has no event types known by name, or no event type is named.
    pub fn events_supported_uris(&self) -> Result<Vec<String>, String> {
        if self.events_supported.is_empty() {
            return Err("The transmitter must support an event type".to_owned());
        }
        event_types::resolve_all(&self.events_supported).map_err(|e| e.to_string())
    }

    /// Whether the transmitter pushes to the URL: an https URL, or an http URL its
    /// [patterns](Self::insecure_push_endpoint_patterns) name. `as_sent` is the URL as the
    /// receiver wrote it.
    pub fn allows_push_endpoint(&self, endpoint: &Url, as_sent: &str) -> bool {
        if !endpoint.has_host() || endpoint.fragment().is_some() || !endpoint.username().is_empty() {
            return false;
        }
        match endpoint.scheme() {
            "https" => true,
            "http" => patterns::matches(&self.insecure_push_endpoint_patterns, endpoint, as_sent),
            _ => false,
        }
    }

    /// The event types that are sent whatever the status of their stream is: the stream updated
    /// event, which tells the receiver of the status (SSF 1.0, section 8.1.5), and the
    /// verification event if the transmitter
    /// [sends it regardless](Self::verification_regardless_of_status).
    pub fn status_independent_event_types(&self) -> Vec<&'static str> {
        Self::status_independent_event_types_with(self.verification_regardless_of_status)
    }

    /// The event types that are sent whatever the status of a stream is, with or without the
    /// verification event: a registration may say for its receiver what the settings say for
    /// all.
    pub fn status_independent_event_types_with(verification_regardless_of_status: bool) -> Vec<&'static str> {
        if verification_regardless_of_status {
            vec![event_types::SSF_STREAM_UPDATED, event_types::SSF_STREAM_VERIFICATION]
        } else {
            vec![event_types::SSF_STREAM_UPDATED]
        }
    }
}

impl std::fmt::Debug for SsfTransmitterSettings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsfTransmitterSettings")
            .field("issuer", &self.issuer)
            .field("delivery_methods", &self.delivery_methods)
            .field("default_subjects", &self.default_subjects)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issuer_is_an_https_url_or_one_of_this_machine() {
        for issuer in [
            "http://idp.example",
            "ftp://idp.example",
            "https:/idp.example",
            "https://idp.example?tenant=a",
            "https://idp.example/#x",
            "idp.example",
            "",
        ] {
            assert!(SsfTransmitterSettings::new(issuer).validate().is_err(), "{issuer}");
        }
        for issuer in [
            "https://idp.example",
            "https://idp.example/tenants/a/",
            "http://localhost:9000",
            "http://127.0.0.1:9000/t",
        ] {
            assert!(SsfTransmitterSettings::new(issuer).validate().is_ok(), "{issuer}");
        }
        assert_eq!(
            SsfTransmitterSettings::new("https://idp.example/t/").issuer,
            "https://idp.example/t"
        );
    }

    #[test]
    fn transmitter_pushes_over_https_unless_a_url_is_named() {
        let allows = |settings: &SsfTransmitterSettings, url: &str| {
            Url::parse(url).is_ok_and(|parsed| settings.allows_push_endpoint(&parsed, url))
        };
        // also a transmitter on a loopback address: where it pushes is not concluded from its issuer
        let mut settings = SsfTransmitterSettings::new("http://localhost:9000");
        assert!(!allows(&settings, "http://localhost:9001/ssf/push"));
        assert!(!allows(&settings, "http://rx.example/push"));
        assert!(!allows(&settings, "ftp://rx.example/push"));
        assert!(!allows(&settings, "https://user@rx.example/push"));
        assert!(allows(&settings, "https://rx.example/push"));
        settings.insecure_push_endpoint_patterns = vec!["http://localhost:9001/ssf/*".to_owned()];
        assert!(settings.validate().is_ok());
        assert!(allows(&settings, "http://localhost:9001/ssf/push"));
        assert!(!allows(&settings, "http://localhost:9002/ssf/push"));
        assert!(!allows(&settings, "http://localhost:9001/ssf/../admin"));
        // a pattern for https is none: those URLs are allowed anyway
        settings.insecure_push_endpoint_patterns = vec!["https://rx.example/*".to_owned()];
        assert!(settings.validate().is_err());
    }

    #[test]
    fn failed_push_waits_longer_each_time() {
        let outbox = SsfOutboxSettings::default();
        assert_eq!(outbox.delay_after(1), Duration::from_secs(1));
        assert_eq!(outbox.delay_after(3), Duration::from_secs(30));
        assert_eq!(outbox.delay_after(7), Duration::from_secs(6 * 3600));
        assert_eq!(outbox.delay_after(8), Duration::from_secs(24 * 3600));
        assert_eq!(outbox.delay_after(20), Duration::from_secs(24 * 3600));
        // an attempt more than there are delays, or the last delay is never waited
        assert_eq!(outbox.max_attempts as usize, outbox.backoff.len() + 1);
        let waited: Duration = (1..outbox.max_attempts)
            .map(|attempts| outbox.delay_after(attempts))
            .sum();
        assert_eq!(waited, outbox.backoff.iter().sum::<Duration>());
        assert!(waited > Duration::from_secs(31 * 3600) && waited < Duration::from_secs(32 * 3600));
    }

    #[test]
    fn family_stands_for_its_event_types_among_the_supported_ones() {
        use easyssf_core::event_types::SsfEventFamily;
        let namespace = "https://events.acme.example/transmitter-fleet/";
        let family = SsfEventFamily::register("acme-tx-fleet", namespace).unwrap();
        let mut settings = SsfTransmitterSettings::new("https://tx.example");
        settings.events_supported = vec!["acme-tx-fleet".to_owned(), "CaepSessionRevoked".to_owned()];
        // a family nobody named event types of would be a list of nothing
        let error = settings.validate().unwrap_err();
        assert!(error.contains("acme-tx-fleet"), "{error}");
        settings.events_supported.clear();
        assert!(settings.validate().is_err());

        family
            .register_event_types(&["vehicle-parked", "vehicle-moved"])
            .unwrap();
        settings.events_supported = vec!["acme-tx-fleet".to_owned(), "CaepSessionRevoked".to_owned()];
        settings.validate().unwrap();
        assert_eq!(
            settings.events_supported_uris().unwrap(),
            [
                format!("{namespace}vehicle-moved"),
                format!("{namespace}vehicle-parked"),
                event_types::CAEP_SESSION_REVOKED.to_owned()
            ]
        );
    }
}
