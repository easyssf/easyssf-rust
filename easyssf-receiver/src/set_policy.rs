//! What a receiver demands of a SET beyond what makes it a valid SET of its transmitter.

use std::any::Any;
use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use easyssf_core::SsfEventToken;
use easyssf_core::event_types::{self, SsfEventFamily};

use super::{SsfErrorCode, SsfSetVerificationError, SsfSetVerifier};
use crate::{Clock, unix_seconds};

/// What a receiver demands of a SET beyond what makes it a valid SET of its transmitter: that its
/// events are not older than their kind may be, that an event type comes with the members a
/// profile requires, anything the application decides by the event type, the event family or the
/// transmitter. A [`JwtSsfSetVerifier`](super::JwtSsfSetVerifier) asks its policies once the
/// signature and the claims of a SET are verified, and a SET that a policy refuses is answered
/// like one that is not valid: it is not handled, not recorded as processed, and a transmitter
/// that pushes it is told the error (RFC 8935, section 2.4).
///
/// [`SsfSetMaxAgePolicy`] is the policy of the library for the age of a SET. A closure that
/// takes the SET is a policy as well.
pub trait SsfSetPolicy: Any + Send + Sync {
    /// Checks a SET that was verified: its issuer, when it was issued, its subject and its
    /// events by their types.
    ///
    /// # Errors
    ///
    /// If the SET is refused, with one of the error codes of RFC 8935, section 2.4;
    /// [`SsfErrorCode::InvalidRequest`] where no other fits.
    fn check(&self, token: &SsfEventToken) -> Result<(), SsfSetVerificationError>;

    /// Whether the other policy demands the same as this one, so that a verifier that has this
    /// one is not given the other as well. The same policy by default; two
    /// [`SsfSetMaxAgePolicy`] with the same limits are the same.
    fn same_as(&self, other: &dyn SsfSetPolicy) -> bool {
        std::ptr::addr_eq(self as *const Self, other as *const dyn SsfSetPolicy)
    }
}

impl<F> SsfSetPolicy for F
where
    F: Fn(&SsfEventToken) -> Result<(), SsfSetVerificationError> + Send + Sync + 'static,
{
    fn check(&self, token: &SsfEventToken) -> Result<(), SsfSetVerificationError> {
        self(token)
    }
}

/// A verifier that verifies as the given one and then asks the policies about the SET, in their
/// order: a SET one of them refuses is not returned. For a verifier that has no way of its own
/// to take policies, which [`JwtSsfSetVerifier::add_policy`](super::JwtSsfSetVerifier::add_policy)
/// is. The given verifier if there are none.
pub fn with_policies(verifier: Arc<dyn SsfSetVerifier>, policies: &[Arc<dyn SsfSetPolicy>]) -> Arc<dyn SsfSetVerifier> {
    if policies.is_empty() {
        return verifier;
    }
    Arc::new(PolicySsfSetVerifier {
        verifier,
        policies: policies.to_vec(),
    })
}

/// The verifier a transmitter is to have, with the policies of the receiver: what its
/// configuration demands, the maximum age for instance, and the policies of the application.
/// For an integration that makes a verifier of its configuration and lets the application change
/// or replace it afterwards: what the configuration demands of a SET then holds for the verifier
/// a transmitter has in the end, whoever made it.
///
/// A verifier that [takes policies itself](SsfSetVerifier::take_policies), a
/// [`JwtSsfSetVerifier`](super::JwtSsfSetVerifier), is given each policy it does not have yet,
/// by [`SsfSetPolicy::same_as`], and is returned: the verifier an integration made of its
/// configuration has the policy of that configuration already, and is not given it a second time.
/// A policy that demands something else is added, whoever put the other one there.
///
/// Any other verifier, one of the application that wraps the verifier of the integration for
/// instance, is given the policies around it with [`with_policies`]. No verifier loses a policy
/// by this: one that is wrapped keeps what it demands, as it may be used on its own as well, so
/// a SET that passes through both is asked about twice, with the same answer.
///
/// `policies` are the policies of the receiver in their order, those of the configuration first.
pub fn apply_policies(
    verifier: Arc<dyn SsfSetVerifier>,
    policies: &[Arc<dyn SsfSetPolicy>],
) -> Arc<dyn SsfSetVerifier> {
    if policies.is_empty() || verifier.take_policies(policies) {
        return verifier;
    }
    with_policies(verifier, policies)
}

struct PolicySsfSetVerifier {
    verifier: Arc<dyn SsfSetVerifier>,
    policies: Vec<Arc<dyn SsfSetPolicy>>,
}

#[async_trait]
impl SsfSetVerifier for PolicySsfSetVerifier {
    async fn verify(&self, encoded_set: &str) -> Result<SsfEventToken, SsfSetVerificationError> {
        let token = self.verifier.verify(encoded_set).await?;
        for policy in &self.policies {
            policy.check(&token)?;
        }
        Ok(token)
    }

    fn knows_issuer(&self, issuer: &str) -> bool {
        self.verifier.knows_issuer(issuer)
    }
}

/// Why a policy could not be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct SsfSetPolicyError(String);

/// Refuses a SET that was issued longer ago (`iat`) than its events may be old: by the event
/// type, by the namespace its URI starts with, by the family of the event type, or for every
/// event. What is said of an event type comes before what is said of a namespace, the longest
/// first, that before its family, and that before what holds for all; an event nothing is said of
/// may have any age. A namespace is how the event types of a profile this library has no family
/// for are named together, those of an application as well. A SET with several events is held to
/// the shortest of their ages. A SET that is too old is refused with `invalid_request`.
///
/// RFC 8417 does not limit the age of a SET, and a transmitter delivers one again that could not
/// be delivered, for hours or days, with the `iat` it had: a limit has to be longer than the
/// transmitter keeps trying, or SETs are lost that way. It is for events that are worth nothing,
/// or do harm, when they come late, and for profiles that demand fresh ones. The age is taken as
/// it is, without a clock skew: the limit is to be chosen with room for one.
#[derive(Clone)]
pub struct SsfSetMaxAgePolicy {
    max_age: Option<Duration>,
    by_family: HashMap<SsfEventFamily, Duration>,
    by_event_type: HashMap<String, Duration>,
    by_namespace: BTreeMap<String, Duration>,
    /// The system clock if `None`: two policies of a configuration are the same that way
    clock: Option<Clock>,
}

impl SsfSetMaxAgePolicy {
    /// A policy that holds every SET to one age: how long ago a SET may have been issued.
    ///
    /// # Errors
    ///
    /// If `max_age` is zero.
    pub fn of(max_age: Duration) -> Result<Self, SsfSetPolicyError> {
        Self::builder().max_age(max_age).build()
    }

    /// Builds a policy.
    pub fn builder() -> SsfSetMaxAgePolicyBuilder {
        SsfSetMaxAgePolicyBuilder {
            policy: Self {
                max_age: None,
                by_family: HashMap::new(),
                by_event_type: HashMap::new(),
                by_namespace: BTreeMap::new(),
                clock: None,
            },
            error: None,
        }
    }

    /// How old a SET with an event of that type (alias or URI) may be, `None` for any age.
    pub fn max_age_of(&self, event_type: &str) -> Option<Duration> {
        let resolved = event_types::resolve(event_type);
        if let Some(of_type) = self.by_event_type.get(&resolved) {
            return Some(*of_type);
        }
        // the longest namespace the URI starts with
        if let Some((_, of_namespace)) = self
            .by_namespace
            .iter()
            .filter(|(namespace, _)| resolved.starts_with(namespace.as_str()))
            .max_by_key(|(namespace, _)| namespace.len())
        {
            return Some(*of_namespace);
        }
        // of the families that have a limit, the one with the longest namespace: an application
        // may have registered one inside another
        self.by_family
            .iter()
            .filter(|(family, _)| resolved.starts_with(family.namespace()))
            .max_by_key(|(family, _)| family.namespace().len())
            .map(|(_, of_family)| *of_family)
            .or(self.max_age)
    }

    /// Whether nothing is said of any event, so that no SET is refused.
    pub fn is_empty(&self) -> bool {
        self.max_age.is_none()
            && self.by_family.is_empty()
            && self.by_event_type.is_empty()
            && self.by_namespace.is_empty()
    }
}

impl SsfSetPolicy for SsfSetMaxAgePolicy {
    fn check(&self, token: &SsfEventToken) -> Result<(), SsfSetVerificationError> {
        let strictest = token
            .events()
            .keys()
            .filter_map(|event_type| self.max_age_of(event_type).map(|max_age| (max_age, event_type)))
            .min_by_key(|(max_age, _)| *max_age);
        let Some((shortest, event_type)) = strictest else {
            return Ok(());
        };
        let now = match &self.clock {
            Some(clock) => clock(),
            None => std::time::SystemTime::now(),
        };
        // in whole seconds, as `iat` is
        let oldest = unix_seconds(now).saturating_sub(i64::try_from(shortest.as_secs()).unwrap_or(i64::MAX));
        if token.issued_at_seconds() < oldest {
            return Err(SsfSetVerificationError::rejected(
                SsfErrorCode::InvalidRequest,
                format!(
                    "The SET was issued more than {} ago, which is how old one with the event {} may be",
                    humantime_serde::re::humantime::format_duration(shortest),
                    event_types::alias_of(event_type)
                ),
            ));
        }
        Ok(())
    }

    /// Two policies that say the same of every event, by the same clock, are the same: an
    /// integration that makes the policy of its configuration a second time can tell that a
    /// verifier has it already.
    fn same_as(&self, other: &dyn SsfSetPolicy) -> bool {
        (other as &dyn Any)
            .downcast_ref::<Self>()
            .is_some_and(|that| self == that)
    }
}

impl PartialEq for SsfSetMaxAgePolicy {
    fn eq(&self, that: &Self) -> bool {
        let same_clock = match (&self.clock, &that.clock) {
            (None, None) => true,
            (Some(one), Some(other)) => Arc::ptr_eq(one, other),
            _ => false,
        };
        same_clock
            && self.max_age == that.max_age
            && self.by_family == that.by_family
            && self.by_event_type == that.by_event_type
            && self.by_namespace == that.by_namespace
    }
}

impl std::fmt::Debug for SsfSetMaxAgePolicy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsfSetMaxAgePolicy")
            .field("max_age", &self.max_age)
            .field("by_family", &self.by_family)
            .field("by_event_type", &self.by_event_type)
            .field("by_namespace", &self.by_namespace)
            .finish()
    }
}

/// Builds a [`SsfSetMaxAgePolicy`]. What a method refuses, a limit of zero or a name that is no
/// event type, is told by [`build`](Self::build), the first of it.
#[derive(Debug)]
pub struct SsfSetMaxAgePolicyBuilder {
    policy: SsfSetMaxAgePolicy,
    error: Option<SsfSetPolicyError>,
}

/// Whether the text starts with the scheme of an absolute URI and its colon (RFC 3986, section
/// 3.1): a letter, then letters, digits, `+`, `.` and `-`.
fn starts_with_scheme(text: &str) -> bool {
    let Some((scheme, _)) = text.split_once(':') else {
        return false;
    };
    let mut characters = scheme.chars();
    characters.next().is_some_and(|first| first.is_ascii_alphabetic())
        && characters.all(|character| character.is_ascii_alphanumeric() || matches!(character, '+' | '.' | '-'))
}

impl SsfSetMaxAgePolicyBuilder {
    /// How old a SET may be whose events nothing else is said of.
    pub fn max_age(mut self, max_age: Duration) -> Self {
        if self.positive(max_age) {
            self.policy.max_age = Some(max_age);
        }
        self
    }

    /// How old a SET with an event of that family may be: CAEP, RISC, SCIM, the events about a
    /// stream itself, or a family that was [registered](SsfEventFamily::register).
    pub fn max_age_of_family(mut self, family: SsfEventFamily, max_age: Duration) -> Self {
        if self.positive(max_age) {
            self.policy.by_family.insert(family, max_age);
        }
        self
    }

    /// How old a SET with an event of that type (alias or URI) may be. A name that is neither
    /// the URI of an event type nor an alias of one is refused: an alias nobody registered would
    /// be a limit for nothing.
    pub fn max_age_of_event_type(mut self, event_type: &str, max_age: Duration) -> Self {
        let resolved = event_types::resolve(event_type);
        if event_types::resolve_name(&resolved).as_deref() != Some(resolved.as_str()) {
            return self.refuse(format!("'{event_type}' must be an event type URI or an alias of one"));
        }
        if self.positive(max_age) {
            self.policy.by_event_type.insert(resolved, max_age);
        }
        self
    }

    /// How old a SET with an event may be whose type starts with the namespace: the event types
    /// of a profile or of an application,
    /// `https://schemas.openid.net/secevent/wise/event-type/` for instance. A namespace that does
    /// not start with the scheme of a URI, `foo/` for instance, is refused, as it is the start of
    /// no event type.
    pub fn max_age_of_namespace(mut self, namespace: &str, max_age: Duration) -> Self {
        if namespace.trim().is_empty() {
            return self.refuse("The namespace of an age limit must not be empty".to_owned());
        }
        // an event type is an absolute URI (RFC 8417, section 2.2), which starts with a scheme
        // (RFC 3986, section 3.1): what starts otherwise is the start of no event type, and would
        // be a limit for nothing
        if !starts_with_scheme(namespace) {
            return self.refuse(format!(
                "The namespace of an age limit must be what absolute URIs start with, a scheme at least: \
                 '{namespace}'"
            ));
        }
        if self.positive(max_age) {
            self.policy.by_namespace.insert(namespace.to_owned(), max_age);
        }
        self
    }

    /// Says how old a SET may be by a name as a configuration has it: the name of a family
    /// (`caep`, `risc`, `scim`, `ssf` or a registered one, in upper or lower case), what the
    /// URIs of some event types start with if it ends with `/` or `:`, and an event type (alias
    /// or URI) otherwise. A configuration does not always keep the case of a name, an environment
    /// variable for instance: an alias is found whatever its case is, if only one alias is
    /// written that way. A name that is none of these is refused, so that a limit is never one
    /// for nothing.
    pub fn max_age_of(self, name: &str, max_age: Duration) -> Self {
        if let Some(family) = SsfEventFamily::named(name) {
            return self.max_age_of_family(family, max_age);
        }
        if name.ends_with('/') || name.ends_with(':') {
            return self.max_age_of_namespace(name, max_age);
        }
        match event_types::resolve_name(name) {
            Some(event_type) => self.max_age_of_event_type(&event_type, max_age),
            None => self.refuse(format!(
                "'{name}' is no event type: not the URI of one, no alias, no family [{}] and not what URIs start \
                 with, which ends in / or :",
                SsfEventFamily::names().join(", ")
            )),
        }
    }

    /// The clock that tells the time, for a test that lets it pass.
    pub fn clock(mut self, clock: Clock) -> Self {
        self.policy.clock = Some(clock);
        self
    }

    /// The policy.
    ///
    /// # Errors
    ///
    /// If a limit is zero, or a name is no event type, family or namespace.
    pub fn build(self) -> Result<SsfSetMaxAgePolicy, SsfSetPolicyError> {
        match self.error {
            Some(error) => Err(error),
            None => Ok(self.policy),
        }
    }

    fn positive(&mut self, max_age: Duration) -> bool {
        if max_age.is_zero() {
            self.error
                .get_or_insert_with(|| SsfSetPolicyError("The maximum age of a SET must be positive".to_owned()));
            return false;
        }
        true
    }

    fn refuse(mut self, message: String) -> Self {
        self.error.get_or_insert(SsfSetPolicyError(message));
        self
    }
}
