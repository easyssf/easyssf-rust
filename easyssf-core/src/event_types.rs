//! Event type URIs defined by OpenID SSF, CAEP and RISC, and by SCIM Events (RFC 9967), together
//! with short aliases (for example `CaepSessionRevoked`) that can be used wherever an event type
//! is expected.
//!
//! Event types are identified by their URIs; the aliases are a convenience of easyssf, the family
//! and the event name in PascalCase. Both forms are accepted wherever an event type is named;
//! [`resolve`] goes from one to the other. Vendor specific event types get aliases of their own
//! with [`register_alias`].

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::sync::{Mutex, OnceLock, RwLock};

/// A family and an alias are registered by one thread at a time: a name is one or the other.
static REGISTRATION: Mutex<()> = Mutex::new(());

const SSF: &str = "https://schemas.openid.net/secevent/ssf/event-type/";
const CAEP: &str = "https://schemas.openid.net/secevent/caep/event-type/";
const RISC: &str = "https://schemas.openid.net/secevent/risc/event-type/";
const SCIM: &str = "urn:ietf:params:scim:event:";

/// SSF 1.0, section 8.1.4.1: the stream verification event.
pub const SSF_STREAM_VERIFICATION: &str = "https://schemas.openid.net/secevent/ssf/event-type/verification";
/// SSF 1.0, section 8.1.4.2: the stream was updated.
pub const SSF_STREAM_UPDATED: &str = "https://schemas.openid.net/secevent/ssf/event-type/stream-updated";
/// CAEP 1.0, section 3.1.
pub const CAEP_SESSION_REVOKED: &str = "https://schemas.openid.net/secevent/caep/event-type/session-revoked";
/// CAEP 1.0, section 3.2.
pub const CAEP_TOKEN_CLAIMS_CHANGE: &str = "https://schemas.openid.net/secevent/caep/event-type/token-claims-change";
/// CAEP 1.0, section 3.3.
pub const CAEP_CREDENTIAL_CHANGE: &str = "https://schemas.openid.net/secevent/caep/event-type/credential-change";
/// CAEP 1.0, section 3.4.
pub const CAEP_ASSURANCE_LEVEL_CHANGE: &str =
    "https://schemas.openid.net/secevent/caep/event-type/assurance-level-change";
/// CAEP 1.0, section 3.5.
pub const CAEP_DEVICE_COMPLIANCE_CHANGE: &str =
    "https://schemas.openid.net/secevent/caep/event-type/device-compliance-change";
/// CAEP 1.0, section 3.6.
pub const CAEP_SESSION_ESTABLISHED: &str = "https://schemas.openid.net/secevent/caep/event-type/session-established";
/// CAEP 1.0, section 3.7.
pub const CAEP_SESSION_PRESENTED: &str = "https://schemas.openid.net/secevent/caep/event-type/session-presented";
/// CAEP 1.0, section 3.8.
pub const CAEP_RISK_LEVEL_CHANGE: &str = "https://schemas.openid.net/secevent/caep/event-type/risk-level-change";
/// RISC 1.0, section 2.1.
pub const RISC_ACCOUNT_CREDENTIAL_CHANGE_REQUIRED: &str =
    "https://schemas.openid.net/secevent/risc/event-type/account-credential-change-required";
/// RISC 1.0, section 2.2.
pub const RISC_ACCOUNT_PURGED: &str = "https://schemas.openid.net/secevent/risc/event-type/account-purged";
/// RISC 1.0, section 2.3.
pub const RISC_ACCOUNT_DISABLED: &str = "https://schemas.openid.net/secevent/risc/event-type/account-disabled";
/// RISC 1.0, section 2.4.
pub const RISC_ACCOUNT_ENABLED: &str = "https://schemas.openid.net/secevent/risc/event-type/account-enabled";
/// RISC 1.0, section 2.5.
pub const RISC_IDENTIFIER_CHANGED: &str = "https://schemas.openid.net/secevent/risc/event-type/identifier-changed";
/// RISC 1.0, section 2.6.
pub const RISC_IDENTIFIER_RECYCLED: &str = "https://schemas.openid.net/secevent/risc/event-type/identifier-recycled";
/// RISC 1.0, section 2.7.
pub const RISC_CREDENTIAL_COMPROMISE: &str =
    "https://schemas.openid.net/secevent/risc/event-type/credential-compromise";
/// RISC 1.0, section 2.8.1.
pub const RISC_OPT_IN: &str = "https://schemas.openid.net/secevent/risc/event-type/opt-in";
/// RISC 1.0, section 2.8.2.
pub const RISC_OPT_OUT_INITIATED: &str = "https://schemas.openid.net/secevent/risc/event-type/opt-out-initiated";
/// RISC 1.0, section 2.8.3.
pub const RISC_OPT_OUT_CANCELLED: &str = "https://schemas.openid.net/secevent/risc/event-type/opt-out-cancelled";
/// RISC 1.0, section 2.8.4.
pub const RISC_OPT_OUT_EFFECTIVE: &str = "https://schemas.openid.net/secevent/risc/event-type/opt-out-effective";
/// RISC 1.0, section 2.9.
pub const RISC_RECOVERY_ACTIVATED: &str = "https://schemas.openid.net/secevent/risc/event-type/recovery-activated";
/// RISC 1.0, section 2.10.
pub const RISC_RECOVERY_INFORMATION_CHANGED: &str =
    "https://schemas.openid.net/secevent/risc/event-type/recovery-information-changed";
/// RISC 1.0, section 2.11: all sessions of the account were revoked. Deprecated by RISC in favour
/// of [`CAEP_SESSION_REVOKED`], but still emitted by some transmitters.
pub const RISC_SESSIONS_REVOKED: &str = "https://schemas.openid.net/secevent/risc/event-type/sessions-revoked";
/// SCIM Events (RFC 9967, section 2.3.1): the resource was added to the event feed.
pub const SCIM_FEED_ADD: &str = "urn:ietf:params:scim:event:feed:add";
/// SCIM Events (RFC 9967, section 2.3.2): the resource was removed from the event feed.
pub const SCIM_FEED_REMOVE: &str = "urn:ietf:params:scim:event:feed:remove";
/// SCIM Events (RFC 9967, section 2.4.1): a resource was created, the payload lists the
/// `attributes` set.
pub const SCIM_PROV_CREATE_NOTICE: &str = "urn:ietf:params:scim:event:prov:create:notice";
/// SCIM Events (RFC 9967, section 2.4.1): a resource was created, the payload carries its
/// representation as `data`.
pub const SCIM_PROV_CREATE_FULL: &str = "urn:ietf:params:scim:event:prov:create:full";
/// SCIM Events (RFC 9967, section 2.4.2): a resource was modified with SCIM PATCH, the payload
/// lists the `attributes` modified.
pub const SCIM_PROV_PATCH_NOTICE: &str = "urn:ietf:params:scim:event:prov:patch:notice";
/// SCIM Events (RFC 9967, section 2.4.2): a resource was modified with SCIM PATCH, the payload
/// carries the patch operations as `data`.
pub const SCIM_PROV_PATCH_FULL: &str = "urn:ietf:params:scim:event:prov:patch:full";
/// SCIM Events (RFC 9967, section 2.4.3): a resource was replaced with SCIM PUT, the payload lists
/// the `attributes` modified.
pub const SCIM_PROV_PUT_NOTICE: &str = "urn:ietf:params:scim:event:prov:put:notice";
/// SCIM Events (RFC 9967, section 2.4.3): a resource was replaced with SCIM PUT, the payload
/// carries the new representation as `data`.
pub const SCIM_PROV_PUT_FULL: &str = "urn:ietf:params:scim:event:prov:put:full";
/// SCIM Events (RFC 9967, section 2.4.4): the resource was deleted.
pub const SCIM_PROV_DELETE: &str = "urn:ietf:params:scim:event:prov:delete";
/// SCIM Events (RFC 9967, section 2.4.5): the resource was activated.
pub const SCIM_PROV_ACTIVATE: &str = "urn:ietf:params:scim:event:prov:activate";
/// SCIM Events (RFC 9967, section 2.4.6): the resource was deactivated, typically its user may no
/// longer have an active session.
pub const SCIM_PROV_DEACTIVATE: &str = "urn:ietf:params:scim:event:prov:deactivate";
/// SCIM Events (RFC 9967, section 2.5.1.3): an asynchronous SCIM request completed.
pub const SCIM_MISC_ASYNC_RESPONSE: &str = "urn:ietf:params:scim:event:misc:asyncresp";

const BUILT_IN: &[(&str, &str)] = &[
    ("SsfStreamVerification", SSF_STREAM_VERIFICATION),
    ("SsfStreamUpdated", SSF_STREAM_UPDATED),
    ("CaepSessionRevoked", CAEP_SESSION_REVOKED),
    ("CaepTokenClaimsChange", CAEP_TOKEN_CLAIMS_CHANGE),
    ("CaepCredentialChange", CAEP_CREDENTIAL_CHANGE),
    ("CaepAssuranceLevelChange", CAEP_ASSURANCE_LEVEL_CHANGE),
    ("CaepDeviceComplianceChange", CAEP_DEVICE_COMPLIANCE_CHANGE),
    ("CaepSessionEstablished", CAEP_SESSION_ESTABLISHED),
    ("CaepSessionPresented", CAEP_SESSION_PRESENTED),
    ("CaepRiskLevelChange", CAEP_RISK_LEVEL_CHANGE),
    (
        "RiscAccountCredentialChangeRequired",
        RISC_ACCOUNT_CREDENTIAL_CHANGE_REQUIRED,
    ),
    ("RiscAccountPurged", RISC_ACCOUNT_PURGED),
    ("RiscAccountDisabled", RISC_ACCOUNT_DISABLED),
    ("RiscAccountEnabled", RISC_ACCOUNT_ENABLED),
    ("RiscIdentifierChanged", RISC_IDENTIFIER_CHANGED),
    ("RiscIdentifierRecycled", RISC_IDENTIFIER_RECYCLED),
    ("RiscCredentialCompromise", RISC_CREDENTIAL_COMPROMISE),
    ("RiscOptIn", RISC_OPT_IN),
    ("RiscOptOutInitiated", RISC_OPT_OUT_INITIATED),
    ("RiscOptOutCancelled", RISC_OPT_OUT_CANCELLED),
    ("RiscOptOutEffective", RISC_OPT_OUT_EFFECTIVE),
    ("RiscRecoveryActivated", RISC_RECOVERY_ACTIVATED),
    ("RiscRecoveryInformationChanged", RISC_RECOVERY_INFORMATION_CHANGED),
    ("RiscSessionsRevoked", RISC_SESSIONS_REVOKED),
    ("ScimFeedAdd", SCIM_FEED_ADD),
    ("ScimFeedRemove", SCIM_FEED_REMOVE),
    ("ScimProvCreateNotice", SCIM_PROV_CREATE_NOTICE),
    ("ScimProvCreateFull", SCIM_PROV_CREATE_FULL),
    ("ScimProvPatchNotice", SCIM_PROV_PATCH_NOTICE),
    ("ScimProvPatchFull", SCIM_PROV_PATCH_FULL),
    ("ScimProvPutNotice", SCIM_PROV_PUT_NOTICE),
    ("ScimProvPutFull", SCIM_PROV_PUT_FULL),
    ("ScimProvDelete", SCIM_PROV_DELETE),
    ("ScimProvActivate", SCIM_PROV_ACTIVATE),
    ("ScimProvDeactivate", SCIM_PROV_DEACTIVATE),
    ("ScimMiscAsyncResponse", SCIM_MISC_ASYNC_RESPONSE),
];

struct Registry {
    uri_by_alias: HashMap<String, String>,
    alias_by_uri: HashMap<String, String>,
}

fn registry() -> &'static RwLock<Registry> {
    static REGISTRY: OnceLock<RwLock<Registry>> = OnceLock::new();
    REGISTRY.get_or_init(|| {
        let mut registry = Registry {
            uri_by_alias: HashMap::new(),
            alias_by_uri: HashMap::new(),
        };
        for (alias, uri) in BUILT_IN {
            registry.uri_by_alias.insert((*alias).to_owned(), (*uri).to_owned());
            registry.alias_by_uri.insert((*uri).to_owned(), (*alias).to_owned());
        }
        RwLock::new(registry)
    })
}

/// Why an alias could not be registered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfEventTypeError(String);

impl fmt::Display for SsfEventTypeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SsfEventTypeError {}

/// A family of event types: the event types of one specification, or of an application, known
/// by the namespace their URIs begin with. A later event type of a specification is of its
/// family before easyssf has a constant for it.
///
/// The families of the specifications that are final are constants: [`SSF`](Self::SSF),
/// [`CAEP`](Self::CAEP), [`RISC`](Self::RISC) and [`SCIM`](Self::SCIM). Any other is
/// [registered](Self::register) under a name: the event types of an application, or of a profile
/// that is still a draft and whose namespace may change, the Workload Identity Shared Events
/// profile (OpenID WISE) for instance:
///
/// ```
/// use easyssf_core::event_types::SsfEventFamily;
///
/// let wise = SsfEventFamily::register("wise", "https://schemas.openid.net/secevent/wise/event-type/").unwrap();
/// assert_eq!(SsfEventFamily::named("WISE"), Some(wise));
/// ```
///
/// A registered family is found like the others, by [`of`](Self::of) and [`named`](Self::named),
/// and a configuration names it where it names a family. It is registered for the whole process,
/// as an alias of [`register_alias`] is, and before it is used.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SsfEventFamily {
    name: Cow<'static, str>,
    namespace: Cow<'static, str>,
    built_in: bool,
}

impl SsfEventFamily {
    /// The events about a stream itself (SSF 1.0, section 8.1.4 and 8.1.5): verification and
    /// stream updated. A receiver does not ask for them and a transmitter does not list them as
    /// supported.
    pub const SSF: Self = Self::built_in("SSF", SSF);
    /// The events of the Continuous Access Evaluation Profile (CAEP 1.0).
    pub const CAEP: Self = Self::built_in("CAEP", CAEP);
    /// The events of the Risk Incident Sharing and Coordination Profile (RISC 1.0).
    pub const RISC: Self = Self::built_in("RISC", RISC);
    /// SCIM Events (RFC 9967).
    pub const SCIM: Self = Self::built_in("SCIM", SCIM);

    const fn built_in(name: &'static str, namespace: &'static str) -> Self {
        Self {
            name: Cow::Borrowed(name),
            namespace: Cow::Borrowed(namespace),
            built_in: true,
        }
    }

    /// Registers a family of event types under a name, or returns the one that is registered
    /// under that name with that namespace already.
    ///
    /// `name` is what a configuration refers to the family by, `wise` for instance; it is found
    /// whatever its case is, see [`named`](Self::named). A name is a family or an alias of an
    /// event type and never both, whatever its case: a family called `caepsessionrevoked` would
    /// otherwise take the age limit of `CaepSessionRevoked`. `namespace` is what the event type URIs
    /// of the family begin with: an absolute URI that ends with `/` or `:`, so that it is the
    /// start of whole event types and of no others.
    ///
    /// # Errors
    ///
    /// If the name holds whitespace, `:` or `/`, the namespace is no absolute URI that ends with
    /// `/` or `:`, the name is the one of another family or an alias of an event type, or the
    /// namespace the one of another family, one of a specification among them.
    pub fn register(name: &str, namespace: &str) -> Result<Self, SsfEventTypeError> {
        if name.is_empty() || name.chars().any(char::is_whitespace) {
            return Err(SsfEventTypeError(format!(
                "The name of an event family must not be empty or hold whitespace: '{name}'"
            )));
        }
        if name.contains(':') || name.contains('/') {
            return Err(SsfEventTypeError(format!(
                "The name of an event family must be a name without ':' or '/' and no URI: '{name}'"
            )));
        }
        if !is_absolute_uri(namespace) || !(namespace.ends_with('/') || namespace.ends_with(':')) {
            return Err(SsfEventTypeError(format!(
                "The namespace of an event family must be an absolute URI that ends with / or : and was '{namespace}'"
            )));
        }
        let _registration = REGISTRATION.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut families = families().write().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(named) = families.iter().find(|family| same_name(&family.name, name)) {
            if named.namespace != namespace {
                return Err(SsfEventTypeError(format!(
                    "The event family {} has the namespace {} and cannot have {namespace} as well",
                    named.name, named.namespace
                )));
            }
            return Ok(named.clone());
        }
        if let Some(other) = families.iter().find(|family| family.namespace == namespace) {
            return Err(SsfEventTypeError(format!(
                "The namespace {namespace} is the one of the event family {} and cannot be the one of {name}",
                other.name
            )));
        }
        // where a configuration names a family or an event type, a family of the name of an event
        // type would take what is said of the event type
        if is_alias_in_any_case(name) {
            return Err(SsfEventTypeError(format!(
                "The name {name} is an alias of an event type and cannot be the name of an event family as well"
            )));
        }
        let family = Self {
            name: Cow::Owned(name.to_owned()),
            namespace: Cow::Owned(namespace.to_owned()),
            built_in: false,
        };
        families.push(family.clone());
        Ok(family)
    }

    /// The families: those of the specifications, then the registered ones in the order they
    /// were registered in.
    pub fn values() -> Vec<Self> {
        families()
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }

    /// The family of that name, in any case: `caep` is [`CAEP`](Self::CAEP). `None` if there is
    /// none.
    pub fn named(name: &str) -> Option<Self> {
        let families = families().read().unwrap_or_else(|poisoned| poisoned.into_inner());
        families.iter().find(|family| same_name(&family.name, name)).cloned()
    }

    /// The family whose namespace the event type URI is in, `None` if it is in none; of two
    /// families of which one namespace is the start of the other, the one with the longer
    /// namespace.
    pub fn of(event_type_uri: &str) -> Option<Self> {
        let families = families().read().unwrap_or_else(|poisoned| poisoned.into_inner());
        families
            .iter()
            .filter(|family| event_type_uri.starts_with(family.namespace.as_ref()))
            .max_by_key(|family| family.namespace.len())
            .cloned()
    }

    /// The name of the family: `SSF`, `CAEP`, `RISC` and `SCIM` for the ones of the
    /// specifications, and the name a registered one was registered under.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// What the event type URIs of the family begin with.
    pub fn namespace(&self) -> &str {
        &self.namespace
    }

    /// Names event types of this family, each by what follows the namespace in its URI:
    /// `workload-disabled` for
    /// `https://schemas.openid.net/secevent/wise/event-type/workload-disabled`. Each gets the
    /// alias the event types of the specifications have, the name of the family and the name of
    /// the event type in Pascal case, [`WiseWorkloadDisabled`](Self::alias_of), by which it is
    /// named wherever an event type is, and all of them together by the name of the family, see
    /// [`resolve_all`].
    ///
    /// # Errors
    ///
    /// For the first name that is no [event type of this family](Self::event_type), or whose
    /// alias is taken by another event type or is the name of a family; the ones before it stay
    /// registered.
    pub fn register_event_types<S: AsRef<str>>(&self, event_names: &[S]) -> Result<&Self, SsfEventTypeError> {
        for event_name in event_names {
            let event_name = event_name.as_ref();
            register_alias(&self.alias_of(event_name)?, &self.event_type(event_name)?)?;
        }
        Ok(self)
    }

    /// The URI of an event type of this family by its name, which is what follows the namespace:
    /// `credential-issued` is
    /// `https://schemas.openid.net/secevent/wise/event-type/credential-issued`. The name may
    /// begin with the separator the namespace ends with, `/credential-issued`, and may be the
    /// whole URI, if it is one of this family.
    ///
    /// # Errors
    ///
    /// For a URI of another namespace, for a name that is empty or holds whitespace, and for one
    /// that makes no absolute URI with the namespace, `broken%zz` for instance.
    pub fn event_type(&self, event_name: &str) -> Result<String, SsfEventTypeError> {
        Ok(format!("{}{}", self.namespace, self.event_name(event_name)?))
    }

    /// The name of an event type as it follows the namespace, from what a configuration may
    /// write for it.
    fn event_name<'a>(&self, event_name: &'a str) -> Result<&'a str, SsfEventTypeError> {
        let mut name = event_name.trim();
        if name.is_empty() {
            return Err(SsfEventTypeError(
                "The name of an event type must not be empty".to_owned(),
            ));
        }
        if let Some(rest) = name.strip_prefix(self.namespace.as_ref()) {
            name = rest;
        } else {
            // a URL or a URN of another namespace; a name may hold a colon itself, as
            // prov:create:full of SCIM does
            let urn = name.get(..4).is_some_and(|start| start.eq_ignore_ascii_case("urn:"));
            if name.contains("://") || urn {
                return Err(SsfEventTypeError(format!(
                    "The event type {name} is not one of the family {}, whose event types begin with {}",
                    self.name, self.namespace
                )));
            }
            // "/credential-issued" below a namespace that ends with "/"
            if let Some(separator) = self.namespace.chars().next_back()
                && let Some(rest) = name.strip_prefix(separator)
            {
                name = rest;
            }
        }
        if name.is_empty() || name.chars().any(char::is_whitespace) {
            return Err(SsfEventTypeError(format!(
                "The name of an event type must not be empty and not hold whitespace: '{event_name}'"
            )));
        }
        if !is_absolute_uri(&format!("{}{name}", self.namespace)) {
            return Err(SsfEventTypeError(format!(
                "The event type of the family {} must be an absolute URI: {}{name}",
                self.name, self.namespace
            )));
        }
        Ok(name)
    }

    /// The alias of an event type of this family, as the event types of the specifications have
    /// theirs: the name of the family and the name of the event type, each word with a capital,
    /// without what is between the words. An alias a family of a specification has for the event
    /// type is the answer, as some spell out more than the URI does (`SsfStreamVerification`).
    /// `session-revoked` of `CAEP` is `CaepSessionRevoked`, `prov:create:full` of `SCIM` is
    /// `ScimProvCreateFull`.
    ///
    /// `event_name` is the name of the event type, as it ends its URI, or what
    /// [`event_type`](Self::event_type) takes for it.
    ///
    /// # Errors
    ///
    /// As [`event_type`](Self::event_type).
    pub fn alias_of(&self, event_name: &str) -> Result<String, SsfEventTypeError> {
        let name = self.event_name(event_name)?;
        if self.built_in {
            let uri = format!("{}{name}", self.namespace);
            let alias = alias_of(&uri);
            if alias != uri {
                return Ok(alias);
            }
        }
        Ok(format!("{}{}", pascal_case(&self.name), pascal_case(name)))
    }

    /// Whether the family is one of a specification that is final, a constant of this type, and
    /// not a registered one.
    pub fn is_built_in(&self) -> bool {
        self.built_in
    }

    /// The names of the families as a configuration writes them, for a message that says which
    /// there are: in lower case where that is a name the family is [found](Self::named) by, and
    /// as it was registered otherwise, as lower case is not the same name for every letter.
    pub fn names() -> Vec<String> {
        Self::values()
            .iter()
            .map(|family| {
                let lower_case = family.name.to_lowercase();
                if same_name(&family.name, &lower_case) {
                    lower_case
                } else {
                    family.name.to_string()
                }
            })
            .collect()
    }
}

impl fmt::Display for SsfEventFamily {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.name)
    }
}

/// Whether two names are the same whatever their case is: the one comparison by which a family
/// is found by its name and an alias in another case than it is written in. The two have to
/// agree on which names are the same, or a name could be a family for the one and an alias for
/// the other, and a limit for it in a configuration would be one for the wrong thing.
///
/// Character by character, as `String.equalsIgnoreCase` of Java compares, so that both libraries
/// take the same names for one: two characters are the same if they are, or if their upper case
/// is, or the lower case of that. The dotted capital I (U+0130) is `i` that way, which it is not
/// for the lower case of a whole name. Characters outside of the Basic Multilingual Plane are
/// compared as they are.
fn same_name(one: &str, other: &str) -> bool {
    fn upper(c: char) -> char {
        let mut mapped = c.to_uppercase();
        match (mapped.next(), mapped.next()) {
            (Some(single), None) => single,
            // a letter whose upper case is several, the sharp s: itself
            _ => c,
        }
    }
    fn lower(c: char) -> char {
        // of several, the letter: U+0130 is i followed by a combining dot
        c.to_lowercase().next().unwrap_or(c)
    }
    let mut others = other.chars();
    for a in one.chars() {
        let Some(b) = others.next() else {
            return false;
        };
        let in_another_case =
            a as u32 <= 0xFFFF && b as u32 <= 0xFFFF && (upper(a) == upper(b) || lower(upper(a)) == lower(upper(b)));
        if a != b && !in_another_case {
            return false;
        }
    }
    others.next().is_none()
}

/// The words of a name, each with a capital, without what is between them: the letters and
/// digits of ASCII are the words. A word in capitals is a word: `CAEP` is `Caep`.
fn pascal_case(name: &str) -> String {
    let mut pascal = String::new();
    for word in name.split(|c: char| !c.is_ascii_alphanumeric()) {
        let mut characters = word.chars();
        let Some(first) = characters.next() else {
            continue;
        };
        let rest = characters.as_str();
        pascal.push(first.to_ascii_uppercase());
        if word.chars().any(|c| c.is_ascii_lowercase()) {
            pascal.push_str(rest);
        } else {
            pascal.push_str(&rest.to_ascii_lowercase());
        }
    }
    pascal
}

fn families() -> &'static RwLock<Vec<SsfEventFamily>> {
    static FAMILIES: OnceLock<RwLock<Vec<SsfEventFamily>>> = OnceLock::new();
    FAMILIES.get_or_init(|| {
        RwLock::new(vec![
            SsfEventFamily::SSF,
            SsfEventFamily::CAEP,
            SsfEventFamily::RISC,
            SsfEventFamily::SCIM,
        ])
    })
}

/// Whether the text is an absolute URI (RFC 3986, section 4.3): a scheme, a colon and something
/// after it. RFC 8417, section 2.2 has event types as URIs.
fn is_absolute_uri(text: &str) -> bool {
    let Some((scheme, rest)) = text.split_once(':') else {
        return false;
    };
    let mut characters = scheme.chars();
    characters.next().is_some_and(|first| first.is_ascii_alphabetic())
        && characters.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        && !rest.is_empty()
        && !text.chars().any(|c| c.is_whitespace() || c.is_control())
        // what no part of a URI holds as it is (RFC 3986, section 2), and a percent sign that
        // encodes nothing (section 2.1)
        && !text.contains(['"', '<', '>', '\\', '^', '`', '{', '|', '}'])
        && text.match_indices('%').all(|(at, _)| {
            text.as_bytes()
                .get(at + 1..at + 3)
                .is_some_and(|hex| hex.iter().all(u8::is_ascii_hexdigit))
        })
}

/// The family the event type is of, by its namespace; `None` for an event type of none of them,
/// a vendor specific one for example.
pub fn family_of(alias_or_uri: &str) -> Option<SsfEventFamily> {
    SsfEventFamily::of(&resolve(alias_or_uri))
}

/// The event types of a family that are known by name: of a specification, the ones easyssf has
/// a constant for, in the order of the specification; of a registered family, the ones an alias
/// was [registered](register_alias) for, sorted.
pub fn event_types_of(family: &SsfEventFamily) -> Vec<String> {
    if family.is_built_in() {
        return BUILT_IN
            .iter()
            .map(|(_, uri)| *uri)
            .filter(|uri| SsfEventFamily::of(uri).as_ref() == Some(family))
            .map(str::to_owned)
            .collect();
    }
    let registry = registry().read().unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut event_types: Vec<String> = registry
        .alias_by_uri
        .keys()
        .filter(|uri| SsfEventFamily::of(uri).as_ref() == Some(family))
        .cloned()
        .collect();
    event_types.sort();
    event_types
}

/// The event types a stream can deliver: those of CAEP, RISC and SCIM Events that easyssf has a
/// constant for, family by family in the order of their specifications. The events about a stream
/// itself ([`SsfEventFamily::SSF`]) are not among them, as nobody asks for them, and neither is
/// what [`register_alias`] added: an application that offers event types of its own names them.
pub fn deliverable_event_types() -> Vec<String> {
    BUILT_IN
        .iter()
        .map(|(_, uri)| *uri)
        .filter(|uri| !uri.starts_with(SSF))
        .map(str::to_owned)
        .collect()
}

/// Resolves what names event types where several are listed, the event types a stream asks for
/// or a transmitter supports: an alias or a URI is the event type it is, as with [`resolve`],
/// and the name of an [event family](SsfEventFamily), in any case, is all event types of that
/// family that are known by name, see [`event_types_of`]. So `caep` is every CAEP event type
/// easyssf has a constant for, and the name of a family an application registered is the event
/// types it registered for it. The event type URIs, each once, in the order they were named.
///
/// What a peer sent is event types and is not read this way.
///
/// # Errors
///
/// If a name is no event type, alias or family: a misspelled alias would otherwise be requested
/// of a transmitter, or published in the metadata of one, as an event type that is no URI (RFC
/// 8417, section 2.2); an alias is found in any case, as [`resolve_name`] finds it. And if a
/// family is named that has no event types known by name, which would be a list of nothing.
pub fn resolve_all<S: AsRef<str>>(names: &[S]) -> Result<Vec<String>, SsfEventTypeError> {
    let mut resolved: Vec<String> = Vec::new();
    let mut add = |event_type: String| {
        if !resolved.contains(&event_type) {
            resolved.push(event_type);
        }
    };
    for name in names {
        let name = name.as_ref();
        let Some(family) = SsfEventFamily::named(name) else {
            // not as `resolve` takes it: a misspelled alias would be requested of a transmitter,
            // or published in the metadata of one, as an event type that is no URI (RFC 8417,
            // section 2.2)
            let Some(event_type) = resolve_name(name) else {
                return Err(SsfEventTypeError(format!(
                    "'{name}' is no event type: not the URI of one, no alias and not the name of an event family ({})",
                    SsfEventFamily::names().join(", ")
                )));
            };
            add(event_type);
            continue;
        };
        let of_the_family = event_types_of(&family);
        if of_the_family.is_empty() {
            return Err(SsfEventTypeError(format!(
                "The event family {} has no event types that are known by name: register them with the family",
                family.name()
            )));
        }
        of_the_family.into_iter().for_each(&mut add);
    }
    Ok(resolved)
}

/// The event type a configuration names: its URI, its alias, or its alias in another case than
/// it is written in, if only one alias is written that way. A configuration does not always keep
/// the case of a name: the environment variable `..._CAEPSESSIONREVOKED` is the key
/// `caepsessionrevoked`. Unlike [`resolve`] this tells when a name is no event type, so that a
/// setting for nothing is noticed.
///
/// Returns the event type URI; `None` for a name that is neither an absolute URI (RFC 8417,
/// section 2.2 has event types as URIs) nor an alias.
pub fn resolve_name(name: &str) -> Option<String> {
    let resolved = resolve(name);
    if is_absolute_uri(&resolved) {
        return Some(resolved);
    }
    let registry = registry().read().unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut found: Option<&String> = None;
    for (alias, uri) in &registry.uri_by_alias {
        if same_name(alias, name) {
            if found.is_some_and(|other| other != uri) {
                return None;
            }
            found = Some(uri);
        }
    }
    found.cloned()
}

/// Registers an alias for an event type URI, for example of a vendor specific event type, so
/// that it can be used wherever an event type is named: in handlers, in the events requested of
/// a stream, in configuration. Aliases are a convenience of easyssf, the URIs stay the canonical
/// names.
///
/// Aliases do not conflict: an alias cannot be redefined to another URI, neither a built-in one
/// nor one registered before. A URI may have several aliases; the first one registered is the
/// one [`alias_of`] returns. Registering a mapping that exists already does nothing.
///
/// # Errors
///
/// If the alias is not a name without `:` or `/`, the URI is not an absolute URI, the alias is
/// already mapped to another URI, or it is the name of an [event family](SsfEventFamily),
/// whatever its case.
pub fn register_alias(alias: &str, uri: &str) -> Result<(), SsfEventTypeError> {
    if alias.trim().is_empty() || alias.contains(':') || alias.contains('/') || alias != alias.trim() {
        return Err(SsfEventTypeError(format!(
            "An event type alias must be a name without ':' or '/' and surrounding whitespace: '{alias}'"
        )));
    }
    // RFC 8417, section 2.2: an event type is a URI. A text with a colon is not one yet, and the
    // alias would stand for it wherever event types are listed
    if uri.trim().is_empty() || uri != uri.trim() || !is_absolute_uri(uri) {
        return Err(SsfEventTypeError(format!(
            "An event type must be an absolute URI: '{uri}'"
        )));
    }
    let _registration = REGISTRATION.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if SsfEventFamily::named(alias).is_some() {
        return Err(SsfEventTypeError(format!(
            "The name '{alias}' is the one of an event family and cannot be an alias of an event type as well"
        )));
    }
    let mut registry = registry().write().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(existing) = registry.uri_by_alias.get(alias)
        && existing != uri
    {
        return Err(SsfEventTypeError(format!(
            "The event type alias '{alias}' is already mapped to {existing}, not to {uri}"
        )));
    }
    registry.uri_by_alias.insert(alias.to_owned(), uri.to_owned());
    registry
        .alias_by_uri
        .entry(uri.to_owned())
        .or_insert_with(|| alias.to_owned());
    Ok(())
}

/// The known aliases and their event type URIs, built-in and registered, sorted by alias.
pub fn aliases() -> BTreeMap<String, String> {
    let registry = registry().read().unwrap_or_else(|poisoned| poisoned.into_inner());
    registry
        .uri_by_alias
        .iter()
        .map(|(alias, uri)| (alias.clone(), uri.clone()))
        .collect()
}

fn is_alias_in_any_case(name: &str) -> bool {
    let registry = registry().read().unwrap_or_else(|poisoned| poisoned.into_inner());
    registry.uri_by_alias.keys().any(|alias| same_name(alias, name))
}

/// Whether the name is a known alias.
pub fn is_alias(name: &str) -> bool {
    registry()
        .read()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .uri_by_alias
        .contains_key(name)
}

/// Whether the event type is in the CAEP namespace
/// (`https://schemas.openid.net/secevent/caep/event-type/`), one of the events of CAEP 1.0 or a
/// later one.
pub fn is_caep_event(alias_or_uri: &str) -> bool {
    family_of(alias_or_uri) == Some(SsfEventFamily::CAEP)
}

/// Whether the event type is in the RISC namespace
/// (`https://schemas.openid.net/secevent/risc/event-type/`), one of the events of RISC 1.0 or a
/// later one.
pub fn is_risc_event(alias_or_uri: &str) -> bool {
    family_of(alias_or_uri) == Some(SsfEventFamily::RISC)
}

/// Whether the event type is in the SSF namespace, a stream management event.
pub fn is_ssf_event(alias_or_uri: &str) -> bool {
    family_of(alias_or_uri) == Some(SsfEventFamily::SSF)
}

/// Whether the event type is one of SCIM Events (RFC 9967).
pub fn is_scim_event(alias_or_uri: &str) -> bool {
    family_of(alias_or_uri) == Some(SsfEventFamily::SCIM)
}

/// Resolves an alias to its event type URI. Anything that is not a known alias is returned
/// unchanged, so full URIs (including vendor specific ones) pass through.
pub fn resolve(alias_or_uri: &str) -> String {
    let registry = registry().read().unwrap_or_else(|poisoned| poisoned.into_inner());
    registry
        .uri_by_alias
        .get(alias_or_uri)
        .cloned()
        .unwrap_or_else(|| alias_or_uri.to_owned())
}

/// Returns the alias of the given event type URI, or the URI itself if it has none.
pub fn alias_of(event_type_uri: &str) -> String {
    let registry = registry().read().unwrap_or_else(|poisoned| poisoned.into_inner());
    registry
        .alias_by_uri
        .get(event_type_uri)
        .cloned()
        .unwrap_or_else(|| event_type_uri.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_built_in_aliases_and_passes_uris_through() {
        assert_eq!(resolve("CaepSessionRevoked"), CAEP_SESSION_REVOKED);
        assert_eq!(resolve(CAEP_SESSION_REVOKED), CAEP_SESSION_REVOKED);
        assert_eq!(
            resolve("https://events.acme.example/login"),
            "https://events.acme.example/login"
        );
        assert_eq!(alias_of(RISC_ACCOUNT_DISABLED), "RiscAccountDisabled");
        assert_eq!(
            alias_of("https://events.acme.example/unaliased"),
            "https://events.acme.example/unaliased"
        );
        assert!(is_alias("CaepCredentialChange"));
        assert!(!is_alias("Nope"));
        assert!(is_caep_event("CaepSessionRevoked"));
        assert!(is_caep_event(
            "https://schemas.openid.net/secevent/caep/event-type/future"
        ));
        assert!(!is_caep_event("RiscAccountDisabled"));
        assert!(is_risc_event(RISC_SESSIONS_REVOKED));
        assert!(is_ssf_event("SsfStreamVerification"));
    }

    #[test]
    fn scim_event_types_are_urns_with_aliases() {
        assert_eq!(
            resolve("ScimProvCreateFull"),
            "urn:ietf:params:scim:event:prov:create:full"
        );
        assert_eq!(alias_of(SCIM_PROV_DEACTIVATE), "ScimProvDeactivate");
        assert!(is_scim_event("ScimFeedAdd"));
        assert_eq!(aliases().keys().filter(|alias| alias.starts_with("Scim")).count(), 12);
    }

    #[test]
    fn registered_alias_resolves_like_a_built_in_one() {
        register_alias("AcmeLoginTest", "https://events.acme.example/login").unwrap();
        assert_eq!(resolve("AcmeLoginTest"), "https://events.acme.example/login");
        assert_eq!(alias_of("https://events.acme.example/login"), "AcmeLoginTest");
        assert!(aliases().contains_key("AcmeLoginTest"));
        // registering the same mapping again does nothing
        register_alias("AcmeLoginTest", "https://events.acme.example/login").unwrap();
    }

    #[test]
    fn alias_cannot_be_mapped_to_another_uri() {
        let error = register_alias("CaepSessionRevoked", "https://events.acme.example/other").unwrap_err();
        assert!(error.to_string().contains("already mapped"));
        register_alias("AcmeOnce", "https://events.acme.example/once").unwrap();
        assert!(register_alias("AcmeOnce", "https://events.acme.example/twice").is_err());
    }

    #[test]
    fn uri_may_have_several_aliases_and_keeps_the_first_for_display() {
        register_alias("AcmeFirst", "https://events.acme.example/several").unwrap();
        register_alias("AcmeSecond", "https://events.acme.example/several").unwrap();
        assert_eq!(resolve("AcmeSecond"), "https://events.acme.example/several");
        assert_eq!(alias_of("https://events.acme.example/several"), "AcmeFirst");
    }

    #[test]
    fn name_that_is_no_event_type_resolves_to_none() {
        assert_eq!(resolve_name("NoSuchEvent"), None);
        assert_eq!(resolve_name(""), None);
        assert_eq!(resolve_name("caep"), None);
        assert_eq!(resolve_name("has space:x"), None);
        // two aliases that differ in case only, for two event types: neither is meant
        register_alias("AcmeCaseOne", "https://events.acme.example/case/one").unwrap();
        register_alias("ACMECASEONE", "https://events.acme.example/case/two").unwrap();
        assert_eq!(resolve_name("acmecaseone"), None);
        // written as one of them is, it is that one
        assert_eq!(
            resolve_name("AcmeCaseOne").as_deref(),
            Some("https://events.acme.example/case/one")
        );
    }

    #[test]
    fn name_of_a_configuration_resolves_as_uri_alias_or_alias_in_another_case() {
        assert_eq!(
            resolve_name(CAEP_SESSION_REVOKED).as_deref(),
            Some(CAEP_SESSION_REVOKED)
        );
        assert_eq!(
            resolve_name("CaepSessionRevoked").as_deref(),
            Some(CAEP_SESSION_REVOKED)
        );
        assert_eq!(
            resolve_name("caepsessionrevoked").as_deref(),
            Some(CAEP_SESSION_REVOKED)
        );
        assert_eq!(
            resolve_name("CAEPSESSIONREVOKED").as_deref(),
            Some(CAEP_SESSION_REVOKED)
        );
        assert_eq!(
            resolve_name("https://events.acme.example/unaliased").as_deref(),
            Some("https://events.acme.example/unaliased")
        );
        assert_eq!(resolve_name(SCIM_PROV_DELETE).as_deref(), Some(SCIM_PROV_DELETE));
    }

    #[test]
    fn family_that_would_take_the_name_or_the_namespace_of_another_is_refused() {
        SsfEventFamily::register("vendor-one", "https://vendor-one.example/events/").unwrap();
        let error = SsfEventFamily::register("vendor-one", "https://elsewhere.example/events/").unwrap_err();
        assert!(error.to_string().contains("vendor-one"));
        assert!(SsfEventFamily::register("vendor-two", "https://vendor-one.example/events/").is_err());
        // of a specification
        assert!(SsfEventFamily::register("caep", "https://vendor.example/caep/").is_err());
        assert!(SsfEventFamily::register("mine", SsfEventFamily::CAEP.namespace()).is_err());
        // and what is no namespace: it ends where an event type begins
        assert!(SsfEventFamily::register("open", "https://vendor.example/events").is_err());
        assert!(SsfEventFamily::register("relative", "events/").is_err());
        assert!(SsfEventFamily::register("two words", "urn:x:").is_err());
        assert!(SsfEventFamily::register("", "urn:x:").is_err());
    }

    #[test]
    fn family_of_an_application_is_registered_and_found_like_the_ones_of_the_specifications() {
        // a profile that is a draft is of no family until the application registers one
        assert_eq!(family_of("https://schemas.openid.example/draft/event-type/thing"), None);
        let namespace = "https://schemas.openid.net/secevent/wise/event-type/";
        let wise = SsfEventFamily::register("wise", namespace).unwrap();
        assert_eq!(wise.name(), "wise");
        assert_eq!(wise.namespace(), namespace);
        assert!(!wise.is_built_in());
        assert!(SsfEventFamily::CAEP.is_built_in());
        // once more is the same family
        assert_eq!(SsfEventFamily::register("wise", namespace).unwrap(), wise);
        assert_eq!(SsfEventFamily::named("WISE"), Some(wise.clone()));
        assert_eq!(SsfEventFamily::named("caep"), Some(SsfEventFamily::CAEP));
        assert_eq!(SsfEventFamily::named("no-such-family"), None);
        let values = SsfEventFamily::values();
        assert_eq!(
            values[..4],
            [
                SsfEventFamily::SSF,
                SsfEventFamily::CAEP,
                SsfEventFamily::RISC,
                SsfEventFamily::SCIM
            ]
        );
        assert!(values.contains(&wise));
        assert!(SsfEventFamily::names().contains(&"caep".to_owned()));
        assert!(SsfEventFamily::names().contains(&"wise".to_owned()));
        assert_eq!(family_of(&format!("{namespace}credential-revoked")), Some(wise.clone()));
        // its event types are the ones the application has an alias for
        assert!(event_types_of(&wise).is_empty());
        register_alias("WiseCredentialRevoked", &format!("{namespace}credential-revoked")).unwrap();
        assert_eq!(event_types_of(&wise), [format!("{namespace}credential-revoked")]);
        // and none of what a stream delivers by default
        assert!(!deliverable_event_types().contains(&format!("{namespace}credential-revoked")));
    }

    #[test]
    fn a_name_is_a_family_or_an_alias_and_never_both() {
        // where a configuration names a family or an event type, a family of the name of an
        // event type would take what is said of the event type
        let error = SsfEventFamily::register("caepsessionrevoked", "urn:example:unrelated:").unwrap_err();
        assert!(error.to_string().contains("alias of an event type"), "{error}");
        assert_eq!(SsfEventFamily::named("CaepSessionRevoked"), None);
        register_alias("AcmeTaken", "https://taken.example/events/taken").unwrap();
        assert!(SsfEventFamily::register("ACMETAKEN", "https://taken.example/other/").is_err());

        SsfEventFamily::register("acme-first", "https://first.example/events/").unwrap();
        let error = register_alias("Acme-First", "https://first.example/events/one").unwrap_err();
        assert!(error.to_string().contains("event family"), "{error}");
        assert!(register_alias("caep", "https://first.example/events/two").is_err());
        assert!(!is_alias("Acme-First"));
    }

    #[test]
    fn a_name_is_a_family_or_an_alias_also_where_its_case_is_not_the_one_of_latin_letters() {
        // the dotted capital I is i where an alias is found in another case, and no i for the
        // lower case of the whole name
        let risk = SsfEventFamily::register("risk", "urn:family:risk:").unwrap();
        assert_ne!("R\u{130}SK".to_lowercase(), "risk");
        assert_eq!(SsfEventFamily::named("R\u{130}SK"), Some(risk));
        let error = register_alias("R\u{130}SK", "urn:vendor:incident").unwrap_err();
        assert!(error.to_string().contains("event family"), "{error}");
        // and the other way round
        register_alias("F\u{130}LE", "urn:vendor:file-changed").unwrap();
        let error = SsfEventFamily::register("file", "urn:family:file:").unwrap_err();
        assert!(error.to_string().contains("alias"), "{error}");
        assert_eq!(resolve_name("file").as_deref(), Some("urn:vendor:file-changed"));
        // letters with an accent are compared whatever their case is, for both alike
        SsfEventFamily::register("caf\u{e9}-family", "urn:family:cafe:").unwrap();
        assert!(register_alias("CAF\u{c9}-FAMILY", "urn:vendor:cafe").is_err());
        assert!(same_name("STRA\u{df}E", "stra\u{df}e"));
        assert!(!same_name("STRASSE", "stra\u{df}e"));
        assert!(!same_name("risk", "risks") && !same_name("risks", "risk"));
    }

    #[test]
    fn names_of_the_families_are_ones_they_are_found_by() {
        // lower case of the dotted capital I is no name this family is found by
        let dotted = SsfEventFamily::register("D\u{130}SK", "urn:family:disk:").unwrap();
        let names = SsfEventFamily::names();
        for expected in ["caep", "ssf", "D\u{130}SK"] {
            assert!(names.iter().any(|name| name == expected), "{expected}: {names:?}");
        }
        for name in &names {
            assert!(SsfEventFamily::named(name).is_some(), "{name}");
        }
        assert_eq!(SsfEventFamily::named("D\u{130}SK"), Some(dotted));
    }

    #[test]
    fn a_family_is_not_named_like_a_uri() {
        assert!(
            SsfEventFamily::register(
                "https://schemas.openid.net/secevent/caep/event-type/session-revoked",
                "urn:example:other:"
            )
            .is_err()
        );
        assert!(SsfEventFamily::register("urn:x", "urn:example:x:").is_err());
    }

    #[test]
    fn event_type_is_of_the_family_with_the_longer_namespace() {
        let outer = SsfEventFamily::register("nested-outer", "https://nested.example/events/").unwrap();
        let inner = SsfEventFamily::register("nested-inner", "https://nested.example/events/billing/").unwrap();
        assert_eq!(
            SsfEventFamily::of("https://nested.example/events/billing/paid"),
            Some(inner)
        );
        assert_eq!(SsfEventFamily::of("https://nested.example/events/other"), Some(outer));
    }

    #[test]
    fn event_types_are_listed_by_family_in_the_order_of_their_specifications() {
        assert_eq!(family_of("CaepSessionRevoked"), Some(SsfEventFamily::CAEP));
        assert_eq!(family_of(SCIM_FEED_ADD), Some(SsfEventFamily::SCIM));
        assert_eq!(
            event_types_of(&SsfEventFamily::SSF),
            [SSF_STREAM_VERIFICATION, SSF_STREAM_UPDATED]
        );
        assert_eq!(event_types_of(&SsfEventFamily::CAEP).len(), 8);
        let deliverable = deliverable_event_types();
        assert_eq!(deliverable.len(), 34);
        assert_eq!(deliverable[0], CAEP_SESSION_REVOKED);
        assert!(!deliverable.iter().any(|uri| uri == SSF_STREAM_VERIFICATION));
    }

    #[test]
    fn rejects_malformed_aliases_and_uris() {
        assert!(register_alias("", "https://x.example/e").is_err());
        assert!(register_alias("has:colon", "https://x.example/e").is_err());
        assert!(register_alias("has/slash", "https://x.example/e").is_err());
        assert!(register_alias(" padded", "https://x.example/e").is_err());
        assert!(register_alias("Ok", "not-a-uri").is_err());
        assert!(register_alias("Ok", "").is_err());
    }

    #[test]
    fn event_types_of_a_family_get_the_aliases_the_ones_of_the_specifications_have() {
        // as the built-in ones are named
        assert_eq!(
            SsfEventFamily::CAEP.alias_of("session-revoked").unwrap(),
            "CaepSessionRevoked"
        );
        assert_eq!(
            SsfEventFamily::SCIM.alias_of("prov:create:full").unwrap(),
            "ScimProvCreateFull"
        );
        assert_eq!(
            resolve(&SsfEventFamily::RISC.alias_of("account-disabled").unwrap()),
            RISC_ACCOUNT_DISABLED
        );

        let family = SsfEventFamily::register("fleet-ops", "https://events.fleet.example/v1/").unwrap();
        // an event type of another namespace is none of this family
        let error = family
            .register_event_types(&["https://events.other.example/v1/vehicle-parked"])
            .unwrap_err();
        assert!(error.to_string().contains("fleet-ops"), "{error}");
        for refused in ["/", "with space", " ", "urn:other:thing", "URN:other:thing"] {
            assert!(family.register_event_types(&[refused]).is_err(), "{refused}");
        }
        assert!(event_types_of(&family).is_empty());

        family
            .register_event_types(&["vehicle-parked", "vehicle:moved"])
            .unwrap();
        assert_eq!(
            family.event_type("vehicle-parked").unwrap(),
            "https://events.fleet.example/v1/vehicle-parked"
        );
        assert_eq!(family.alias_of("vehicle-parked").unwrap(), "FleetOpsVehicleParked");
        assert_eq!(
            resolve("FleetOpsVehicleParked"),
            "https://events.fleet.example/v1/vehicle-parked"
        );
        assert_eq!(
            resolve("FleetOpsVehicleMoved"),
            "https://events.fleet.example/v1/vehicle:moved"
        );
        assert_eq!(
            event_types_of(&family),
            [
                "https://events.fleet.example/v1/vehicle-parked",
                "https://events.fleet.example/v1/vehicle:moved"
            ]
        );
        // once more is the same, also with the separator in front and as the whole URI
        family
            .register_event_types(&[
                "vehicle-parked",
                "/vehicle-parked",
                "https://events.fleet.example/v1/vehicle-parked",
            ])
            .unwrap();
        assert_eq!(
            family.event_type("/vehicle-parked").unwrap(),
            "https://events.fleet.example/v1/vehicle-parked"
        );
        assert_eq!(
            family
                .alias_of("https://events.fleet.example/v1/vehicle-parked")
                .unwrap(),
            "FleetOpsVehicleParked"
        );
        assert_eq!(event_types_of(&family).len(), 2);
    }

    #[test]
    fn event_type_whose_alias_is_taken_is_refused() {
        // its event type "revoked" would be CaepSessionRevoked, which CAEP has
        let family = SsfEventFamily::register("caep-session", "urn:acme:caep-session:").unwrap();
        let error = family.register_event_types(&["revoked"]).unwrap_err();
        assert!(error.to_string().contains("CaepSessionRevoked"), "{error}");
        assert_eq!(resolve("CaepSessionRevoked"), CAEP_SESSION_REVOKED);
    }

    #[test]
    fn a_malformed_event_type_is_refused_before_its_alias_is_registered() {
        let family = SsfEventFamily::register("bad-uri-demo", "https://events.example.org/bad-uri-demo/").unwrap();
        for refused in ["broken%zz", "broken%2", "broken%", "a{b}", "a\\b"] {
            assert!(family.register_event_types(&[refused]).is_err(), "{refused}");
        }
        assert!(!is_alias("BadUriDemoBrokenZz"));
        assert_eq!(
            family.event_type("value%20changed").unwrap(),
            format!("{}value%20changed", family.namespace())
        );
    }

    #[test]
    fn name_of_a_family_stands_for_its_event_types_where_several_are_listed() {
        // a family nobody named event types of would be a list of nothing
        SsfEventFamily::register("listed-empty", "urn:example:listed-empty:").unwrap();
        let error = resolve_all(&["listed-empty"]).unwrap_err();
        assert!(error.to_string().contains("listed-empty"), "{error}");

        let family = SsfEventFamily::register("listed", "urn:example:listed:").unwrap();
        family.register_event_types(&["one", "two"]).unwrap();
        assert_eq!(
            resolve_all(&["CaepSessionRevoked", "LISTED", "urn:other:thing", "ListedOne"]).unwrap(),
            [
                CAEP_SESSION_REVOKED,
                "urn:example:listed:one",
                "urn:example:listed:two",
                "urn:other:thing"
            ]
        );
        // a family of a specification is the event types easyssf has a constant for
        assert_eq!(resolve_all(&["caep"]).unwrap(), event_types_of(&SsfEventFamily::CAEP));
        assert_eq!(family.name(), "listed");
    }

    #[test]
    fn family_aliases_resolve_back_to_the_built_in_event_types() {
        for family in SsfEventFamily::values().iter().filter(|family| family.is_built_in()) {
            for uri in event_types_of(family) {
                assert_eq!(resolve(&family.alias_of(&uri).unwrap()), uri, "{uri}");
            }
        }
    }

    /// Where event types are listed by the application, a name that is none is refused: a
    /// misspelled alias is no event type to ask a transmitter for, or to publish in the metadata
    /// of one.
    #[test]
    fn name_that_is_no_event_type_is_refused_where_event_types_are_listed() {
        for name in ["CaepSesionRevoked", "session-revoked", "Caep Session Revoked", "", " "] {
            let error = resolve_all(&["CaepSessionRevoked", name]).unwrap_err();
            assert!(error.to_string().contains("is no event type"), "{name}: {error}");
        }
        // an alias in any case, a URI of the application and a family are what they were
        assert_eq!(
            resolve_all(&["caepsessionrevoked", "https://events.example/own", "urn:example:own"]).unwrap(),
            [CAEP_SESSION_REVOKED, "https://events.example/own", "urn:example:own"]
        );
        assert!(!resolve_all(&["risc"]).unwrap().is_empty());
    }

    #[test]
    fn invalid_alias_target_cannot_be_included_in_an_event_list() {
        let error = register_alias("FleetVehicleStoppedCheck", "https://events.example/vehicle stopped").unwrap_err();
        assert!(error.to_string().contains("must be an absolute URI"), "{error}");
        assert!(register_alias("FleetVehicleStoppedCheck", "vehicle: stopped").is_err());
        assert!(resolve_all(&["fleetvehiclestoppedcheck"]).is_err());
    }
}
