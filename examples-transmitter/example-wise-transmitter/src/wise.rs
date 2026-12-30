//! The event types of the OpenID WISE profile (draft), each with what it is about and the members
//! its payload has to have. easyssf has no such list, as the profile is a draft: this one is the
//! application's, next to the family in `config.toml`, and the two are what changes when the
//! draft does.
//!
//! Every event has an `event_timestamp` as well (WISE, "Common Mandatory Claims"), which the
//! routes add.

use easyssf_core::event_types::SsfEventFamily;

/// What an event is about, which is the subject of its SET.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    /// A workload, by its Workload Identifier (WISE, "URI Format").
    Workload,
    /// The trust domain as a whole, by its origin (WISE, "Trust Domain Subject").
    TrustDomain,
}

/// An event type of the profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WiseEventType {
    /// The name of the event type in the profile, `workload-disabled`, which is the end of its
    /// URI.
    pub name: &'static str,
    /// What the event is about.
    pub scope: Scope,
    /// The members the payload has to have, besides `event_timestamp`.
    pub required: &'static [&'static str],
}

const fn workload(name: &'static str, required: &'static [&'static str]) -> WiseEventType {
    WiseEventType {
        name,
        scope: Scope::Workload,
        required,
    }
}

const fn trust_domain(name: &'static str, required: &'static [&'static str]) -> WiseEventType {
    WiseEventType {
        name,
        scope: Scope::TrustDomain,
        required,
    }
}

/// `workload-disabled`.
pub const WORKLOAD_DISABLED: WiseEventType = workload("workload-disabled", &[]);
/// `credential-revoked`.
pub const CREDENTIAL_REVOKED: WiseEventType = workload("credential-revoked", &["credential_type"]);

/// All event types of the draft.
pub const EVENT_TYPES: [WiseEventType; 26] = [
    // Workload credential lifecycle
    workload("credential-issued", &["credential_type"]),
    workload("credential-rotated", &["credential_type"]),
    CREDENTIAL_REVOKED,
    workload("credential-compromised", &["credential_type"]),
    workload("credential-renewal-failure", &["credential_type"]),
    // Workload lifecycle
    WORKLOAD_DISABLED,
    workload("workload-enabled", &[]),
    workload("workload-degraded", &["trust_level"]),
    workload("workload-restored", &[]),
    workload("workload-purged", &[]),
    // Trust and federation, about the trust domain as a whole
    trust_domain("trust-anchor-added", &["anchor_type", "trust_domain"]),
    trust_domain("trust-anchor-rotated", &["anchor_type", "trust_domain"]),
    trust_domain("trust-anchor-revoked", &["anchor_type", "trust_domain"]),
    trust_domain("trust-domain-federation-established", &["trust_domain"]),
    trust_domain("trust-domain-federation-updated", &["trust_domain"]),
    trust_domain("trust-domain-federation-revoked", &["trust_domain"]),
    // Policy and posture evaluation; the policies are about the trust domain
    trust_domain("issuance-policy-changed", &[]),
    trust_domain("posture-evaluation-policy-changed", &[]),
    trust_domain("validation-policy-changed", &[]),
    workload("posture-evaluation-failed", &[]),
    workload("posture-evaluation-succeeded", &[]),
    // Runtime posture
    workload("workload-baseline-changed", &[]),
    workload("workload-compromised", &[]),
    workload("anomalous-behavior-detected", &[]),
    // Supply chain
    workload("workload-provenance-changed", &["change_type"]),
    workload("workload-vulnerability-status-changed", &["vulnerability_id", "status"]),
];

impl WiseEventType {
    /// The event type of that name in the profile, `None` if the profile has none.
    pub fn named(name: &str) -> Option<Self> {
        EVENT_TYPES.into_iter().find(|event_type| event_type.name == name)
    }

    /// The alias the event type has as one of the family `wise` of `config.toml`:
    /// `WiseWorkloadDisabled`. `None` if the configuration does not name the family.
    pub fn alias(&self) -> Option<String> {
        SsfEventFamily::named("wise")?.alias_of(self.name).ok()
    }
}
