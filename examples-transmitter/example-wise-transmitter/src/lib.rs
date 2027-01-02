//! A trust domain authority that tells its relying parties what happens to its workloads, with
//! the events of the OpenID WISE profile, a draft. easyssf has no constants and no model for
//! them: the family and its event types are in `config.toml`, [`wise`] says what each is about,
//! and the events are built member by member with [`SsfGenericEvent::builder`].
//!
//! The crate is a library so that the test can start the application on a port of its own;
//! `main.rs` starts it on port 9005.

pub mod wise;

use std::collections::HashMap;
use std::time::SystemTime;

use axum::Router;
use axum::extract::{Path, Query, State};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::post;
use easyssf_core::event::subjects;
use easyssf_core::http::ReqwestSsfHttpClient;
use easyssf_core::{BoxError, SsfGenericEvent, SsfInitiatingEntity, SsfSubject};
use easyssf_transmitter::config::{
    CONFIGURATION_SECTION, SHARED_CONFIGURATION_SECTION, SsfConfig, SsfTransmitterConfig,
};
use easyssf_transmitter::{JwtSsfSetSigner, SsfPublication, SsfTransmitter};
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Map, Value, json};

use crate::wise::{Scope, WiseEventType};

/// `config.toml`.
pub const CONFIG: &str = include_str!("../config.toml");

/// The `[example]` table.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case", default)]
pub struct ExampleConfig {
    /// The trust domain the application is the authority of.
    pub trust_domain: String,
}

impl Default for ExampleConfig {
    fn default() -> Self {
        Self {
            trust_domain: "trust.example.com".to_owned(),
        }
    }
}

/// The application: the transmitter and the routes.
pub struct Application {
    /// The endpoints of the transmitter and the routes that publish.
    pub router: Router,
    /// The transmitter.
    pub transmitter: SsfTransmitter,
}

/// What `config.toml` says: the trust domain, the event families and the transmitter.
pub fn configuration() -> Result<(ExampleConfig, SsfConfig, SsfTransmitterConfig), BoxError> {
    let settings = example_support::load(&[CONFIG])?;
    Ok((
        example_support::section(&settings, "example")?,
        example_support::section(&settings, SHARED_CONFIGURATION_SECTION)?,
        example_support::section(&settings, CONFIGURATION_SECTION)?,
    ))
}

#[derive(Clone)]
struct WorkloadEvents {
    transmitter: SsfTransmitter,
    trust_domain: String,
}

/// Assembles the application: registers the family `wise` with its event types, then builds the
/// transmitter, whose `events-supported` names the family.
pub fn build(
    example: &ExampleConfig,
    shared: &SsfConfig,
    config: &SsfTransmitterConfig,
) -> Result<Application, BoxError> {
    // before anything names an event type of the family
    shared.apply()?;
    // a key of its own with every start: streams and SETs are in memory as well
    let transmitter = config
        .builder(JwtSsfSetSigner::generate())?
        .http_client(ReqwestSsfHttpClient::new())
        .build()?;
    let endpoints = config.endpoints(transmitter.clone(), ReqwestSsfHttpClient::new())?;
    let events = WorkloadEvents {
        transmitter: transmitter.clone(),
        trust_domain: example.trust_domain.clone(),
    };
    // open to everybody: this is a demo, a trust domain authority would publish from where it
    // disables workloads, revokes credentials and rotates its keys
    let router = Router::new()
        .route("/workloads/{workload}/disable", post(disable))
        .route("/events/{event}", post(publish))
        .with_state(events)
        .merge(easyssf_transmitter_axum::router(endpoints));
    Ok(Application { router, transmitter })
}

fn refused(status: StatusCode, message: String) -> Response {
    (status, Json(json!({ "error": message }))).into_response()
}

fn failed(error: impl std::fmt::Display) -> Response {
    tracing::warn!(%error, "Could not publish the event");
    refused(
        StatusCode::INTERNAL_SERVER_ERROR,
        "The event was not published".to_owned(),
    )
}

impl WorkloadEvents {
    /// The subject of an event, in the `uri` format: a workload by its Workload Identifier, a
    /// URI with the trust domain as its authority (WISE, "URI Format"), and a trust domain by
    /// its origin, without a path (WISE, "Trust Domain Subject"). That is the trust domain the
    /// event names, another one where a federation with it begins or ends, and the one of this
    /// authority where the event names none. A deployment with SPIFFE writes
    /// `spiffe://trust.example.com/ns/production/sa/payment-service` for a workload.
    fn subject(&self, event_type: &WiseEventType, workload: &str, payload: &Map<String, Value>) -> SsfSubject {
        let uri = match event_type.scope {
            Scope::TrustDomain => {
                let named = payload.get("trust_domain").and_then(Value::as_str);
                format!("wimse://{}", named.unwrap_or(&self.trust_domain))
            }
            Scope::Workload => format!("wimse://{}/workload/{workload}", self.trust_domain),
        };
        SsfSubject::from(Some(&subjects::uri(&uri)))
    }
}

#[derive(Debug, Deserialize)]
struct DisableQuery {
    reason: Option<String>,
}

/// A workload is disabled, and its credential is revoked with it: two events of different types
/// that have one cause, which their SETs say with the same `txn` (WISE, "Correlating Related
/// Events"). `reason` says why: `compromise`, `policy_violation`, `administrative` (the default)
/// or `maintenance`.
async fn disable(
    State(events): State<WorkloadEvents>,
    Path(workload): Path<String>,
    Query(query): Query<DisableQuery>,
) -> Response {
    let reason = query.reason.unwrap_or_else(|| "administrative".to_owned());
    let (Some(disabled), Some(revoked)) = (wise::WORKLOAD_DISABLED.alias(), wise::CREDENTIAL_REVOKED.alias()) else {
        return failed("the family wise is not registered");
    };
    let txn = uuid::Uuid::new_v4().to_string();
    let subject = events.subject(&wise::WORKLOAD_DISABLED, &workload, &Map::new());
    let disabled = SsfGenericEvent::builder(&disabled)
        .event_timestamp(SystemTime::now())
        .initiating_entity(SsfInitiatingEntity::Admin)
        .member("reason", reason.as_str())
        .build();
    // "the resulting credential cancellation is signaled separately through accompanying
    // credential-revoked events" (WISE, workload-disabled)
    let revoked = SsfGenericEvent::builder(&revoked)
        .event_timestamp(SystemTime::now())
        .member("credential_type", "wit")
        .member("credential_id", format!("jti:{workload}-wit"))
        .member(
            "reason",
            if reason == "compromise" {
                "compromise"
            } else {
                "cessation"
            },
        )
        .build();
    let mut sets = Vec::new();
    for event in [disabled, revoked] {
        let publication = SsfPublication::of(&event, &subject).transaction_id(&txn);
        match events.transmitter.publish_with(publication).await {
            Ok(published) => sets.extend(published),
            Err(error) => return failed(error),
        }
    }
    Json(json!({ "subject": subject.raw(), "txn": txn, "sets": sets })).into_response()
}

/// Any event of the profile, by its name: `POST /events/credential-rotated`. `?workload=` names
/// the workload the event is about, for an event about a workload; an event about the trust
/// domain needs none. `?txn=` is what the SET has in common with others of the same cause, if
/// any. The body holds the members of the event as the profile names them; the time of the event
/// is added.
async fn publish(
    State(events): State<WorkloadEvents>,
    Path(event): Path<String>,
    Query(query): Query<HashMap<String, String>>,
    payload: Option<Json<Map<String, Value>>>,
) -> Response {
    let Some(event_type) = WiseEventType::named(&event) else {
        return refused(StatusCode::NOT_FOUND, format!("The WISE profile has no event {event}"));
    };
    let workload = query
        .get("workload")
        .map(|workload| workload.trim())
        .unwrap_or_default();
    if event_type.scope == Scope::Workload && workload.is_empty() {
        return refused(
            StatusCode::BAD_REQUEST,
            format!("{event} is about a workload: name it with ?workload="),
        );
    }
    let members = payload.map(|Json(members)| members).unwrap_or_default();
    let missing: Vec<&str> = event_type
        .required
        .iter()
        .copied()
        .filter(|member| members.get(*member).is_none_or(Value::is_null))
        .collect();
    if !missing.is_empty() {
        return refused(StatusCode::BAD_REQUEST, format!("{event} needs {missing:?}"));
    }
    let Some(alias) = event_type.alias() else {
        return failed("the family wise is not registered");
    };
    // every WISE event says when it happened, in seconds (WISE, "Common Mandatory Claims"): a
    // member of the event, which is not the iat of its SET. It is set after the members of the
    // request, so that a request cannot replace it or take it out
    let published = SsfGenericEvent::builder(&alias)
        .members(&members)
        .event_timestamp(SystemTime::now())
        .build();
    let subject = events.subject(&event_type, workload, &members);
    let mut publication = SsfPublication::of(&published, &subject);
    if let Some(txn) = query.get("txn").filter(|txn| !txn.trim().is_empty()) {
        publication = publication.transaction_id(txn);
    }
    // one SET for each stream that asked for the event and follows the subject
    match events.transmitter.publish_with(publication).await {
        Ok(sets) => Json(json!({ "event": alias, "subject": subject.raw(), "sets": sets })).into_response(),
        Err(error) => failed(error),
    }
}
