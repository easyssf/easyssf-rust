//! An application that is an SSF transmitter and nothing else: an issuer, the events it supports
//! and one receiver in `config.toml`, and two routes that stand for whatever in an application
//! knows that something happened to a user and calls [`SsfTransmitter::publish`].
//!
//! Streams and SETs are kept in memory, as `easyssf-transmitter` has no database stores: they
//! are gone when the application stops, and so is its signing key.
//!
//! The crate is a library so that the test can start the application on a port of its own;
//! `main.rs` starts it on port 9003.

use std::time::SystemTime;

use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::post;
use easyssf_core::event::subjects;
use easyssf_core::http::ReqwestSsfHttpClient;
use easyssf_core::{BoxError, SsfEvent, SsfGenericEvent, SsfInitiatingEntity, SsfSubject};
use easyssf_transmitter::config::{CONFIGURATION_SECTION, SsfTransmitterConfig};
use easyssf_transmitter::{JwtSsfSetSigner, SsfTransmitter};
use http::StatusCode;
use serde_json::json;

/// `config.toml`.
pub const CONFIG: &str = include_str!("../config.toml");

/// The application: the transmitter and the routes.
pub struct Application {
    /// The endpoints of the transmitter and the routes that publish.
    pub router: Router,
    /// The transmitter.
    pub transmitter: SsfTransmitter,
}

/// The `[easyssf.transmitter]` table of `config.toml`.
pub fn transmitter_config() -> Result<SsfTransmitterConfig, BoxError> {
    let settings = example_support::load(&[CONFIG])?;
    Ok(example_support::section(&settings, CONFIGURATION_SECTION)?)
}

/// Assembles the application; [`SsfTransmitter::start`] makes it push in the background.
pub fn build(config: &SsfTransmitterConfig) -> Result<Application, BoxError> {
    // a key of its own with every start: streams and SETs are in memory as well
    let transmitter = config
        .builder(JwtSsfSetSigner::generate())?
        .http_client(ReqwestSsfHttpClient::new())
        .build()?;
    let endpoints = config.endpoints(transmitter.clone(), ReqwestSsfHttpClient::new())?;
    // open to everybody: this is a demo, an application would publish from where it ends
    // sessions and changes credentials
    let router = Router::new()
        .route("/users/{user}/revoke-sessions", post(revoke_sessions))
        .route("/users/{user}/change-password", post(change_password))
        .with_state(transmitter.clone())
        .merge(easyssf_transmitter_axum::router(endpoints));
    Ok(Application { router, transmitter })
}

/// All sessions of a user are ended: every stream that asked for the event and follows the user
/// gets a SET (CAEP 1.0, section 3.1).
async fn revoke_sessions(State(transmitter): State<SsfTransmitter>, Path(user): Path<String>) -> Response {
    let event = SsfGenericEvent::builder("CaepSessionRevoked")
        .event_timestamp(SystemTime::now())
        .initiating_entity(SsfInitiatingEntity::Admin)
        .reason_admin("en", "Sessions ended by an administrator")
        .build();
    publish(&transmitter, &user, event).await
}

/// The password of a user was changed (CAEP 1.0, section 3.3).
async fn change_password(State(transmitter): State<SsfTransmitter>, Path(user): Path<String>) -> Response {
    let event = SsfGenericEvent::builder("CaepCredentialChange")
        .event_timestamp(SystemTime::now())
        .member("credential_type", "password")
        .member("change_type", "update")
        .initiating_entity(SsfInitiatingEntity::User)
        .build();
    publish(&transmitter, &user, event).await
}

async fn publish(transmitter: &SsfTransmitter, user: &str, event: SsfGenericEvent) -> Response {
    let subject = SsfSubject::from(Some(&subjects::iss_sub(transmitter.issuer(), user)));
    // one SET for each stream that gets the event; none if no stream wants it
    match transmitter.publish(&event, &subject).await {
        Ok(sets) => Json(json!({ "user": user, "event": event.event_type(), "sets": sets })).into_response(),
        Err(error) => {
            tracing::warn!(%error, "Could not publish the event");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}
