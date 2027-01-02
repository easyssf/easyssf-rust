//! An application between an identity provider and the services it calls. Towards the identity
//! provider it is a receiver: it has a stream there and is told when a session ends and a
//! password changes. Towards its services it is a transmitter with an issuer of its own, and
//! they are its receivers. [`relay`] is its only SSF code: a handler that publishes every event
//! of a verified SET again.
//!
//! Unlike the Java example it logs nobody in: it shows the two halves in one application and
//! nothing else.
//!
//! The crate is a library so that the test can start the application against a transmitter of
//! its own; `main.rs` starts it on port 8082, behind the Keycloak of `examples-receiver`.

use std::sync::Arc;

use axum::Router;
use easyssf_core::http::ReqwestSsfHttpClient;
use easyssf_core::http::SsfHttpClient;
use easyssf_core::{BoxError, event_types};
use easyssf_receiver::SsfReceiver;
use easyssf_receiver::config::{SsfConfig, SsfReceiverConfig};
use easyssf_receiver::event::{SsfEventContext, SsfEventHandler};
use easyssf_transmitter::config::{CONFIGURATION_SECTION, SsfTransmitterConfig};
use easyssf_transmitter::{JwtSsfSetSigner, SsfPublication, SsfTransmitter};

/// `config.toml`.
pub const CONFIG: &str = include_str!("../config.toml");

/// The application: both halves and their routes.
pub struct Application {
    /// The push endpoint of the receiver and the endpoints of the transmitter.
    pub router: Router,
    /// Upstream: the receiver of the identity provider.
    pub receiver: Arc<SsfReceiver>,
    /// Downstream: the transmitter for the services.
    pub transmitter: SsfTransmitter,
}

/// What `config.toml` says: what both halves share (`easyssf`), the receiver
/// (`easyssf.receiver`) and the transmitter (`easyssf.transmitter`).
pub fn configuration() -> Result<(SsfConfig, SsfReceiverConfig, SsfTransmitterConfig), BoxError> {
    let settings = example_support::load(&[CONFIG])?;
    Ok((
        example_support::section(&settings, "easyssf")?,
        example_support::section(&settings, "easyssf.receiver")?,
        example_support::section(&settings, CONFIGURATION_SECTION)?,
    ))
}

/// Passes on what the application hears from its identity provider: every event of a SET that
/// was verified is published again by the transmitter of the application, for the streams of the
/// services behind it, if it is of a type that transmitter supports.
///
/// The SET a service gets is a new one. Its issuer is this application, it is signed with the
/// key of this application and has a `jti` of its own; the service trusts the application, and
/// need not know the identity provider as a transmitter. The event and its subject are the ones
/// of the identity provider: the services know a user by the `iss` and `sub` of the access
/// tokens the application calls them with, which is what the subject of the event names. An
/// application whose services know users in another way maps the subject here.
///
/// Like every handler it may be called twice for one SET, when another handler failed and the
/// identity provider delivered the SET again. So it publishes under the idempotency key of the
/// SET it received, its issuer and `jti`: the transmitter makes the same SET of it for a service
/// both times, and the service gets it once.
pub fn relay(transmitter: SsfTransmitter) -> impl SsfEventHandler {
    move |context: SsfEventContext| {
        let transmitter = transmitter.clone();
        async move {
            let supported = transmitter.settings().events_supported_uris()?;
            for event_type in context.event_types() {
                if !supported.contains(&event_type) {
                    continue;
                }
                let subject = context.subject_for(&event_type);
                let payload = context.event_for(&event_type).cloned().unwrap_or_default();
                let publication = SsfPublication::new(&event_type, subject.raw(), payload)
                    .idempotency_key(&context.idempotency_key());
                // one SET for each stream that wants the event; none if no service asked for it
                let sets = transmitter.publish_with(publication).await?;
                tracing::info!(
                    event = %event_types::alias_of(&event_type),
                    jti = context.event_token().jti(),
                    "Passed on as {} SET(s) {sets:?}",
                    sets.len()
                );
            }
            Ok(())
        }
    }
}

/// Assembles the application. `upstream` is what the receiver calls its identity provider with,
/// `None` for the HTTP client of the library.
pub fn build(
    shared: SsfConfig,
    receiver: SsfReceiverConfig,
    config: &SsfTransmitterConfig,
    upstream: Option<Arc<dyn SsfHttpClient>>,
) -> Result<Application, BoxError> {
    // a key of its own with every start: streams and SETs are in memory as well
    let transmitter = config
        .builder(JwtSsfSetSigner::generate())?
        .http_client(ReqwestSsfHttpClient::new())
        .build()?;
    let endpoints = config.endpoints(transmitter.clone(), ReqwestSsfHttpClient::new())?;
    let mut builder = SsfReceiver::builder(receiver)
        .shared_config(shared)
        .handler(relay(transmitter.clone()));
    if let Some(upstream) = upstream {
        builder = builder.http_client(upstream);
    }
    let receiver = Arc::new(builder.build()?);
    let router = easyssf_receiver_axum::push_router_for(&receiver).merge(easyssf_transmitter_axum::router(endpoints));
    Ok(Application {
        router,
        receiver,
        transmitter,
    })
}

impl Application {
    /// Starts both halves: the receiver registers its stream, the transmitter delivers. Needs a
    /// tokio runtime.
    pub fn start(&self) {
        self.transmitter.start();
        self.receiver.start();
    }

    /// Stops both halves.
    pub async fn shutdown(&self) {
        self.receiver.shutdown().await;
        self.transmitter.stop().await;
    }
}
