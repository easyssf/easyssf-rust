//! One application, an SSF transmitter for each tenant: every tenant is an issuer of its own
//! below `/tenants/<name>`, with its signing key, its receiver and its streams, while the stores
//! and what pushes are shared. Tenants are added and removed while the application runs.
//!
//! [`TenantDirectory`] is what finds the transmitter of an issuer and what says who calls it, and
//! every answer of it depends on the issuer: there is no `[easyssf.transmitter]` table in `config.toml`,
//! which would describe one transmitter.
//!
//! The crate is a library so that the test can start the application on a port of its own;
//! `main.rs` starts it on port 9002.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

use async_trait::async_trait;
use axum::Router;
use axum::extract::{Path, State};
use axum::response::{IntoResponse, Json, Response};
use axum::routing::{get, post};
use easyssf_core::event::subjects;
use easyssf_core::http::ReqwestSsfHttpClient;
use easyssf_core::{BoxError, SsfGenericEvent, SsfInitiatingEntity, SsfSubject};
use easyssf_transmitter::{
    FixedTokenSsfReceiverAuthenticator, InMemorySsfOutboxStore, InMemorySsfStreamStore, InMemorySsfStreamSubjectStore,
    JwtSsfSetSigner, SsfAuthentication, SsfAuthenticationRequest, SsfReceiverAuthenticator, SsfTransmitter,
    SsfTransmitterResolver, SsfTransmitterSettings, SsfTransmittersEndpoints,
};
use http::StatusCode;
use serde::Deserialize;
use serde_json::{Value, json};

/// `config.toml`.
pub const CONFIG: &str = include_str!("../config.toml");

/// The name of the one receiver every tenant has.
pub const RECEIVER: &str = "receiver";

/// The `[example]` table.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case", default)]
pub struct ExampleConfig {
    /// Where the receivers reach the application.
    pub base_url: String,
    /// The tenants the application starts with.
    pub tenants: Vec<String>,
}

impl Default for ExampleConfig {
    fn default() -> Self {
        Self {
            base_url: "http://localhost:9002".to_owned(),
            tenants: Vec::new(),
        }
    }
}

/// The `[example]` table of `config.toml`.
pub fn configuration() -> Result<ExampleConfig, BoxError> {
    let settings = example_support::load(&[CONFIG])?;
    Ok(example_support::section(&settings, "example")?)
}

/// A tenant: its transmitter, and the token its receiver calls with.
#[derive(Clone)]
pub struct Tenant {
    /// The name of the tenant.
    pub name: String,
    /// Its transmitter, whose issuer is the tenant's.
    pub transmitter: SsfTransmitter,
    /// The token of its receiver.
    pub receiver_token: String,
}

/// Why a tenant was not added.
#[derive(Debug, PartialEq, Eq)]
pub enum TenantError {
    /// The name is none: 400.
    Name(String),
    /// There is such a tenant: 409.
    Exists(String),
}

/// The tenants of the application, by their issuer: what finds the transmitter of an issuer
/// ([`SsfTransmitterResolver`]) and what says who calls it ([`SsfReceiverAuthenticator`]).
#[derive(Clone)]
pub struct TenantDirectory {
    base_url: String,
    tenants: Arc<RwLock<HashMap<String, Tenant>>>,
    // one of each for all tenants: every operation of a store names the issuer
    streams: Arc<InMemorySsfStreamStore>,
    subjects: Arc<InMemorySsfStreamSubjectStore>,
    outbox: Arc<InMemorySsfOutboxStore>,
}

impl TenantDirectory {
    /// A directory without a tenant, for an application that is reached at `base_url`.
    pub fn new(base_url: &str) -> Self {
        Self {
            base_url: base_url.trim_end_matches('/').to_owned(),
            tenants: Arc::default(),
            streams: Arc::default(),
            subjects: Arc::default(),
            outbox: Arc::default(),
        }
    }

    fn issuer_of(&self, name: &str) -> String {
        format!("{}/tenants/{name}", self.base_url)
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, HashMap<String, Tenant>> {
        self.tenants.read().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Adds a tenant, whose transmitter delivers from now on.
    ///
    /// # Errors
    ///
    /// If the name is none or there is such a tenant.
    pub fn add(&self, name: &str, receiver_token: &str) -> Result<Tenant, TenantError> {
        let named = name.len() <= 31
            && name.chars().next().is_some_and(|first| first.is_ascii_lowercase())
            && name
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-');
        if !named {
            return Err(TenantError::Name(
                "The name of a tenant is lower case letters, digits and '-'".to_owned(),
            ));
        }
        let issuer = self.issuer_of(name);
        let settings = SsfTransmitterSettings {
            events_supported: vec!["CaepSessionRevoked".to_owned(), "CaepCredentialChange".to_owned()],
            // the SETs of a tenant name the receiver of that tenant
            audience: vec![format!("{issuer}/receivers/{RECEIVER}")],
            // the receivers of this example are on the same machine and have no certificate
            insecure_push_endpoint_patterns: vec!["http://*".to_owned()],
            ..SsfTransmitterSettings::new(&issuer)
        };
        let transmitter = SsfTransmitter::builder(settings, JwtSsfSetSigner::generate())
            .http_client(ReqwestSsfHttpClient::new())
            .stream_store(self.streams.clone())
            .stream_subject_store(self.subjects.clone())
            .outbox_store(self.outbox.clone())
            .build()
            .map_err(TenantError::Name)?;
        let tenant = Tenant {
            name: name.to_owned(),
            transmitter,
            receiver_token: receiver_token.to_owned(),
        };
        let mut tenants = self.tenants.write().unwrap_or_else(|poisoned| poisoned.into_inner());
        if tenants.contains_key(&issuer) {
            return Err(TenantError::Exists(format!("There is a tenant {name} already")));
        }
        tenant.transmitter.start();
        tracing::info!("Tenant {name} is the transmitter {issuer}");
        tenants.insert(issuer, tenant.clone());
        Ok(tenant)
    }

    /// Removes a tenant with its streams, and says whether there was one.
    pub async fn remove(&self, name: &str) -> bool {
        let removed = self
            .tenants
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.issuer_of(name));
        let Some(tenant) = removed else {
            return false;
        };
        // its streams are in stores it shares with the others: they go with it
        for stream in tenant.transmitter.event_streams().await.unwrap_or_default() {
            if let Err(error) = tenant.transmitter.delete_event_stream(stream.stream_id()).await {
                tracing::warn!(%error, "Could not delete a stream of the tenant {name}");
            }
        }
        tenant.transmitter.stop().await;
        tracing::info!("Tenant {name} is gone");
        true
    }

    /// The tenant of that name.
    pub fn find(&self, name: &str) -> Option<Tenant> {
        self.read().get(&self.issuer_of(name)).cloned()
    }

    /// The tenants, by their names.
    pub fn all(&self) -> Vec<Tenant> {
        let mut tenants: Vec<Tenant> = self.read().values().cloned().collect();
        tenants.sort_by(|one, other| one.name.cmp(&other.name));
        tenants
    }

    /// Stops the transmitters of all tenants.
    pub async fn stop(&self) {
        for tenant in self.all() {
            tenant.transmitter.stop().await;
        }
    }
}

impl SsfTransmitterResolver for TenantDirectory {
    fn resolve(&self, issuer: &str) -> Option<SsfTransmitter> {
        self.read().get(issuer).map(|tenant| tenant.transmitter.clone())
    }
}

#[async_trait]
impl SsfReceiverAuthenticator for TenantDirectory {
    async fn authenticate(&self, request: SsfAuthenticationRequest<'_>) -> SsfAuthentication {
        let token = self
            .read()
            .get(request.issuer)
            .map(|tenant| tenant.receiver_token.clone());
        match token {
            // compares the token of this tenant, and of no other, in constant time; a receiver
            // with a token may do everything here
            Some(token) => {
                FixedTokenSsfReceiverAuthenticator::new(RECEIVER, &token)
                    .authenticate(request)
                    .await
            }
            None if request.authorization.is_some() => SsfAuthentication::Rejected,
            None => SsfAuthentication::Missing,
        }
    }
}

/// The application: the tenants and the routes.
pub struct Application {
    /// The endpoints of the transmitters of the tenants, and the routes that administer them.
    pub router: Router,
    /// The tenants.
    pub tenants: TenantDirectory,
}

/// Assembles the application with the tenants of the configuration.
pub fn build(config: &ExampleConfig) -> Result<Application, BoxError> {
    let tenants = TenantDirectory::new(&config.base_url);
    for name in &config.tenants {
        // a token one can guess, so that the README can name it; never outside a demo
        tenants
            .add(name, &format!("{name}-token"))
            .map_err(|error| format!("{error:?}"))?;
    }
    let endpoints = SsfTransmittersEndpoints::new(tenants.clone(), tenants.clone());
    // open to everybody: this is a demo, an application would guard what administers its tenants
    let router = Router::new()
        .route("/admin/tenants", get(list))
        .route("/admin/tenants/{name}", post(add).delete(remove))
        .route(
            "/admin/tenants/{name}/users/{user}/revoke-sessions",
            post(revoke_sessions),
        )
        .with_state(tenants.clone())
        .merge(easyssf_transmitter_axum::tenants_router(
            endpoints,
            &config.base_url,
            256 * 1024,
        ));
    Ok(Application { router, tenants })
}

async fn describe(tenant: &Tenant, with_token: bool) -> Value {
    let issuer = tenant.transmitter.issuer();
    let (origin, path) = issuer.split_at(issuer.find("/tenants/").unwrap_or(issuer.len()));
    let streams = tenant
        .transmitter
        .stream_configurations(RECEIVER)
        .await
        .map_or(0, |streams| streams.len());
    let mut description = json!({
        "name": tenant.name,
        "issuer": issuer,
        "ssf_configuration": format!("{origin}/.well-known/ssf-configuration{path}"),
        "streams": streams,
    });
    if with_token {
        description["receiver_token"] = json!(tenant.receiver_token);
    }
    description
}

async fn list(State(tenants): State<TenantDirectory>) -> Json<Vec<Value>> {
    let mut described = Vec::new();
    for tenant in tenants.all() {
        described.push(describe(&tenant, false).await);
    }
    Json(described)
}

async fn add(State(tenants): State<TenantDirectory>, Path(name): Path<String>) -> Response {
    match tenants.add(&name, &uuid::Uuid::new_v4().to_string()) {
        Ok(tenant) => (StatusCode::CREATED, Json(describe(&tenant, true).await)).into_response(),
        Err(TenantError::Name(error)) => (StatusCode::BAD_REQUEST, Json(json!({ "error": error }))).into_response(),
        Err(TenantError::Exists(error)) => (StatusCode::CONFLICT, Json(json!({ "error": error }))).into_response(),
    }
}

async fn remove(State(tenants): State<TenantDirectory>, Path(name): Path<String>) -> StatusCode {
    match tenants.remove(&name).await {
        true => StatusCode::NO_CONTENT,
        false => StatusCode::NOT_FOUND,
    }
}

/// All sessions of a user of a tenant are ended: one SET for each stream of that tenant that
/// gets the event, and none for a stream of another tenant.
async fn revoke_sessions(
    State(tenants): State<TenantDirectory>,
    Path((name, user)): Path<(String, String)>,
) -> Response {
    let Some(tenant) = tenants.find(&name) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let event = SsfGenericEvent::builder("CaepSessionRevoked")
        .event_timestamp(SystemTime::now())
        .initiating_entity(SsfInitiatingEntity::Admin)
        .reason_admin("en", &format!("Sessions ended by the operator of {name}"))
        .build();
    let subject = SsfSubject::from(Some(&subjects::iss_sub(tenant.transmitter.issuer(), &user)));
    match tenant.transmitter.publish(&event, &subject).await {
        Ok(sets) => Json(json!({ "tenant": name, "user": user, "sets": sets })).into_response(),
        Err(error) => {
            tracing::warn!(%error, "Could not publish the event");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}
