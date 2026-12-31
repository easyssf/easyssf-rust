//! The transmitters of an application, one for each tenant, and their endpoints.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use async_trait::async_trait;
use easyssf_core::http::{SsfHttpClient, SsfHttpRequest, SsfHttpResponse};
use easyssf_core::{BoxError, uris};
use url::Url;

use crate::auth::SsfReceiverAuthenticator;
use crate::endpoints::{
    ADD_SUBJECT_PATH, CONFIGURATION_PATH, JWKS_PATH, POLL_PATH, REMOVE_SUBJECT_PATH, SSE_WELL_KNOWN_PATH, STATUS_PATH,
    SsfEndpointRequest, SsfEndpointResponse, SsfTransmitterEndpoints, VERIFICATION_PATH, WELL_KNOWN_PATH,
};
use crate::transmitter::SsfTransmitter;

/// Finds the transmitter with an issuer. An application with one transmitter, or a handful that
/// are known when it starts, uses [`SsfTransmitters`]. One with many tenants, or tenants that
/// come and go, resolves them itself: from a database, building the transmitter of a tenant when
/// it is first asked for. A closure is a resolver.
///
/// The endpoints ask once or twice for every request, so an implementation that looks something
/// up keeps what it found.
pub trait SsfTransmitterResolver: Send + Sync + 'static {
    /// The transmitter with that issuer, as its settings have it: an https URL without a slash
    /// at its end, with the port only if it is not 443. `None` if there is none.
    fn resolve(&self, issuer: &str) -> Option<SsfTransmitter>;
}

impl<F> SsfTransmitterResolver for F
where
    F: Fn(&str) -> Option<SsfTransmitter> + Send + Sync + 'static,
{
    fn resolve(&self, issuer: &str) -> Option<SsfTransmitter> {
        self(issuer)
    }
}

/// The transmitters of an application, held in memory by their issuer: the one object to find a
/// transmitter and to take transmitters in and out of service while the application runs. Most
/// applications have one transmitter. An application with tenants has one for each: every tenant
/// is an issuer of its own, with its settings, its signing key and its streams, reached under a
/// host or a path of its own (SSF 1.0, section 7.2), while the stores, the outbox and what
/// pushes may be shared. Cheap to clone; clones share the transmitters.
#[derive(Clone, Default)]
pub struct SsfTransmitters {
    transmitters: Arc<RwLock<HashMap<String, SsfTransmitter>>>,
}

impl SsfTransmitters {
    /// No transmitter yet.
    pub fn new() -> Self {
        Self::default()
    }

    /// The given transmitters.
    ///
    /// # Errors
    ///
    /// If two of them have the same issuer.
    pub fn of(transmitters: impl IntoIterator<Item = SsfTransmitter>) -> Result<Self, String> {
        let registry = Self::new();
        for transmitter in transmitters {
            registry.register(transmitter)?;
        }
        Ok(registry)
    }

    /// Registers a transmitter under its issuer: requests below that issuer are answered by it
    /// from now on.
    ///
    /// # Errors
    ///
    /// If a transmitter is registered with that issuer already; [`unregister`](Self::unregister)
    /// it first to replace it.
    pub fn register(&self, transmitter: SsfTransmitter) -> Result<(), String> {
        let mut transmitters = self
            .transmitters
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if transmitters.contains_key(transmitter.issuer()) {
            return Err(format!(
                "There is a transmitter with the issuer {} already",
                transmitter.issuer()
            ));
        }
        transmitters.insert(transmitter.issuer().to_owned(), transmitter);
        Ok(())
    }

    /// Takes the transmitter with an issuer out of service: requests below that issuer are no
    /// longer answered. The transmitter is not stopped, and its streams and what waits for them
    /// stay in the stores. Returns it, for the caller to stop; `None` if none was registered
    /// with that issuer.
    pub fn unregister(&self, issuer: &str) -> Option<SsfTransmitter> {
        self.transmitters
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(issuer)
    }

    /// The transmitters that are in service, in no particular order: to stop them when the
    /// application stops, or to show them.
    pub fn all(&self) -> Vec<SsfTransmitter> {
        self.transmitters
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .values()
            .cloned()
            .collect()
    }
}

impl SsfTransmitterResolver for SsfTransmitters {
    fn resolve(&self, issuer: &str) -> Option<SsfTransmitter> {
        self.transmitters
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(issuer)
            .cloned()
    }
}

/// The endpoints of several transmitters, one for each tenant: finds the transmitter a request
/// is for by the issuer its URL is below, and hands the request to the
/// [endpoints](SsfTransmitterEndpoints) of that transmitter. One authenticator says who calls,
/// for all of them: it is asked with the issuer of the transmitter that is called.
///
/// A request for an issuer nobody has is answered with 404, as one for no endpoint at all.
#[derive(Clone)]
pub struct SsfTransmittersEndpoints {
    transmitters: Arc<dyn SsfTransmitterResolver>,
    authenticator: Arc<dyn SsfReceiverAuthenticator>,
    cors_enabled: bool,
}

impl SsfTransmittersEndpoints {
    /// The endpoints below the issuers of the transmitters.
    const ENDPOINTS: [&'static str; 6] = [
        JWKS_PATH,
        CONFIGURATION_PATH,
        STATUS_PATH,
        ADD_SUBJECT_PATH,
        REMOVE_SUBJECT_PATH,
        VERIFICATION_PATH,
    ];

    /// The endpoints of the transmitters a resolver finds, with what says who is calling.
    pub fn new(transmitters: impl SsfTransmitterResolver, authenticator: impl SsfReceiverAuthenticator) -> Self {
        Self {
            transmitters: Arc::new(transmitters),
            authenticator: Arc::new(authenticator),
            cors_enabled: true,
        }
    }

    /// Whether the metadata and the JWK Sets may be read from a page of another origin, see
    /// [`SsfTransmitterEndpoints::with_cors_enabled`]; on by default.
    pub fn with_cors_enabled(mut self, cors_enabled: bool) -> Self {
        self.cors_enabled = cors_enabled;
        self
    }

    /// The path of the issuer a request is for, by its path: what follows the well-known path
    /// of the metadata (SSF 1.0, section 7.2), or what is in front of an endpoint. As it was
    /// sent: the path of an issuer is compared without decoding it, so that two issuers that
    /// differ in how a character is written stay two.
    fn issuer_path(path: &str) -> Option<&str> {
        // the metadata of SSF 1.0, and the one of the legacy profile
        for well_known in [WELL_KNOWN_PATH, SSE_WELL_KNOWN_PATH] {
            if let Some(issuer_path) = path.strip_prefix(well_known) {
                return (issuer_path.is_empty() || issuer_path.starts_with('/')).then_some(issuer_path);
            }
        }
        if let Some(issuer_path) = Self::ENDPOINTS.iter().find_map(|endpoint| path.strip_suffix(endpoint)) {
            return Some(issuer_path);
        }
        // a poll endpoint: the identifier of the stream is the last segment
        let (before, stream_id) = path.rsplit_once('/')?;
        (!stream_id.is_empty())
            .then(|| before.strip_suffix(POLL_PATH))
            .flatten()
    }

    /// The endpoints of the transmitter a URL is below, `None` if no transmitter has that
    /// issuer. The issuer is an https URL, whatever the request came with behind what ends TLS,
    /// or an http URL of a loopback address.
    fn endpoints_for(&self, url: &Url) -> Option<SsfTransmitterEndpoints> {
        let host = url.host_str()?.to_ascii_lowercase();
        let issuer_path = Self::issuer_path(url.path())?.trim_end_matches('/');
        let issuer = |scheme: &str, default_port: u16| {
            let port = match url.port() {
                Some(port) if port != default_port => format!(":{port}"),
                _ => String::new(),
            };
            format!("{scheme}://{host}{port}{issuer_path}")
        };
        let transmitter = self.transmitters.resolve(&issuer("https", 443)).or_else(|| {
            // a transmitter on the machine of a developer, the one issuer without TLS
            uris::is_loopback(url)
                .then(|| self.transmitters.resolve(&issuer("http", 80)))
                .flatten()
        })?;
        Some(SsfTransmitterEndpoints::new(transmitter, self.authenticator.clone()).with_cors_enabled(self.cors_enabled))
    }

    /// Whether the URL is one of an endpoint of a transmitter that is known.
    pub fn handles(&self, url: &Url) -> bool {
        self.endpoints_for(url).is_some_and(|endpoints| endpoints.handles(url))
    }

    /// Whether a request from a page of another origin to the URL is permitted: it is the
    /// metadata or the JWK Set of a transmitter that is known.
    pub fn permits_cross_origin(&self, url: &Url) -> bool {
        self.endpoints_for(url)
            .is_some_and(|endpoints| endpoints.permits_cross_origin(url))
    }

    /// Answers a request with the transmitter it is for.
    pub async fn handle(&self, request: SsfEndpointRequest) -> SsfEndpointResponse {
        match self.endpoints_for(&request.url) {
            Some(endpoints) => endpoints.handle(request).await,
            None => SsfEndpointResponse::not_found(),
        }
    }
}

/// Calls the transmitters in the same process: for a receiver that is tested against them.
#[async_trait]
impl SsfHttpClient for SsfTransmittersEndpoints {
    async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        match self.endpoints_for(&request.url) {
            Some(endpoints) => endpoints.execute(request).await,
            None => Ok(SsfHttpResponse::new(404, String::new())),
        }
    }
}
