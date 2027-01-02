//! Maps HTTP requests onto a transmitter, without a web framework.

use std::sync::Arc;

use async_trait::async_trait;
use easyssf_core::BoxError;
use easyssf_core::http::{SsfHttpClient, SsfHttpRequest, SsfHttpResponse};
use easyssf_core::protocol;
use easyssf_core::stream::SsfStreamRequest;
use serde_json::{Map, Value};
use url::Url;

use crate::auth::{SsfAuthentication, SsfAuthenticationRequest, SsfReceiverAccess, SsfReceiverAuthenticator};
use crate::error::SsfTransmitterError;
use crate::transmitter::SsfTransmitter;

/// Where the transmitter metadata is, before the path of the issuer (SSF 1.0, section 7.2).
pub const WELL_KNOWN_PATH: &str = "/.well-known/ssf-configuration";
/// Where the metadata of the legacy profile of the drafts is, for a transmitter that
/// [speaks it](crate::SsfTransmitterSettings::profiles).
pub const SSE_WELL_KNOWN_PATH: &str = "/.well-known/sse-configuration";
/// The JWK Set, below the issuer.
pub const JWKS_PATH: &str = "/jwks";
/// The stream configuration endpoint, below the issuer.
pub const CONFIGURATION_PATH: &str = "/streams";
/// The stream status endpoint, below the issuer.
pub const STATUS_PATH: &str = "/status";
/// The add subject endpoint, below the issuer: without the colon the examples of the
/// specification have (`/subjects:add`), which some HTTP clients and proxies send
/// percent-encoded. A receiver has the endpoints from the metadata.
pub const ADD_SUBJECT_PATH: &str = "/subjects/add";
/// The remove subject endpoint, below the issuer.
pub const REMOVE_SUBJECT_PATH: &str = "/subjects/remove";
/// The verification endpoint, below the issuer.
pub const VERIFICATION_PATH: &str = "/verify";
/// The poll endpoints, below the issuer: `/poll/{stream_id}`.
pub const POLL_PATH: &str = "/poll";

/// A request to an endpoint of a transmitter, as whatever serves HTTP hands it over.
#[derive(Clone, PartialEq, Eq)]
pub struct SsfEndpointRequest {
    /// The HTTP method, in upper case.
    pub method: String,
    /// The URL of the request as the receiver called it.
    pub url: Url,
    /// The `Authorization` header, if any.
    pub authorization: Option<String>,
    /// The `DPoP` header (RFC 9449, section 4.1), if any: the proof of a request with a token
    /// that is bound to a key. The values of several such headers with a comma between them.
    pub dpop: Option<String>,
    /// The certificate the client presented in the TLS handshake, in DER, if whatever ends TLS
    /// hands one over: for a token that is bound to it (RFC 8705). Only from where the
    /// application trusts it, not from a header any caller can send.
    pub client_certificate: Option<Vec<u8>>,
    /// Other headers of the request, by their names. The ones that are looked at are `Origin`,
    /// `Access-Control-Request-Method` and `Access-Control-Request-Headers`, for a request of a
    /// page of another origin (CORS).
    pub headers: Vec<(String, String)>,
    /// The body, if any.
    pub body: Option<String>,
}

impl std::fmt::Debug for SsfEndpointRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // never the credentials, nor the body, nor the query of the URL, where a token may be
        // (RFC 6750, section 2.3)
        let headers: Vec<&str> = self.headers.iter().map(|(name, _)| name.as_str()).collect();
        f.debug_struct("SsfEndpointRequest")
            .field("method", &self.method)
            .field("url", &easyssf_core::uris::for_message(&self.url))
            .field("authorization", &self.authorization.is_some())
            .field("dpop", &self.dpop.is_some())
            .field("client_certificate", &self.client_certificate.is_some())
            .field("headers", &headers)
            .field("body", &self.body.as_ref().map(String::len))
            .finish()
    }
}

impl SsfEndpointRequest {
    /// A request without credentials and without a body.
    pub fn new(method: &str, url: Url) -> Self {
        Self {
            method: method.to_ascii_uppercase(),
            url,
            authorization: None,
            dpop: None,
            client_certificate: None,
            headers: Vec::new(),
            body: None,
        }
    }

    /// The request with one more header.
    pub fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    /// The first header of that name, whatever its case.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(known, _)| known.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// The request with a `DPoP` header.
    pub fn with_dpop(mut self, dpop: Option<&str>) -> Self {
        self.dpop = dpop.map(str::to_owned);
        self
    }

    /// The request with the certificate of the client, in DER.
    pub fn with_client_certificate(mut self, certificate: Option<&[u8]>) -> Self {
        self.client_certificate = certificate.map(<[u8]>::to_vec);
        self
    }

    /// The request with an `Authorization` header.
    pub fn with_authorization(mut self, authorization: Option<&str>) -> Self {
        self.authorization = authorization.map(str::to_owned);
        self
    }

    /// The request with a body.
    pub fn with_body(mut self, body: Option<&str>) -> Self {
        self.body = body.map(str::to_owned);
        self
    }
}

/// The response of an endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfEndpointResponse {
    /// The HTTP status.
    pub status: u16,
    /// The headers.
    pub headers: Vec<(String, String)>,
    /// The body, `None` for a response without one.
    pub body: Option<String>,
}

impl SsfEndpointResponse {
    /// What a request for no endpoint is answered with.
    pub(crate) fn not_found() -> Self {
        Self::empty(404)
    }

    fn empty(status: u16) -> Self {
        Self {
            status,
            headers: Vec::new(),
            body: None,
        }
    }

    fn json(status: u16, body: &Value) -> Self {
        Self {
            status,
            headers: vec![("Content-Type".to_owned(), "application/json".to_owned())],
            body: Some(body.to_string()),
        }
    }

    fn error(status: u16, code: &str, description: &str) -> Self {
        let mut error = Map::new();
        error.insert(protocol::ERR.to_owned(), code.into());
        error.insert(protocol::DESCRIPTION.to_owned(), description.into());
        Self::json(status, &Value::Object(error))
    }

    fn with_header(mut self, name: &str, value: &str) -> Self {
        self.headers.push((name.to_owned(), value.to_owned()));
        self
    }

    fn method_not_allowed(allowed: &str) -> Self {
        Self::empty(405).with_header("Allow", allowed)
    }
}

/// What a request is for.
enum Target {
    Metadata,
    /// The metadata of the legacy profile.
    SseMetadata,
    Jwks,
    Configuration,
    Status,
    AddSubject,
    RemoveSubject,
    Verification,
    Poll(String),
}

/// Maps HTTP requests onto a transmitter: [`handle`](Self::handle) takes a request (method, URL,
/// `Authorization`, body) and returns status, headers and body. Whatever serves HTTP hands it
/// every request below the issuer and the one for `/.well-known/ssf-configuration`, or asks
/// [`handles`](Self::handles) whether a request is one for the transmitter at all.
///
/// It is an [`SsfHttpClient`] as well: a receiver that is given it as its HTTP client calls the
/// transmitter in the same process, which is how a receiver is tested against it.
#[derive(Clone)]
pub struct SsfTransmitterEndpoints {
    transmitter: SsfTransmitter,
    authenticator: Arc<dyn SsfReceiverAuthenticator>,
    cors_enabled: bool,
}

impl SsfTransmitterEndpoints {
    /// The endpoints of a transmitter, with what says who is calling.
    pub fn new(transmitter: SsfTransmitter, authenticator: impl SsfReceiverAuthenticator) -> Self {
        Self {
            transmitter,
            authenticator: Arc::new(authenticator),
            cors_enabled: true,
        }
    }

    /// Whether the metadata and the JWK Set may be read from a page of another origin with
    /// Cross-Origin Resource Sharing (Fetch Standard, "CORS protocol"); on by default. Both are
    /// public documents, and OpenID Connect Discovery 1.0, sections 3 and 4, and the draft of
    /// SSF 1.1, section 7.2, recommend it, so that a client in a browser can read them: they are
    /// answered with `Access-Control-Allow-Origin: *`, and a preflight request for them is
    /// answered. The endpoints a receiver has to authenticate for never permit it, whatever is
    /// set here.
    pub fn with_cors_enabled(mut self, cors_enabled: bool) -> Self {
        self.cors_enabled = cors_enabled;
        self
    }

    /// Whether a request from a page of another origin to the URL is permitted
    /// ([`with_cors_enabled`](Self::with_cors_enabled)): it is the metadata or the JWK Set of
    /// this transmitter. For whatever serves HTTP and answers preflight requests itself.
    pub fn permits_cross_origin(&self, url: &Url) -> bool {
        self.cors_enabled
            && matches!(
                self.target(url),
                Some(Target::Metadata | Target::SseMetadata | Target::Jwks)
            )
    }

    /// The metadata or the JWK Set, which anyone may read, also a page of another origin unless
    /// [`with_cors_enabled`](Self::with_cors_enabled) says otherwise: the response permits
    /// every origin, as it is the same for all and no credentials are involved, and a preflight
    /// request (Fetch Standard, "CORS-preflight request": `OPTIONS` with `Origin` and
    /// `Access-Control-Request-Method`) is answered for `GET`, with the headers it asks for.
    fn public_document(&self, request: &SsfEndpointRequest, document: impl FnOnce() -> Value) -> SsfEndpointResponse {
        let read = |request: &SsfEndpointRequest| match request.method.as_str() {
            "GET" => SsfEndpointResponse::json(200, &document()),
            _ => SsfEndpointResponse::method_not_allowed("GET"),
        };
        if !self.cors_enabled {
            return read(request);
        }
        if request.method == "OPTIONS"
            && request.header("Origin").is_some()
            && request.header("Access-Control-Request-Method").is_some()
        {
            let mut preflight = SsfEndpointResponse::empty(204)
                .with_header("Access-Control-Allow-Origin", "*")
                .with_header("Access-Control-Allow-Methods", "GET");
            if let Some(requested) = request.header("Access-Control-Request-Headers") {
                preflight = preflight
                    .with_header("Access-Control-Allow-Headers", requested)
                    .with_header("Vary", "Access-Control-Request-Headers");
            }
            return preflight.with_header("Access-Control-Max-Age", "86400");
        }
        read(request).with_header("Access-Control-Allow-Origin", "*")
    }

    /// The transmitter.
    pub fn transmitter(&self) -> &SsfTransmitter {
        &self.transmitter
    }

    /// The path of the metadata of an issuer: `/.well-known/ssf-configuration`, followed by the
    /// path of the issuer if it has one (SSF 1.0, section 7.2). `None` for an issuer that is no
    /// URL.
    pub fn metadata_path(issuer: &str) -> Option<String> {
        let issuer = Url::parse(issuer).ok()?;
        Some(format!("{WELL_KNOWN_PATH}{}", issuer.path().trim_end_matches('/')))
    }

    /// Whether the URL is one of an endpoint of the transmitter.
    pub fn handles(&self, url: &Url) -> bool {
        self.target(url).is_some()
    }

    fn target(&self, url: &Url) -> Option<Target> {
        let issuer = Url::parse(self.transmitter.issuer()).ok()?;
        // the host and the port of the issuer; the scheme is not compared, as a request may
        // have reached the application without TLS behind what ends it
        let port = |of: &Url| of.port().or_else(|| issuer.port_or_known_default());
        if !url.host_str()?.eq_ignore_ascii_case(issuer.host_str()?) || port(url) != port(&issuer) {
            return None;
        }
        // as it was sent: the path of the issuer is compared with what is in front of the
        // endpoint without decoding it
        let path = url.path();
        let issuer_path = issuer.path().trim_end_matches('/');
        if let Some(rest) = path.strip_prefix(WELL_KNOWN_PATH) {
            return (rest.trim_end_matches('/') == issuer_path).then_some(Target::Metadata);
        }
        if let Some(rest) = path.strip_prefix(SSE_WELL_KNOWN_PATH) {
            // not there for a transmitter that does not speak the legacy profile
            return (rest.trim_end_matches('/') == issuer_path && self.transmitter.settings().speaks_legacy_profile())
                .then_some(Target::SseMetadata);
        }
        let endpoint = path.strip_prefix(issuer_path)?;
        match endpoint {
            JWKS_PATH => Some(Target::Jwks),
            CONFIGURATION_PATH => Some(Target::Configuration),
            STATUS_PATH => Some(Target::Status),
            ADD_SUBJECT_PATH => Some(Target::AddSubject),
            REMOVE_SUBJECT_PATH => Some(Target::RemoveSubject),
            VERIFICATION_PATH => Some(Target::Verification),
            _ => {
                // a poll endpoint: the identifier of the stream is the last segment
                let stream_id = endpoint.strip_prefix(POLL_PATH)?.strip_prefix('/')?;
                (!stream_id.is_empty() && !stream_id.contains('/')).then(|| Target::Poll(stream_id.to_owned()))
            }
        }
    }

    /// Answers a request.
    pub async fn handle(&self, request: SsfEndpointRequest) -> SsfEndpointResponse {
        let not_found = || SsfEndpointResponse::error(404, "not_found", "There is no such endpoint");
        let Some(target) = self.target(&request.url) else {
            return not_found();
        };
        let transmitter = &self.transmitter;
        let settings = transmitter.settings();
        if matches!(target, Target::AddSubject | Target::RemoveSubject) && !settings.subject_management_enabled {
            // not there, as the metadata says, whoever asks and whatever is sent: before the
            // request is looked at, as for any other path that is no endpoint
            return not_found();
        }
        if request
            .body
            .as_ref()
            .is_some_and(|body| body.len() > settings.max_request_size)
        {
            return SsfEndpointResponse::empty(413);
        }
        let method = request.method.as_str();
        match target {
            Target::Metadata => {
                return self.public_document(&request, || Value::Object(transmitter.metadata().claims().clone()));
            }
            Target::SseMetadata => {
                return self.public_document(&request, || {
                    Value::Object(transmitter.sse_metadata().unwrap_or_default())
                });
            }
            Target::Jwks => return self.public_document(&request, || transmitter.jwk_set()),
            _ => {}
        }
        // RFC 6750, section 2.3: a token in the query is not looked at
        let authentication = self
            .authenticator
            .authenticate(SsfAuthenticationRequest {
                issuer: transmitter.issuer(),
                method,
                url: &request.url,
                authorization: request.authorization.as_deref(),
                dpop: request.dpop.as_deref(),
                client_certificate: request.client_certificate.as_deref(),
            })
            .await;
        let (receiver, access) = match authentication {
            SsfAuthentication::Authenticated { receiver, access } => (receiver, access),
            // RFC 6750, section 3: without credentials no error code is named
            SsfAuthentication::Missing => {
                return SsfEndpointResponse::empty(401).with_header("WWW-Authenticate", "Bearer");
            }
            SsfAuthentication::Rejected => {
                return SsfEndpointResponse::empty(401)
                    .with_header("WWW-Authenticate", "Bearer error=\"invalid_token\"");
            }
        };
        // CAEP Interoperability Profile 1.0, section 2.7: reading the configuration and the
        // status needs ssf.read, everything else ssf.manage. The profile does not name the poll
        // endpoint; it is open to reading
        let reads = matches!(target, Target::Poll(_))
            || (method == "GET" && matches!(target, Target::Configuration | Target::Status));
        let needed = if reads {
            SsfReceiverAccess::Read
        } else {
            SsfReceiverAccess::Manage
        };
        if !access.allows(needed) {
            return SsfEndpointResponse::empty(403)
                .with_header("WWW-Authenticate", "Bearer error=\"insufficient_scope\"");
        }
        match self.answer(&receiver, target, &request).await {
            Ok(response) => response,
            Err(error) => {
                let response =
                    SsfEndpointResponse::error(error.reason().status(), error.reason().code(), &error.to_string());
                match error.retry_after() {
                    // RFC 9110, section 10.2.3: whole seconds, and not sooner than it is true
                    Some(wait) => {
                        let seconds = wait.as_secs() + u64::from(wait.subsec_nanos() > 0);
                        response.with_header("Retry-After", &seconds.max(1).to_string())
                    }
                    None => response,
                }
            }
        }
    }

    async fn answer(
        &self,
        receiver: &str,
        target: Target,
        request: &SsfEndpointRequest,
    ) -> Result<SsfEndpointResponse, SsfTransmitterError> {
        let transmitter = &self.transmitter;
        let method = request.method.as_str();
        let queried = request
            .url
            .query_pairs()
            .find(|(name, _)| name == "stream_id")
            .map(|(_, value)| value.into_owned());
        let claims = |claims: Map<String, Value>| Value::Object(claims);
        Ok(match (target, method) {
            (Target::Configuration, "GET") => match queried {
                Some(stream_id) => {
                    let stream = transmitter.stream_configuration(receiver, Some(&stream_id)).await?;
                    SsfEndpointResponse::json(200, &claims(stream.claims().clone()))
                }
                // SSF 1.0, section 8.1.1.2: without a stream_id all streams of the receiver, an
                // empty array if it has none
                None => SsfEndpointResponse::json(
                    200,
                    &Value::Array(
                        transmitter
                            .stream_configurations(receiver)
                            .await?
                            .iter()
                            .map(|stream| claims(stream.claims().clone()))
                            .collect(),
                    ),
                ),
            },
            (Target::Configuration, "POST") => {
                let body = parse(request)?;
                let stream = transmitter
                    .create_stream(receiver, &SsfStreamRequest::parse(&body)?)
                    .await?;
                SsfEndpointResponse::json(201, &claims(stream.claims().clone()))
            }
            (Target::Configuration, "PATCH" | "PUT") => {
                let body = parse(request)?;
                let stream_id = string(&body, "stream_id")?;
                // members the transmitter supplies may come back, but they have to match (SSF
                // 1.0, sections 8.1.1.3 and 8.1.1.4)
                let existing = transmitter.stream_configuration(receiver, stream_id).await?;
                if let Some(mismatch) = existing.mismatch_of_transmitter_supplied(&body) {
                    return Err(SsfTransmitterError::invalid(format!("{mismatch} does not match")));
                }
                let supplied = SsfStreamRequest::parse(&body)?;
                let stream = if method == "PATCH" {
                    transmitter.update_stream(receiver, stream_id, &supplied).await?
                } else {
                    transmitter.replace_stream(receiver, stream_id, &supplied).await?
                };
                SsfEndpointResponse::json(200, &claims(stream.claims().clone()))
            }
            (Target::Configuration, "DELETE") => {
                transmitter.delete_stream(receiver, queried.as_deref()).await?;
                SsfEndpointResponse::empty(204)
            }
            (Target::Configuration, _) => SsfEndpointResponse::method_not_allowed("GET, POST, PATCH, PUT, DELETE"),
            (Target::Status, "GET") => {
                let status = transmitter.stream_status(receiver, queried.as_deref()).await?;
                SsfEndpointResponse::json(200, &claims(status.claims()))
            }
            (Target::Status, "POST") => {
                let body = parse(request)?;
                let status = transmitter
                    .update_stream_status(
                        receiver,
                        string(&body, "stream_id")?,
                        string(&body, "status")?,
                        string(&body, "reason")?,
                    )
                    .await?;
                SsfEndpointResponse::json(200, &claims(status.claims()))
            }
            (Target::Status, _) => SsfEndpointResponse::method_not_allowed("GET, POST"),
            (target @ (Target::AddSubject | Target::RemoveSubject), "POST") => {
                let body = parse(request)?;
                let Some(subject) = body.get("subject").and_then(Value::as_object) else {
                    return Err(SsfTransmitterError::invalid("subject must be an object"));
                };
                let stream_id = string(&body, "stream_id")?;
                if matches!(target, Target::AddSubject) {
                    // SSF 1.0, section 8.1.3.2: 200 for an added subject
                    transmitter.add_subject(receiver, stream_id, subject).await?;
                    SsfEndpointResponse::empty(200)
                } else {
                    // SSF 1.0, section 8.1.3.3: 204 for a removed subject
                    transmitter.remove_subject(receiver, stream_id, subject).await?;
                    SsfEndpointResponse::empty(204)
                }
            }
            (Target::Verification, "POST") => {
                let body = parse(request)?;
                transmitter
                    .request_verification(receiver, string(&body, "stream_id")?, string(&body, "state")?)
                    .await?;
                // SSF 1.0, section 8.1.4.2
                SsfEndpointResponse::empty(204)
            }
            (Target::Poll(stream_id), "POST") => {
                let body = parse(request)?;
                SsfEndpointResponse::json(200, &claims(transmitter.poll(receiver, &stream_id, &body).await?))
            }
            (Target::AddSubject | Target::RemoveSubject | Target::Verification | Target::Poll(_), _) => {
                SsfEndpointResponse::method_not_allowed("POST")
            }
            (Target::Metadata | Target::SseMetadata | Target::Jwks, _) => {
                SsfEndpointResponse::method_not_allowed("GET")
            }
        })
    }
}

fn parse(request: &SsfEndpointRequest) -> Result<Map<String, Value>, SsfTransmitterError> {
    let Some(body) = request.body.as_deref().filter(|body| !body.trim().is_empty()) else {
        return Err(SsfTransmitterError::invalid("The request has no body"));
    };
    match serde_json::from_str::<Value>(body) {
        Ok(Value::Object(body)) => Ok(body),
        _ => Err(SsfTransmitterError::invalid("The request body is not a JSON object")),
    }
}

/// A member that is a string if it is there. JSON `null` is a member that is not there.
fn string<'a>(body: &'a Map<String, Value>, name: &str) -> Result<Option<&'a str>, SsfTransmitterError> {
    match body.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        Some(_) => Err(SsfTransmitterError::invalid(format!("{name} must be a string"))),
    }
}

/// Calls the transmitter in the same process: for a receiver that is tested against it.
#[async_trait]
impl SsfHttpClient for SsfTransmitterEndpoints {
    async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        let response = self
            .handle(SsfEndpointRequest {
                method: request.method.to_ascii_uppercase(),
                authorization: request.header("Authorization").map(str::to_owned),
                dpop: request.header("DPoP").map(str::to_owned),
                client_certificate: None,
                headers: Vec::new(),
                url: request.url,
                body: request.body,
            })
            .await;
        let mut answered = SsfHttpResponse::new(response.status, response.body.unwrap_or_default());
        for (name, value) in &response.headers {
            answered = answered.with_header(name, value);
        }
        Ok(answered)
    }
}
