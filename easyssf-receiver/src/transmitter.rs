//! The transmitter as the receiver sees it: its issuer and endpoints, its metadata, the access
//! token to call it with, and everything the receiver holds for it.

use easyssf_core::uris;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use base64::Engine;
use easyssf_core::metadata::SsfTransmitterMetadata;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use serde_json::{Map, Value};
use url::Url;

use crate::http::{SsfHttpClient, SsfHttpRequest};
use crate::poll::SsfPoller;
use crate::set::{IssuerRoutingSsfSetVerifier, SsfSetVerifier};
use crate::stream::{SsfReceiverStream, SsfStreamClient, SsfStreamRegistrar, SsfStreamVerification};
use crate::{BoxError, Clock, system_clock};

/// The transmitter's metadata or keys cannot be obtained. Unlike an invalid SET this is a
/// temporary condition, the SET should be delivered again later.
#[derive(Debug, thiserror::Error)]
#[error("{message}")]
pub struct SsfTransmitterUnavailable {
    message: String,
    #[source]
    source: Option<BoxError>,
}

impl SsfTransmitterUnavailable {
    /// An unavailability with a message.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            source: None,
        }
    }

    /// An unavailability with a message and its cause.
    pub fn caused(message: impl Into<String>, source: impl Into<BoxError>) -> Self {
        Self {
            message: message.into(),
            source: Some(source.into()),
        }
    }

    /// What is unavailable.
    pub fn message(&self) -> &str {
        &self.message
    }
}

/// What the issuer of a transmitter and the endpoints it publishes must look like. SSF requires
/// `https` and an issuer without query or fragment, and nothing of it logs in with a password in
/// a URL, so user information is refused. What the policy says of a URL it refuses never names
/// the URL: a URL of the transmitter may hold a token, and the message is logged and shown. Loopback addresses (`localhost`, `127.0.0.1`,
/// `::1`) may use `http`, so that a transmitter on the developer's machine works;
/// [`INSECURE`](Self::INSECURE) extends that to every host, for test setups only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SsfTransmitterUriPolicy {
    /// Whether `http` is accepted for hosts other than loopback.
    pub allow_insecure_http: bool,
}

impl SsfTransmitterUriPolicy {
    /// `https`, or `http` on loopback addresses only.
    pub const DEFAULT: Self = Self {
        allow_insecure_http: false,
    };

    /// `http` on any host as well. For development and test setups only: the metadata of the
    /// transmitter decides where keys come from, and without TLS anyone on the path can change
    /// it.
    pub const INSECURE: Self = Self {
        allow_insecure_http: true,
    };

    /// Whether the URL uses plain `http`.
    pub fn is_insecure(url: &Url) -> bool {
        url.scheme().eq_ignore_ascii_case("http")
    }

    /// Whether the host of the URL is a loopback address: `localhost` and names under it (RFC
    /// 6761, section 6.3), an IPv4 address in `127.0.0.0/8` (RFC 1122, section 3.2.1.3) or the
    /// IPv6 loopback address `::1`, also as the IPv4-mapped `::ffff:127.0.0.1`. A host name that
    /// merely starts with `127.` is not: it resolves wherever its owner points it.
    ///
    /// The `url` crate parses hosts as the WHATWG URL Standard does, so a shorthand such as
    /// `127.1` is the address `127.0.0.1` here and counts as loopback, unlike in the Java and Go
    /// libraries, which refuse it: the HTTP client connects to that very address.
    pub fn is_loopback(url: &Url) -> bool {
        easyssf_core::uris::is_loopback(url)
    }

    /// Checks the issuer of a transmitter and returns it as a URL.
    pub fn check_issuer(&self, issuer: &str) -> Result<Url, String> {
        let url = parse(issuer, "Transmitter issuer")?;
        if url.query().is_some() || url.fragment().is_some() {
            return Err("Transmitter issuer must not have a query or fragment".to_owned());
        }
        if uris::has_user_information(&url) || uris::has_user_information_text(issuer) {
            // an issuer names a transmitter, it is the iss of its SETs: nothing to log in with
            return Err("Transmitter issuer must not have user information".to_owned());
        }
        self.check_scheme(&url, "Transmitter issuer")?;
        Ok(url)
    }

    /// Checks an endpoint of the transmitter: its metadata, JWK Set, stream management or poll
    /// endpoint. `description` says what the endpoint is, for the message.
    pub fn check_endpoint(&self, url: &Url, description: &str) -> Result<(), String> {
        parse(url.as_str(), description)?;
        if url.fragment().is_some() {
            return Err(format!("{description} must not have a fragment"));
        }
        if uris::has_user_information(url) {
            // nothing of SSF needs it, RFC 9110, section 4.2.4 deprecates it, and a password in
            // a URL ends up where URLs do
            return Err(format!("{description} must not have user information"));
        }
        self.check_scheme(url, description)
    }

    fn check_scheme(&self, url: &Url, description: &str) -> Result<(), String> {
        let scheme = url.scheme().to_ascii_lowercase();
        if scheme == "https" || (scheme == "http" && (self.allow_insecure_http || Self::is_loopback(url))) {
            return Ok(());
        }
        Err(format!("{description} must use https"))
    }
}

impl Default for SsfTransmitterUriPolicy {
    fn default() -> Self {
        Self::DEFAULT
    }
}

fn parse(value: &str, description: &str) -> Result<Url, String> {
    // without the value: the message is logged, and shown where the configuration is refused
    let url = Url::parse(value).map_err(|_| format!("{description} is not a valid URI"))?;
    if url.host_str().is_none_or(str::is_empty) {
        return Err(format!("{description} must be an absolute URI with a host"));
    }
    Ok(url)
}

const WELL_KNOWN_PATH: &str = "/.well-known/ssf-configuration";

/// Resolves the [`SsfTransmitterMetadata`] of the transmitter. The metadata is fetched on first
/// use and cached once it was retrieved successfully, so a receiver can start even when the
/// transmitter is not reachable.
pub struct SsfTransmitterMetadataResolver {
    issuer: String,
    metadata_uris: Vec<Url>,
    http: Arc<dyn SsfHttpClient>,
    uri_policy: SsfTransmitterUriPolicy,
    warned_insecure: AtomicBool,
    metadata: Mutex<Option<Arc<SsfTransmitterMetadata>>>,
    resolving: tokio::sync::Mutex<()>,
}

impl SsfTransmitterMetadataResolver {
    /// A resolver for the metadata of the transmitter with the given issuer, at `metadata_uri`
    /// or, if `None`, at the locations derived from the issuer.
    ///
    /// # Errors
    ///
    /// If the issuer or the metadata URI is not acceptable to the policy.
    pub fn new(
        issuer: impl Into<String>,
        metadata_uri: Option<Url>,
        http: impl SsfHttpClient,
        uri_policy: SsfTransmitterUriPolicy,
    ) -> Result<Self, String> {
        let issuer = issuer.into();
        uri_policy.check_issuer(&issuer)?;
        if let Some(metadata_uri) = &metadata_uri {
            uri_policy.check_endpoint(metadata_uri, "Transmitter metadata URL")?;
        }
        let metadata_uris = match metadata_uri {
            Some(uri) => vec![uri],
            None => Self::derive_metadata_uris(&issuer)?,
        };
        Ok(Self {
            issuer,
            metadata_uris,
            http: Arc::new(http),
            uri_policy,
            warned_insecure: AtomicBool::new(false),
            metadata: Mutex::new(None),
            resolving: tokio::sync::Mutex::new(()),
        })
    }

    /// Derives the metadata locations for an issuer. SSF 1.0 (section 7.2) inserts
    /// `/.well-known/ssf-configuration` between the host and the path of the issuer.
    /// Transmitters that grew out of OpenID providers tend to append it to the issuer instead, so
    /// that location is used as a fallback.
    pub fn derive_metadata_uris(issuer: &str) -> Result<Vec<Url>, String> {
        let url = parse(issuer, "Transmitter issuer")?;
        let base = format!("{}://{}", url.scheme(), url.authority());
        let path = url.path().trim_end_matches('/');
        let mut uris = Vec::new();
        for candidate in [
            format!("{base}{WELL_KNOWN_PATH}{path}"),
            format!("{base}{path}{WELL_KNOWN_PATH}"),
        ] {
            let uri = Url::parse(&candidate).map_err(|e| {
                format!(
                    "Cannot derive the metadata location of {}: {e}",
                    uris::for_message_text(issuer)
                )
            })?;
            if !uris.contains(&uri) {
                uris.push(uri);
            }
        }
        Ok(uris)
    }

    /// The issuer of the transmitter.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The locations the metadata is looked up at, in order.
    pub fn metadata_uris(&self) -> &[Url] {
        &self.metadata_uris
    }

    /// The metadata if it was retrieved already, without retrieving it.
    pub fn resolved_metadata(&self) -> Option<Arc<SsfTransmitterMetadata>> {
        self.metadata.lock().unwrap().clone()
    }

    /// The metadata, fetched on first use.
    pub async fn resolve(&self) -> Result<Arc<SsfTransmitterMetadata>, SsfTransmitterUnavailable> {
        if let Some(metadata) = self.resolved_metadata() {
            return Ok(metadata);
        }
        let _resolving = self.resolving.lock().await;
        if let Some(metadata) = self.resolved_metadata() {
            return Ok(metadata);
        }
        let mut failures = Vec::new();
        for uri in &self.metadata_uris {
            match self.fetch(uri).await {
                Ok(metadata) => {
                    tracing::info!(
                        transmitter = uris::for_message_text(&self.issuer),
                        uri = uris::for_message(uri),
                        "Resolved SSF transmitter metadata"
                    );
                    let metadata = Arc::new(metadata);
                    *self.metadata.lock().unwrap() = Some(metadata.clone());
                    return Ok(metadata);
                }
                Err(failure) => {
                    let uri = uris::for_message(uri);
                    tracing::debug!(uri, failure, "Could not resolve SSF transmitter metadata");
                    failures.push(format!("{uri}: {failure}"));
                }
            }
        }
        Err(SsfTransmitterUnavailable::new(format!(
            "Could not resolve SSF transmitter metadata from {}",
            failures.join("; ")
        )))
    }

    async fn fetch(&self, uri: &Url) -> Result<SsfTransmitterMetadata, String> {
        // in the words of an SsfHttpError: what another error of an HTTP client says may quote
        // the URL it called
        let response = self
            .http
            .send(SsfHttpRequest::get(uri.clone()))
            .await
            .map_err(|e| e.to_string())?;
        if !response.is_successful() {
            return Err(format!("The transmitter answered with status {}", response.status));
        }
        // not in the words of the parser, which quotes what it stumbled over
        let claims: Map<String, Value> =
            serde_json::from_str(&response.body).map_err(|_| "The metadata is not a JSON object".to_owned())?;
        let metadata_issuer = claims.get("issuer").and_then(Value::as_str);
        if metadata_issuer != Some(self.issuer.as_str()) {
            // not the issuer the metadata names, which is text of whoever answered
            return Err(
                "The issuer of the SSF transmitter metadata does not match the configured transmitter issuer"
                    .to_owned(),
            );
        }
        let jwks_uri = match claims.get("jwks_uri").and_then(Value::as_str) {
            Some(value) => Some(Url::parse(value).map_err(|_| "jwks_uri is not a valid URL".to_owned())?),
            None => None,
        };
        let metadata = SsfTransmitterMetadata::new(self.issuer.clone(), jwks_uri, claims);
        self.check_endpoints(&metadata)?;
        Ok(metadata)
    }

    /// The metadata controls where keys and stream operations come from, so its endpoints are
    /// held to the same standard as the issuer.
    fn check_endpoints(&self, metadata: &SsfTransmitterMetadata) -> Result<(), String> {
        let mut insecure = Vec::new();
        let endpoints = [
            (metadata.jwks_uri().cloned(), "jwks_uri"),
            (metadata.configuration_endpoint(), "configuration_endpoint"),
            (metadata.status_endpoint(), "status_endpoint"),
            (metadata.add_subject_endpoint(), "add_subject_endpoint"),
            (metadata.remove_subject_endpoint(), "remove_subject_endpoint"),
            (metadata.verification_endpoint(), "verification_endpoint"),
        ];
        for (endpoint, name) in endpoints {
            let Some(endpoint) = endpoint else { continue };
            self.uri_policy
                .check_endpoint(&endpoint, &format!("SSF transmitter metadata {name}"))?;
            if SsfTransmitterUriPolicy::is_insecure(&endpoint) && !SsfTransmitterUriPolicy::is_loopback(&endpoint) {
                insecure.push(name);
            }
        }
        if !insecure.is_empty()
            && self.uri_policy.allow_insecure_http
            && !self.warned_insecure.swap(true, Ordering::Relaxed)
        {
            tracing::warn!(
                transmitter = self.issuer,
                endpoints = ?insecure,
                "The SSF transmitter publishes endpoints without TLS, accepted because insecure http is allowed. For development only"
            );
        }
        Ok(())
    }
}

/// Provides the access token the receiver authenticates with when it calls the stream management
/// and poll endpoints of the transmitter. Implement it to obtain the token in another way than
/// the built-in ones.
#[async_trait]
pub trait SsfTransmitterTokenProvider: Send + Sync + 'static {
    /// The access token to send as bearer token, or `None` to call the transmitter without
    /// authentication.
    async fn access_token(&self) -> Result<Option<String>, SsfTransmitterUnavailable>;

    /// Called when the transmitter rejected the access token (HTTP 401), so that the next call
    /// of [`access_token`](Self::access_token) returns a new one. Does nothing by default.
    async fn invalidate(&self) {}

    /// What this provider has to say of a failure of its own in a message that is logged or
    /// shown, the last error of a poll in the health of an application for instance. By default
    /// no more than that it failed: what an application or an integration writes into an error
    /// are its words, and may quote the URL it called. [`ClientCredentialsSsfTransmitterTokenProvider`]
    /// answers with the message, which names the token endpoint without what may be a secret; a
    /// provider whose messages are as careful may do the same. The error itself is the source
    /// of what the poller and the stream management return.
    fn reason_of(&self, failure: &SsfTransmitterUnavailable) -> String {
        let _ = failure;
        "the token provider failed".to_owned()
    }
}

#[async_trait]
impl<T: SsfTransmitterTokenProvider> SsfTransmitterTokenProvider for Arc<T> {
    async fn access_token(&self) -> Result<Option<String>, SsfTransmitterUnavailable> {
        (**self).access_token().await
    }

    async fn invalidate(&self) {
        (**self).invalidate().await
    }

    fn reason_of(&self, failure: &SsfTransmitterUnavailable) -> String {
        (**self).reason_of(failure)
    }
}

#[async_trait]
impl SsfTransmitterTokenProvider for Arc<dyn SsfTransmitterTokenProvider> {
    async fn access_token(&self) -> Result<Option<String>, SsfTransmitterUnavailable> {
        (**self).access_token().await
    }

    async fn invalidate(&self) {
        (**self).invalidate().await
    }

    fn reason_of(&self, failure: &SsfTransmitterUnavailable) -> String {
        (**self).reason_of(failure)
    }
}

/// Calls the transmitter without authentication.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoSsfTransmitterTokenProvider;

#[async_trait]
impl SsfTransmitterTokenProvider for NoSsfTransmitterTokenProvider {
    async fn access_token(&self) -> Result<Option<String>, SsfTransmitterUnavailable> {
        Ok(None)
    }
}

/// Always sends the same token, for transmitters that hand out long-lived tokens.
#[derive(Debug, Clone)]
pub struct FixedSsfTransmitterTokenProvider(pub String);

#[async_trait]
impl SsfTransmitterTokenProvider for FixedSsfTransmitterTokenProvider {
    async fn access_token(&self) -> Result<Option<String>, SsfTransmitterUnavailable> {
        Ok(Some(self.0.clone()))
    }
}

/// Supplies the JWT a client authenticates with at the token endpoint when it does not sign one
/// itself (RFC 7523, section 2.2): the token the platform issues for the workload, such as the
/// projected service account token of a Kubernetes pod. Asked for with every token request, as the
/// platform replaces the token before it expires.
#[async_trait]
pub trait SsfClientAssertionProvider: Send + Sync + 'static {
    /// The assertion, a JWT in compact serialization.
    async fn client_assertion(&self) -> Result<String, BoxError>;
}

#[async_trait]
impl<T: SsfClientAssertionProvider> SsfClientAssertionProvider for Arc<T> {
    async fn client_assertion(&self) -> Result<String, BoxError> {
        (**self).client_assertion().await
    }
}

#[async_trait]
impl SsfClientAssertionProvider for Arc<dyn SsfClientAssertionProvider> {
    async fn client_assertion(&self) -> Result<String, BoxError> {
        (**self).client_assertion().await
    }
}

/// [`SsfClientAssertionProvider`] that reads the assertion from a file, for example the projected
/// service account token of a Kubernetes pod (`/var/run/secrets/tokens/<name>`). The file is read
/// for every token request, as the platform replaces the token before it expires.
#[derive(Debug, Clone)]
pub struct FileSsfClientAssertionProvider {
    file: PathBuf,
}

impl FileSsfClientAssertionProvider {
    /// A provider that reads `file`, which holds the JWT and nothing else; it need not exist yet.
    pub fn new(file: impl Into<PathBuf>) -> Self {
        Self { file: file.into() }
    }

    /// The file the assertion is read from.
    pub fn file(&self) -> &Path {
        &self.file
    }
}

#[async_trait]
impl SsfClientAssertionProvider for FileSsfClientAssertionProvider {
    async fn client_assertion(&self) -> Result<String, BoxError> {
        let file = self.file.clone();
        // a small file on a local or projected volume, read off the async threads all the same
        let content = tokio::task::spawn_blocking(move || std::fs::read_to_string(&file)).await?;
        let assertion = content
            .map_err(|e| format!("Could not read the client assertion from {}: {e}", self.file.display()))?
            .trim()
            .to_owned();
        if assertion.is_empty() {
            return Err(format!("The client assertion file {} is empty", self.file.display()).into());
        }
        Ok(assertion)
    }
}

/// The private key a client signs its assertions with for `private_key_jwt` (OpenID Connect Core
/// 1.0, section 9; RFC 7523), together with the algorithm and the `kid` of the assertions.
#[derive(Clone)]
pub struct SsfClientAssertionKey {
    key: EncodingKey,
    algorithm: Algorithm,
    key_id: Option<String>,
    certificate_thumbprint: Option<String>,
}

impl SsfClientAssertionKey {
    /// Reads an RSA key (PKCS #1 or PKCS #8) or an EC key of the curve P-256 or P-384 (PKCS #8)
    /// in PEM format. The algorithm is `RS256` for an RSA key and `ES256` or `ES384` by the curve
    /// of an EC key (RFC 7518, section 3.4), unless [another one](Self::with_algorithm) is set. A
    /// key of the curve P-256 is used with a warning by the token provider, as `ES256` is being
    /// deprecated (draft-jones-jose-update-alg-recommendations); prefer an RSA key of 3072 bits
    /// or more or the curve P-384. The curve P-521 and encrypted keys are not supported:
    /// [`jsonwebtoken`] implements neither.
    ///
    /// # Errors
    ///
    /// If the PEM holds no such key.
    pub fn from_pem(pem: &[u8]) -> Result<Self, String> {
        if let Ok(key) = EncodingKey::from_rsa_pem(pem) {
            return Ok(Self {
                key,
                algorithm: Algorithm::RS256,
                key_id: None,
                certificate_thumbprint: None,
            });
        }
        let key = EncodingKey::from_ec_pem(pem).map_err(|e| {
            format!("The private key is neither an RSA key nor an EC key of the curve P-256 or P-384 in PEM format (PKCS #8): {e}")
        })?;
        // the PEM does not tell the curve to this crate, signing does: a key signs with the
        // algorithm of its curve only
        for algorithm in [Algorithm::ES384, Algorithm::ES256] {
            if jsonwebtoken::encode(&Header::new(algorithm), &Map::<String, Value>::new(), &key).is_ok() {
                return Ok(Self {
                    key,
                    algorithm,
                    key_id: None,
                    certificate_thumbprint: None,
                });
            }
        }
        Err("The private key is an EC key of another curve than P-256 or P-384".to_owned())
    }

    /// A key that is loaded already, with the algorithm it signs with: `RS256` to `RS512` or
    /// `PS256` to `PS512` for an RSA key, `ES256` or `ES384` for an EC key of that curve, `EdDSA`
    /// for an Ed25519 key.
    ///
    /// # Errors
    ///
    /// If the key does not sign with the algorithm.
    pub fn new(key: EncodingKey, algorithm: Algorithm) -> Result<Self, String> {
        Self {
            key,
            algorithm,
            key_id: None,
            certificate_thumbprint: None,
        }
        .with_algorithm(algorithm)
    }

    /// Sets the `kid` header of the assertions, by which an authorization server picks the key
    /// from the JWK Set of the client; `None` or blank to send none.
    pub fn with_key_id(mut self, key_id: Option<&str>) -> Self {
        self.key_id = key_id.map(str::trim).filter(|id| !id.is_empty()).map(str::to_owned);
        self
    }

    /// Sets the JWS algorithm of the assertions, when the default for the key does not suit the
    /// authorization server: `RS256`, `RS384`, `RS512`, `PS256`, `PS384` or `PS512` for an RSA
    /// key.
    ///
    /// # Errors
    ///
    /// If the key does not sign with the algorithm.
    pub fn with_algorithm(mut self, algorithm: Algorithm) -> Result<Self, String> {
        if !crate::set::SUPPORTED_ALGORITHMS.contains(&algorithm) {
            return Err(format!("Not an asymmetric signature algorithm: {algorithm:?}"));
        }
        jsonwebtoken::encode(&Header::new(algorithm), &Map::<String, Value>::new(), &self.key)
            .map_err(|_| format!("The algorithm {algorithm:?} does not fit the private key of the client"))?;
        self.algorithm = algorithm;
        Ok(self)
    }

    /// Makes the assertions name the certificate of the key, for an authorization server that
    /// has a certificate registered for the client and finds it by its thumbprint instead of a
    /// `kid`: the assertions carry the `x5t#S256` header, the SHA-256 thumbprint of the DER
    /// encoding of the certificate (RFC 7515, section 4.1.8). Microsoft Entra ID requires it
    /// ("Microsoft identity platform certificate credentials", which also asks for the algorithm
    /// `PS256`, see [`with_algorithm`](Self::with_algorithm)). The `kid` is sent as well if one
    /// was given.
    ///
    /// `certificate` is the certificate of the private key the assertions are signed with, in
    /// PEM format (`-----BEGIN CERTIFICATE-----`) or in DER. Set the algorithm first: the key is
    /// tried with the one it has.
    ///
    /// # Errors
    ///
    /// If the certificate cannot be read, or is not the one of the key.
    pub fn with_certificate(mut self, certificate: &[u8]) -> Result<Self, String> {
        use sha2::Digest;
        let certificate = crate::x509::Certificate::read(certificate)?;
        // signed and verified rather than compared: a key does not show its material
        const PROBE: &[u8] = b"easyssf";
        let of_the_key = certificate.decoding_key().is_some_and(|public_key| {
            jsonwebtoken::crypto::sign(PROBE, &self.key, self.algorithm)
                .and_then(|signature| jsonwebtoken::crypto::verify(&signature, PROBE, &public_key, self.algorithm))
                // an error: a certificate for a key of another type
                .unwrap_or(false)
        });
        if !of_the_key {
            return Err("The certificate is not the one of the private key of the client".to_owned());
        }
        self.certificate_thumbprint =
            Some(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sha2::Sha256::digest(&certificate.der)));
        Ok(self)
    }

    /// The `x5t#S256` header of the assertions, the SHA-256 thumbprint of the certificate of the
    /// key (RFC 7515, section 4.1.8), if a [certificate](Self::with_certificate) was given.
    pub fn certificate_thumbprint(&self) -> Option<&str> {
        self.certificate_thumbprint.as_deref()
    }

    /// The JWS algorithm of the assertions.
    pub fn algorithm(&self) -> Algorithm {
        self.algorithm
    }

    /// The `kid` header of the assertions, if any.
    pub fn key_id(&self) -> Option<&str> {
        self.key_id.as_deref()
    }
}

impl std::fmt::Debug for SsfClientAssertionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SsfClientAssertionKey")
            .field("algorithm", &self.algorithm)
            .field("key_id", &self.key_id)
            .field("certificate_thumbprint", &self.certificate_thumbprint)
            .finish_non_exhaustive()
    }
}

/// How a [`ClientCredentialsSsfTransmitterTokenProvider`] obtains tokens.
#[derive(Clone)]
pub struct SsfClientCredentialsOptions {
    /// The scopes to request, none by default.
    pub scopes: Vec<String>,
    /// Whether the client credentials are sent in the request body (`client_secret_post`) instead
    /// of with HTTP basic authentication (`client_secret_basic`). Without effect on a client that
    /// authenticates with its certificate or with a JWT.
    pub authenticate_with_request_body: bool,
    /// How long before its expiry a token is renewed, 30 seconds by default; never more than a
    /// quarter of the token's lifetime.
    pub expiry_safety_window: Duration,
    /// Form parameters to send with the token request in addition to the grant, for extensions
    /// of the token endpoint.
    pub additional_parameters: Vec<(String, String)>,
    /// The `aud` of the client assertion of `private_key_jwt`, for an authorization server that
    /// expects its issuer identifier there instead of the token endpoint; `None`, the default,
    /// for the token endpoint. Without effect on an assertion the client is given.
    pub client_assertion_audience: Option<String>,
    /// The clock the expiry is measured by.
    pub clock: Clock,
}

impl Default for SsfClientCredentialsOptions {
    fn default() -> Self {
        Self {
            scopes: Vec::new(),
            authenticate_with_request_body: false,
            expiry_safety_window: Duration::from_secs(30),
            additional_parameters: Vec::new(),
            client_assertion_audience: None,
            clock: system_clock(),
        }
    }
}

struct CachedToken {
    access_token: String,
    expires_at: SystemTime,
}

/// How the client authenticates at the token endpoint.
enum ClientAuthentication {
    /// `client_secret_basic` or `client_secret_post`.
    Secret(String),
    /// `tls_client_auth` or `self_signed_tls_client_auth` (RFC 8705, section 2).
    TlsCertificate,
    /// `private_key_jwt`.
    PrivateKeyJwt(SsfClientAssertionKey),
    /// A JWT the client is given (RFC 7523, section 2.2).
    Assertion(Arc<dyn SsfClientAssertionProvider>),
}

/// [`SsfTransmitterTokenProvider`] that obtains access tokens with the OAuth2 client credentials
/// grant and caches them until shortly before they expire.
///
/// The client authenticates with its secret (`client_secret_basic`, or `client_secret_post` with
/// [`authenticate_with_request_body`](SsfClientCredentialsOptions::authenticate_with_request_body)),
/// or with its TLS client certificate, see
/// [`with_tls_client_authentication`](Self::with_tls_client_authentication), or with a JWT it
/// signs with its private key, see [`with_private_key_jwt`](Self::with_private_key_jwt), or with
/// a JWT of the platform it runs on, see [`with_client_assertion`](Self::with_client_assertion).
pub struct ClientCredentialsSsfTransmitterTokenProvider {
    http: Arc<dyn SsfHttpClient>,
    token_uri: Url,
    client_id: Option<String>,
    authentication: ClientAuthentication,
    options: SsfClientCredentialsOptions,
    cached: tokio::sync::Mutex<Option<CachedToken>>,
}

impl ClientCredentialsSsfTransmitterTokenProvider {
    const CLIENT_ASSERTION_TYPE: &'static str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    const CLIENT_ASSERTION_LIFETIME: Duration = Duration::from_secs(60);

    /// A provider that requests tokens at `token_uri` for a client that authenticates with its
    /// secret.
    pub fn new(
        http: impl SsfHttpClient,
        token_uri: Url,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        options: SsfClientCredentialsOptions,
    ) -> Self {
        Self::create(
            Arc::new(http),
            token_uri,
            Some(client_id.into()),
            ClientAuthentication::Secret(client_secret.into()),
            options,
        )
    }

    /// A provider for a client that authenticates with its X.509 certificate in the TLS
    /// handshake, OAuth 2.0 Mutual-TLS Client Authentication (RFC 8705, section 2): the methods
    /// `tls_client_auth` and `self_signed_tls_client_auth`, which differ only in how the
    /// authorization server checks the certificate. The token request names the client with
    /// `client_id` (RFC 8705, section 2) and carries no secret.
    ///
    /// The certificate is not part of the request, the HTTP client presents it: use a client with
    /// the key material, for example a `ReqwestSsfHttpClient` built
    /// [from a `reqwest::Client`](crate::http::ReqwestSsfHttpClient::from_client) with an
    /// identity. The access tokens of such a client are usually bound to its certificate (RFC
    /// 8705, section 3), so the calls to the transmitter have to present it as well: give the
    /// stream client and the poller the same HTTP client. Of an authorization server that
    /// publishes `mtls_endpoint_aliases` (RFC 8705, section 5), `token_uri` is the
    /// `token_endpoint` of those.
    pub fn with_tls_client_authentication(
        http: impl SsfHttpClient,
        token_uri: Url,
        client_id: impl Into<String>,
        options: SsfClientCredentialsOptions,
    ) -> Self {
        Self::create(
            Arc::new(http),
            token_uri,
            Some(client_id.into()),
            ClientAuthentication::TlsCertificate,
            options,
        )
    }

    /// A provider for a client that authenticates with a JWT it signs with its private key, the
    /// method `private_key_jwt` (OpenID Connect Core 1.0, section 9; RFC 7523, sections 2.2 and
    /// 3). The authorization server verifies the JWT with the public key registered for the
    /// client, as a certificate or in its JWK Set. Every token request carries a new assertion
    /// that is valid for a minute, with the client id as `iss` and `sub`, a `jti` of its own and
    /// the token endpoint as `aud`, unless
    /// [another audience](SsfClientCredentialsOptions::client_assertion_audience) is set.
    pub fn with_private_key_jwt(
        http: impl SsfHttpClient,
        token_uri: Url,
        client_id: impl Into<String>,
        key: SsfClientAssertionKey,
        options: SsfClientCredentialsOptions,
    ) -> Self {
        let client_id = client_id.into();
        if key.algorithm == Algorithm::ES256 || key.algorithm == Algorithm::EdDSA {
            // draft-jones-jose-update-alg-recommendations-00, section 3.1: deprecated
            tracing::warn!(
                client_id,
                token_uri = uris::for_message(&token_uri),
                algorithm = ?key.algorithm,
                "The client assertions are signed with an algorithm on a 256-bit elliptic curve, which is being \
                 deprecated for JOSE; use an RSA key of 3072 bits or more or an EC key of the curve P-384"
            );
        }
        Self::create(
            Arc::new(http),
            token_uri,
            Some(client_id),
            ClientAuthentication::PrivateKeyJwt(key),
            options,
        )
    }

    /// A provider for a client that authenticates with a JWT it is given instead of one it signs
    /// (RFC 7523, section 2.2): the token of the workload that the platform issues, such as the
    /// projected service account token of a Kubernetes pod, accepted by an authorization server
    /// that federates with the issuer of the platform. The assertion is asked for with every
    /// token request. `client_id` is sent as `client_id`; `None` or blank sends none, for an
    /// authorization server that tells the client by the assertion alone.
    pub fn with_client_assertion(
        http: impl SsfHttpClient,
        token_uri: Url,
        client_id: Option<&str>,
        assertion_provider: impl SsfClientAssertionProvider,
        options: SsfClientCredentialsOptions,
    ) -> Self {
        Self::create(
            Arc::new(http),
            token_uri,
            client_id.map(str::trim).filter(|id| !id.is_empty()).map(str::to_owned),
            ClientAuthentication::Assertion(Arc::new(assertion_provider)),
            options,
        )
    }

    fn create(
        http: Arc<dyn SsfHttpClient>,
        token_uri: Url,
        client_id: Option<String>,
        authentication: ClientAuthentication,
        options: SsfClientCredentialsOptions,
    ) -> Self {
        Self {
            http,
            token_uri,
            client_id,
            authentication,
            options,
            cached: tokio::sync::Mutex::new(None),
        }
    }

    /// The JWT the client authenticates with: RFC 7523, section 3 for the claims, a new `jti`
    /// each time, as the authorization server may refuse a second use. It is valid for a minute
    /// from now (`iat`, `nbf`, `exp`). The `typ` header and `nbf` are optional there; Microsoft
    /// Entra ID lists both for its certificate credentials. An authorization server that
    /// validates `nbf` and whose clock is behind the receiver's by more than it tolerates refuses
    /// the assertion as not yet valid.
    fn client_assertion(&self, key: &SsfClientAssertionKey) -> Result<String, SsfTransmitterUnavailable> {
        let client_id = self.client_id.as_deref().unwrap_or_default();
        let now = crate::unix_seconds((self.options.clock)());
        let audience = self
            .options
            .client_assertion_audience
            .as_deref()
            .map(str::trim)
            .filter(|audience| !audience.is_empty())
            .unwrap_or(self.token_uri.as_str());
        let claims = serde_json::json!({
            "iss": client_id,
            "sub": client_id,
            "aud": audience,
            "jti": uuid::Uuid::new_v4().to_string(),
            "iat": now,
            "nbf": now,
            "exp": now + Self::CLIENT_ASSERTION_LIFETIME.as_secs() as i64,
        });
        let mut header = Header::new(key.algorithm);
        header.typ = Some("JWT".to_owned());
        header.kid = key.key_id.clone();
        header.x5t_s256 = key.certificate_thumbprint.clone();
        jsonwebtoken::encode(&header, &claims, &key.key).map_err(|e| {
            SsfTransmitterUnavailable::caused(
                format!(
                    "Could not sign the client assertion for the token endpoint {}",
                    uris::for_message(&self.token_uri)
                ),
                e,
            )
        })
    }

    async fn provided_client_assertion(
        &self,
        provider: &Arc<dyn SsfClientAssertionProvider>,
    ) -> Result<String, SsfTransmitterUnavailable> {
        let assertion = provider.client_assertion().await.map_err(|e| {
            SsfTransmitterUnavailable::caused(
                format!(
                    "Could not obtain the client assertion for the token endpoint {}",
                    uris::for_message(&self.token_uri)
                ),
                e,
            )
        })?;
        if assertion.trim().is_empty() {
            return Err(SsfTransmitterUnavailable::new(format!(
                "There is no client assertion for the token endpoint {}",
                uris::for_message(&self.token_uri)
            )));
        }
        Ok(assertion)
    }

    async fn token_request(&self) -> Result<SsfHttpRequest, SsfTransmitterUnavailable> {
        // before the form is written: the serializer is not `Send` and must not live across the
        // await
        let assertion = match &self.authentication {
            ClientAuthentication::Assertion(provider) => Some(self.provided_client_assertion(provider).await?),
            ClientAuthentication::PrivateKeyJwt(key) => Some(self.client_assertion(key)?),
            _ => None,
        };
        let mut form = url::form_urlencoded::Serializer::new(String::new());
        form.append_pair("grant_type", "client_credentials");
        if !self.options.scopes.is_empty() {
            form.append_pair("scope", &self.options.scopes.join(" "));
        }
        for (name, value) in &self.options.additional_parameters {
            if name != "grant_type" && name != "scope" {
                form.append_pair(name, value);
            }
        }
        let mut request = SsfHttpRequest::of("POST", self.token_uri.clone()).with_header("Accept", "application/json");
        let client_id = self.client_id.as_deref();
        match &self.authentication {
            ClientAuthentication::PrivateKeyJwt(_) | ClientAuthentication::Assertion(_) => {
                // RFC 7523, section 2.2; client_id is not needed, but some servers ask for it
                if let Some(client_id) = client_id {
                    form.append_pair("client_id", client_id);
                }
                form.append_pair("client_assertion_type", Self::CLIENT_ASSERTION_TYPE);
                form.append_pair("client_assertion", assertion.as_deref().unwrap_or_default());
            }
            ClientAuthentication::TlsCertificate => {
                // RFC 8705, section 2: the certificate authenticates, client_id tells whose
                form.append_pair("client_id", client_id.unwrap_or_default());
            }
            ClientAuthentication::Secret(secret) if self.options.authenticate_with_request_body => {
                form.append_pair("client_id", client_id.unwrap_or_default());
                form.append_pair("client_secret", secret);
            }
            ClientAuthentication::Secret(secret) => {
                // RFC 6749, section 2.3.1: client identifier and secret are form-urlencoded
                // before they are joined, the authorization server decodes them
                let encode = |value: &str| url::form_urlencoded::byte_serialize(value.as_bytes()).collect::<String>();
                let credentials = format!("{}:{}", encode(client_id.unwrap_or_default()), encode(secret));
                let credentials = base64::engine::general_purpose::STANDARD.encode(credentials);
                request = request.with_header("Authorization", &format!("Basic {credentials}"));
            }
        }
        Ok(request.with_body("application/x-www-form-urlencoded", form.finish()))
    }

    async fn request_token(&self) -> Result<CachedToken, SsfTransmitterUnavailable> {
        let request = self.token_request().await?;
        // what went wrong is said in words of easyssf: this message is what a poll that needed
        // the token fails with. The token endpoint is of the configuration and is named, without
        // what may be a secret
        let unavailable = |reason: String, source: Option<BoxError>| {
            let message = format!(
                "Could not obtain an access token for the SSF transmitter from {}: {reason}",
                uris::for_message(&self.token_uri)
            );
            match source {
                Some(source) => SsfTransmitterUnavailable::caused(message, source),
                None => SsfTransmitterUnavailable::new(message),
            }
        };
        let response = self
            .http
            .send(request)
            .await
            .map_err(|e| unavailable(e.to_string(), Some(e.into())))?;
        if !response.is_successful() {
            return Err(unavailable(
                format!("the token endpoint answered with status {}", response.status),
                None,
            ));
        }
        // not in the words of the parser, which quotes what it stumbled over
        let body: Map<String, Value> = serde_json::from_str(&response.body)
            .map_err(|e| unavailable("the token response is not a JSON object".to_owned(), Some(e.into())))?;
        let Some(token) = body
            .get("access_token")
            .and_then(Value::as_str)
            .filter(|t| !t.trim().is_empty())
        else {
            return Err(SsfTransmitterUnavailable::new(format!(
                "The token response of {} has no access_token",
                uris::for_message(&self.token_uri)
            )));
        };
        let expires_in = body.get("expires_in").and_then(Value::as_u64).unwrap_or(60);
        // renew ahead of the expiry, but still use a short-lived token for most of its lifetime
        let safety_window = Duration::from_secs(self.options.expiry_safety_window.as_secs().min(expires_in / 4));
        let expires_at = (self.options.clock)() + Duration::from_secs(expires_in) - safety_window;
        Ok(CachedToken {
            access_token: token.to_owned(),
            expires_at,
        })
    }
}

#[async_trait]
impl SsfTransmitterTokenProvider for ClientCredentialsSsfTransmitterTokenProvider {
    /// The message: it names the token endpoint without what may be a secret, and nothing an
    /// HTTP client or a parser said.
    fn reason_of(&self, failure: &SsfTransmitterUnavailable) -> String {
        failure.message().to_owned()
    }

    async fn access_token(&self) -> Result<Option<String>, SsfTransmitterUnavailable> {
        let mut cached = self.cached.lock().await;
        let now = (self.options.clock)();
        if let Some(token) = &*cached
            && now < token.expires_at
        {
            return Ok(Some(token.access_token.clone()));
        }
        let token = self.request_token().await?;
        let access_token = token.access_token.clone();
        *cached = Some(token);
        Ok(Some(access_token))
    }

    async fn invalidate(&self) {
        *self.cached.lock().await = None;
    }
}

/// Everything the receiver holds for one transmitter: how its SETs are verified, how it is
/// called, the stream of the receiver at it, and the background work for it. Build it with
/// [`SsfTransmitter::builder`].
pub struct SsfTransmitter {
    name: String,
    issuer: String,
    metadata_resolver: Arc<SsfTransmitterMetadataResolver>,
    verifier: Arc<dyn SsfSetVerifier>,
    token_provider: Option<Arc<dyn SsfTransmitterTokenProvider>>,
    stream_client: Option<Arc<SsfStreamClient>>,
    receiver_stream: Arc<SsfReceiverStream>,
    stream_verification: Arc<SsfStreamVerification>,
    stream_registrar: Option<Arc<SsfStreamRegistrar>>,
    poller: Option<SsfPoller>,
    auto_start_polling: bool,
    push_authorization_header: Option<String>,
    subject_issuers: Vec<String>,
}

impl SsfTransmitter {
    /// The name of the transmitter an application configures without naming it.
    pub const DEFAULT_NAME: &'static str = "default";

    /// A builder for the transmitter with the given name ([`DEFAULT_NAME`](Self::DEFAULT_NAME)
    /// for an unnamed one) and issuer.
    pub fn builder(name: impl Into<String>, issuer: impl Into<String>) -> SsfTransmitterBuilder {
        SsfTransmitterBuilder {
            name: name.into(),
            issuer: issuer.into(),
            metadata_resolver: None,
            verifier: None,
            token_provider: None,
            stream_client: None,
            receiver_stream: Arc::new(SsfReceiverStream::default()),
            stream_verification: None,
            stream_registrar: None,
            poller: None,
            auto_start_polling: true,
            push_authorization_header: None,
            subject_issuers: Vec::new(),
        }
    }

    /// The name of the transmitter.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The issuer of the transmitter.
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// Resolves the metadata of the transmitter.
    pub fn metadata_resolver(&self) -> &Arc<SsfTransmitterMetadataResolver> {
        &self.metadata_resolver
    }

    /// Verifies the SETs of the transmitter.
    pub fn verifier(&self) -> &Arc<dyn SsfSetVerifier> {
        &self.verifier
    }

    /// The token provider, `None` if the transmitter is not called.
    pub fn token_provider(&self) -> Option<&Arc<dyn SsfTransmitterTokenProvider>> {
        self.token_provider.as_ref()
    }

    /// The stream client, `None` if the transmitter is not called.
    pub fn stream_client(&self) -> Option<&Arc<SsfStreamClient>> {
        self.stream_client.as_ref()
    }

    /// The stream of the receiver at the transmitter, once it is known.
    pub fn receiver_stream(&self) -> &Arc<SsfReceiverStream> {
        &self.receiver_stream
    }

    /// Validates verification events of the transmitter.
    pub fn stream_verification(&self) -> &Arc<SsfStreamVerification> {
        &self.stream_verification
    }

    /// The registrar, `None` if the stream is neither looked up nor managed.
    pub fn stream_registrar(&self) -> Option<&Arc<SsfStreamRegistrar>> {
        self.stream_registrar.as_ref()
    }

    /// The poller, `None` with PUSH delivery.
    pub fn poller(&self) -> Option<&SsfPoller> {
        self.poller.as_ref()
    }

    /// The `Authorization` header the transmitter has to send to the push endpoint, `None` if
    /// none is expected.
    pub fn push_authorization_header(&self) -> Option<&str> {
        self.push_authorization_header.as_deref()
    }

    /// The issuers the transmitter is responsible for: its own, first, and those it was given
    /// besides. Its events take effect on the users, sessions and tokens of these issuers only. An
    /// identity provider is responsible for its own users; a transmitter that is a service of its
    /// own, next to the identity provider that issues the tokens, is given the issuer of that.
    pub fn subject_issuers(&self) -> &[String] {
        &self.subject_issuers
    }

    /// Starts the background work: looking up or registering the stream, and polling. Needs a
    /// tokio runtime.
    pub fn start(&self) {
        if let Some(registrar) = &self.stream_registrar {
            registrar.start();
        }
        if let Some(poller) = &self.poller
            && self.auto_start_polling
        {
            poller.start();
        }
    }

    /// Stops the background work and sends the acknowledgements the poller owes.
    pub async fn stop(&self) {
        if let Some(poller) = &self.poller {
            poller.stop().await;
        }
        if let Some(registrar) = &self.stream_registrar {
            registrar.stop().await;
        }
    }
}

impl std::fmt::Debug for SsfTransmitter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.name, self.issuer)
    }
}

impl std::fmt::Debug for IssuerRoutingSsfSetVerifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuerRoutingSsfSetVerifier")
            .field("issuers", &self.verifiers().keys().collect::<Vec<_>>())
            .finish()
    }
}

impl std::fmt::Display for SsfTransmitter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.name, self.issuer)
    }
}

/// Assembles an [`SsfTransmitter`]: set the parts and call [`build`](Self::build). The metadata
/// resolver and the verifier are required; the rest depends on whether the receiver calls the
/// transmitter and how SETs are delivered.
pub struct SsfTransmitterBuilder {
    /// The name of the transmitter.
    pub name: String,
    /// The issuer of the transmitter.
    pub issuer: String,
    /// Resolves the metadata of the transmitter. Required.
    pub metadata_resolver: Option<Arc<SsfTransmitterMetadataResolver>>,
    /// Verifies the SETs of the transmitter. Required.
    pub verifier: Option<Arc<dyn SsfSetVerifier>>,
    /// Authenticates the receiver at the transmitter, `None` if the transmitter is not called.
    pub token_provider: Option<Arc<dyn SsfTransmitterTokenProvider>>,
    /// Calls the stream management API, `None` if the transmitter is not called.
    pub stream_client: Option<Arc<SsfStreamClient>>,
    /// Holds the stream once it is known. A fresh one by default.
    pub receiver_stream: Arc<SsfReceiverStream>,
    /// Validates verification events; one that checks the identifier of the receiver stream if
    /// `None`.
    pub stream_verification: Option<Arc<SsfStreamVerification>>,
    /// Looks up or registers the stream, `None` if the stream is neither looked up nor managed.
    pub stream_registrar: Option<Arc<SsfStreamRegistrar>>,
    /// Polls the transmitter, `None` with PUSH delivery.
    pub poller: Option<SsfPoller>,
    /// Whether [`SsfTransmitter::start`] starts the poller. `true` by default.
    pub auto_start_polling: bool,
    /// The `Authorization` header the transmitter has to send to the push endpoint, `None` or
    /// blank if none is expected.
    pub push_authorization_header: Option<String>,
    /// The issuers the transmitter is responsible for besides its own, see
    /// [`SsfTransmitter::subject_issuers`]. None by default; blank ones are left out.
    pub subject_issuers: Vec<String>,
}

impl SsfTransmitterBuilder {
    /// Builds the transmitter.
    ///
    /// # Panics
    ///
    /// If the metadata resolver or the verifier is missing.
    pub fn build(self) -> SsfTransmitter {
        let metadata_resolver = self.metadata_resolver.expect("metadata_resolver must be set");
        let verifier = self.verifier.expect("verifier must be set");
        let receiver_stream = self.receiver_stream;
        let stream_verification = self.stream_verification.unwrap_or_else(|| {
            let stream = receiver_stream.clone();
            Arc::new(SsfStreamVerification::new().with_stream_id(move || stream.stream_id()))
        });
        if let (Some(registrar), Some(poller)) = (&self.stream_registrar, &self.poller) {
            // the first poll right after the stream is registered, not an interval later
            let poller = poller.clone();
            registrar.add_listener(move |_| poller.wake_up());
        }
        let mut subject_issuers = vec![self.issuer.clone()];
        for issuer in self.subject_issuers {
            if !issuer.trim().is_empty() && !subject_issuers.contains(&issuer) {
                subject_issuers.push(issuer);
            }
        }
        SsfTransmitter {
            subject_issuers,
            name: self.name,
            issuer: self.issuer,
            metadata_resolver,
            verifier,
            token_provider: self.token_provider,
            stream_client: self.stream_client,
            receiver_stream,
            stream_verification,
            stream_registrar: self.stream_registrar,
            poller: self.poller,
            auto_start_polling: self.auto_start_polling,
            push_authorization_header: self.push_authorization_header.filter(|h| !h.trim().is_empty()),
        }
    }
}

/// The transmitters of a receiver, by name and by issuer. Most applications have one, the
/// [default](SsfTransmitter::DEFAULT_NAME) one.
#[derive(Debug)]
pub struct SsfTransmitters {
    by_name: Vec<Arc<SsfTransmitter>>,
    verifier: Arc<IssuerRoutingSsfSetVerifier>,
}

impl SsfTransmitters {
    /// The transmitters, at least one.
    ///
    /// # Errors
    ///
    /// If two transmitters share a name or an issuer, or there is none.
    pub fn new(transmitters: Vec<SsfTransmitter>) -> Result<Self, String> {
        if transmitters.is_empty() {
            return Err("transmitters must not be empty".to_owned());
        }
        let mut by_name: Vec<Arc<SsfTransmitter>> = Vec::new();
        let mut verifiers: HashMap<String, Arc<dyn SsfSetVerifier>> = HashMap::new();
        for transmitter in transmitters {
            if by_name.iter().any(|t| t.name == transmitter.name) {
                return Err(format!("Two transmitters are named '{}'", transmitter.name));
            }
            if let Some(same) = by_name.iter().find(|t| t.issuer == transmitter.issuer) {
                return Err(format!(
                    "The transmitters '{}' and '{}' have the same issuer {}",
                    transmitter.name, same.name, transmitter.issuer
                ));
            }
            verifiers.insert(transmitter.issuer.clone(), transmitter.verifier.clone());
            by_name.push(Arc::new(transmitter));
        }
        Ok(Self {
            by_name,
            verifier: Arc::new(IssuerRoutingSsfSetVerifier::new(verifiers)),
        })
    }

    /// All transmitters, in the order given.
    pub fn all(&self) -> &[Arc<SsfTransmitter>] {
        &self.by_name
    }

    /// The transmitter with the given name.
    pub fn get(&self, name: &str) -> Option<&Arc<SsfTransmitter>> {
        self.by_name.iter().find(|t| t.name == name)
    }

    /// The transmitter with the given issuer.
    pub fn by_issuer(&self, issuer: &str) -> Option<&Arc<SsfTransmitter>> {
        self.by_name.iter().find(|t| t.issuer == issuer)
    }

    /// The transmitter if there is exactly one, else the default one if there is one.
    pub fn primary(&self) -> Option<&Arc<SsfTransmitter>> {
        if self.by_name.len() == 1 {
            return self.by_name.first();
        }
        self.get(SsfTransmitter::DEFAULT_NAME)
    }

    /// The short name of a transmitter, for labels such as metric tags, where its issuer would
    /// be long: the name of the transmitter with the given issuer, or the issuer itself if no
    /// transmitter has it.
    pub fn name_of(&self, issuer: &str) -> String {
        self.by_issuer(issuer)
            .map(|t| t.name.clone())
            .unwrap_or_else(|| issuer.to_owned())
    }

    /// A verifier that verifies the SETs of every transmitter, by issuer.
    pub fn verifier(&self) -> Arc<IssuerRoutingSsfSetVerifier> {
        self.verifier.clone()
    }

    /// The stream verification of the transmitter with the given issuer, `None` for an unknown
    /// issuer.
    pub fn stream_verification(&self, issuer: &str) -> Option<Arc<SsfStreamVerification>> {
        self.by_issuer(issuer).map(|t| t.stream_verification.clone())
    }

    /// The `critical_subject_members` the transmitter with the given issuer declares in its
    /// metadata, empty if none or the issuer is unknown. The metadata is the resolved one and is
    /// not retrieved for this: a transmitter that is given its JWK Set URL and manages no stream
    /// has none, as the URL is there to do without metadata discovery, and its critical members
    /// are not known then.
    pub fn critical_subject_members(&self, issuer: &str) -> Vec<String> {
        self.by_issuer(issuer)
            .and_then(|t| t.metadata_resolver.resolved_metadata())
            .map(|metadata| metadata.critical_subject_members())
            .unwrap_or_default()
    }

    /// The issuers the transmitter with the given issuer is responsible for
    /// ([`SsfTransmitter::subject_issuers`]), empty for an unknown issuer.
    pub fn subject_issuers(&self, issuer: &str) -> Vec<String> {
        self.by_issuer(issuer)
            .map(|t| t.subject_issuers.clone())
            .unwrap_or_default()
    }

    /// The `Authorization` header the transmitter with the given issuer has to send to the push
    /// endpoint, `None` if none is expected or the issuer is unknown.
    pub fn push_authorization_header(&self, issuer: &str) -> Option<String> {
        self.by_issuer(issuer).and_then(|t| t.push_authorization_header.clone())
    }

    /// Starts the background work of every transmitter.
    pub fn start(&self) {
        for transmitter in &self.by_name {
            transmitter.start();
        }
    }

    /// Stops the background work of every transmitter.
    pub async fn stop(&self) {
        for transmitter in &self.by_name {
            transmitter.stop().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inserts_well_known_path_between_host_and_issuer_path() {
        let uris = SsfTransmitterMetadataResolver::derive_metadata_uris("https://idp.example/realms/demo/").unwrap();
        assert_eq!(
            uris.iter().map(Url::as_str).collect::<Vec<_>>(),
            [
                "https://idp.example/.well-known/ssf-configuration/realms/demo",
                "https://idp.example/realms/demo/.well-known/ssf-configuration"
            ]
        );
    }

    #[test]
    fn issuer_without_path_has_single_location() {
        let uris = SsfTransmitterMetadataResolver::derive_metadata_uris("https://idp.example").unwrap();
        assert_eq!(
            uris.iter().map(Url::as_str).collect::<Vec<_>>(),
            ["https://idp.example/.well-known/ssf-configuration"]
        );
    }

    #[test]
    fn rejects_relative_issuer() {
        assert!(SsfTransmitterMetadataResolver::derive_metadata_uris("/realms/demo").is_err());
        assert!(SsfTransmitterMetadataResolver::derive_metadata_uris("idp.example").is_err());
    }

    #[test]
    fn accepts_https_issuer_with_path() {
        let url = SsfTransmitterUriPolicy::DEFAULT
            .check_issuer("https://idp.example/realms/demo")
            .unwrap();
        assert_eq!(url.path(), "/realms/demo");
    }

    #[test]
    fn rejects_http_issuer_except_on_loopback() {
        let policy = SsfTransmitterUriPolicy::DEFAULT;
        assert!(
            policy
                .check_issuer("http://idp.example/realms/demo")
                .unwrap_err()
                .contains("must use https")
        );
        for issuer in [
            "http://localhost:8080/realms/demo",
            "http://127.0.0.1:8080/x",
            "http://[::1]:8080/x",
            "http://app.localhost/x",
        ] {
            assert!(policy.check_issuer(issuer).is_ok(), "{issuer}");
        }
    }

    /// The same cases as `TestURIPolicyRequiresHTTPSExceptOnLoopback` of the Go library, so that
    /// the libraries agree on what a loopback address is.
    #[test]
    fn loopback_is_localhost_the_ipv4_loopback_network_and_the_ipv6_loopback_address() {
        let policy = SsfTransmitterUriPolicy::DEFAULT;
        for issuer in [
            "http://localhost:8080/realms/demo",
            "http://LocalHost/x",
            "http://127.0.0.1:8080/x",
            "http://127.255.255.254/x",
            "http://127.1.2.3/x",
            "http://[::1]:8080/x",
            "http://[0:0:0:0:0:0:0:1]/x",
            "http://[::ffff:127.0.0.1]/x",
            "http://app.localhost/x",
            // the url crate takes these for 127.0.0.1 and 127.0.0.0, and so does the HTTP client
            "http://127.1/x",
            "http://127.0.0/x",
        ] {
            assert!(policy.check_issuer(issuer).is_ok(), "{issuer}");
            assert!(
                SsfTransmitterUriPolicy::is_loopback(&Url::parse(issuer).unwrap()),
                "{issuer}"
            );
        }
    }

    #[test]
    fn host_name_that_merely_looks_like_a_loopback_address_is_not_loopback() {
        let policy = SsfTransmitterUriPolicy::DEFAULT;
        for issuer in [
            "http://127.attacker.example/x",
            "http://127.0.0.1.attacker.example/x",
            // 0.0.0.127 for the url crate
            "http://127/x",
            "http://localhost.attacker.example/x",
            "http://[::2]/x",
            "http://[::ffff:10.0.0.1]/x",
            "http://10.0.0.1/x",
        ] {
            assert!(policy.check_issuer(issuer).is_err(), "{issuer}");
            assert!(
                !SsfTransmitterUriPolicy::is_loopback(&Url::parse(issuer).unwrap()),
                "{issuer}"
            );
        }
        // not an address, and not a host name either
        assert!(policy.check_issuer("http://127.0.0.256/x").is_err());
    }

    #[test]
    fn insecure_policy_accepts_http_anywhere() {
        assert!(
            SsfTransmitterUriPolicy::INSECURE
                .check_issuer("http://idp.example/realms/demo")
                .is_ok()
        );
        assert!(
            SsfTransmitterUriPolicy::INSECURE
                .check_issuer("ftp://idp.example/realms/demo")
                .is_err()
        );
    }

    /// What the policy says of a URL it refuses is logged and shown, the last error of a poll in
    /// the health for instance: it never names the URL.
    #[test]
    fn rejected_urls_are_not_named_in_messages() {
        let policy = SsfTransmitterUriPolicy::DEFAULT;
        for (issuer, said) in [
            ("https://idp.example/issuer?token=example-secret", "query or fragment"),
            ("https://idp.example/issuer#example-secret", "query or fragment"),
            ("/issuer?token=example-secret", "not a valid URI"),
            ("https://bad host/issuer?token=example-secret", "not a valid URI"),
            ("http://idp.example/example-secret", "must use https"),
            ("mailto:example-secret@idp.example", "absolute URI"),
        ] {
            let refused = policy.check_issuer(issuer).unwrap_err();
            assert!(refused.contains(said), "{issuer}: {refused}");
            assert!(!refused.contains("example-secret"), "{issuer}: {refused}");
            assert!(!refused.contains("idp.example"), "{issuer}: {refused}");
        }
        for (endpoint, said) in [
            (
                "http://idp.example/poll?token=example-secret",
                "The poll endpoint must use https",
            ),
            (
                "https://idp.example/poll?token=example-secret#example-secret",
                "The poll endpoint must not have a fragment",
            ),
        ] {
            let refused = policy
                .check_endpoint(&Url::parse(endpoint).unwrap(), "The poll endpoint")
                .unwrap_err();
            assert_eq!(refused, said, "{endpoint}");
        }
    }

    /// Nothing of SSF logs in with a password in a URL: an issuer names a transmitter, and a
    /// poll and the stream management are authorized with an access token.
    #[test]
    fn rejects_user_information_in_an_issuer_and_in_an_endpoint() {
        for policy in [SsfTransmitterUriPolicy::DEFAULT, SsfTransmitterUriPolicy::INSECURE] {
            for issuer in [
                "https://user:pw0rd@idp.example/issuer",
                "https://pw0rd@idp.example/issuer",
                // none for a parser, and written all the same
                "https://@idp.example/issuer",
            ] {
                assert_eq!(
                    policy.check_issuer(issuer).unwrap_err(),
                    "Transmitter issuer must not have user information",
                    "{issuer}"
                );
            }
            for endpoint in ["https://user:pw0rd@idp.example/poll", "https://pw0rd@idp.example/poll"] {
                assert_eq!(
                    policy
                        .check_endpoint(&Url::parse(endpoint).unwrap(), "The poll endpoint")
                        .unwrap_err(),
                    "The poll endpoint must not have user information",
                    "{endpoint}"
                );
            }
            // an @ in the path is none
            assert!(policy.check_issuer("https://idp.example/tenants/a@b").is_ok());
        }
    }

    #[test]
    fn rejects_issuer_with_query_fragment_or_without_host() {
        let policy = SsfTransmitterUriPolicy::DEFAULT;
        assert!(
            policy
                .check_issuer("https://idp.example/x?y=1")
                .unwrap_err()
                .contains("query or fragment")
        );
        assert!(
            policy
                .check_issuer("https://idp.example/x#frag")
                .unwrap_err()
                .contains("query or fragment")
        );
        assert!(policy.check_issuer("https://").is_err());
        assert!(policy.check_issuer("mailto:alice@example.com").is_err());
        assert!(policy.check_issuer("not a uri").is_err());
    }

    #[test]
    fn endpoints_follow_the_same_rules_but_may_have_a_query() {
        let policy = SsfTransmitterUriPolicy::DEFAULT;
        assert!(
            policy
                .check_endpoint(&Url::parse("https://idp.example/jwks?x=1").unwrap(), "The JWK Set URL")
                .is_ok()
        );
        assert!(
            policy
                .check_endpoint(&Url::parse("https://idp.example/jwks#f").unwrap(), "The JWK Set URL")
                .unwrap_err()
                .contains("fragment")
        );
        assert!(
            policy
                .check_endpoint(&Url::parse("http://idp.example/jwks").unwrap(), "The JWK Set URL")
                .unwrap_err()
                .contains("must use https")
        );
        assert!(
            policy
                .check_endpoint(&Url::parse("http://localhost/jwks").unwrap(), "The JWK Set URL")
                .is_ok()
        );
    }
}
