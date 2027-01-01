//! Receivers whose access tokens their authorization server is asked about (RFC 7662).

use easyssf_core::uris;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use easyssf_core::BoxError;
use easyssf_core::http::{SsfHttpClient, SsfHttpError, SsfHttpRequest};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use url::Url;

use crate::auth::{
    JwtSsfReceiverAuthenticator, SsfAccessScopes, SsfAuthentication, SsfAuthenticationRequest,
    SsfReceiverAuthenticator, allows_url, client_id_claims, client_of, is_of_the_client,
};
use crate::dpop::SsfDpopProofVerifier;
use crate::registration::SsfReceiverRegistrationStore;
use crate::settings::Clock;

/// Asks an authorization server about an access token (OAuth 2.0 Token Introspection, RFC 7662).
#[async_trait]
pub trait SsfTokenIntrospector: Send + Sync + 'static {
    /// What the authorization server says of the token: the members of its response, with
    /// `active` (RFC 7662, section 2.2).
    ///
    /// # Errors
    ///
    /// If the authorization server did not answer, or not with what a response is. What is
    /// logged of it are the words of an [`SsfHttpError`], which names no URL that was called, and
    /// of no other error.
    async fn introspect(&self, token: &str) -> Result<Map<String, Value>, BoxError>;
}

#[async_trait]
impl<T: SsfTokenIntrospector> SsfTokenIntrospector for Arc<T> {
    async fn introspect(&self, token: &str) -> Result<Map<String, Value>, BoxError> {
        (**self).introspect(token).await
    }
}

/// How the transmitter authenticates at the introspection endpoint (RFC 6749, section 2.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SsfIntrospectionClientAuthentication {
    /// With the `Authorization` header, `client_secret_basic`.
    #[default]
    Basic,
    /// In the body of the request, `client_secret_post`.
    Post,
    /// With a JWT the client signs with its secret (RFC 7523, section 2.2, `client_secret_jwt`
    /// of OpenID Connect Core 1.0, section 9), so that the secret itself is not sent. Set with
    /// [`HttpSsfTokenIntrospector::with_client_assertion`], which says whom the JWT is for.
    Jwt,
}

/// RFC 7518, section 3.2: a key of HS256 has 256 bits or more.
const MIN_SECRET_LENGTH_FOR_JWT: usize = 32;
const JWT_BEARER: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

/// [`SsfTokenIntrospector`] over HTTP: posts the token to the introspection endpoint as a client
/// of the authorization server, with its identifier and its secret.
pub struct HttpSsfTokenIntrospector {
    url: Url,
    client_id: String,
    client_secret: String,
    authentication: SsfIntrospectionClientAuthentication,
    /// whom a client assertion is for
    audience: Option<String>,
    clock: Clock,
    http: Arc<dyn SsfHttpClient>,
}

impl HttpSsfTokenIntrospector {
    /// An introspector for the endpoint, as the client with the given identifier and secret.
    ///
    /// # Errors
    ///
    /// If the URL is not one the transmitter may call, see [`allows_url`]: the token and the
    /// secret of the client go there.
    pub fn new(
        url: Url,
        client_id: &str,
        client_secret: &str,
        http: impl SsfHttpClient,
        insecure_url_patterns: &[String],
    ) -> Result<Self, String> {
        if client_id.trim().is_empty() || client_secret.trim().is_empty() {
            return Err("The client that introspects has an identifier and a secret".to_owned());
        }
        if !allows_url(&url, url.as_str(), insecure_url_patterns) {
            return Err(
                "The introspection endpoint must be an https URL, or an http URL of a loopback address or one that \
                 is allowed for development"
                    .to_owned(),
            );
        }
        Ok(Self {
            url,
            client_id: client_id.to_owned(),
            client_secret: client_secret.to_owned(),
            authentication: SsfIntrospectionClientAuthentication::Basic,
            audience: None,
            clock: Arc::new(SystemTime::now),
            http: Arc::new(http),
        })
    }

    /// Lets the client authenticate with a JWT it signs with its secret
    /// ([`SsfIntrospectionClientAuthentication::Jwt`]): the client as issuer and subject, good
    /// for a minute and for one use (RFC 7523, section 3).
    ///
    /// `audience` is how the authorization server is named in the JWT, which RFC 7523 leaves
    /// open: its issuer for most.
    ///
    /// # Errors
    ///
    /// If the audience is empty, or the secret has fewer than 32 bytes (RFC 7518, section 3.2).
    pub fn with_client_assertion(mut self, audience: &str) -> Result<Self, String> {
        if audience.trim().is_empty() {
            return Err("The audience of the client assertion is not set".to_owned());
        }
        if self.client_secret.len() < MIN_SECRET_LENGTH_FOR_JWT {
            return Err(format!(
                "The secret of the client is too short to sign with: client_secret_jwt needs \
                 {MIN_SECRET_LENGTH_FOR_JWT} bytes or more"
            ));
        }
        self.authentication = SsfIntrospectionClientAuthentication::Jwt;
        self.audience = Some(audience.to_owned());
        Ok(self)
    }

    /// The clock a client assertion is dated with, the one of the system by default.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// RFC 7523, section 3: the client as issuer and subject, the authorization server as
    /// audience, good for a minute and for one use (`jti`); signed with the secret.
    fn assertion(&self) -> Result<String, SsfHttpError> {
        let unsigned = || SsfHttpError::new("The client assertion for the introspection endpoint could not be signed");
        let audience = self.audience.as_deref().ok_or_else(unsigned)?;
        let now = (self.clock)()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_err(|_| unsigned())?
            .as_secs();
        let claims = serde_json::json!({
            "iss": self.client_id,
            "sub": self.client_id,
            "aud": audience,
            "jti": uuid::Uuid::new_v4().to_string(),
            "iat": now,
            "exp": now + 60,
        });
        let key = jsonwebtoken::EncodingKey::from_secret(self.client_secret.as_bytes()).map_err(|_| unsigned())?;
        jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
            &claims,
            &key,
        )
        .map_err(|e| {
            SsfHttpError::caused(
                "The client assertion for the introspection endpoint could not be signed",
                e,
            )
        })
    }

    /// How the client authenticates, with the `Authorization` header by default. For
    /// [`SsfIntrospectionClientAuthentication::Jwt`] there is
    /// [`with_client_assertion`](Self::with_client_assertion): without the audience it sets no
    /// token is introspected.
    pub fn with_authentication(mut self, authentication: SsfIntrospectionClientAuthentication) -> Self {
        self.authentication = authentication;
        self
    }
}

fn form_encoded(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

#[async_trait]
impl SsfTokenIntrospector for HttpSsfTokenIntrospector {
    async fn introspect(&self, token: &str) -> Result<Map<String, Value>, BoxError> {
        let mut form = format!("token={}&token_type_hint=access_token", form_encoded(token));
        let mut request = SsfHttpRequest::of("POST", self.url.clone()).with_header("Accept", "application/json");
        match self.authentication {
            SsfIntrospectionClientAuthentication::Basic => {
                // RFC 6749, section 2.3.1: both are form-encoded before they are joined
                let credentials = format!(
                    "{}:{}",
                    form_encoded(&self.client_id),
                    form_encoded(&self.client_secret)
                );
                request = request.with_header("Authorization", &format!("Basic {}", STANDARD.encode(credentials)));
            }
            SsfIntrospectionClientAuthentication::Post => {
                form.push_str(&format!(
                    "&client_id={}&client_secret={}",
                    form_encoded(&self.client_id),
                    form_encoded(&self.client_secret)
                ));
            }
            SsfIntrospectionClientAuthentication::Jwt => {
                form.push_str(&format!(
                    "&client_assertion_type={}&client_assertion={}",
                    form_encoded(JWT_BEARER),
                    form_encoded(&self.assertion()?)
                ));
            }
        }
        let response = self
            .http
            .send(request.with_body("application/x-www-form-urlencoded", form))
            .await
            .map_err(|e| SsfHttpError::caused(format!("The introspection endpoint did not answer: {e}"), e))?;
        // RFC 7662, section 2.2: a token that is not known is answered with 200 as well;
        // everything else is a fault of the call, section 2.3
        if response.status != 200 {
            return Err(SsfHttpError::new(format!(
                "The introspection endpoint answered with status {}",
                response.status
            ))
            .into());
        }
        match serde_json::from_str(&response.body) {
            Ok(Value::Object(claims)) => Ok(claims),
            _ => Err(SsfHttpError::new("The introspection endpoint did not answer with a JSON object").into()),
        }
    }
}

/// The receivers that are clients of one other authorization server, which is asked about every
/// access token (OAuth 2.0 Token Introspection, RFC 7662): a token may be opaque, and one that
/// was revoked is refused from then on. A token that is bound to a certificate or a key is held
/// to its holder as [`JwtSsfReceiverAuthenticator`] does, and on top of that:
///
/// - **The token has to be active** (RFC 7662, section 2.2), and not expired or not yet valid
///   where the response says when (`exp`, `nbf`). A response that names an issuer has to name
///   this one.
/// - **The client has to be one of a receiver**, read from `client_id` or `azp` of the response:
///   the receivers are named with their clients, and a token of another client is refused.
/// - **The token has to be for the transmitter**: the `aud` of the response has to name the
///   transmitter that is called, by its issuer, or one of the
///   [audiences](Self::with_audiences) that are set. An authorization server that leaves `aud`
///   out of its response gets no receiver in.
///
/// **Which tokens are shown to the authorization server.** Introspection hands the token to the
/// authorization server, and a token of another one is none of its business (RFC 7662, section
/// 4). A JWT says who issued it and is shown only to that issuer; an opaque token says nothing
/// and is shown.
///
/// **Every request is a call** to the authorization server unless answers are kept
/// ([`with_cache_duration`](Self::with_cache_duration)): an active token is then not asked about
/// again for that long, and a token that was revoked is accepted for that long at most. A fault
/// of the call refuses the token: nobody is let in on an answer that did not come.
pub struct IntrospectionSsfReceiverAuthenticator {
    issuer: String,
    receivers: HashMap<String, String>,
    introspector: Arc<dyn SsfTokenIntrospector>,
    audiences: Vec<String>,
    own_token_claims: Vec<(String, String)>,
    scopes: SsfAccessScopes,
    client_id_claims: Vec<String>,
    client_credentials_only: bool,
    cache_duration: Duration,
    cache: Mutex<HashMap<String, Answer>>,
    clock: Clock,
    dpop_proof_verifier: Option<Arc<dyn SsfDpopProofVerifier>>,
    registrations: Option<Arc<dyn SsfReceiverRegistrationStore>>,
}

/// The claims an authorization server answered with, and until when they are kept.
type Answer = (Map<String, Value>, SystemTime);

impl IntrospectionSsfReceiverAuthenticator {
    /// Answers kept at most; more than that is a flood of tokens, not receivers.
    const MAX_CACHED: usize = 10_000;

    /// An authenticator for the tokens of the authorization server with the given issuer, what
    /// `iss` of its tokens is. `receivers` are the names of the receivers, by the identifier of
    /// the client each of them is at that authorization server.
    pub fn new<C: Into<String>, R: Into<String>>(
        issuer: &str,
        receivers: impl IntoIterator<Item = (C, R)>,
        introspector: impl SsfTokenIntrospector,
    ) -> Self {
        Self {
            issuer: issuer.to_owned(),
            receivers: receivers
                .into_iter()
                .map(|(client, receiver)| (client.into(), receiver.into()))
                .collect(),
            introspector: Arc::new(introspector),
            audiences: Vec::new(),
            own_token_claims: vec![("sub".to_owned(), "{client_id}".to_owned())],
            scopes: SsfAccessScopes::default(),
            client_id_claims: client_id_claims(Vec::new()),
            client_credentials_only: true,
            cache_duration: Duration::ZERO,
            cache: Mutex::new(HashMap::new()),
            clock: Arc::new(SystemTime::now),
            dpop_proof_verifier: None,
            registrations: None,
        }
    }

    /// What the `aud` of a token has to name one of. Empty, which is the default, for the issuer
    /// of the transmitter that is called.
    pub fn with_audiences(mut self, audiences: Vec<String>) -> Self {
        self.audiences = audiences;
        self
    }

    /// How a token shows that the client got it for itself, see
    /// [`JwtSsfReceiverAuthenticator::with_own_token_claims`]. Authorization servers do not
    /// agree on it: Keycloak has `username = service-account-{client_id:lowercase}` in an
    /// introspection response.
    pub fn with_own_token_claims(mut self, claims: Vec<(String, String)>) -> Self {
        self.own_token_claims = claims;
        self
    }

    /// The scope that allows everything and the one that allows reading and polling, see
    /// [`JwtSsfReceiverAuthenticator::with_scopes`].
    ///
    /// # Errors
    ///
    /// If one is empty or has white space.
    pub fn with_scopes(mut self, manage: &str, read: &str) -> Result<Self, String> {
        self.scopes = SsfAccessScopes::new(manage, read)?;
        Ok(self)
    }

    /// The members of the response the client of a token is read from, the first that is there.
    /// `client_id` (RFC 7662, section 2.2) and `azp` by default, which an empty list means as
    /// well.
    pub fn with_client_id_claims(mut self, claims: Vec<String>) -> Self {
        self.client_id_claims = client_id_claims(claims);
        self
    }

    /// Takes the token a client got on behalf of a user as well. Off by default.
    pub fn allowing_tokens_of_users(mut self) -> Self {
        self.client_credentials_only = false;
        self
    }

    /// How long the answer for an active token is kept, and never beyond its `exp`; zero, which
    /// is the default, for asking every time. It is also how long a revoked token is still
    /// accepted.
    pub fn with_cache_duration(mut self, cache_duration: Duration) -> Self {
        self.cache_duration = cache_duration;
        self
    }

    /// The clock expiry is told by, the system clock by default.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// What verifies the DPoP proof of a request (RFC 9449). Without it a token that is bound to
    /// a key is refused.
    pub fn with_dpop_proof_verifier(mut self, verifier: impl SsfDpopProofVerifier) -> Self {
        self.dpop_proof_verifier = Some(Arc::new(verifier));
        self
    }

    /// Where receivers are registered: a receiver that was named here has at most the access of
    /// its registration, which is found by its name.
    pub fn with_receiver_registrations(mut self, registrations: impl SsfReceiverRegistrationStore) -> Self {
        self.registrations = Some(Arc::new(registrations));
        self
    }

    /// The issuer a JWT names, without verifying anything: to tell whose business it is.
    fn unverified_issuer(token: &str) -> Option<String> {
        let mut segments = token.split('.');
        let (_, payload, _) = (segments.next()?, segments.next()?, segments.next()?);
        let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
        claims.get("iss")?.as_str().map(str::to_owned)
    }

    /// What the authorization server says of the token if it is a good one of it, from the
    /// answers that are kept or by asking.
    async fn active_claims(&self, token: &str) -> Option<Map<String, Value>> {
        let now = (self.clock)();
        let cached = !self.cache_duration.is_zero();
        // not the token, which nothing here has to hold longer than its request
        let key: String = Sha256::digest(token).iter().map(|byte| format!("{byte:02x}")).collect();
        if cached {
            let cache = self.cache.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some((claims, until)) = cache.get(&key)
                && now < *until
            {
                return Some(claims.clone());
            }
        }
        let claims = match self.introspector.introspect(token).await {
            Ok(claims) => claims,
            Err(error) => {
                // an introspector of the application may say which URL it called: the words of
                // an SsfHttpError, which the one of easyssf answers with, and of nothing else
                let error = SsfHttpError::said_by(&*error).unwrap_or("the introspector failed");
                tracing::warn!(
                    issuer = uris::for_message_text(&self.issuer),
                    error,
                    "Could not introspect an access token"
                );
                return None;
            }
        };
        // RFC 7662, section 2.2: active is a boolean, and the one member that is required
        if claims.get("active") != Some(&Value::Bool(true)) {
            return None;
        }
        // seconds since the epoch, as in a JWT
        let instant = |name: &str| -> Option<Option<SystemTime>> {
            match claims.get(name) {
                None => Some(None),
                Some(seconds) => {
                    let seconds = seconds
                        .as_f64()
                        .filter(|seconds| seconds.is_finite() && *seconds >= 0.0)?;
                    Some(Some(SystemTime::UNIX_EPOCH + Duration::from_secs_f64(seconds)))
                }
            }
        };
        let (expires_at, not_before) = (instant("exp")?, instant("nbf")?);
        if expires_at.is_some_and(|expires_at| now >= expires_at)
            || not_before.is_some_and(|not_before| now < not_before)
            || claims
                .get("iss")
                .is_some_and(|issuer| issuer.as_str() != Some(self.issuer.as_str()))
        {
            return None;
        }
        if cached {
            let until = (now + self.cache_duration).min(expires_at.unwrap_or(now + self.cache_duration));
            let mut cache = self.cache.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if cache.len() >= Self::MAX_CACHED {
                cache.retain(|_, (_, kept)| now < *kept);
                if cache.len() >= Self::MAX_CACHED {
                    cache.clear();
                }
            }
            cache.insert(key, (claims.clone(), until));
        }
        Some(claims)
    }
}

#[async_trait]
impl SsfReceiverAuthenticator for IntrospectionSsfReceiverAuthenticator {
    async fn authenticate(&self, request: SsfAuthenticationRequest<'_>) -> SsfAuthentication {
        let Some(header) = request.authorization.filter(|header| !header.trim().is_empty()) else {
            return SsfAuthentication::Missing;
        };
        let Some((scheme, token)) = header.split_once(' ').map(|(scheme, token)| (scheme, token.trim())) else {
            return SsfAuthentication::Rejected;
        };
        let dpop = scheme.eq_ignore_ascii_case("DPoP");
        if (!dpop && !scheme.eq_ignore_ascii_case("Bearer")) || token.is_empty() {
            return SsfAuthentication::Rejected;
        }
        // RFC 7662, section 4: not shown to an authorization server it is not of
        if Self::unverified_issuer(token).is_some_and(|issuer| issuer != self.issuer) {
            return SsfAuthentication::Rejected;
        }
        let Some(claims) = self.active_claims(token).await else {
            return SsfAuthentication::Rejected;
        };
        // for the transmitter that is called, or one of the audiences that are set
        let audience = easyssf_core::event::audiences(claims.get("aud"));
        let for_the_transmitter = match self.audiences.as_slice() {
            [] => audience.iter().any(|named| named == request.issuer),
            expected => audience.iter().any(|named| expected.contains(named)),
        };
        if !for_the_transmitter {
            return SsfAuthentication::Rejected;
        }
        let client_id = client_of(&claims, &self.client_id_claims);
        let Some((client_id, receiver)) =
            client_id.and_then(|client_id| self.receivers.get(client_id).map(|receiver| (client_id, receiver)))
        else {
            return SsfAuthentication::Rejected;
        };
        if self.client_credentials_only && !is_of_the_client(&claims, client_id, &self.own_token_claims) {
            return SsfAuthentication::Rejected;
        }
        let verifier = self.dpop_proof_verifier.as_ref();
        if !JwtSsfReceiverAuthenticator::is_presented_by_its_holder(verifier, token, claims.get("cnf"), dpop, &request)
        {
            return SsfAuthentication::Rejected;
        }
        let access = self.scopes.access_of(&claims);
        // a client identifier is unique for its authorization server only: the receiver is the
        // one that was named with this client, and its registration is found by its name
        let registered = match &self.registrations {
            Some(registrations) => match registrations.find_by_name(request.issuer, receiver).await {
                Ok(registration) => registration.map(|known| known.registered_access()),
                Err(error) => {
                    // not what the store said, which may name what it was asked for
                    let _ = error;
                    tracing::error!("Could not read the registration of a receiver, its store failed");
                    return SsfAuthentication::Rejected;
                }
            },
            None => None,
        };
        SsfAuthentication::Authenticated {
            receiver: receiver.clone(),
            // the less of what the token and the registration allow
            access: registered.map_or(access, |registered| access.min(registered)),
        }
    }
}
