//! Who is calling the transmitter, and with what access.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use easyssf_core::http::{SsfHttpClient, SsfHttpRequest};
use easyssf_core::uris;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{Map, Value};
use subtle::ConstantTimeEq;
use url::Url;

use crate::patterns;

/// What a receiver may do at a transmitter (CAEP Interoperability Profile 1.0, section 2.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SsfReceiverAccess {
    /// Nothing: a good token that is not for the transmitter.
    None,
    /// Reading the configuration and the status of its streams, and polling them (`ssf.read`).
    Read,
    /// Everything (`ssf.manage`).
    Manage,
}

impl SsfReceiverAccess {
    /// The scope for reading.
    pub const READ_SCOPE: &'static str = "ssf.read";
    /// The scope for everything.
    pub const MANAGE_SCOPE: &'static str = "ssf.manage";

    /// Whether this access is at least the one that is needed.
    pub fn allows(self, needed: SsfReceiverAccess) -> bool {
        self >= needed
    }
}

/// What an authenticator is asked with: the request as far as it tells who is calling. A token
/// in the query is not looked at (RFC 6750, section 2.3).
#[derive(Debug, Clone, Copy)]
pub struct SsfAuthenticationRequest<'a> {
    /// The issuer of the transmitter that is called.
    pub issuer: &'a str,
    /// The HTTP method.
    pub method: &'a str,
    /// The URL of the request.
    pub url: &'a Url,
    /// The `Authorization` header, if any.
    pub authorization: Option<&'a str>,
}

/// What an authenticator found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsfAuthentication {
    /// The request carries no credentials: answered with 401.
    Missing,
    /// The request carries credentials nobody knows: answered with 401 and `invalid_token`.
    Rejected,
    /// A receiver, by the name its streams are kept under, and what it may do.
    Authenticated {
        /// The name of the receiver.
        receiver: String,
        /// What it may do.
        access: SsfReceiverAccess,
    },
}

/// Tells which receiver is calling a transmitter and what it may do there, from the request.
#[async_trait]
pub trait SsfReceiverAuthenticator: Send + Sync + 'static {
    /// Authenticates the caller of a request.
    async fn authenticate(&self, request: SsfAuthenticationRequest<'_>) -> SsfAuthentication;
}

#[async_trait]
impl<T: SsfReceiverAuthenticator> SsfReceiverAuthenticator for Arc<T> {
    async fn authenticate(&self, request: SsfAuthenticationRequest<'_>) -> SsfAuthentication {
        (**self).authenticate(request).await
    }
}

#[async_trait]
impl SsfReceiverAuthenticator for Arc<dyn SsfReceiverAuthenticator> {
    async fn authenticate(&self, request: SsfAuthenticationRequest<'_>) -> SsfAuthentication {
        (**self).authenticate(request).await
    }
}

/// The token of a `Bearer` authorization header (RFC 6750, section 2.1): `Err` with what the
/// request is answered with if there is none.
fn bearer_token(authorization: Option<&str>) -> Result<&str, SsfAuthentication> {
    let Some(header) = authorization.filter(|header| !header.trim().is_empty()) else {
        return Err(SsfAuthentication::Missing);
    };
    let Some((scheme, token)) = header.split_once(' ') else {
        return Err(SsfAuthentication::Rejected);
    };
    let token = token.trim();
    if !scheme.eq_ignore_ascii_case("Bearer") || token.is_empty() {
        return Err(SsfAuthentication::Rejected);
    }
    Ok(token)
}

/// One receiver with one fixed access token, compared in constant time. It may do everything
/// unless it is given [`SsfReceiverAccess::Read`].
pub struct FixedTokenSsfReceiverAuthenticator {
    receiver: String,
    access_token: Vec<u8>,
    access: SsfReceiverAccess,
}

impl FixedTokenSsfReceiverAuthenticator {
    /// A receiver that may do everything.
    ///
    /// # Panics
    ///
    /// If the receiver or the access token is empty: an empty token would be the one of every
    /// caller.
    pub fn new(receiver: &str, access_token: &str) -> Self {
        assert!(!receiver.trim().is_empty(), "receiver must not be empty");
        assert!(!access_token.trim().is_empty(), "access_token must not be empty");
        Self {
            receiver: receiver.to_owned(),
            access_token: access_token.as_bytes().to_vec(),
            access: SsfReceiverAccess::Manage,
        }
    }

    /// The same receiver with the given access.
    pub fn with_access(mut self, access: SsfReceiverAccess) -> Self {
        self.access = access;
        self
    }
}

#[async_trait]
impl SsfReceiverAuthenticator for FixedTokenSsfReceiverAuthenticator {
    async fn authenticate(&self, request: SsfAuthenticationRequest<'_>) -> SsfAuthentication {
        match bearer_token(request.authorization) {
            Err(refused) => refused,
            Ok(token) if bool::from(token.as_bytes().ct_eq(&self.access_token)) => SsfAuthentication::Authenticated {
                receiver: self.receiver.clone(),
                access: self.access,
            },
            Ok(_) => SsfAuthentication::Rejected,
        }
    }
}

/// Several authenticators, asked in their order: the first that knows the caller says who it is.
/// A caller none of them knows is rejected if one of them rejected it, and missing otherwise.
pub struct AnyOfSsfReceiverAuthenticator(Vec<Arc<dyn SsfReceiverAuthenticator>>);

impl AnyOfSsfReceiverAuthenticator {
    /// The authenticators, in the order they are asked in.
    pub fn new(authenticators: Vec<Arc<dyn SsfReceiverAuthenticator>>) -> Self {
        Self(authenticators)
    }
}

#[async_trait]
impl SsfReceiverAuthenticator for AnyOfSsfReceiverAuthenticator {
    async fn authenticate(&self, request: SsfAuthenticationRequest<'_>) -> SsfAuthentication {
        let mut answer = SsfAuthentication::Missing;
        for authenticator in &self.0 {
            match authenticator.authenticate(request).await {
                authenticated @ SsfAuthentication::Authenticated { .. } => return authenticated,
                SsfAuthentication::Rejected => answer = SsfAuthentication::Rejected,
                SsfAuthentication::Missing => {}
            }
        }
        answer
    }
}

/// Where the keys of an authorization server are read from.
enum AccessTokenKeys {
    Fixed(JwkSet),
    Remote {
        http: Arc<dyn SsfHttpClient>,
        url: Url,
        cached: Mutex<Option<(JwkSet, Instant)>>,
    },
}

/// Authenticates receivers that are OAuth 2.0 clients by an access token that is a JWT (RFC
/// 9068) of one authorization server.
///
/// A token is taken if it is signed with a key of the authorization server and an asymmetric
/// algorithm, is typed `at+jwt` or `application/at+jwt` (RFC 9068, section 2.1; `JWT` or no type
/// as older authorization servers have it), has the issuer of the authorization server as `iss`,
/// an `exp` that is not over, names its client (`client_id`, or `azp`), and, if an
/// [audience](Self::with_audience) is expected, has it as `aud`. A token that is bound to a
/// certificate or a key (`cnf`: RFC 8705, RFC 9449) is refused, as this authenticator cannot tell
/// that it is presented by its holder.
///
/// The receiver is the client of the token, and what it may do follows from its scopes (`scope`
/// or `scp`): `ssf.manage` for everything, `ssf.read` for reading and polling, nothing
/// otherwise. By default only a token the client got for itself is taken, one of the client
/// credentials grant: its `sub` is the client (RFC 9068, section 2.2), see
/// [`with_own_token_claims`](Self::with_own_token_claims).
pub struct JwtSsfReceiverAuthenticator {
    issuer: String,
    keys: AccessTokenKeys,
    audience: Option<String>,
    own_token_claims: Vec<(String, String)>,
    client_credentials_only: bool,
}

impl JwtSsfReceiverAuthenticator {
    const ALGORITHMS: [Algorithm; 9] = [
        Algorithm::RS256,
        Algorithm::RS384,
        Algorithm::RS512,
        Algorithm::PS256,
        Algorithm::PS384,
        Algorithm::PS512,
        Algorithm::ES256,
        Algorithm::ES384,
        Algorithm::EdDSA,
    ];
    /// How long the keys of an authorization server are used before they are read again, and
    /// how soon they are read again for a key that is not among them.
    const KEYS_LIFETIME: Duration = Duration::from_secs(300);
    const KEYS_REFRESH_PAUSE: Duration = Duration::from_secs(10);

    /// An authenticator for the tokens of the authorization server with the given issuer, with
    /// its keys at hand.
    pub fn new(issuer: &str, keys: JwkSet) -> Self {
        Self::with_keys(issuer, AccessTokenKeys::Fixed(keys))
    }

    /// An authenticator that reads the keys of the authorization server from its JWK Set,
    /// when the first token comes and again for a key that is not among them.
    ///
    /// # Errors
    ///
    /// If the URL is not one the transmitter may call, see [`allows_url`].
    pub fn with_jwk_set_uri(
        issuer: &str,
        jwk_set_uri: Url,
        http: impl SsfHttpClient,
        insecure_url_patterns: &[String],
    ) -> Result<Self, String> {
        if !allows_url(&jwk_set_uri, jwk_set_uri.as_str(), insecure_url_patterns) {
            return Err(
                "The JWK Set URL must be an https URL, or an http URL of a loopback address or one that is allowed \
                 for development"
                    .to_owned(),
            );
        }
        Ok(Self::with_keys(
            issuer,
            AccessTokenKeys::Remote {
                http: Arc::new(http),
                url: jwk_set_uri,
                cached: Mutex::new(None),
            },
        ))
    }

    fn with_keys(issuer: &str, keys: AccessTokenKeys) -> Self {
        Self {
            issuer: issuer.to_owned(),
            keys,
            audience: None,
            own_token_claims: vec![("sub".to_owned(), "{client_id}".to_owned())],
            client_credentials_only: true,
        }
    }

    /// Expects the tokens to be for the given audience (`aud`), the issuer of the transmitter
    /// for instance: a token for another resource server is then no token for the transmitter.
    pub fn with_audience(mut self, audience: &str) -> Self {
        self.audience = Some(audience.to_owned());
        self
    }

    /// Which claims tell that a client got its token for itself, each with the value it has
    /// then, in which `{client_id}` stands for the client and `{client_id:lowercase}` for it in
    /// lower case: one of them has to fit. `sub = {client_id}` by default (RFC 9068, section
    /// 2.2); Keycloak has `preferred_username = service-account-{client_id:lowercase}`.
    pub fn with_own_token_claims(mut self, claims: Vec<(String, String)>) -> Self {
        self.own_token_claims = claims;
        self
    }

    /// Takes the token a client got on behalf of a user as well. Off by default: a receiver
    /// manages its stream as itself.
    pub fn allowing_tokens_of_users(mut self) -> Self {
        self.client_credentials_only = false;
        self
    }

    async fn keys(&self, refresh: bool) -> Option<JwkSet> {
        let (http, url, cached) = match &self.keys {
            AccessTokenKeys::Fixed(keys) => return Some(keys.clone()),
            AccessTokenKeys::Remote { http, url, cached } => (http, url, cached),
        };
        {
            let cached = cached.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some((keys, read_at)) = cached.as_ref() {
                let age = read_at.elapsed();
                if (!refresh && age < Self::KEYS_LIFETIME) || age < Self::KEYS_REFRESH_PAUSE {
                    return Some(keys.clone());
                }
            }
        }
        let response = http.execute(SsfHttpRequest::get(url.clone())).await.ok()?;
        if !response.is_successful() {
            return None;
        }
        let keys: JwkSet = serde_json::from_str(&response.body).ok()?;
        *cached.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = Some((keys.clone(), Instant::now()));
        Some(keys)
    }

    /// The claims of a token that is one of the authorization server, `None` for any other.
    async fn verify(&self, token: &str) -> Option<Map<String, Value>> {
        let header = jsonwebtoken::decode_header(token).ok()?;
        if !Self::ALGORITHMS.contains(&header.alg) {
            return None;
        }
        // RFC 9068, section 2.1 names at+jwt; authorization servers that are older say JWT or
        // nothing
        let typed = match header.typ.as_deref() {
            None => true,
            Some(typ) => ["at+jwt", "application/at+jwt", "jwt"]
                .iter()
                .any(|known| typ.eq_ignore_ascii_case(known)),
        };
        if !typed {
            return None;
        }
        let mut validation = Validation::new(header.alg);
        validation.algorithms = vec![header.alg];
        // RFC 9068, section 2.2: exp is required, and a token without one would never end
        validation.required_spec_claims = ["exp".to_owned()].into_iter().collect();
        validation.validate_exp = true;
        validation.validate_nbf = true;
        validation.validate_aud = false;
        for refresh in [false, true] {
            let keys = self.keys(refresh).await?;
            let candidates = keys.keys.iter().filter(|key| match (&header.kid, &key.common.key_id) {
                (Some(kid), Some(key_id)) => kid == key_id,
                (Some(_), None) => false,
                (None, _) => keys.keys.len() == 1,
            });
            for key in candidates {
                let Ok(key) = DecodingKey::from_jwk(key) else {
                    continue;
                };
                match jsonwebtoken::decode::<Map<String, Value>>(token, &key, &validation) {
                    Ok(verified) => return Some(verified.claims),
                    // the key was found: a token it does not verify is a bad token
                    Err(_) => return None,
                }
            }
        }
        None
    }
}

#[async_trait]
impl SsfReceiverAuthenticator for JwtSsfReceiverAuthenticator {
    async fn authenticate(&self, request: SsfAuthenticationRequest<'_>) -> SsfAuthentication {
        let token = match bearer_token(request.authorization) {
            Ok(token) => token,
            Err(refused) => return refused,
        };
        let Some(claims) = self.verify(token).await else {
            return SsfAuthentication::Rejected;
        };
        let string = |name: &str| {
            claims
                .get(name)
                .and_then(Value::as_str)
                .filter(|value| !value.trim().is_empty())
        };
        if string("iss") != Some(self.issuer.as_str()) {
            return SsfAuthentication::Rejected;
        }
        // bound to a certificate or a key (RFC 8705, RFC 9449): whether it is presented by its
        // holder cannot be told here
        if claims.contains_key("cnf") {
            return SsfAuthentication::Rejected;
        }
        if let Some(expected) = &self.audience {
            let audience = easyssf_core::event::audiences(claims.get("aud"));
            if !audience.contains(expected) {
                return SsfAuthentication::Rejected;
            }
        }
        let Some(client_id) = string("client_id").or_else(|| string("azp")) else {
            return SsfAuthentication::Rejected;
        };
        if self.client_credentials_only {
            let of_the_client = self.own_token_claims.iter().any(|(claim, template)| {
                let expected = template
                    .replace("{client_id:lowercase}", &client_id.to_lowercase())
                    .replace("{client_id}", client_id);
                string(claim) == Some(expected.as_str())
            });
            if !of_the_client {
                return SsfAuthentication::Rejected;
            }
        }
        let scopes: Vec<&str> = match claims.get("scope").or_else(|| claims.get("scp")) {
            Some(Value::String(scopes)) => scopes.split_whitespace().collect(),
            Some(Value::Array(scopes)) => scopes.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        let access = if scopes.contains(&SsfReceiverAccess::MANAGE_SCOPE) {
            SsfReceiverAccess::Manage
        } else if scopes.contains(&SsfReceiverAccess::READ_SCOPE) {
            SsfReceiverAccess::Read
        } else {
            SsfReceiverAccess::None
        };
        SsfAuthentication::Authenticated {
            receiver: client_id.to_owned(),
            access,
        }
    }
}

/// Whether the transmitter may call a URL: an https URL, an http URL of a loopback address, or
/// an http URL one of the patterns names, for development (see [`patterns`]). `as_sent` is the
/// URL as it was written.
pub fn allows_url(url: &Url, as_sent: &str, insecure_url_patterns: &[String]) -> bool {
    if !url.has_host() {
        return false;
    }
    match url.scheme() {
        "https" => true,
        "http" => uris::is_loopback(url) || patterns::matches(insecure_url_patterns, url, as_sent),
        _ => false,
    }
}

/// The metadata of an authorization server (RFC 8414, OpenID Connect Discovery 1.0), as far as a
/// transmitter reads it: where its keys are.
pub struct SsfAuthorizationServerMetadata;

impl SsfAuthorizationServerMetadata {
    /// Checks the issuer of an authorization server before any URL is made of it: RFC 8414,
    /// section 2 has it as an https URL with a host and without query and fragment.
    /// `https:/login.example/realm` is a URL without a host, and the locations of its metadata
    /// would begin with another one.
    ///
    /// # Errors
    ///
    /// Says what the issuer lacks.
    pub fn check_issuer(issuer: &str) -> Result<Url, String> {
        let no_url = || {
            format!(
                "The issuer {issuer} is no URL of an authorization server: it needs a host, as in https://host/path"
            )
        };
        // as it is written: the url crate reads `https:/host/path` as `https://host/path`
        let Some((scheme, rest)) = issuer.split_once(':') else {
            return Err(format!("The issuer {issuer} is no URL"));
        };
        if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
            return Err(format!("The issuer {issuer} is no https URL"));
        }
        let Some(authority) = rest.strip_prefix("//") else {
            return Err(no_url());
        };
        if authority.is_empty() || authority.starts_with(['/', '?', '#']) {
            return Err(no_url());
        }
        let url = Url::parse(issuer).map_err(|_| format!("The issuer {issuer} is no URL"))?;
        if !url.has_host() {
            return Err(no_url());
        }
        if url.query().is_some() || url.fragment().is_some() || issuer.contains(['?', '#']) {
            return Err(format!(
                "The issuer {issuer} is no URL of an authorization server: it may have no query and no fragment"
            ));
        }
        Ok(url)
    }

    /// Where the metadata of an issuer is looked for: OpenID Connect Discovery 1.0, section 4;
    /// then the same document where RFC 8414, section 5 has an authorization server with a path
    /// put it; then RFC 8414, section 3.
    ///
    /// # Errors
    ///
    /// As [`check_issuer`](Self::check_issuer).
    pub fn locations(issuer: &str) -> Result<Vec<String>, String> {
        let url = Self::check_issuer(issuer)?;
        let base = issuer.strip_suffix('/').unwrap_or(issuer);
        let origin = url.origin().ascii_serialization();
        let path = url.path().trim_end_matches('/');
        let mut locations = vec![
            format!("{base}/.well-known/openid-configuration"),
            format!("{origin}/.well-known/openid-configuration{path}"),
            format!("{origin}/.well-known/oauth-authorization-server{path}"),
        ];
        locations.dedup();
        Ok(locations)
    }

    /// Reads the metadata of an authorization server and returns where its keys are. Every URL
    /// that is called, and the `jwks_uri` that is returned, is one the transmitter
    /// [may call](allows_url): it is the metadata URLs that are asked about and not the issuer,
    /// as RFC 8414 puts the document at the root of the host, where a pattern that allows the
    /// issuer for development may not reach.
    ///
    /// # Errors
    ///
    /// If the issuer is none, no location may be read or answers, the metadata is of another
    /// issuer, or its `jwks_uri` may not be called.
    pub async fn jwk_set_uri(
        issuer: &str,
        http: &dyn SsfHttpClient,
        insecure_url_patterns: &[String],
    ) -> Result<Url, String> {
        let mut failures = Vec::new();
        for location in Self::locations(issuer)? {
            let allowed = Url::parse(&location)
                .ok()
                .filter(|url| allows_url(url, &location, insecure_url_patterns));
            let Some(url) = allowed else {
                failures.push(format!("{location}: not https, and not allowed for development"));
                continue;
            };
            let response = match http.execute(SsfHttpRequest::get(url)).await {
                Ok(response) if response.is_successful() => response,
                Ok(response) => {
                    failures.push(format!("{location}: HTTP {}", response.status));
                    continue;
                }
                Err(error) => {
                    failures.push(format!("{location}: {error}"));
                    continue;
                }
            };
            let Ok(Value::Object(metadata)) = serde_json::from_str::<Value>(&response.body) else {
                failures.push(format!("{location}: no JSON object"));
                continue;
            };
            if metadata.get("issuer").and_then(Value::as_str) != Some(issuer) {
                return Err(format!(
                    "The metadata at {location} is of another issuer, not of {issuer}"
                ));
            }
            let Some(jwks_uri) = metadata.get("jwks_uri").and_then(Value::as_str) else {
                return Err(format!("The metadata at {location} names no jwks_uri"));
            };
            return Url::parse(jwks_uri)
                .ok()
                .filter(|keys| allows_url(keys, jwks_uri, insecure_url_patterns))
                .ok_or_else(|| {
                    format!(
                        "The jwks_uri of the metadata at {location} cannot be used: it has to be an https URL, or an \
                         http URL of a loopback address or one that is allowed for development"
                    )
                });
        }
        Err(format!(
            "The metadata of {issuer} could not be read: {}",
            failures.join("; ")
        ))
    }
}
