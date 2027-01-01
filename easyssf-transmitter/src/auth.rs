//! Who is calling the transmitter, and with what access.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use easyssf_core::http::{SsfHttpClient, SsfHttpRequest};
use easyssf_core::uris;
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, DecodingKey, Validation};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;

use crate::dpop::SsfDpopProofVerifier;
use crate::patterns;
use crate::registration::SsfReceiverRegistrationStore;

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
#[derive(Clone, Copy)]
pub struct SsfAuthenticationRequest<'a> {
    /// The issuer of the transmitter that is called.
    pub issuer: &'a str,
    /// The HTTP method.
    pub method: &'a str,
    /// The URL of the request.
    pub url: &'a Url,
    /// The `Authorization` header, if any.
    pub authorization: Option<&'a str>,
    /// The `DPoP` header (RFC 9449, section 4.1), if any; the values of several with a comma
    /// between them, which is no proof.
    pub dpop: Option<&'a str>,
    /// The certificate the client presented in the TLS handshake, in DER (RFC 8705), if whatever
    /// ends TLS for the application hands one over.
    pub client_certificate: Option<&'a [u8]>,
}

impl std::fmt::Debug for SsfAuthenticationRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // never the credentials, nor the query of the URL, where a token may be (RFC 6750,
        // section 2.3), nor what an issuer may have of user information
        f.debug_struct("SsfAuthenticationRequest")
            .field("issuer", &uris::for_message_text(self.issuer))
            .field("method", &self.method)
            .field("url", &uris::for_message(self.url))
            .field("authorization", &self.authorization.is_some())
            .field("dpop", &self.dpop.is_some())
            .field("client_certificate", &self.client_certificate.is_some())
            .finish()
    }
}

impl<'a> SsfAuthenticationRequest<'a> {
    /// A request with its `Authorization` header, without a proof and without a certificate.
    pub fn new(issuer: &'a str, method: &'a str, url: &'a Url, authorization: Option<&'a str>) -> Self {
        Self {
            issuer,
            method,
            url,
            authorization,
            dpop: None,
            client_certificate: None,
        }
    }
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
    match access_token(authorization)? {
        (false, token) => Ok(token),
        (true, _) => Err(SsfAuthentication::Rejected),
    }
}

/// The token of an authorization header, and whether it came with the `DPoP` scheme (RFC 9449,
/// section 7.1) and not with `Bearer`: `Err` with what the request is answered with if there is
/// none.
fn access_token(authorization: Option<&str>) -> Result<(bool, &str), SsfAuthentication> {
    let Some(header) = authorization.filter(|header| !header.trim().is_empty()) else {
        return Err(SsfAuthentication::Missing);
    };
    let Some((scheme, token)) = header.split_once(' ') else {
        return Err(SsfAuthentication::Rejected);
    };
    let token = token.trim();
    let dpop = scheme.eq_ignore_ascii_case("DPoP");
    if (!dpop && !scheme.eq_ignore_ascii_case("Bearer")) || token.is_empty() {
        return Err(SsfAuthentication::Rejected);
    }
    Ok((dpop, token))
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
        location: KeysLocation,
        cached: Mutex<Option<(JwkSet, Instant)>>,
    },
}

/// Where the JWK Set of an authorization server is.
enum KeysLocation {
    /// At a URL that was given.
    Known(Url),
    /// Where the metadata of the issuer says (RFC 8414, section 2, `jwks_uri`), read when the
    /// first token comes.
    Discovered {
        insecure_url_patterns: Vec<String>,
        /// The URL once it was found, or when it was last looked for in vain.
        found: Mutex<Discovery>,
    },
}

/// What is known of the `jwks_uri` of an issuer.
enum Discovery {
    NotTried,
    Found(Url),
    Failed(Instant),
}

/// Authenticates receivers that are OAuth 2.0 clients by an access token that is a JWT (RFC
/// 9068) of one authorization server.
///
/// A token is taken if it is signed with a key of the authorization server and an asymmetric
/// algorithm, is typed `at+jwt` or `application/at+jwt` (RFC 9068, section 2.1; `JWT` or no type
/// as older authorization servers have it), has the issuer of the authorization server as `iss`,
/// an `exp` that is not over, names its client (`client_id`, or `azp`), and is for the
/// transmitter: its `aud` names the issuer of the transmitter, or one of the
/// [audiences](Self::with_audiences) that are expected instead.
///
/// **Bound tokens.** A token that names its holder in `cnf` is taken from that holder only: one
/// bound to a client certificate (RFC 8705, `cnf.x5t#S256`) with that certificate in the TLS
/// handshake ([`SsfAuthenticationRequest::client_certificate`]), one bound to a key (DPoP, RFC
/// 9449, `cnf.jkt`) with the `DPoP` scheme and a proof for the request, which an
/// [`SsfDpopProofVerifier`] verifies ([`with_dpop_proof_verifier`](Self::with_dpop_proof_verifier)).
/// A token bound in a way that is not known here is refused, and so is one bound to a key where
/// there is no such verifier.
///
/// The receiver is the client of the token, and what it may do follows from its scopes (`scope`
/// or `scp`): `ssf.manage` for everything, `ssf.read` for reading and polling, nothing
/// otherwise. By default only a token the client got for itself is taken, one of the client
/// credentials grant: its `sub` is the client (RFC 9068, section 2.2), see
/// [`with_own_token_claims`](Self::with_own_token_claims).
pub struct JwtSsfReceiverAuthenticator {
    issuer: String,
    keys: AccessTokenKeys,
    audiences: Vec<String>,
    own_token_claims: Vec<(String, String)>,
    scopes: SsfAccessScopes,
    client_id_claims: Vec<String>,
    client_credentials_only: bool,
    dpop_proof_verifier: Option<Arc<dyn SsfDpopProofVerifier>>,
    registrations: Option<Arc<dyn SsfReceiverRegistrationStore>>,
    configured_clients_only: bool,
    receivers: Option<std::collections::HashMap<String, String>>,
}

impl JwtSsfReceiverAuthenticator {
    /// RFC 8705, section 3.1.
    const CERTIFICATE_THUMBPRINT: &'static str = "x5t#S256";
    /// RFC 9449, section 6.1.
    const KEY_THUMBPRINT: &'static str = "jkt";
    /// The confirmation methods of the registry "JWT Confirmation Methods" (RFC 7800, section
    /// 6.2) that are not checked here: a key or a reference to one (RFC 7800, sections 3.2 to
    /// 3.5) and an OSCORE context (RFC 9203). A token that names one of them is bound in a way
    /// that is not checked here, whatever else it names.
    const OTHER_CONFIRMATION_METHODS: [&'static str; 5] = ["jwk", "jwe", "kid", "jku", "osc"];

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
                location: KeysLocation::Known(jwk_set_uri),
                cached: Mutex::new(None),
            },
        ))
    }

    /// An authenticator that reads where the keys of the authorization server are from its
    /// metadata (RFC 8414, OpenID Connect Discovery 1.0), when the first token comes: an
    /// authorization server that is not up yet does not keep the transmitter from starting, and
    /// no token is taken until its metadata could be read.
    ///
    /// # Errors
    ///
    /// If the issuer is no URL of an authorization server
    /// ([`SsfAuthorizationServerMetadata::check_issuer`]), or if none of the locations of its
    /// metadata is one the transmitter may call, see [`allows_url`].
    pub fn with_issuer_metadata(
        issuer: &str,
        http: impl SsfHttpClient,
        insecure_url_patterns: &[String],
    ) -> Result<Self, String> {
        let readable = SsfAuthorizationServerMetadata::locations(issuer)?
            .iter()
            .any(|location| Url::parse(location).is_ok_and(|url| allows_url(&url, location, insecure_url_patterns)));
        if !readable {
            return Err(
                "The metadata of the issuer has to be at an https URL, or an http URL of a loopback address or one \
                 that is allowed for development"
                    .to_owned(),
            );
        }
        Ok(Self::with_keys(
            issuer,
            AccessTokenKeys::Remote {
                http: Arc::new(http),
                location: KeysLocation::Discovered {
                    insecure_url_patterns: insecure_url_patterns.to_vec(),
                    found: Mutex::new(Discovery::NotTried),
                },
                cached: Mutex::new(None),
            },
        ))
    }

    /// Where the keys are, `None` while the metadata that says so cannot be read. It is not
    /// asked for again at once: a flood of tokens is no flood of calls.
    async fn keys_url(&self, http: &Arc<dyn SsfHttpClient>, location: &KeysLocation) -> Option<Url> {
        let (insecure_url_patterns, found) = match location {
            KeysLocation::Known(url) => return Some(url.clone()),
            KeysLocation::Discovered {
                insecure_url_patterns,
                found,
            } => (insecure_url_patterns, found),
        };
        match &*found.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) {
            Discovery::Found(url) => return Some(url.clone()),
            Discovery::Failed(at) if at.elapsed() < Self::KEYS_REFRESH_PAUSE => return None,
            Discovery::Failed(_) | Discovery::NotTried => {}
        }
        let discovered =
            SsfAuthorizationServerMetadata::jwk_set_uri(&self.issuer, http.as_ref(), insecure_url_patterns).await;
        let mut found = found.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        match discovered {
            Ok(url) => {
                *found = Discovery::Found(url.clone());
                Some(url)
            }
            Err(error) => {
                tracing::warn!(%error, "Could not read where the keys of an authorization server are");
                *found = Discovery::Failed(Instant::now());
                None
            }
        }
    }

    fn with_keys(issuer: &str, keys: AccessTokenKeys) -> Self {
        Self {
            issuer: issuer.to_owned(),
            keys,
            audiences: Vec::new(),
            own_token_claims: vec![("sub".to_owned(), "{client_id}".to_owned())],
            scopes: SsfAccessScopes::default(),
            client_id_claims: client_id_claims(Vec::new()),
            client_credentials_only: true,
            dpop_proof_verifier: None,
            registrations: None,
            configured_clients_only: false,
            receivers: None,
        }
    }

    /// Where receivers are registered. A client that is registered there as a receiver of the
    /// transmitter that is called has the name and at most the access of its
    /// [registration](crate::SsfReceiverRegistration); a client that is not is a receiver of its client
    /// identifier, with what its token allows.
    pub fn with_receiver_registrations(mut self, registrations: impl SsfReceiverRegistrationStore) -> Self {
        self.registrations = Some(Arc::new(registrations));
        self
    }

    /// The receivers that are clients of this authorization server, each by the identifier of
    /// its client there, and nobody else: a token of another client is refused. A client
    /// identifier is unique for its authorization server only, so where receivers are clients of
    /// several, each authenticator is told its own; the
    /// [registration](Self::with_receiver_registrations) of a receiver is then found by its
    /// name and no longer by the client of the token.
    pub fn with_receivers<C: Into<String>, R: Into<String>>(
        mut self,
        receivers: impl IntoIterator<Item = (C, R)>,
    ) -> Self {
        self.receivers = Some(
            receivers
                .into_iter()
                .map(|(client, receiver)| (client.into(), receiver.into()))
                .collect(),
        );
        self
    }

    /// Only the clients that are registered as receivers may call the transmitter. A token of
    /// another client, with whatever scopes, is then a good token that is not for the
    /// transmitter. Off by default.
    pub fn configured_clients_only(mut self) -> Self {
        self.configured_clients_only = true;
        self
    }

    /// What verifies the DPoP proof of a request (RFC 9449), a
    /// [`JwtSsfDpopProofVerifier`](crate::JwtSsfDpopProofVerifier) for instance. Without it,
    /// which is the default, a token that is bound to a key is refused.
    pub fn with_dpop_proof_verifier(mut self, verifier: impl SsfDpopProofVerifier) -> Self {
        self.dpop_proof_verifier = Some(Arc::new(verifier));
        self
    }

    /// RFC 8705, section 3 and RFC 9449, section 7.1: a token that names its holder in `cnf` is
    /// a token for that holder only, and a token that names none is a bearer token.
    pub(crate) fn is_presented_by_its_holder(
        verifier: Option<&Arc<dyn SsfDpopProofVerifier>>,
        token: &str,
        confirmation: Option<&Value>,
        dpop: bool,
        request: &SsfAuthenticationRequest<'_>,
    ) -> bool {
        let confirmation = match confirmation {
            // RFC 9449, section 7.1: the DPoP scheme is for tokens that are bound
            None | Some(Value::Null) => return !dpop,
            Some(Value::Object(confirmation)) if !confirmation.is_empty() => confirmation,
            Some(_) => return false,
        };
        // bound in a way that cannot be checked here: by another confirmation method than the
        // two, or by none that is known. A member that is no confirmation method says nothing
        // of the holder and is left aside: Keycloak names what a jkt is for next to it
        // ("kc-jkt-type": "DPoP")
        let certificate_thumbprint = confirmation.get(Self::CERTIFICATE_THUMBPRINT);
        let key_thumbprint = confirmation.get(Self::KEY_THUMBPRINT);
        if Self::OTHER_CONFIRMATION_METHODS
            .iter()
            .any(|method| confirmation.contains_key(*method))
            || (certificate_thumbprint.is_none() && key_thumbprint.is_none())
        {
            return false;
        }
        if let Some(thumbprint) = certificate_thumbprint {
            let presented = match (thumbprint.as_str(), request.client_certificate) {
                (Some(thumbprint), Some(certificate)) => {
                    let digest = URL_SAFE_NO_PAD.encode(Sha256::digest(certificate));
                    bool::from(digest.as_bytes().ct_eq(thumbprint.as_bytes()))
                }
                _ => false,
            };
            if !presented {
                return false;
            }
        }
        match key_thumbprint {
            Some(thumbprint) => {
                dpop && thumbprint
                    .as_str()
                    .is_some_and(|jkt| Self::has_proof(verifier, token, jkt, request))
            }
            None => !dpop,
        }
    }

    /// RFC 9449, section 7.1 with section 4.3: the request has one proof, made for its method
    /// and URL and for this token, not seen before, and signed with the key the token is bound
    /// to.
    fn has_proof(
        verifier: Option<&Arc<dyn SsfDpopProofVerifier>>,
        token: &str,
        key_thumbprint: &str,
        request: &SsfAuthenticationRequest<'_>,
    ) -> bool {
        let (Some(verifier), Some(proof)) = (verifier, request.dpop) else {
            return false;
        };
        if proof.trim().is_empty() || proof.contains(',') || !request.url.has_host() {
            return false;
        }
        // without query and fragment, RFC 9449, section 4.2
        let mut target_uri = request.url.clone();
        target_uri.set_query(None);
        target_uri.set_fragment(None);
        let Some(verified) = verifier.verify(proof, request.method, target_uri.as_str(), Some(key_thumbprint)) else {
            return false;
        };
        // checked here, whatever the verifier makes of the thumbprint it was given
        let token_hash = URL_SAFE_NO_PAD.encode(Sha256::digest(token));
        crate::dpop::jwk_thumbprint(&verified.jwk).as_deref() == Some(key_thumbprint)
            && verified.claims.get("ath").and_then(Value::as_str) == Some(token_hash.as_str())
    }

    /// Expects the tokens to be for the given audience (`aud`) and no other, see
    /// [`with_audiences`](Self::with_audiences).
    pub fn with_audience(self, audience: &str) -> Self {
        self.with_audiences(vec![audience.to_owned()])
    }

    /// What the `aud` of a token has to name one of. Empty, which is the default, for the issuer
    /// of the transmitter that is called: a token for another resource server, or for none, is
    /// no token for the transmitter (RFC 9068, section 4).
    pub fn with_audiences(mut self, audiences: Vec<String>) -> Self {
        self.audiences = audiences;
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

    /// The scope that allows everything and the one that allows reading and polling, where an
    /// authorization server names them otherwise than `ssf.manage` and `ssf.read` (CAEP
    /// Interoperability Profile 1.0, section 2.7). A token with the scopes of the default allows
    /// nothing then.
    ///
    /// # Errors
    ///
    /// If one is empty or has white space, which no scope has (RFC 6749, section 3.3): no token
    /// would ever have it.
    pub fn with_scopes(mut self, manage: &str, read: &str) -> Result<Self, String> {
        self.scopes = SsfAccessScopes::new(manage, read)?;
        Ok(self)
    }

    /// The claims the client of a token is read from, the first that is there. `client_id`
    /// (RFC 9068, section 2.2) and `azp` by default, which an empty list means as well.
    pub fn with_client_id_claims(mut self, claims: Vec<String>) -> Self {
        self.client_id_claims = client_id_claims(claims);
        self
    }

    async fn keys(&self, refresh: bool) -> Option<JwkSet> {
        let (http, location, cached) = match &self.keys {
            AccessTokenKeys::Fixed(keys) => return Some(keys.clone()),
            AccessTokenKeys::Remote { http, location, cached } => (http, location, cached),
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
        let url = self.keys_url(http, location).await?;
        let response = http.send(SsfHttpRequest::get(url)).await.ok()?;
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
        let (dpop, token) = match access_token(request.authorization) {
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
        if !Self::is_presented_by_its_holder(
            self.dpop_proof_verifier.as_ref(),
            token,
            claims.get("cnf"),
            dpop,
            &request,
        ) {
            return SsfAuthentication::Rejected;
        }
        // RFC 9068, section 4: the resource server is among the audiences of the token
        let audience = easyssf_core::event::audiences(claims.get("aud"));
        let expected = if self.audiences.is_empty() {
            audience.iter().any(|audience| audience == request.issuer)
        } else {
            audience.iter().any(|audience| self.audiences.contains(audience))
        };
        if !expected {
            return SsfAuthentication::Rejected;
        }
        let Some(client_id) = client_of(&claims, &self.client_id_claims) else {
            return SsfAuthentication::Rejected;
        };
        if self.client_credentials_only && !is_of_the_client(&claims, client_id, &self.own_token_claims) {
            return SsfAuthentication::Rejected;
        }
        let access = self.scopes.access_of(&claims);
        if let Some(receivers) = &self.receivers {
            // the client of another authorization server with the same identifier is not here
            let Some(receiver) = receivers.get(client_id) else {
                return SsfAuthentication::Rejected;
            };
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
            return SsfAuthentication::Authenticated {
                receiver: receiver.clone(),
                // the less of what the token and the registration allow
                access: registered.map_or(access, |registered| access.min(registered)),
            };
        }
        let registration = match &self.registrations {
            Some(registrations) => match registrations.find_by_client_id(request.issuer, client_id).await {
                Ok(registration) => registration,
                Err(error) => {
                    // who the client is cannot be told: nobody, rather than somebody with
                    // more than its registration allows
                    // not what the store said, which may name what it was asked for
                    let _ = error;
                    tracing::error!("Could not read the registration of a receiver, its store failed");
                    return SsfAuthentication::Rejected;
                }
            },
            None => None,
        };
        match registration {
            // the less of what the token and the registration allow
            Some(registration) => SsfAuthentication::Authenticated {
                receiver: registration.name().to_owned(),
                access: access.min(registration.registered_access()),
            },
            None => SsfAuthentication::Authenticated {
                receiver: client_id.to_owned(),
                access: if self.configured_clients_only {
                    SsfReceiverAccess::None
                } else {
                    access
                },
            },
        }
    }
}

/// The scopes an access token has to have: one for everything, one for reading and polling.
#[derive(Debug, Clone)]
pub(crate) struct SsfAccessScopes {
    manage: String,
    read: String,
}

impl Default for SsfAccessScopes {
    fn default() -> Self {
        Self {
            manage: SsfReceiverAccess::MANAGE_SCOPE.to_owned(),
            read: SsfReceiverAccess::READ_SCOPE.to_owned(),
        }
    }
}

impl SsfAccessScopes {
    /// RFC 6749, section 3.3: a scope is a token without white space.
    pub(crate) fn new(manage: &str, read: &str) -> Result<Self, String> {
        Self::check(manage)?;
        Self::check(read)?;
        Ok(Self {
            manage: manage.to_owned(),
            read: read.to_owned(),
        })
    }

    /// Whether a text is a scope a token can have.
    pub(crate) fn check(scope: &str) -> Result<(), String> {
        match scope.is_empty() || scope.contains(char::is_whitespace) {
            true => Err("A scope must not be empty and has no white space".to_owned()),
            false => Ok(()),
        }
    }

    /// What the scopes of a token allow (`scope` or `scp`): everything, reading and polling,
    /// or nothing.
    pub(crate) fn access_of(&self, claims: &Map<String, Value>) -> SsfReceiverAccess {
        let scopes: Vec<&str> = match claims.get("scope").or_else(|| claims.get("scp")) {
            Some(Value::String(scopes)) => scopes.split_whitespace().collect(),
            Some(Value::Array(scopes)) => scopes.iter().filter_map(Value::as_str).collect(),
            _ => Vec::new(),
        };
        if scopes.contains(&self.manage.as_str()) {
            SsfReceiverAccess::Manage
        } else if scopes.contains(&self.read.as_str()) {
            SsfReceiverAccess::Read
        } else {
            SsfReceiverAccess::None
        }
    }
}

/// The claims the client of a token is read from: the ones that are named, `client_id` and
/// `azp` for none.
pub(crate) fn client_id_claims(named: Vec<String>) -> Vec<String> {
    match named.is_empty() {
        true => vec!["client_id".to_owned(), "azp".to_owned()],
        false => named,
    }
}

/// The client a token was issued to, from the first of the claims that is there.
pub(crate) fn client_of<'a>(claims: &'a Map<String, Value>, names: &[String]) -> Option<&'a str> {
    names
        .iter()
        .filter_map(|name| claims.get(name).and_then(Value::as_str))
        .find(|client_id| !client_id.trim().is_empty())
}

/// Whether a token shows that its client got it for itself: one of the claims has the value it
/// has then, in which `{client_id}` stands for the client and `{client_id:lowercase}` for it in
/// lower case.
pub(crate) fn is_of_the_client(claims: &Map<String, Value>, client_id: &str, templates: &[(String, String)]) -> bool {
    templates.iter().any(|(claim, template)| {
        let expected = template
            .replace("{client_id:lowercase}", &client_id.to_lowercase())
            .replace("{client_id}", client_id);
        claims.get(claim).and_then(Value::as_str) == Some(expected.as_str())
    })
}

/// Whether the transmitter may call a URL: an https URL, an http URL of a loopback address, or
/// an http URL one of the patterns names, for development (see [`patterns`]). `as_sent` is the
/// URL as it was written. A URL with user information is never called: a client authenticates
/// to an authorization server with its credentials, not with a password in a URL.
pub fn allows_url(url: &Url, as_sent: &str, insecure_url_patterns: &[String]) -> bool {
    if !url.has_host() || uris::has_user_information(url) || uris::has_user_information_text(as_sent) {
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
    /// section 2 has it as an https URL with a host and without query and fragment. And without
    /// user information: an issuer names an authorization server, nothing to log in with.
    /// `https:/login.example/realm` is a URL without a host, and the locations of its metadata
    /// would begin with another one.
    ///
    /// # Errors
    ///
    /// Says what the issuer lacks.
    pub fn check_issuer(issuer: &str) -> Result<Url, String> {
        // named without its query: the message is logged and shown where a configuration is refused
        let shown = uris::for_message_text(issuer);
        let no_url = || {
            format!("The issuer {shown} is no URL of an authorization server: it needs a host, as in https://host/path")
        };
        // as it is written: the url crate reads `https:/host/path` as `https://host/path`
        let Some((scheme, rest)) = issuer.split_once(':') else {
            return Err(format!("The issuer {shown} is no URL"));
        };
        if !scheme.eq_ignore_ascii_case("https") && !scheme.eq_ignore_ascii_case("http") {
            return Err(format!("The issuer {shown} is no https URL"));
        }
        let Some(authority) = rest.strip_prefix("//") else {
            return Err(no_url());
        };
        if authority.is_empty() || authority.starts_with(['/', '?', '#']) {
            return Err(no_url());
        }
        let url = Url::parse(issuer).map_err(|_| format!("The issuer {shown} is no URL"))?;
        if !url.has_host() {
            return Err(no_url());
        }
        if url.query().is_some() || url.fragment().is_some() || issuer.contains(['?', '#']) {
            return Err(format!(
                "The issuer {shown} is no URL of an authorization server: it may have no query and no fragment"
            ));
        }
        if uris::has_user_information(&url) || uris::has_user_information_text(issuer) {
            return Err(format!(
                "The issuer {shown} is no URL of an authorization server: it may have no user information"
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
        let issuer_shown = uris::for_message_text(issuer);
        for location in Self::locations(issuer)? {
            let allowed = Url::parse(&location)
                .ok()
                .filter(|url| allows_url(url, &location, insecure_url_patterns));
            let Some(url) = allowed else {
                failures.push(format!("{location}: not https, and not allowed for development"));
                continue;
            };
            let response = match http.send(SsfHttpRequest::get(url)).await {
                Ok(response) if response.is_successful() => response,
                Ok(response) => {
                    failures.push(format!("{location}: HTTP {}", response.status));
                    continue;
                }
                Err(error) => {
                    // in the words of an SsfHttpError: what another error of an HTTP client says
                    // may name the URL it called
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
                    "The metadata at {location} is of another issuer, not of {issuer_shown}"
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
            "The metadata of {issuer_shown} could not be read: {}",
            failures.join("; ")
        ))
    }
}
