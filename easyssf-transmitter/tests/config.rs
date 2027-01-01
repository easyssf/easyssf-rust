//! The configuration of a transmitter at `easyssf.transmitter`: what it refuses, then what a
//! transmitter is made of it. After `SsfTransmitterAutoConfigurationTests` and
//! `SsfOAuth2ReceiversTests` of the Java library, as far as the settings are here.

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use common::*;
use easyssf_core::http::{SsfHttpClient, SsfHttpRequest, SsfHttpResponse};
use easyssf_core::stream::SsfStreamState;
use easyssf_core::{BoxError, SsfDeliveryMethod, SsfProfile};
use easyssf_test::{TestCurve, TestSigningKey, TestTransmitter};
use easyssf_transmitter::config::{SsfConfig, SsfTransmitterConfig, SsfTransmitterConfigError};
use easyssf_transmitter::{
    InMemorySsfReceiverRegistrationStore, JwtSsfReceiverAuthenticator, JwtSsfSetSigner, SsfAuthentication,
    SsfAuthenticationRequest, SsfDefaultSubjects, SsfInactivityAction, SsfReceiverAccess, SsfReceiverAuthenticator,
    SsfReceiverRegistration, SsfReceiverRegistrationStore,
};
use serde_json::{Value, json};
use url::Url;

const LOGIN: &str = "https://login.example/realms/demo";
const OTHER_LOGIN: &str = "https://sso.example";

fn config(toml: &str) -> SsfTransmitterConfig {
    toml::from_str(toml).expect("a configuration")
}

/// An HTTP client that answers a GET with the document of its URL, and counts the calls.
#[derive(Clone, Default)]
struct Documents {
    documents: Arc<Mutex<HashMap<String, Value>>>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Documents {
    fn with(self, url: &str, document: Value) -> Self {
        self.documents.lock().unwrap().insert(url.to_owned(), document);
        self
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }
}

#[async_trait]
impl SsfHttpClient for Documents {
    async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        self.asked.lock().unwrap().push(request.url.to_string());
        let document = self.documents.lock().unwrap().get(request.url.as_str()).cloned();
        Ok(match document {
            Some(document) => SsfHttpResponse {
                status: 200,
                headers: Vec::new(),
                body: document.to_string(),
            },
            None => SsfHttpResponse {
                status: 404,
                headers: Vec::new(),
                body: String::new(),
            },
        })
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn access_token(key: &TestSigningKey, issuer: &str, client: &str, scope: &str) -> String {
    let claims = object(json!({
        "iss": issuer, "sub": client, "client_id": client, "aud": ISSUER, "iat": now(), "exp": now() + 300,
        "scope": scope
    }));
    TestTransmitter::sign(key, Some("at+jwt"), &claims)
}

async fn authenticate(authenticator: &dyn SsfReceiverAuthenticator, token: &str) -> SsfAuthentication {
    let url = Url::parse(&format!("{ISSUER}/streams")).unwrap();
    authenticator
        .authenticate(SsfAuthenticationRequest::new(
            ISSUER,
            "GET",
            &url,
            Some(&format!("Bearer {token}")),
        ))
        .await
}

fn authenticated(receiver: &str, access: SsfReceiverAccess) -> SsfAuthentication {
    SsfAuthentication::Authenticated {
        receiver: receiver.to_owned(),
        access,
    }
}

fn no_registrations() -> Arc<dyn SsfReceiverRegistrationStore> {
    Arc::new(InMemorySsfReceiverRegistrationStore::new())
}

fn refused_authenticator(toml: &str) -> SsfTransmitterConfigError {
    config(toml)
        .authenticator(no_registrations(), Arc::new(Documents::default()))
        .err()
        .expect("a configuration that is refused")
}

// ---- what is refused

/// A setting nobody reads would look as if it held: one that is misspelled, or one of the Java
/// starter that is not here.
#[test]
fn key_the_configuration_does_not_know_is_refused() {
    for toml in [
        "issuer = \"https://tx.example\"\nevent-supported = [\"caep\"]",
        "issuer = \"https://tx.example\"\n[jdbc]\ninitialize-schema = true",
        "issuer = \"https://tx.example\"\n[receivers.acme]\naccess-tokens = \"t\"",
        "issuer = \"https://tx.example\"\n[receivers.acme.introspection]\nassertion-audience = \"x\"",
        "issuer = \"https://tx.example\"\n[oauth2]\nmanage-scopes = \"ssf.admin\"",
        "issuer = \"https://tx.example\"\n[outbox]\nmax-attempt = 3",
        "issuer = \"https://tx.example\"\n[endpoints.cors]\nenable = false",
        "issuer = \"https://tx.example\"\ninactivity-action = \"forget\"",
        "issuer = \"https://tx.example\"\ndelivery-methods = [\"sse\"]",
        "issuer = \"https://tx.example\"\nmax-set-size = \"64GB\"",
        "issuer = \"https://tx.example\"\n[receivers.acme]\naccess = \"none\"",
        "issuer = \"https://tx.example\"\nprofiles = [\"sse-risc\"]",
    ] {
        assert!(toml::from_str::<SsfTransmitterConfig>(toml).is_err(), "{toml}");
    }
}

#[test]
fn settings_the_transmitter_cannot_work_with_are_refused_by_their_key() {
    for (toml, property) in [
        ("", "easyssf.transmitter.issuer"),
        ("issuer = \" \"", "easyssf.transmitter.issuer"),
        // RFC 8615 with SSF 1.0, section 7.2: an issuer is an https URL
        ("issuer = \"http://tx.example\"", "easyssf.transmitter"),
        (
            "issuer = \"https://tx.example\"\nevents-supported = [\"NoSuchEvent\"]",
            "easyssf.transmitter.events-supported",
        ),
        (
            "issuer = \"https://tx.example\"\ninsecure-push-endpoint-urls = [\"https://receiver.example/*\"]",
            "easyssf.transmitter.insecure-push-endpoint-urls",
        ),
        (
            "issuer = \"https://tx.example\"\nmax-poll-events = 0",
            "easyssf.transmitter",
        ),
    ] {
        let refused = config(toml).to_settings().err().unwrap_or_else(|| panic!("{toml}"));
        assert_eq!(refused.property(), property, "{toml}: {refused}");
    }
}

/// There is no authorization server in the transmitter: a receiver is known by its token, or is
/// a client of an authorization server that is named, and never both.
#[test]
fn receiver_that_is_neither_known_by_a_token_nor_a_client_or_both_is_refused() {
    for (receiver, property) in [
        ("events = [\"CaepSessionRevoked\"]", "issuer-uri"),
        ("access-token = \" \"", "issuer-uri"),
        ("client-id = \"acme-client\"", "issuer-uri"),
        ("jwk-set-uri = \"https://login.example/jwks\"", "issuer-uri"),
        (
            "access-token = \"t\"\nissuer-uri = \"https://login.example\"",
            "issuer-uri",
        ),
        ("access-token = \"t\"\nclient-id = \"acme-client\"", "client-id"),
        (
            "access-token = \"t\"\njwk-set-uri = \"https://login.example/jwks\"",
            "jwk-set-uri",
        ),
        (
            "access-token = \"t\"\n[receivers.acme.introspection]\nuri = \"https://login.example/introspect\"",
            "introspection",
        ),
        (
            "issuer-uri = \"https://login.example\"\n[receivers.acme.introspection]\nclient-id = \"tx\"",
            "introspection.uri",
        ),
        ("access-token = \"t\"\nevents = [\"NoSuchEvent\"]", "events"),
        // a receiver of the drafts at a transmitter that does not speak them
        ("access-token = \"t\"\nprofile = \"sse-caep\"", "profile"),
        (
            "access-token = \"t\"\npush-endpoint-urls = [\"https://*.acme.example/*\"]",
            "push-endpoint-urls",
        ),
    ] {
        let toml = format!("issuer = \"https://tx.example\"\n[receivers.acme]\n{receiver}");
        let refused = config(&toml).registrations().err().unwrap_or_else(|| panic!("{toml}"));
        assert_eq!(
            refused.property(),
            format!("easyssf.transmitter.receivers.acme.{property}"),
            "{toml}: {refused}"
        );
        // and no transmitter is built of it
        assert!(config(&toml).builder(JwtSsfSetSigner::generate()).is_err(), "{toml}");
    }
}

#[test]
fn receivers_that_could_not_be_told_apart_are_refused() {
    let same_token = refused_authenticator(
        r#"
        issuer = "https://tx.example"
        [receivers.acme]
        access-token = "one-token"
        [receivers.ops]
        access-token = "one-token"
        "#,
    );
    assert_eq!(same_token.property(), "easyssf.transmitter.receivers.ops.access-token");
    // the token is a secret: it is not in the message
    assert!(!same_token.to_string().contains("one-token"));

    let same_client = refused_authenticator(
        r#"
        issuer = "https://tx.example"
        [receivers.acme]
        issuer-uri = "https://login.example/realms/demo"
        client-id = "ssf-client"
        [receivers.ops]
        issuer-uri = "https://login.example/realms/demo"
        client-id = "ssf-client"
        "#,
    );
    assert_eq!(same_client.property(), "easyssf.transmitter.receivers.ops.client-id");

    // the registration of a receiver names its client without the authorization server
    let same_client_elsewhere = refused_authenticator(
        r#"
        issuer = "https://tx.example"
        [receivers.acme]
        issuer-uri = "https://login.example/realms/demo"
        client-id = "ssf-client"
        [receivers.ops]
        issuer-uri = "https://sso.example"
        client-id = "ssf-client"
        "#,
    );
    assert_eq!(
        same_client_elsewhere.property(),
        "easyssf.transmitter.receivers.ops.client-id"
    );
}

/// An issuer with user information is refused whatever is read of it: also where the keys are
/// named or the tokens are asked about, and the metadata of the issuer is not read at all.
#[test]
fn issuer_with_user_information_is_refused_however_its_tokens_are_checked() {
    for how in [
        "",
        "jwk-set-uri = \"https://login.example/realms/demo/keys\"",
        "[receivers.acme.introspection]\nuri = \"https://login.example/introspect\"\nclient-id = \"tx\"\nclient-secret = \"s\"",
    ] {
        let toml =
            format!("[receivers.acme]\nissuer-uri = \"https://user:issuer-secret@login.example/realms/demo\"\n{how}");
        let refused = refused_authenticator(&toml);
        assert_eq!(
            refused.property(),
            "easyssf.transmitter.receivers.acme.issuer-uri",
            "{how}: {refused}"
        );
        assert!(refused.to_string().contains("no user information"), "{how}: {refused}");
        assert!(!refused.to_string().contains("issuer-secret"), "{how}: {refused}");
    }
    // the issuer of the transmitter itself
    let refused = config("issuer = \"https://user:issuer-secret@tx.example\"")
        .to_settings()
        .err()
        .unwrap();
    assert!(
        refused.to_string().contains("must not have user information"),
        "{refused}"
    );
    assert!(!refused.to_string().contains("issuer-secret"), "{refused}");
}

#[test]
fn authorization_server_the_transmitter_may_not_call_or_is_told_two_things_of_is_refused() {
    for (toml, property) in [
        // without TLS
        (
            r#"
            [receivers.acme]
            issuer-uri = "http://login.example/realms/demo"
            "#,
            "receivers.acme.issuer-uri",
        ),
        // RFC 8414, section 2: an issuer has a host and no query
        (
            r#"
            [receivers.acme]
            issuer-uri = "https:/login.example/realms/demo"
            "#,
            "receivers.acme.issuer-uri",
        ),
        (
            r#"
            [receivers.acme]
            issuer-uri = "https://login.example/realms/demo?tenant=a"
            "#,
            "receivers.acme.issuer-uri",
        ),
        (
            r#"
            [receivers.acme]
            issuer-uri = "https://login.example/realms/demo"
            jwk-set-uri = "http://login.example/realms/demo/keys"
            "#,
            "receivers.acme.jwk-set-uri",
        ),
        (
            r#"
            [receivers.acme]
            issuer-uri = "https://login.example/realms/demo"
            jwk-set-uri = "no url"
            "#,
            "receivers.acme.jwk-set-uri",
        ),
        // one authorization server has its keys in one place
        (
            r#"
            [receivers.acme]
            issuer-uri = "https://login.example/realms/demo"
            jwk-set-uri = "https://login.example/realms/demo/keys"
            [receivers.ops]
            issuer-uri = "https://login.example/realms/demo"
            jwk-set-uri = "https://login.example/realms/demo/other-keys"
            "#,
            "receivers.ops.jwk-set-uri",
        ),
        // the token and the secret of the client go there
        (
            r#"
            [receivers.acme]
            issuer-uri = "https://login.example/realms/demo"
            [receivers.acme.introspection]
            uri = "http://login.example/introspect"
            client-id = "tx"
            client-secret = "s"
            "#,
            "receivers.acme.introspection.uri",
        ),
        (
            r#"
            [receivers.acme]
            issuer-uri = "https://login.example/realms/demo"
            [receivers.acme.introspection]
            uri = "https://login.example/introspect"
            client-secret = "s"
            "#,
            "receivers.acme.introspection.client-id",
        ),
        (
            r#"
            [receivers.acme]
            issuer-uri = "https://login.example/realms/demo"
            [receivers.acme.introspection]
            uri = "https://login.example/introspect"
            client-id = "tx"
            "#,
            "receivers.acme.introspection.client-secret",
        ),
        // RFC 7518, section 3.2: a secret that signs has 32 bytes or more
        (
            r#"
            [receivers.acme]
            issuer-uri = "https://login.example/realms/demo"
            [receivers.acme.introspection]
            uri = "https://login.example/introspect"
            client-id = "tx"
            client-secret = "short"
            client-authentication = "client-secret-jwt"
            "#,
            "receivers.acme.introspection.client-secret",
        ),
        // one authorization server is asked in one way
        (
            r#"
            [receivers.acme]
            issuer-uri = "https://login.example/realms/demo"
            [receivers.acme.introspection]
            uri = "https://login.example/introspect"
            client-id = "tx"
            client-secret = "s"
            [receivers.ops]
            issuer-uri = "https://login.example/realms/demo"
            [receivers.ops.introspection]
            uri = "https://login.example/introspect"
            client-id = "tx"
            client-secret = "s3cr3t-of-ops"
            "#,
            "receivers.ops.introspection.uri",
        ),
        // RFC 7662, section 4: an opaque token would be shown to both
        (
            r#"
            [receivers.acme]
            issuer-uri = "https://login.example/realms/demo"
            [receivers.acme.introspection]
            uri = "https://login.example/introspect"
            client-id = "tx"
            client-secret = "s"
            [receivers.ops]
            issuer-uri = "https://sso.example"
            [receivers.ops.introspection]
            uri = "https://sso.example/introspect"
            client-id = "tx"
            client-secret = "s"
            "#,
            "receivers",
        ),
        (
            r#"
            [oauth2]
            insecure-urls = ["https://login.example/*"]
            "#,
            "oauth2.insecure-urls",
        ),
    ] {
        let refused = refused_authenticator(&format!("issuer = \"https://tx.example\"\n{toml}"));
        assert_eq!(
            refused.property(),
            format!("easyssf.transmitter.{property}"),
            "{toml}: {refused}"
        );
        // no secret in what is said, nor what a URL may hold of one
        assert!(!refused.to_string().contains("tenant=a"), "{refused}");
        assert!(!refused.to_string().contains("s3cr3t-of-ops"), "{refused}");
    }
}

/// A client identifier is unique for its authorization server only: the client of one is not the
/// receiver that is the client of that name at another.
#[tokio::test]
async fn client_of_one_authorization_server_is_not_the_receiver_that_is_a_client_of_another() {
    let login = TestSigningKey::generate_ec(TestCurve::P384, "login-key");
    let sso = TestSigningKey::generate_ec(TestCurve::P384, "sso-key");
    let http = Documents::default()
        .with(
            "https://login.example/realms/demo/keys",
            json!({ "keys": [login.public_jwk()] }),
        )
        .with("https://sso.example/keys", json!({ "keys": [sso.public_jwk()] }));
    let config = config(&format!(
        r#"
        issuer = "{ISSUER}"
        [receivers.acme]
        issuer-uri = "{LOGIN}"
        jwk-set-uri = "{LOGIN}/keys"
        client-id = "acme-client"
        access = "read"
        [receivers.ops]
        issuer-uri = "{OTHER_LOGIN}"
        jwk-set-uri = "{OTHER_LOGIN}/keys"
        client-id = "ops-client"
        "#
    ));
    let registrations: Arc<dyn SsfReceiverRegistrationStore> =
        Arc::new(InMemorySsfReceiverRegistrationStore::of(ISSUER, config.registrations().unwrap()).unwrap());
    let authenticator = config.authenticator(registrations.clone(), Arc::new(http)).unwrap();

    // the client of the other authorization server with the identifier of a receiver
    for (key, issuer, client) in [(&login, LOGIN, "ops-client"), (&sso, OTHER_LOGIN, "acme-client")] {
        let token = access_token(key, issuer, client, "ssf.manage");
        assert_eq!(
            authenticate(&*authenticator, &token).await,
            SsfAuthentication::Rejected,
            "{client} of {issuer}"
        );
    }
    // a client that is no receiver, and a token signed by the other authorization server
    let stranger = access_token(&login, LOGIN, "another-client", "ssf.manage");
    assert_eq!(
        authenticate(&*authenticator, &stranger).await,
        SsfAuthentication::Rejected
    );
    let forged = access_token(&sso, LOGIN, "acme-client", "ssf.manage");
    assert_eq!(
        authenticate(&*authenticator, &forged).await,
        SsfAuthentication::Rejected
    );

    // each client at its own: the less of what the token and the registration allow
    let acme = access_token(&login, LOGIN, "acme-client", "ssf.manage");
    assert_eq!(
        authenticate(&*authenticator, &acme).await,
        authenticated("acme", SsfReceiverAccess::Read)
    );
    let ops = access_token(&sso, OTHER_LOGIN, "ops-client", "ssf.manage");
    assert_eq!(
        authenticate(&*authenticator, &ops).await,
        authenticated("ops", SsfReceiverAccess::Manage)
    );

    // the same with an authenticator that is put together by hand
    let by_hand = JwtSsfReceiverAuthenticator::new(
        LOGIN,
        serde_json::from_value(json!({ "keys": [login.public_jwk()] })).unwrap(),
    )
    .with_receivers([("acme-client", "acme")])
    .with_receiver_registrations(registrations);
    let not_its_client = access_token(&login, LOGIN, "ops-client", "ssf.manage");
    assert_eq!(
        authenticate(&by_hand, &not_its_client).await,
        SsfAuthentication::Rejected
    );
    assert_eq!(
        authenticate(&by_hand, &acme).await,
        authenticated("acme", SsfReceiverAccess::Read)
    );
}

/// A scope with white space is two scopes, and an empty one is none: no token would have it, and
/// nobody would be let in without anybody being told why.
#[test]
fn scope_no_token_can_have_and_a_claim_without_a_name_are_refused() {
    for (setting, key) in [
        ("manage-scope = \"\"", "oauth2.manage-scope"),
        ("manage-scope = \"ssf.manage ssf.read\"", "oauth2.manage-scope"),
        ("read-scope = \" \"", "oauth2.read-scope"),
        ("client-id-claims = [\"cid\", \"\"]", "oauth2.client-id-claims"),
    ] {
        let refused = refused_authenticator(&format!(
            "issuer = \"{ISSUER}\"\n[oauth2]\n{setting}\n[receivers.acme]\nissuer-uri = \"{LOGIN}\"\nclient-id = \"acme-client\""
        ));
        assert_eq!(refused.property(), format!("easyssf.transmitter.{key}"), "{setting}");
    }
}

/// An authorization server that names the scopes and the client of its tokens in its own way.
#[tokio::test]
async fn scopes_and_the_claims_of_the_client_are_the_ones_the_configuration_names() {
    let login = TestSigningKey::generate_ec(TestCurve::P384, "login-key");
    let http = Documents::default().with(
        "https://login.example/realms/demo/keys",
        json!({ "keys": [login.public_jwk()] }),
    );
    let config = config(&format!(
        r#"
        issuer = "{ISSUER}"
        [oauth2]
        manage-scope = "signals:admin"
        read-scope = "signals:read"
        client-id-claims = ["cid"]
        [receivers.acme]
        issuer-uri = "{LOGIN}"
        jwk-set-uri = "{LOGIN}/keys"
        client-id = "acme-client"
        "#
    ));
    let authenticator = config.authenticator(no_registrations(), Arc::new(http)).unwrap();
    let token = |client_claim: &str, scope: &str| {
        let claims = object(json!({
            "iss": LOGIN, "sub": "acme-client", client_claim: "acme-client", "aud": ISSUER, "iat": now(),
            "exp": now() + 300, "scope": scope
        }));
        TestTransmitter::sign(&login, Some("at+jwt"), &claims)
    };
    // the client under a claim that is not named is nobody's token
    assert_eq!(
        authenticate(&*authenticator, &token("client_id", "signals:admin")).await,
        SsfAuthentication::Rejected
    );
    // the scopes of the default allow nothing
    assert_eq!(
        authenticate(&*authenticator, &token("cid", "ssf.manage ssf.read")).await,
        authenticated("acme", SsfReceiverAccess::None)
    );
    assert_eq!(
        authenticate(&*authenticator, &token("cid", "signals:read")).await,
        authenticated("acme", SsfReceiverAccess::Read)
    );
    assert_eq!(
        authenticate(&*authenticator, &token("cid", "openid signals:admin")).await,
        authenticated("acme", SsfReceiverAccess::Manage)
    );
}

/// A file with a key of the tests, gone when it is dropped.
struct KeyFile(std::path::PathBuf);

impl KeyFile {
    fn with(content: &str) -> Self {
        let path = std::env::temp_dir().join(format!("easyssf-test-{}.json", uuid::Uuid::new_v4()));
        std::fs::write(&path, content).unwrap();
        Self(path)
    }

    fn path(&self) -> &str {
        self.0.to_str().unwrap()
    }
}

impl Drop for KeyFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

const RSA_KEY: &str = include_str!("keys/test-only-rsa-private.jwk.json");

#[test]
fn signing_key_that_cannot_be_read_is_refused_by_its_setting_and_not_repeated() {
    let (key, keys) = (KeyFile::with(RSA_KEY), KeyFile::with("{\"keys\": []}"));
    let both = config(&format!(
        "issuer = \"{ISSUER}\"\n[signing]\njwk-location = '{}'\njwk-set-location = '{}'",
        key.path(),
        keys.path()
    ))
    .signer()
    .unwrap_err();
    assert_eq!(both.property(), "easyssf.transmitter.signing.jwk-set-location");
    let missing = config(&format!(
        "issuer = \"{ISSUER}\"\n[signing]\njwk-location = '/nowhere/secret-place/key.json'"
    ))
    .signer()
    .unwrap_err();
    assert_eq!(missing.property(), "easyssf.transmitter.signing.jwk-location");
    assert!(!missing.to_string().contains("secret-place"), "{missing}");
    // a key that is none to sign with: a public one
    let mut public: serde_json::Map<String, Value> = serde_json::from_str(RSA_KEY).unwrap();
    let d = public.remove("d").unwrap();
    let public = KeyFile::with(&Value::Object(public).to_string());
    let no_key = config(&format!(
        "issuer = \"{ISSUER}\"\n[signing]\njwk-location = '{}'",
        public.path()
    ))
    .signer()
    .unwrap_err();
    assert_eq!(no_key.property(), "easyssf.transmitter.signing.jwk-location");
    assert_eq!(no_key.message(), "The key has no private part to sign with");
    let no_keys = config(&format!(
        "issuer = \"{ISSUER}\"\n[signing]\njwk-set-location = '{}'",
        keys.path()
    ))
    .signer()
    .unwrap_err();
    assert_eq!(no_keys.property(), "easyssf.transmitter.signing.jwk-set-location");
    assert!(!no_keys.to_string().contains(d.as_str().unwrap()));
}

#[test]
fn transmitter_signs_with_the_key_or_the_keys_of_its_configuration() {
    // no key named: the application has one
    assert!(config(&format!("issuer = \"{ISSUER}\"")).signer().unwrap().is_none());
    let key = KeyFile::with(RSA_KEY);
    let signer = config(&format!(
        "issuer = \"{ISSUER}\"\n[signing]\njwk-location = 'file:{}'",
        key.path()
    ))
    .signer()
    .unwrap()
    .unwrap();
    assert_eq!(signer.key_id(), "test-rsa-1");
    let keys = KeyFile::with(&format!("{{\"keys\": [{RSA_KEY}]}}"));
    let signer = config(&format!(
        "issuer = \"{ISSUER}\"\n[signing]\njwk-set-location = '{}'",
        keys.path()
    ))
    .signer()
    .unwrap()
    .unwrap();
    assert_eq!(signer.published_key_ids(), ["test-rsa-1"]);
}

// ---- what is made of it

#[tokio::test]
async fn nobody_is_let_in_where_no_receiver_is_configured() {
    let authenticator = config("issuer = \"https://tx.example\"")
        .authenticator(no_registrations(), Arc::new(Documents::default()))
        .unwrap();
    let url = Url::parse(&format!("{ISSUER}/streams")).unwrap();
    assert_eq!(
        authenticator
            .authenticate(SsfAuthenticationRequest::new(ISSUER, "GET", &url, None))
            .await,
        SsfAuthentication::Missing
    );
    assert!(!matches!(
        authenticate(&*authenticator, "anything").await,
        SsfAuthentication::Authenticated { .. }
    ));
}

/// The keys of an authorization server are where its metadata says, and nothing is read before
/// its first token comes: it may be down when the transmitter starts.
#[tokio::test]
async fn keys_of_an_authorization_server_are_found_by_its_metadata_with_the_first_token() {
    let login = TestSigningKey::generate_ec(TestCurve::P384, "login-key");
    let http = Documents::default();
    let config = config(&format!(
        r#"
        issuer = "{ISSUER}"
        [receivers.acme]
        issuer-uri = "{LOGIN}"
        "#
    ));
    let authenticator = config
        .authenticator(no_registrations(), Arc::new(http.clone()))
        .unwrap();
    assert!(http.asked().is_empty());

    // not there yet: nobody is let in on keys that could not be read
    let token = access_token(&login, LOGIN, "acme", "ssf.read");
    assert_eq!(authenticate(&*authenticator, &token).await, SsfAuthentication::Rejected);
    let asked = http.asked().len();
    assert!(asked > 0);
    // and it is not asked again with every token
    assert_eq!(authenticate(&*authenticator, &token).await, SsfAuthentication::Rejected);
    assert_eq!(http.asked().len(), asked);

    // the metadata of another issuer is not the metadata of this one
    let other = Documents::default()
        .with(
            &format!("{LOGIN}/.well-known/openid-configuration"),
            json!({ "issuer": OTHER_LOGIN, "jwks_uri": format!("{LOGIN}/keys") }),
        )
        .with(&format!("{LOGIN}/keys"), json!({ "keys": [login.public_jwk()] }));
    let authenticator = config.authenticator(no_registrations(), Arc::new(other)).unwrap();
    assert_eq!(authenticate(&*authenticator, &token).await, SsfAuthentication::Rejected);

    let up = Documents::default()
        .with(
            &format!("{LOGIN}/.well-known/openid-configuration"),
            json!({ "issuer": LOGIN, "jwks_uri": format!("{LOGIN}/keys") }),
        )
        .with(&format!("{LOGIN}/keys"), json!({ "keys": [login.public_jwk()] }));
    let authenticator = config.authenticator(no_registrations(), Arc::new(up.clone())).unwrap();
    assert_eq!(
        authenticate(&*authenticator, &token).await,
        authenticated("acme", SsfReceiverAccess::Read)
    );
    // read once
    assert_eq!(
        authenticate(&*authenticator, &token).await,
        authenticated("acme", SsfReceiverAccess::Read)
    );
    assert_eq!(up.asked().len(), 2, "{:?}", up.asked());
}

#[tokio::test]
async fn receiver_with_a_token_is_known_by_it_with_the_access_it_is_given() {
    let config = config(
        r#"
        issuer = "https://tx.example"
        [receivers.acme]
        access-token = "token-of-acme"
        access = "read"
        [receivers.ops]
        access-token = "token-of-ops"
        "#,
    );
    let authenticator = config
        .authenticator(no_registrations(), Arc::new(Documents::default()))
        .unwrap();
    assert_eq!(
        authenticate(&*authenticator, "token-of-acme").await,
        authenticated("acme", SsfReceiverAccess::Read)
    );
    assert_eq!(
        authenticate(&*authenticator, "token-of-ops").await,
        authenticated("ops", SsfReceiverAccess::Manage)
    );
    assert_eq!(
        authenticate(&*authenticator, "token-of-nobody").await,
        SsfAuthentication::Rejected
    );
    // the token is not shown with the configuration
    assert!(!format!("{config:?}").contains("token-of-acme"));
}

#[test]
fn settings_are_those_of_the_library_unless_the_configuration_says_otherwise() {
    let defaults = config("issuer = \"https://tx.example/\"").to_settings().unwrap();
    let library = easyssf_transmitter::SsfTransmitterSettings::new("https://tx.example");
    assert_eq!(defaults.issuer, "https://tx.example");
    assert_eq!(defaults.events_supported, library.events_supported);
    assert_eq!(defaults.delivery_methods, library.delivery_methods);
    assert_eq!(defaults.outbox, library.outbox);
    assert_eq!(defaults.max_request_size, library.max_request_size);
    assert_eq!(defaults.authorization_schemes, library.authorization_schemes);

    let settings = config(
        r#"
        issuer = "https://tx.example"
        events-supported = ["caep", "RiscAccountDisabled"]
        delivery-methods = ["poll", "poll"]
        profiles = ["ssf-1-0", "sse-caep", "sse-caep"]
        default-subjects = "none"
        subject-management-enabled = false
        authorization-schemes = ["urn:ietf:rfc:6749"]
        max-poll-events = 10
        max-set-size = "32KB"
        min-verification-interval = "2m"
        verify-stream-after-creation = true
        verify-stream-after-creation-delay = "500ms"
        stream-per-delivery-method = true
        inactivity-timeout = "30d"
        inactivity-action = "disable"
        insecure-push-endpoint-urls = ["http://receiver.test/*"]
        public-push-endpoints-only = true

        [endpoints]
        max-request-size = 1024

        [outbox]
        interval = "1s"
        batch-size = 7
        max-attempts = 4
        backoff = ["2s", "10s", "1m"]
        max-retry-after = "10m"
        push-timeout = "3s"
        pending-max-age = "1d"
        delivered-retention = "5m"
        dead-letter-retention = "2d"
        claim-lease = "90s"
        [outbox.poll]
        pending-max-age = "2d"
        delivered-retention = "10m"
        dead-letter-retention = "4d"
        "#,
    )
    .to_settings()
    .unwrap();
    let seconds = Duration::from_secs;
    assert!(settings.events_supported_uris().unwrap().len() > 1);
    assert_eq!(settings.delivery_methods, vec![SsfDeliveryMethod::Poll]);
    assert_eq!(settings.profiles, vec![SsfProfile::Ssf10, SsfProfile::SseCaep]);
    assert_eq!(defaults.profiles, vec![SsfProfile::Ssf10]);
    assert_eq!(settings.default_subjects, SsfDefaultSubjects::None);
    assert!(!settings.subject_management_enabled);
    assert_eq!(settings.authorization_schemes, vec!["urn:ietf:rfc:6749"]);
    assert_eq!(settings.max_poll_events, 10);
    assert_eq!(settings.max_set_size, 32 * 1024);
    assert_eq!(settings.max_request_size, 1024);
    assert_eq!(settings.min_verification_interval, seconds(120));
    assert!(settings.verify_stream_after_creation);
    assert_eq!(settings.verify_stream_after_creation_delay, Duration::from_millis(500));
    assert!(settings.stream_per_delivery_method);
    assert!(settings.public_push_endpoints_only);
    assert_eq!(settings.inactivity_timeout, Some(seconds(30 * 24 * 3600)));
    assert_eq!(settings.inactivity_action, SsfInactivityAction::Disable);
    assert_eq!(settings.insecure_push_endpoint_patterns, vec!["http://receiver.test/*"]);
    assert_eq!(settings.outbox.interval, seconds(1));
    assert_eq!(settings.outbox.batch_size, 7);
    assert_eq!(settings.outbox.max_attempts, 4);
    assert_eq!(settings.outbox.backoff, vec![seconds(2), seconds(10), seconds(60)]);
    assert_eq!(settings.outbox.max_retry_after, seconds(600));
    assert_eq!(settings.outbox.push_timeout, seconds(3));
    assert_eq!(settings.outbox.pending_max_age, seconds(24 * 3600));
    assert_eq!(settings.outbox.delivered_retention, seconds(300));
    assert_eq!(settings.outbox.dead_letter_retention, seconds(2 * 24 * 3600));
    assert_eq!(settings.outbox.claim_lease, seconds(90));
    assert_eq!(settings.outbox.poll.pending_max_age, seconds(2 * 24 * 3600));
    assert_eq!(settings.outbox.poll.delivered_retention, seconds(600));
    assert_eq!(settings.outbox.poll.dead_letter_retention, seconds(4 * 24 * 3600));
    // as the Java library has them: what is fetched waits longer than what is pushed
    assert_eq!(defaults.outbox.claim_lease, seconds(300));
    assert_eq!(defaults.outbox.pending_max_age, seconds(3 * 24 * 3600));
    assert_eq!(defaults.outbox.poll.pending_max_age, seconds(7 * 24 * 3600));
    assert_eq!(defaults.outbox.poll.dead_letter_retention, seconds(14 * 24 * 3600));
    // another instance would take a SET that is still being pushed
    let refused = config("issuer = \"https://tx.example\"\n[outbox]\nclaim-lease = \"10s\"")
        .to_settings()
        .unwrap_err();
    assert!(refused.message().contains("claim lease"), "{refused}");
}

#[tokio::test]
async fn receivers_are_registered_with_what_the_configuration_says_of_them() {
    let config = config(
        r#"
        issuer = "https://tx.example"
        match-subjects-by-origin = true
        profiles = ["ssf-1-0", "sse-caep"]

        [receivers.acme]
        access-token = "token-of-acme"
        profile = "sse-caep"
        events = ["CaepSessionRevoked"]
        delivery-methods = ["push"]
        push-endpoint-urls = ["https://acme.example/*"]
        min-verification-interval = "5m"
        inactivity-timeout = "7d"
        default-stream-status = "paused"
        verify-stream-after-creation = true
        verification-regardless-of-status = true
        trace-propagation = true
        audience = ["https://acme.example"]
        access = "read"

        [receivers.ops]
        issuer-uri = "https://login.example/realms/demo"

        [receivers.audit]
        issuer-uri = "https://login.example/realms/demo"
        client-id = "audit-client"
        "#,
    );
    let registrations = config.registrations().unwrap();
    let names: Vec<&str> = registrations.iter().map(SsfReceiverRegistration::name).collect();
    // the toml crate hands the tables over sorted by their names
    assert_eq!(names, ["acme", "audit", "ops"]);
    let acme = &registrations[0];
    assert_eq!(acme.registered_client_id(), None);
    assert_eq!(acme.registered_events().map(<[String]>::len), Some(1));
    assert_eq!(acme.registered_delivery_methods(), Some(&[SsfDeliveryMethod::Push][..]));
    assert_eq!(acme.registered_push_endpoint_patterns(), ["https://acme.example/*"]);
    assert_eq!(
        acme.registered_min_verification_interval(),
        Some(Duration::from_secs(300))
    );
    assert_eq!(
        acme.registered_inactivity_timeout(),
        Some(Duration::from_secs(7 * 24 * 3600))
    );
    assert_eq!(acme.registered_default_stream_status(), Some(SsfStreamState::Paused));
    assert_eq!(acme.registered_verify_stream_after_creation(), Some(true));
    assert_eq!(acme.registered_verification_regardless_of_status(), Some(true));
    assert_eq!(acme.registered_trace_propagation(), Some(true));
    assert_eq!(registrations[2].registered_trace_propagation(), None);
    assert_eq!(acme.registered_audience(), ["https://acme.example"]);
    assert_eq!(acme.registered_access(), SsfReceiverAccess::Read);
    assert_eq!(acme.registered_profile(), SsfProfile::SseCaep);
    assert_eq!(registrations[2].registered_profile(), SsfProfile::Ssf10);
    // a client of an authorization server is named by its identifier there, its name by default
    assert_eq!(registrations[1].registered_client_id(), Some("audit-client"));
    assert_eq!(registrations[2].registered_client_id(), Some("ops"));
    assert_eq!(registrations[2].registered_events(), None);
    assert_eq!(registrations[2].registered_access(), SsfReceiverAccess::Manage);

    // the transmitter of the configuration knows them, and its endpoints who calls
    let transmitter = config
        .builder(JwtSsfSetSigner::generate())
        .unwrap()
        .http_client(Documents::default())
        .build()
        .unwrap();
    let known = transmitter.receiver_registration("acme").await.unwrap().unwrap();
    assert_eq!(known.registered_access(), SsfReceiverAccess::Read);
    assert!(transmitter.receiver_registration("nobody").await.unwrap().is_none());
    let endpoints = config.endpoints(transmitter, Documents::default()).unwrap();
    let streams = Url::parse("https://tx.example/streams").unwrap();
    let listed = endpoints
        .handle(
            easyssf_transmitter::SsfEndpointRequest::new("GET", streams.clone())
                .with_authorization(Some("Bearer token-of-acme")),
        )
        .await;
    assert_eq!(listed.status, 200);
    // reading is all acme may do
    let created = endpoints
        .handle(
            easyssf_transmitter::SsfEndpointRequest::new("POST", streams)
                .with_authorization(Some("Bearer token-of-acme"))
                .with_body(Some(r#"{"delivery":{"method":"urn:ietf:rfc:8936"}}"#)),
        )
        .await;
    assert_eq!(created.status, 403);
}

#[test]
fn event_families_of_the_application_are_applied_before_a_setting_names_one() {
    let shared: SsfConfig = toml::from_str(
        r#"
        [event-aliases]
        ConfigTestLogin = "https://events.config-test.example/login"

        [event-families]
        config-test-plain = "https://plain.config-test.example/"

        [event-families.config-test]
        namespace = "https://schemas.config-test.example/event-type/"
        event-types = ["workload-disabled", "workload-enabled"]

        [transmitter]
        issuer = "https://tx.example"
        "#,
    )
    .unwrap();
    shared.apply().unwrap();
    let settings = config(
        r#"
        issuer = "https://tx.example"
        events-supported = ["config-test", "ConfigTestLogin"]
        "#,
    )
    .to_settings()
    .unwrap();
    assert_eq!(
        settings.events_supported_uris().unwrap(),
        [
            "https://schemas.config-test.example/event-type/workload-disabled",
            "https://schemas.config-test.example/event-type/workload-enabled",
            "https://events.config-test.example/login",
        ]
    );

    // a built-in alias is not redefined, and it is said where
    let redefined: SsfConfig = toml::from_str(
        r#"
        [event-aliases]
        CaepSessionRevoked = "https://events.config-test.example/revoked"
        "#,
    )
    .unwrap();
    let refused = redefined.apply().unwrap_err();
    assert_eq!(refused.property(), "easyssf.event-aliases.CaepSessionRevoked");
}
