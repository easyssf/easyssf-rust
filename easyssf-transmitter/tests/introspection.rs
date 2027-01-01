//! Receivers whose tokens their authorization server is asked about (RFC 7662). After
//! `IntrospectionSsfReceiverAuthenticatorTests` of the Java library.

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use common::*;
use easyssf_core::BoxError;
use easyssf_core::http::{SsfHttpClient, SsfHttpRequest, SsfHttpResponse};
use easyssf_transmitter::{
    HttpSsfTokenIntrospector, InMemorySsfReceiverRegistrationStore, IntrospectionSsfReceiverAuthenticator,
    SsfAuthentication, SsfAuthenticationRequest, SsfIntrospectionClientAuthentication, SsfReceiverAccess,
    SsfReceiverAuthenticator, SsfReceiverRegistration, SsfTokenIntrospector,
};
use serde_json::{Map, Value, json};
use url::Url;

const AUTHORIZATION_SERVER: &str = "https://login.example/realms/demo";

/// An authorization server that answers as scripted and counts what it was asked.
#[derive(Clone, Default)]
struct Scripted {
    answer: Arc<Mutex<Option<Value>>>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Scripted {
    fn answering(answer: Value) -> Self {
        let scripted = Self::default();
        scripted.answer(Some(answer));
        scripted
    }

    fn answer(&self, answer: Option<Value>) {
        *self.answer.lock().unwrap() = answer;
    }

    fn asked(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
}

#[async_trait]
impl SsfTokenIntrospector for Scripted {
    async fn introspect(&self, token: &str) -> Result<Map<String, Value>, BoxError> {
        self.asked.lock().unwrap().push(token.to_owned());
        match self.answer.lock().unwrap().clone() {
            Some(answer) => Ok(object(answer)),
            None => Err("the authorization server did not answer".into()),
        }
    }
}

fn active(change: impl FnOnce(&mut Map<String, Value>)) -> Value {
    let mut claims = object(json!({
        "active": true, "client_id": "acme-client", "sub": "acme-client", "aud": ISSUER,
        "scope": "ssf.manage", "iss": AUTHORIZATION_SERVER
    }));
    change(&mut claims);
    Value::Object(claims)
}

fn authenticator(server: &Scripted) -> IntrospectionSsfReceiverAuthenticator {
    IntrospectionSsfReceiverAuthenticator::new(AUTHORIZATION_SERVER, [("acme-client", "acme")], server.clone())
}

async fn authenticate(authenticator: &IntrospectionSsfReceiverAuthenticator, authorization: &str) -> SsfAuthentication {
    let url = Url::parse(&format!("{ISSUER}/streams")).unwrap();
    authenticator
        .authenticate(SsfAuthenticationRequest::new(ISSUER, "GET", &url, Some(authorization)))
        .await
}

fn acme(access: SsfReceiverAccess) -> SsfAuthentication {
    SsfAuthentication::Authenticated {
        receiver: "acme".to_owned(),
        access,
    }
}

#[tokio::test]
async fn token_the_authorization_server_does_not_vouch_for_is_refused() {
    let clock = TestClock::new();
    let now = (clock.clock())()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let refused: Vec<(&str, Option<Value>)> = vec![
        // nobody is let in on an answer that did not come
        ("no answer", None),
        ("not active", Some(json!({ "active": false }))),
        (
            "active is no boolean",
            Some(active(|c| drop(c.insert("active".into(), json!("true"))))),
        ),
        (
            "expired",
            Some(active(|c| drop(c.insert("exp".into(), json!(now - 1))))),
        ),
        (
            "exp is no number",
            Some(active(|c| drop(c.insert("exp".into(), json!("tomorrow"))))),
        ),
        (
            "not yet valid",
            Some(active(|c| drop(c.insert("nbf".into(), json!(now + 60))))),
        ),
        (
            "of another issuer",
            Some(active(|c| drop(c.insert("iss".into(), json!("https://evil.example"))))),
        ),
        // an authorization server that leaves aud out gets no receiver in
        ("without audience", Some(active(|c| drop(c.remove("aud"))))),
        (
            "for another resource server",
            Some(active(|c| drop(c.insert("aud".into(), json!("https://api.example"))))),
        ),
        (
            "of a client that is no receiver",
            Some(active(|c| drop(c.insert("client_id".into(), json!("other"))))),
        ),
        ("without a client", Some(active(|c| drop(c.remove("client_id"))))),
        (
            "of a user",
            Some(active(|c| drop(c.insert("sub".into(), json!("alice"))))),
        ),
        (
            "bound to a key",
            Some(active(|c| drop(c.insert("cnf".into(), json!({ "jkt": "thumbprint" }))))),
        ),
    ];
    for (what, answer) in refused {
        let server = Scripted::default();
        server.answer(answer);
        let authenticator = authenticator(&server).with_clock(clock.clock());
        assert_eq!(
            authenticate(&authenticator, "Bearer opaque-token").await,
            SsfAuthentication::Rejected,
            "{what}"
        );
    }
    let server = Scripted::answering(active(|_| {}));
    let authenticator = authenticator(&server);
    let url = Url::parse(&format!("{ISSUER}/streams")).unwrap();
    let none = SsfAuthenticationRequest::new(ISSUER, "GET", &url, None);
    assert_eq!(authenticator.authenticate(none).await, SsfAuthentication::Missing);
    assert_eq!(
        authenticate(&authenticator, "Basic abc").await,
        SsfAuthentication::Rejected
    );
    assert_eq!(server.asked(), 0);
}

#[tokio::test]
async fn jwt_of_another_issuer_is_not_shown_to_the_authorization_server() {
    let server = Scripted::answering(active(|_| {}));
    let authenticator = authenticator(&server);
    let jwt = |issuer: &str| {
        use base64::Engine;
        let encode = |value: Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(value.to_string());
        format!(
            "{}.{}.signature",
            encode(json!({ "alg": "RS256" })),
            encode(json!({ "iss": issuer }))
        )
    };
    // RFC 7662, section 4: a token of another authorization server is none of its business
    let foreign = format!("Bearer {}", jwt("https://other.example"));
    assert_eq!(
        authenticate(&authenticator, &foreign).await,
        SsfAuthentication::Rejected
    );
    assert_eq!(server.asked(), 0);
    let own = format!("Bearer {}", jwt(AUTHORIZATION_SERVER));
    assert_eq!(
        authenticate(&authenticator, &own).await,
        acme(SsfReceiverAccess::Manage)
    );
    // an opaque token says nothing, and is shown
    assert_eq!(
        authenticate(&authenticator, "Bearer opaque").await,
        acme(SsfReceiverAccess::Manage)
    );
    assert_eq!(server.asked(), 2);
}

#[tokio::test]
async fn receiver_is_the_one_named_with_its_client_with_what_its_token_and_its_registration_allow() {
    let server = Scripted::answering(active(|c| {
        c.insert("scope".into(), json!("openid ssf.read"));
    }));
    assert_eq!(
        authenticate(&authenticator(&server), "Bearer t").await,
        acme(SsfReceiverAccess::Read)
    );
    server.answer(Some(active(|_| {})));
    // the less of what the token and the registration allow, found by the name of the receiver
    let registrations = InMemorySsfReceiverRegistrationStore::of(
        ISSUER,
        [SsfReceiverRegistration::builder("acme").access(SsfReceiverAccess::Read)],
    )
    .unwrap();
    let limited = authenticator(&server).with_receiver_registrations(registrations);
    assert_eq!(authenticate(&limited, "Bearer t").await, acme(SsfReceiverAccess::Read));
    // an audience of its own, a token of a user, and what Keycloak calls a client
    server.answer(Some(active(|c| {
        c.insert("aud".into(), json!(["account", "ssf-api"]));
        c.insert("sub".into(), json!("f3a9"));
        c.insert("username".into(), json!("service-account-acme-client"));
    })));
    assert_eq!(
        authenticate(&authenticator(&server), "Bearer t").await,
        SsfAuthentication::Rejected
    );
    let keycloak = authenticator(&server)
        .with_audiences(vec!["ssf-api".to_owned()])
        .with_own_token_claims(vec![(
            "username".into(),
            "service-account-{client_id:lowercase}".into(),
        )]);
    assert_eq!(
        authenticate(&keycloak, "Bearer t").await,
        acme(SsfReceiverAccess::Manage)
    );
    let users = authenticator(&server)
        .with_audiences(vec!["ssf-api".to_owned()])
        .allowing_tokens_of_users();
    assert_eq!(authenticate(&users, "Bearer t").await, acme(SsfReceiverAccess::Manage));
}

#[tokio::test]
async fn answer_is_kept_for_a_while_and_a_revoked_token_refused_after_it() {
    let clock = TestClock::new();
    let server = Scripted::answering(active(|_| {}));
    let asking = authenticator(&server).with_clock(clock.clock());
    for _ in 0..2 {
        assert_eq!(authenticate(&asking, "Bearer t").await, acme(SsfReceiverAccess::Manage));
    }
    // every request is a call, unless answers are kept
    assert_eq!(server.asked(), 2);

    let keeping = authenticator(&server)
        .with_clock(clock.clock())
        .with_cache_duration(Duration::from_secs(30));
    for _ in 0..3 {
        assert_eq!(
            authenticate(&keeping, "Bearer t").await,
            acme(SsfReceiverAccess::Manage)
        );
    }
    assert_eq!(server.asked(), 3);
    // another token is another question
    authenticate(&keeping, "Bearer u").await;
    assert_eq!(server.asked(), 4);
    // revoked: accepted for as long as the answer is kept, and no longer
    server.answer(Some(json!({ "active": false })));
    clock.advance(Duration::from_secs(29));
    assert_eq!(
        authenticate(&keeping, "Bearer t").await,
        acme(SsfReceiverAccess::Manage)
    );
    clock.advance(Duration::from_secs(2));
    assert_eq!(authenticate(&keeping, "Bearer t").await, SsfAuthentication::Rejected);
}

/// An introspection endpoint that records the request and answers that the token is active.
#[derive(Clone, Default)]
struct Endpoint(Arc<Mutex<Vec<SsfHttpRequest>>>, Arc<Mutex<Option<SsfHttpResponse>>>);

#[async_trait]
impl SsfHttpClient for Endpoint {
    async fn execute(&self, request: SsfHttpRequest) -> Result<SsfHttpResponse, BoxError> {
        self.0.lock().unwrap().push(request);
        let scripted = self.1.lock().unwrap().clone();
        Ok(scripted.unwrap_or_else(|| SsfHttpResponse::new(200, r#"{"active":true,"client_id":"acme-client"}"#)))
    }
}

#[tokio::test]
async fn token_is_posted_to_the_introspection_endpoint_as_the_client() {
    let url = Url::parse("https://login.example/realms/demo/introspect").unwrap();
    // the token and the secret of the client go there: over https, and as a client
    let plain = Url::parse("http://login.example/introspect").unwrap();
    assert!(HttpSsfTokenIntrospector::new(plain, "ssf", "s3cret", Endpoint::default(), &[]).is_err());
    assert!(HttpSsfTokenIntrospector::new(url.clone(), "ssf", " ", Endpoint::default(), &[]).is_err());

    let endpoint = Endpoint::default();
    let basic = HttpSsfTokenIntrospector::new(url.clone(), "ssf tx", "s3:cret", endpoint.clone(), &[]).unwrap();
    let claims = basic.introspect("a token+/=").await.unwrap();
    assert_eq!(claims["active"], true);
    let request = endpoint.0.lock().unwrap().remove(0);
    assert_eq!(request.method, "POST");
    assert_eq!(
        request.body.as_deref(),
        Some("token=a+token%2B%2F%3D&token_type_hint=access_token")
    );
    // RFC 6749, section 2.3.1: both are form-encoded before they are joined
    use base64::Engine;
    let credentials = base64::engine::general_purpose::STANDARD.encode("ssf+tx:s3%3Acret");
    assert_eq!(
        request.header("Authorization"),
        Some(format!("Basic {credentials}").as_str())
    );

    let post = HttpSsfTokenIntrospector::new(url.clone(), "ssf", "s3cret", endpoint.clone(), &[])
        .unwrap()
        .with_authentication(SsfIntrospectionClientAuthentication::Post);
    post.introspect("t").await.unwrap();
    let request = endpoint.0.lock().unwrap().remove(0);
    assert_eq!(request.header("Authorization"), None);
    assert!(request.body.unwrap().ends_with("&client_id=ssf&client_secret=s3cret"));

    // everything but 200 with a JSON object is a fault of the call
    for answer in [SsfHttpResponse::new(401, "{}"), SsfHttpResponse::new(200, "[]")] {
        *endpoint.1.lock().unwrap() = Some(answer);
        assert!(basic.introspect("t").await.is_err());
    }
}

const LONG_SECRET: &str = "0123456789abcdef0123456789abcdef";

#[tokio::test]
async fn client_assertion_needs_a_secret_that_is_long_enough_and_an_audience() {
    let url = Url::parse("https://login.example/realms/demo/introspect").unwrap();
    // RFC 7518, section 3.2
    let short = HttpSsfTokenIntrospector::new(url.clone(), "transmitter", "s3cret", Endpoint::default(), &[])
        .unwrap()
        .with_client_assertion(AUTHORIZATION_SERVER)
        .err()
        .expect("a secret that is too short to sign with");
    // and the secret is not what says so
    assert!(!short.contains("s3cret"), "{short}");
    for audience in ["", " "] {
        assert!(
            HttpSsfTokenIntrospector::new(url.clone(), "transmitter", LONG_SECRET, Endpoint::default(), &[])
                .unwrap()
                .with_client_assertion(audience)
                .is_err()
        );
    }
    // said without the audience: nothing is sent, and no secret either
    let endpoint = Endpoint::default();
    let unnamed = HttpSsfTokenIntrospector::new(url, "transmitter", LONG_SECRET, endpoint.clone(), &[])
        .unwrap()
        .with_authentication(SsfIntrospectionClientAuthentication::Jwt);
    assert!(unnamed.introspect("opaque").await.is_err());
    assert!(endpoint.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn client_authenticates_with_an_assertion_signed_with_its_secret_where_that_is_its_way() {
    let url = Url::parse("https://login.example/realms/demo/introspect").unwrap();
    let endpoint = Endpoint::default();
    let clock = TestClock::new();
    let introspector = HttpSsfTokenIntrospector::new(url, "transmitter", LONG_SECRET, endpoint.clone(), &[])
        .unwrap()
        .with_client_assertion(AUTHORIZATION_SERVER)
        .unwrap()
        .with_clock(clock.clock());
    introspector.introspect("opaque").await.unwrap();
    introspector.introspect("opaque").await.unwrap();
    let requests = endpoint.0.lock().unwrap().clone();
    let request = &requests[0];
    assert_eq!(request.header("Authorization"), None);
    let body = request.body.as_deref().unwrap();
    // the secret signs and is not sent
    assert!(
        !body.contains(LONG_SECRET) && !body.contains("client_secret="),
        "{body}"
    );
    let form = |request: &SsfHttpRequest| -> std::collections::HashMap<String, String> {
        url::form_urlencoded::parse(request.body.as_deref().unwrap().as_bytes())
            .into_owned()
            .collect()
    };
    let sent = form(request);
    assert_eq!(sent["token"], "opaque");
    assert_eq!(
        sent["client_assertion_type"],
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    );
    let mut validation = jsonwebtoken::Validation::new(jsonwebtoken::Algorithm::HS256);
    validation.set_audience(&[AUTHORIZATION_SERVER]);
    validation.validate_exp = false;
    let assertion = |form: &std::collections::HashMap<String, String>| {
        jsonwebtoken::decode::<Map<String, Value>>(
            &form["client_assertion"],
            &jsonwebtoken::DecodingKey::from_secret(LONG_SECRET.as_bytes()).unwrap(),
            &validation,
        )
        .expect("an assertion signed with the secret")
        .claims
    };
    // RFC 7523, section 3
    let claims = assertion(&sent);
    assert_eq!(claims["iss"], "transmitter");
    assert_eq!(claims["sub"], "transmitter");
    assert_eq!(claims["aud"], AUTHORIZATION_SERVER);
    let now = (clock.clock())()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert_eq!(claims["iat"], now);
    assert_eq!(claims["exp"], now + 60);
    // for one use
    let jti = claims["jti"].as_str().unwrap();
    assert!(!jti.is_empty());
    assert_ne!(jti, assertion(&form(&requests[1]))["jti"].as_str().unwrap());
}

#[tokio::test]
async fn scopes_and_the_members_of_the_client_are_the_ones_that_are_named() {
    let server = Scripted::answering(active(|_| {}));
    assert!(authenticator(&server).with_scopes("ssf.manage", " ").is_err());
    let named = authenticator(&server)
        .with_scopes("signals:admin", "signals:read")
        .unwrap()
        .with_client_id_claims(vec!["cid".to_owned()]);
    // the client under a member that is not named
    assert_eq!(authenticate(&named, "Bearer opaque").await, SsfAuthentication::Rejected);
    // the scopes of the default allow nothing
    server.answer(Some(active(|c| {
        c.remove("client_id");
        c.insert("cid".into(), json!("acme-client"));
    })));
    assert_eq!(
        authenticate(&named, "Bearer opaque").await,
        acme(SsfReceiverAccess::None)
    );
    server.answer(Some(active(|c| {
        c.remove("client_id");
        c.insert("cid".into(), json!("acme-client"));
        c.insert("scope".into(), json!("signals:read"));
    })));
    assert_eq!(
        authenticate(&named, "Bearer opaque").await,
        acme(SsfReceiverAccess::Read)
    );
}
