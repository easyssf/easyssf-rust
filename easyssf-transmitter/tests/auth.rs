//! Receivers that are OAuth 2.0 clients: JWT access tokens (RFC 9068) and the metadata of their
//! authorization server (RFC 8414). After `SsfReceiverAuthenticatorTests` and the tests of
//! `auth.oauth2` of the Java library.

mod common;

use std::time::{SystemTime, UNIX_EPOCH};

use common::*;
use easyssf_core::http::SsfHttpResponse;
use easyssf_test::{TestCurve, TestSigningKey, TestTransmitter};
use easyssf_transmitter::{
    JwtSsfReceiverAuthenticator, SsfAuthentication, SsfAuthenticationRequest, SsfAuthorizationServerMetadata,
    SsfReceiverAccess, SsfReceiverAuthenticator, SsfTransmitterEndpoints,
};
use jsonwebtoken::jwk::JwkSet;
use serde_json::{Map, Value, json};
use url::Url;

const AUTHORIZATION_SERVER: &str = "https://login.example/realms/demo";

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()
}

fn claims(change: impl FnOnce(&mut Map<String, Value>)) -> Map<String, Value> {
    let mut claims = object(json!({
        "iss": AUTHORIZATION_SERVER, "sub": "receiver-client", "client_id": "receiver-client",
        "aud": ISSUER, "iat": now(), "exp": now() + 300, "jti": "t-1", "scope": "openid ssf.manage"
    }));
    change(&mut claims);
    claims
}

fn keys(key: &TestSigningKey) -> JwkSet {
    serde_json::from_value(json!({ "keys": [key.public_jwk()] })).unwrap()
}

fn token(key: &TestSigningKey, claims: &Map<String, Value>) -> String {
    TestTransmitter::sign(key, Some("at+jwt"), claims)
}

async fn authenticate(authenticator: &JwtSsfReceiverAuthenticator, token: &str) -> SsfAuthentication {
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

fn authenticated(access: SsfReceiverAccess) -> SsfAuthentication {
    SsfAuthentication::Authenticated {
        receiver: "receiver-client".to_owned(),
        access,
    }
}

/// RFC 9068, section 4: the resource server is among the audiences of an access token. Nobody
/// has to say so: the transmitter that is called is what a token has to be for.
#[tokio::test]
async fn token_for_another_resource_server_is_refused_where_no_audience_is_named() {
    let key = TestSigningKey::generate_ec(TestCurve::P384, "as-key");
    let authenticator = JwtSsfReceiverAuthenticator::new(AUTHORIZATION_SERVER, keys(&key));
    for (what, change) in [
        ("for another resource server", Some(json!("https://api.example"))),
        ("for several others", Some(json!(["https://api.example", "account"]))),
        ("for none", None),
    ] {
        let token = token(
            &key,
            &claims(|c| match change {
                Some(audience) => drop(c.insert("aud".into(), audience)),
                None => drop(c.remove("aud")),
            }),
        );
        assert_eq!(
            authenticate(&authenticator, &token).await,
            SsfAuthentication::Rejected,
            "{what}"
        );
    }
    // the transmitter among others, and the audiences that are named instead of it
    let among = token(
        &key,
        &claims(|c| drop(c.insert("aud".into(), json!(["account", ISSUER])))),
    );
    assert_eq!(
        authenticate(&authenticator, &among).await,
        authenticated(SsfReceiverAccess::Manage)
    );
    let named = JwtSsfReceiverAuthenticator::new(AUTHORIZATION_SERVER, keys(&key))
        .with_audiences(vec!["ssf-api".to_owned(), "other-api".to_owned()]);
    let for_the_transmitter = token(&key, &claims(|_| {}));
    assert_eq!(
        authenticate(&named, &for_the_transmitter).await,
        SsfAuthentication::Rejected
    );
    let for_a_named = token(&key, &claims(|c| drop(c.insert("aud".into(), json!("ssf-api")))));
    assert_eq!(
        authenticate(&named, &for_a_named).await,
        authenticated(SsfReceiverAccess::Manage)
    );
}

#[tokio::test]
async fn token_that_is_not_one_of_the_authorization_server_for_the_client_itself_is_refused() {
    let key = TestSigningKey::generate_ec(TestCurve::P384, "as-key");
    let other = TestSigningKey::generate_ec(TestCurve::P384, "as-key");
    let authenticator = JwtSsfReceiverAuthenticator::new(AUTHORIZATION_SERVER, keys(&key)).with_audience(ISSUER);
    let refused: Vec<(&str, String)> = vec![
        // RFC 9068, section 2.2: exp is required
        (
            "without exp",
            token(
                &key,
                &claims(|c| {
                    c.remove("exp");
                }),
            ),
        ),
        (
            "expired",
            token(
                &key,
                &claims(|c| {
                    c.insert("exp".into(), json!(now() - 600));
                }),
            ),
        ),
        (
            "not yet valid",
            token(
                &key,
                &claims(|c| {
                    c.insert("nbf".into(), json!(now() + 600));
                }),
            ),
        ),
        (
            "of another issuer",
            token(
                &key,
                &claims(|c| {
                    c.insert("iss".into(), json!("https://evil.example"));
                }),
            ),
        ),
        (
            "without issuer",
            token(
                &key,
                &claims(|c| {
                    c.remove("iss");
                }),
            ),
        ),
        ("signed with another key", token(&other, &claims(|_| {}))),
        (
            "for another resource",
            token(
                &key,
                &claims(|c| {
                    c.insert("aud".into(), json!("https://api.example"));
                }),
            ),
        ),
        (
            "without audience",
            token(
                &key,
                &claims(|c| {
                    c.remove("aud");
                }),
            ),
        ),
        (
            "without a client",
            token(
                &key,
                &claims(|c| {
                    c.remove("client_id");
                }),
            ),
        ),
        // a token a client got on behalf of a user
        (
            "of a user",
            token(
                &key,
                &claims(|c| {
                    c.insert("sub".into(), json!("alice"));
                }),
            ),
        ),
        // bound to a certificate or a key: whether its holder presents it cannot be told
        (
            "bound to a certificate",
            token(
                &key,
                &claims(|c| {
                    c.insert("cnf".into(), json!({ "x5t#S256": "abc" }));
                }),
            ),
        ),
        (
            "bound to a key",
            token(
                &key,
                &claims(|c| {
                    c.insert("cnf".into(), json!({ "jkt": "abc" }));
                }),
            ),
        ),
        // another type than an access token: an ID token, a SET
        (
            "typed as a SET",
            TestTransmitter::sign(&key, Some("secevent+jwt"), &claims(|_| {})),
        ),
        (
            "typed as an ID token",
            TestTransmitter::sign(&key, Some("id_token+jwt"), &claims(|_| {})),
        ),
        ("unsigned", TestTransmitter::unsigned(&claims(|_| {}))),
        ("no JWT", "opaque-token".to_owned()),
    ];
    for (what, token) in refused {
        assert_eq!(
            authenticate(&authenticator, &token).await,
            SsfAuthentication::Rejected,
            "{what}"
        );
    }
    let url = Url::parse(&format!("{ISSUER}/streams")).unwrap();
    let request = |authorization| SsfAuthenticationRequest::new(ISSUER, "GET", &url, authorization);
    assert_eq!(
        authenticator.authenticate(request(None)).await,
        SsfAuthentication::Missing
    );
    assert_eq!(
        authenticator.authenticate(request(Some("Basic abc"))).await,
        SsfAuthentication::Rejected
    );
    // a symmetric algorithm with the public key as its secret
    let confused = jsonwebtoken::encode(
        &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256),
        &claims(|_| {}),
        &jsonwebtoken::EncodingKey::from_secret(key.public_jwk().to_string().as_bytes()).unwrap(),
    )
    .unwrap();
    assert_eq!(
        authenticate(&authenticator, &confused).await,
        SsfAuthentication::Rejected
    );
}

#[tokio::test]
async fn access_follows_from_the_scopes_of_the_token() {
    let key = TestSigningKey::generate_ec(TestCurve::P384, "as-key");
    let authenticator = JwtSsfReceiverAuthenticator::new(AUTHORIZATION_SERVER, keys(&key));
    let with_scope = |scope: Value| {
        token(
            &key,
            &claims(|c| {
                c.insert("scope".into(), scope);
            }),
        )
    };
    assert_eq!(
        authenticate(&authenticator, &with_scope(json!("ssf.read ssf.manage"))).await,
        authenticated(SsfReceiverAccess::Manage)
    );
    assert_eq!(
        authenticate(&authenticator, &with_scope(json!("ssf.read"))).await,
        authenticated(SsfReceiverAccess::Read)
    );
    // a good token that is not for the transmitter
    assert_eq!(
        authenticate(&authenticator, &with_scope(json!("openid profile"))).await,
        authenticated(SsfReceiverAccess::None)
    );
    assert_eq!(
        authenticate(&authenticator, &with_scope(json!("ssf.managex"))).await,
        authenticated(SsfReceiverAccess::None)
    );
    // scopes as an array, and under scp
    let scp = token(
        &key,
        &claims(|c| {
            c.remove("scope");
            c.insert("scp".into(), json!(["ssf.read"]));
        }),
    );
    assert_eq!(
        authenticate(&authenticator, &scp).await,
        authenticated(SsfReceiverAccess::Read)
    );
    // typed as RFC 9068 has it, with the media type, and as older authorization servers do
    for typ in [Some("at+jwt"), Some("application/at+jwt"), Some("JWT"), None] {
        let typed = TestTransmitter::sign(&key, typ, &claims(|_| {}));
        assert_eq!(
            authenticate(&authenticator, &typed).await,
            authenticated(SsfReceiverAccess::Manage),
            "{typ:?}"
        );
    }
    // the client by azp, and a token of a user where those are taken
    let azp = token(
        &key,
        &claims(|c| {
            c.remove("client_id");
            c.insert("azp".into(), json!("receiver-client"));
        }),
    );
    assert_eq!(
        authenticate(&authenticator, &azp).await,
        authenticated(SsfReceiverAccess::Manage)
    );
    let of_a_user = token(
        &key,
        &claims(|c| {
            c.insert("sub".into(), json!("alice"));
        }),
    );
    let lenient = JwtSsfReceiverAuthenticator::new(AUTHORIZATION_SERVER, keys(&key)).allowing_tokens_of_users();
    assert_eq!(
        authenticate(&lenient, &of_a_user).await,
        authenticated(SsfReceiverAccess::Manage)
    );
    // Keycloak names a service account by its preferred_username
    let keycloak = JwtSsfReceiverAuthenticator::new(AUTHORIZATION_SERVER, keys(&key)).with_own_token_claims(vec![(
        "preferred_username".to_owned(),
        "service-account-{client_id:lowercase}".to_owned(),
    )]);
    let service_account = token(
        &key,
        &claims(|c| {
            c.insert("sub".into(), json!("f3a9"));
            c.insert("client_id".into(), json!("Receiver-Client"));
            c.insert("preferred_username".into(), json!("service-account-receiver-client"));
        }),
    );
    assert_eq!(
        authenticate(&keycloak, &service_account).await,
        SsfAuthentication::Authenticated {
            receiver: "Receiver-Client".to_owned(),
            access: SsfReceiverAccess::Manage
        }
    );
    assert_eq!(authenticate(&keycloak, &of_a_user).await, SsfAuthentication::Rejected);
}

#[tokio::test]
async fn receiver_manages_its_stream_with_an_access_token() {
    let key = TestSigningKey::generate_ec(TestCurve::P384, "as-key");
    let transmitter = transmitter();
    let endpoints = SsfTransmitterEndpoints::new(
        transmitter.clone(),
        JwtSsfReceiverAuthenticator::new(AUTHORIZATION_SERVER, keys(&key)).with_audience(ISSUER),
    );
    let manage = format!("Bearer {}", token(&key, &claims(|_| {})));
    let read = format!(
        "Bearer {}",
        token(
            &key,
            &claims(|c| {
                c.insert("scope".into(), json!("ssf.read"));
            })
        )
    );
    let none = format!(
        "Bearer {}",
        token(
            &key,
            &claims(|c| {
                c.insert("scope".into(), json!("openid"));
            })
        )
    );
    let stream = json!({ "delivery": poll_delivery() });
    assert_eq!(
        call_as(&endpoints, Some(&none), "GET", "/streams", None).await.status,
        403
    );
    assert_eq!(
        call_as(&endpoints, Some(&read), "POST", "/streams", Some(stream.clone()))
            .await
            .status,
        403
    );
    let created = call_as(&endpoints, Some(&manage), "POST", "/streams", Some(stream)).await;
    assert_eq!(created.status, 201);
    // the receiver is the client of the token
    assert_eq!(
        transmitter.event_streams().await.unwrap()[0].receiver(),
        "receiver-client"
    );
    assert_eq!(
        json_of(&call_as(&endpoints, Some(&read), "GET", "/streams", None).await)
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[tokio::test]
async fn keys_of_the_authorization_server_are_read_where_that_is_allowed_only() {
    let key = TestSigningKey::generate_ec(TestCurve::P384, "as-key");
    let keys_at = |url: &str| {
        JwtSsfReceiverAuthenticator::with_jwk_set_uri(
            AUTHORIZATION_SERVER,
            Url::parse(url).unwrap(),
            PushReceiver::default().respond(SsfHttpResponse::new(
                200,
                json!({ "keys": [key.public_jwk()] }).to_string(),
            )),
            &["http://keycloak:8080/*".to_owned()],
        )
    };
    assert!(keys_at("http://login.example/keys").is_err());
    assert!(keys_at("ftp://login.example/keys").is_err());
    assert!(keys_at("http://keycloak:8081/keys").is_err());
    // https, this machine, and what is allowed for development
    for allowed in [
        "https://login.example/keys",
        "http://localhost:8080/keys",
        "http://keycloak:8080/realms/demo/keys",
    ] {
        let authenticator = keys_at(allowed).unwrap();
        assert_eq!(
            authenticate(&authenticator, &token(&key, &claims(|_| {}))).await,
            authenticated(SsfReceiverAccess::Manage),
            "{allowed}"
        );
    }
    // an authorization server that is away: the token is not taken
    let away = JwtSsfReceiverAuthenticator::with_jwk_set_uri(
        AUTHORIZATION_SERVER,
        Url::parse("https://login.example/keys").unwrap(),
        PushReceiver::default(),
        &[],
    )
    .unwrap();
    assert_eq!(
        authenticate(&away, &token(&key, &claims(|_| {}))).await,
        SsfAuthentication::Rejected
    );
}

/// RFC 8414, section 2: the issuer is a URL with a host and without query and fragment, which is
/// checked before any URL is made of it.
#[test]
fn issuer_that_is_no_url_of_an_authorization_server_is_refused_before_a_url_is_made_of_it() {
    for issuer in [
        "https:/login.example/realm",
        "https:///realm",
        "https://",
        "https://login.example/realm?tenant=a",
        "https://login.example/realm#x",
        "ftp://login.example/realm",
        "login.example/realm",
        "",
    ] {
        assert!(
            SsfAuthorizationServerMetadata::check_issuer(issuer).is_err(),
            "{issuer}"
        );
        assert!(SsfAuthorizationServerMetadata::locations(issuer).is_err(), "{issuer}");
    }
    assert_eq!(
        SsfAuthorizationServerMetadata::locations("https://login.example/realms/demo").unwrap(),
        [
            "https://login.example/realms/demo/.well-known/openid-configuration",
            "https://login.example/.well-known/openid-configuration/realms/demo",
            "https://login.example/.well-known/oauth-authorization-server/realms/demo",
        ]
    );
    assert_eq!(
        SsfAuthorizationServerMetadata::locations("https://login.example/").unwrap(),
        [
            "https://login.example/.well-known/openid-configuration",
            "https://login.example/.well-known/oauth-authorization-server",
        ]
    );
}

#[tokio::test]
async fn metadata_of_an_authorization_server_is_read_over_https_or_where_it_is_allowed() {
    let metadata = |issuer: &str, jwks_uri: &str| {
        PushReceiver::default().respond(SsfHttpResponse::new(
            200,
            json!({ "issuer": issuer, "jwks_uri": jwks_uri }).to_string(),
        ))
    };
    // refused before anything is called: plain http to a host that is not named
    let http = metadata("http://login.example/realm", "http://login.example/keys");
    let error = SsfAuthorizationServerMetadata::jwk_set_uri("http://login.example/realm", &http, &[])
        .await
        .unwrap_err();
    assert!(error.contains("not https"), "{error}");
    assert_eq!(http.pushed(), 0);
    // the metadata of another issuer
    let other = metadata("https://evil.example", "https://evil.example/keys");
    assert!(
        SsfAuthorizationServerMetadata::jwk_set_uri(AUTHORIZATION_SERVER, &other, &[])
            .await
            .is_err()
    );
    // a jwks_uri that may not be called, whatever the metadata says
    for keys in [
        "http://login.example/keys",
        "http://169.254.169.254/latest",
        "file:///etc/passwd",
        "not a url",
    ] {
        let pointing = metadata(AUTHORIZATION_SERVER, keys);
        let error = SsfAuthorizationServerMetadata::jwk_set_uri(AUTHORIZATION_SERVER, &pointing, &[])
            .await
            .unwrap_err();
        assert!(error.contains("jwks_uri"), "{keys}: {error}");
    }
    // nothing answers
    assert!(
        SsfAuthorizationServerMetadata::jwk_set_uri(AUTHORIZATION_SERVER, &PushReceiver::default(), &[])
            .await
            .is_err()
    );

    let good = metadata(AUTHORIZATION_SERVER, "https://login.example/realms/demo/keys");
    let keys = SsfAuthorizationServerMetadata::jwk_set_uri(AUTHORIZATION_SERVER, &good, &[])
        .await
        .unwrap();
    assert_eq!(keys.as_str(), "https://login.example/realms/demo/keys");
    assert_eq!(
        good.requests()[0].url.as_str(),
        "https://login.example/realms/demo/.well-known/openid-configuration"
    );
    // for development: the metadata URLs are asked about, not the issuer, so that an issuer
    // without a path fits a pattern for what is below it
    let allowed = ["http://keycloak:8080/*".to_owned()];
    let development = metadata("http://keycloak:8080", "http://keycloak:8080/keys");
    assert!(
        SsfAuthorizationServerMetadata::jwk_set_uri("http://keycloak:8080", &development, &allowed)
            .await
            .is_ok()
    );
}

/// An authorization server names its scopes and the client of its tokens in its own way: what
/// the default reads is not read then.
#[tokio::test]
async fn scopes_and_the_claims_of_the_client_are_the_ones_that_are_named() {
    let key = TestSigningKey::generate_ec(TestCurve::P384, "as-key");
    assert!(
        JwtSsfReceiverAuthenticator::new(AUTHORIZATION_SERVER, keys(&key))
            .with_scopes("", "ssf.read")
            .is_err()
    );
    assert!(
        JwtSsfReceiverAuthenticator::new(AUTHORIZATION_SERVER, keys(&key))
            .with_scopes("ssf.manage", "ssf.read ssf.poll")
            .is_err()
    );
    let authenticator = JwtSsfReceiverAuthenticator::new(AUTHORIZATION_SERVER, keys(&key))
        .with_scopes("signals:admin", "signals:read")
        .unwrap()
        .with_client_id_claims(vec!["cid".to_owned(), "appid".to_owned()]);
    // the client is not read from a claim that is not named
    assert_eq!(
        authenticate(&authenticator, &token(&key, &claims(|_| {}))).await,
        SsfAuthentication::Rejected
    );
    let of = |scope: &str, client_claim: &str| {
        token(
            &key,
            &claims(|c| {
                c.remove("client_id");
                c.insert(client_claim.into(), json!("receiver-client"));
                c.insert("scope".into(), json!(scope));
            }),
        )
    };
    // the scopes of the default allow nothing
    assert_eq!(
        authenticate(&authenticator, &of("ssf.manage ssf.read", "cid")).await,
        authenticated(SsfReceiverAccess::None)
    );
    assert_eq!(
        authenticate(&authenticator, &of("signals:read", "appid")).await,
        authenticated(SsfReceiverAccess::Read)
    );
    assert_eq!(
        authenticate(&authenticator, &of("signals:admin signals:read", "cid")).await,
        authenticated(SsfReceiverAccess::Manage)
    );
    // the first that is there, and one that is blank is not there
    let both = token(
        &key,
        &claims(|c| {
            c.remove("client_id");
            c.insert("cid".into(), json!(" "));
            c.insert("appid".into(), json!("receiver-client"));
            c.insert("scope".into(), json!("signals:admin"));
        }),
    );
    assert_eq!(
        authenticate(&authenticator, &both).await,
        authenticated(SsfReceiverAccess::Manage)
    );
    // no claims named: the default
    let default = JwtSsfReceiverAuthenticator::new(AUTHORIZATION_SERVER, keys(&key)).with_client_id_claims(Vec::new());
    assert_eq!(
        authenticate(&default, &token(&key, &claims(|_| {}))).await,
        authenticated(SsfReceiverAccess::Manage)
    );
}
