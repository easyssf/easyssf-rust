//! The configured receiver: `SsfReceiverOptionsValidator`, `SsfTransmitterFactory` and the
//! hosting integration tests of the .NET port.

mod common;

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use common::Recorder;
use easyssf_receiver::SsfReceiver;
use easyssf_receiver::config::{
    SsfClientAuthenticationMethod, SsfConfig, SsfDeliveryMethodConfig, SsfEventFamilyConfig, SsfPushEndpoints,
    SsfReceiverConfig, SsfStreamManagement,
};
use easyssf_receiver::event::for_event;
use easyssf_receiver::receiver::{SsfHealthStatus, SsfPushEndpoint};
use easyssf_receiver::revocation::{SsfTokenClaims, SsfTokenRevocationStore};
use easyssf_test::subjects::{complex, iss_sub, opaque};
use easyssf_test::{MetadataLocation, TestTransmitter, eventually};
use serde_json::json;

fn push_config(transmitter: &TestTransmitter) -> SsfReceiverConfig {
    toml::from_str(&format!(
        r#"
        transmitter-issuer = "{}"
        expected-audience = "{}"
        [push]
        expected-auth-header = "Bearer s3cr3t"
        "#,
        transmitter.issuer(),
        TestTransmitter::AUDIENCE
    ))
    .unwrap()
}

#[test]
fn config_parses_toml_with_defaults_and_kebab_case_keys() {
    let config: SsfReceiverConfig = toml::from_str(
        r#"
        transmitter-issuer = "https://idp.example/realms/demo"
        delivery-method = "poll"
        event-aliases = { AcmeLoginCfg = "https://events.acme.example/login" }
        [oauth2]
        token-uri = "https://idp.example/token"
        client-id = "app"
        client-secret = "secret"
        scopes = ["ssf.read"]
        client-authentication-method = "post"
        [stream]
        management = "receiver"
        events-requested = ["CaepSessionRevoked"]
        [poll]
        interval = "10s"
        long-polling = true
        [poll.rate-limit]
        fallback-backoff = "2m"
        [set-validation]
        accepted-algorithms = ["RS256", "PS256"]
        subject-compatibility = "legacy"
        [dedup]
        lease = "90s"
        [revocation]
        ttl = "48h"
        [transmitters.okta]
        transmitter-issuer = "https://okta.example"
        expected-audience = "app"
        "#,
    )
    .unwrap();
    assert_eq!(config.transmitter.delivery_method, SsfDeliveryMethodConfig::Poll);
    assert_eq!(config.transmitter.oauth2.scopes, ["ssf.read"]);
    assert_eq!(config.transmitter.stream.management, SsfStreamManagement::Receiver);
    assert_eq!(config.transmitter.poll.interval, Duration::from_secs(10));
    assert!(config.transmitter.poll.long_polling);
    assert_eq!(
        config.transmitter.poll.long_polling_hold,
        Duration::from_secs(30),
        "default"
    );
    assert_eq!(
        config.transmitter.poll.rate_limit.fallback_backoff,
        Some(Duration::from_secs(120))
    );
    assert_eq!(
        config.transmitter.set_validation.effective_accepted_algorithms(),
        ["RS256", "PS256"]
    );
    assert_eq!(config.dedup.lease, Duration::from_secs(90));
    assert_eq!(config.revocation.ttl, Duration::from_secs(48 * 3600));
    assert_eq!(config.transmitter.push.endpoint_path, "/ssf/push");
    assert_eq!(
        config.transmitters["okta"].transmitter_issuer.as_deref(),
        Some("https://okta.example")
    );
    assert_eq!(config.configured_transmitters().unwrap().len(), 2);
    config.validate().unwrap();
    assert_eq!(
        easyssf_core::event_types::resolve("AcmeLoginCfg"),
        "https://events.acme.example/login"
    );
}

#[test]
fn response_size_for_calls_to_the_transmitter_is_configurable() {
    assert_eq!(
        SsfReceiverConfig::default().http.max_response_size,
        easyssf_receiver::http::SsfHttpResponse::DEFAULT_MAX_BODY_SIZE
    );
    let config: SsfReceiverConfig = toml::from_str(
        r#"
        transmitter-issuer = "https://idp.example"
        expected-audience = "app"
        [http]
        max-response-size = 1048576
        "#,
    )
    .unwrap();
    assert_eq!(config.http.max_response_size, 1024 * 1024);
    config.validate().unwrap();

    let mut config = config;
    config.http.max_response_size = 0;
    assert!(
        config
            .validate()
            .unwrap_err()
            .to_string()
            .contains("http.max-response-size")
    );
}

#[test]
fn poll_endpoint_without_tls_is_refused_unless_insecure_http_is_allowed() {
    let mut config = SsfReceiverConfig::for_transmitter("https://idp.example");
    config.transmitter.delivery_method = SsfDeliveryMethodConfig::Poll;
    config.transmitter.expected_audience = Some("a".into());
    config.transmitter.poll.endpoint_url = Some(url::Url::parse("http://idp.example/poll").unwrap());
    let failures = config.validate().unwrap_err().to_string();
    assert!(
        failures.contains("poll.endpoint-url") && failures.contains("must use https"),
        "{failures}"
    );

    config.transmitter.poll.endpoint_url = Some(url::Url::parse("http://localhost:8080/poll").unwrap());
    config.validate().unwrap();
    config.transmitter.poll.endpoint_url = Some(url::Url::parse("http://idp.example/poll").unwrap());
    config.transmitter.allow_insecure_http = true;
    config.validate().unwrap();
}

#[test]
fn validation_reports_every_failure() {
    let config: SsfReceiverConfig = toml::from_str(
        r#"
        transmitter-issuer = "http://idp.example"
        [push]
        endpoint-path = "ssf"
        [dedup]
        capacity = 0
        [transmitters.default]
        transmitter-issuer = "https://x.example"
        "#,
    )
    .unwrap();
    let error = config.validate().unwrap_err();
    let text = error.to_string();
    assert!(text.contains("transmitters.default"), "{text}");
    let config: SsfReceiverConfig = toml::from_str(
        r#"
        transmitter-issuer = "http://idp.example"
        [push]
        endpoint-path = "ssf"
        [dedup]
        capacity = 0
        [oauth2]
        token-uri = "https://idp.example/token"
        [set-validation]
        accepted-algorithms = ["HS256"]
        "#,
    )
    .unwrap();
    let failures = config.validate().unwrap_err();
    let failures = failures.failures();
    assert!(
        failures
            .iter()
            .any(|f| f.contains("transmitter-issuer") && f.contains("https")),
        "{failures:?}"
    );
    assert!(failures.iter().any(|f| f.contains("expected-audience")), "{failures:?}");
    assert!(failures.iter().any(|f| f.contains("oauth2.client-id")), "{failures:?}");
    assert!(
        failures.iter().any(|f| f.contains("accepted-algorithms")),
        "{failures:?}"
    );
    assert!(
        failures.iter().any(|f| f.contains("push.endpoint-path")),
        "{failures:?}"
    );
    assert!(failures.iter().any(|f| f.contains("dedup")), "{failures:?}");
    // nothing configured
    assert!(
        SsfReceiverConfig::default()
            .validate()
            .unwrap_err()
            .to_string()
            .contains("transmitter-issuer")
    );
    // disabled: anything goes
    let disabled = SsfReceiverConfig {
        enabled: false,
        ..SsfReceiverConfig::default()
    };
    disabled.validate().unwrap();
    // poll without an endpoint
    let mut poll = SsfReceiverConfig::for_transmitter("https://idp.example");
    poll.transmitter.delivery_method = SsfDeliveryMethodConfig::Poll;
    poll.transmitter.expected_audience = Some("a".into());
    assert!(poll.validate().unwrap_err().to_string().contains("poll.endpoint-url"));
    // a managed push stream needs the delivery endpoint
    let mut managed = SsfReceiverConfig::for_transmitter("https://idp.example");
    managed.transmitter.stream.management = SsfStreamManagement::Receiver;
    assert!(
        managed
            .validate()
            .unwrap_err()
            .to_string()
            .contains("push.delivery-endpoint-url")
    );
    // nothing of SSF logs in with a password in a URL: an issuer names a transmitter, and a push
    // is authorized with the authorization_header of the stream (SSF 1.0, section 6.1.1)
    let with_password = SsfReceiverConfig::for_transmitter("https://user:pw0rd@idp.example");
    let refused = with_password.validate().unwrap_err().to_string();
    assert!(
        refused.contains("transmitter-issuer: Transmitter issuer must not have user information"),
        "{refused}"
    );
    assert!(
        !refused.contains("pw0rd") && !refused.contains("idp.example"),
        "{refused}"
    );
    let mut pushed_to = SsfReceiverConfig::for_transmitter("https://idp.example");
    pushed_to.transmitter.expected_audience = Some("a".into());
    pushed_to.transmitter.push.delivery_endpoint_url =
        Some(url::Url::parse("https://user:pw0rd@app.example/ssf/push").unwrap());
    let refused = pushed_to.validate().unwrap_err().to_string();
    assert!(
        refused.contains("push.delivery-endpoint-url: The push endpoint must not have user information"),
        "{refused}"
    );
    assert!(!refused.contains("pw0rd"), "{refused}");
    pushed_to.transmitter.push.delivery_endpoint_url = Some(url::Url::parse("https://app.example/ssf/push").unwrap());
    pushed_to.validate().unwrap();
}

#[tokio::test]
async fn builds_a_push_receiver_and_handles_sets_end_to_end() {
    let transmitter = TestTransmitter::new();
    let recorder = Recorder::default();
    let receiver = SsfReceiver::builder(push_config(&transmitter))
        .http_client(transmitter.clone())
        .handler(for_event("CaepSessionRevoked", recorder.handler()))
        .build()
        .unwrap();
    receiver.start();
    assert_eq!(receiver.push_endpoint_path(), "/ssf/push");
    assert_eq!(receiver.transmitters().all().len(), 1);
    let push = receiver.push_handler();
    let set = transmitter.set(
        "CaepSessionRevoked",
        Some(complex(
            Some(iss_sub(transmitter.issuer(), "alice")),
            Some(opaque("s1")),
        )),
    );
    assert_eq!(push.handle(None, set.as_bytes()).await.status, 401);
    assert_eq!(push.handle(Some("Bearer s3cr3t"), set.as_bytes()).await.status, 202);
    assert_eq!(recorder.count(), 1);
    // the built-in revocation handler filled the store
    let claims = SsfTokenClaims {
        issuer: Some(transmitter.issuer().to_owned()),
        subject: Some("alice".to_owned()),
        session_id: Some("s1".to_owned()),
        issued_at: Some(SystemTime::now()),
    };
    assert!(receiver.token_revocation_store().is_revoked(&claims).await.unwrap());
    // a duplicate is accepted but not handled again
    assert_eq!(push.handle(Some("Bearer s3cr3t"), set.as_bytes()).await.status, 202);
    assert_eq!(recorder.count(), 1);
    let health = receiver.health().await;
    assert_eq!(health.status, SsfHealthStatus::Healthy, "{health:?}");
    assert_eq!(health.transmitters[0].delivery, "push");
    assert!(health.transmitters[0].metadata_resolved);
    receiver.shutdown().await;
}

#[tokio::test]
async fn health_is_degraded_until_the_transmitter_was_reached() {
    let transmitter = TestTransmitter::with_metadata(MetadataLocation::None, None);
    let receiver = SsfReceiver::builder(push_config(&transmitter))
        .http_client(transmitter.clone())
        .build()
        .unwrap();
    let health = receiver.health().await;
    assert_eq!(health.status, SsfHealthStatus::Degraded);
    assert!(!health.transmitters[0].metadata_resolved);
    assert_eq!(health.transmitters[0].name, "default");
    // a SET cannot be verified without the keys: 503, the transmitter delivers it again
    let set = transmitter.set("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    assert_eq!(
        receiver
            .push_handler()
            .handle(Some("Bearer s3cr3t"), set.as_bytes())
            .await
            .status,
        503
    );
}

#[tokio::test]
async fn polling_receiver_registers_its_stream_and_polls() {
    let transmitter = TestTransmitter::new();
    let config: SsfReceiverConfig = toml::from_str(&format!(
        r#"
        transmitter-issuer = "{}"
        delivery-method = "poll"
        [oauth2]
        token-uri = "{}"
        client-id = "{}"
        client-secret = "{}"
        [stream]
        management = "receiver"
        [poll]
        interval = "100ms"
        initial-delay = "0s"
        "#,
        transmitter.issuer(),
        transmitter.token_uri(),
        TestTransmitter::CLIENT_ID,
        TestTransmitter::CLIENT_SECRET
    ))
    .unwrap();
    let recorder = Recorder::default();
    let receiver = SsfReceiver::builder(config)
        .http_client(transmitter.clone())
        .handler(recorder.handler())
        .build()
        .unwrap();
    receiver.start();
    eventually(Duration::from_secs(5), "the stream", || {
        !transmitter.streams().is_empty()
    })
    .await;
    let stream = &transmitter.streams()[0];
    assert_eq!(stream["delivery"]["method"], "urn:ietf:rfc:8936");
    // the audience of the stream is the audience the verifier expects
    let audience = stream["aud"][0].as_str().unwrap().to_owned();
    let mut claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    claims.insert("aud".to_owned(), json!(audience));
    transmitter.queue_set(&transmitter.sign_set(&claims));
    eventually(Duration::from_secs(5), "the SET", || recorder.count() == 1).await;
    eventually(Duration::from_secs(5), "the acknowledgement", || {
        transmitter.acknowledged_sets().len() == 1
    })
    .await;
    // a SET for another audience is reported
    transmitter.queue_set(&transmitter.set("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "bob"))));
    eventually(Duration::from_secs(5), "the error report", || {
        transmitter.reported_errors().len() == 1
    })
    .await;
    assert_eq!(transmitter.reported_errors()[0].1["err"], "invalid_audience");
    let health = receiver.health().await;
    assert_eq!(health.status, SsfHealthStatus::Healthy, "{health:?}");
    assert_eq!(health.transmitters[0].delivery, "poll");
    assert!(health.transmitters[0].stream_id.is_some());
    assert!(health.transmitters[0].last_successful_poll_at.is_some());
    receiver.shutdown().await;
    assert!(!receiver.transmitters().all()[0].poller().unwrap().is_running());
}

#[tokio::test]
async fn sets_are_left_for_redelivery_until_the_stream_tells_the_audience() {
    let transmitter = TestTransmitter::new();
    transmitter.set_available(false);
    let config: SsfReceiverConfig = toml::from_str(&format!(
        r#"
        transmitter-issuer = "{}"
        transmitter-access-token = "{}"
        [stream]
        management = "receiver"
        [push]
        delivery-endpoint-url = "https://app.example/ssf/push"
        "#,
        transmitter.issuer(),
        TestTransmitter::ACCESS_TOKEN
    ))
    .unwrap();
    let receiver = SsfReceiver::builder(config)
        .http_client(transmitter.clone())
        .build()
        .unwrap();
    let push = receiver.push_handler();
    let set = transmitter.set("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    assert_eq!(
        push.handle(None, set.as_bytes()).await.status,
        503,
        "the stream is not registered yet"
    );
    transmitter.set_available(true);
    receiver.start();
    eventually(Duration::from_secs(5), "the stream", || {
        !transmitter.streams().is_empty()
    })
    .await;
    assert_eq!(
        push.handle(None, set.as_bytes()).await.status,
        400,
        "wrong audience now that the stream tells it"
    );
    let audience = transmitter.streams()[0]["aud"][0].as_str().unwrap().to_owned();
    let mut claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    claims.insert("aud".to_owned(), json!(audience));
    assert_eq!(
        push.handle(None, transmitter.sign_set(&claims).as_bytes()).await.status,
        202
    );
    receiver.shutdown().await;
}

#[tokio::test]
async fn several_transmitters_each_authenticate_with_their_own_header() {
    let first = TestTransmitter::with_metadata(MetadataLocation::Ssf, Some("first.example"));
    let second = TestTransmitter::with_metadata(MetadataLocation::Ssf, Some("second.example"));
    /// Routes requests to the transmitter whose host they name.
    struct Router(TestTransmitter, TestTransmitter);
    #[async_trait::async_trait]
    impl easyssf_receiver::http::SsfHttpClient for Router {
        async fn execute(
            &self,
            request: easyssf_receiver::http::SsfHttpRequest,
        ) -> Result<easyssf_receiver::http::SsfHttpResponse, easyssf_receiver::BoxError> {
            if request.url.host_str() == Some("first.example") {
                self.0.execute(request).await
            } else {
                self.1.execute(request).await
            }
        }
    }
    let config: SsfReceiverConfig = toml::from_str(&format!(
        r#"
        transmitter-issuer = "{}"
        expected-audience = "{aud}"
        [push]
        expected-auth-header = "Bearer first"
        [transmitters.second]
        transmitter-issuer = "{}"
        expected-audience = "{aud}"
        [transmitters.second.push]
        expected-auth-header = "Bearer second"
        "#,
        first.issuer(),
        second.issuer(),
        aud = TestTransmitter::AUDIENCE
    ))
    .unwrap();
    let recorder = Recorder::default();
    let receiver = SsfReceiver::builder(config)
        .http_client(Router(first.clone(), second.clone()))
        .handler(recorder.handler())
        .build()
        .unwrap();
    let push = receiver.push_handler();
    let set = second.set("CaepSessionRevoked", Some(iss_sub(second.issuer(), "bob")));
    assert_eq!(push.handle(Some("Bearer first"), set.as_bytes()).await.status, 401);
    assert_eq!(push.handle(Some("Bearer second"), set.as_bytes()).await.status, 202);
    let set = first.set("CaepSessionRevoked", Some(iss_sub(first.issuer(), "alice")));
    assert_eq!(push.handle(Some("Bearer first"), set.as_bytes()).await.status, 202);
    assert_eq!(recorder.count(), 2);
    assert_eq!(receiver.transmitters().name_of(second.issuer()), "second");
    let health = receiver.health().await;
    assert_eq!(health.transmitters.len(), 2);
}

#[tokio::test]
async fn customizer_replaces_parts_before_the_transmitter_is_built() {
    let transmitter = TestTransmitter::new();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let names = seen.clone();
    let receiver = SsfReceiver::builder(push_config(&transmitter))
        .http_client(transmitter.clone())
        .customize_transmitter(move |builder| {
            names.lock().unwrap().push(builder.name.clone());
            builder.push_authorization_header = Some("Bearer custom".to_owned());
        })
        .build()
        .unwrap();
    assert_eq!(*seen.lock().unwrap(), ["default"]);
    let set = transmitter.set("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    assert_eq!(
        receiver
            .push_handler()
            .handle(Some("Bearer custom"), set.as_bytes())
            .await
            .status,
        202
    );
}

#[tokio::test]
async fn disabled_receiver_starts_nothing() {
    let config = SsfReceiverConfig {
        enabled: false,
        ..SsfReceiverConfig::default()
    };
    let error = SsfReceiver::builder(config)
        .http_client(TestTransmitter::new())
        .build()
        .unwrap_err();
    // a disabled receiver has no transmitters, which the assembly refuses
    assert!(error.to_string().contains("transmitters"), "{error}");
}

/// Routes requests to the transmitter whose host they name.
struct TwoTransmitters(TestTransmitter, TestTransmitter);

#[async_trait::async_trait]
impl easyssf_receiver::http::SsfHttpClient for TwoTransmitters {
    async fn execute(
        &self,
        request: easyssf_receiver::http::SsfHttpRequest,
    ) -> Result<easyssf_receiver::http::SsfHttpResponse, easyssf_receiver::BoxError> {
        if request.url.host_str() == Some("first.example") {
            self.0.execute(request).await
        } else {
            self.1.execute(request).await
        }
    }
}

/// A receiver of two transmitters that push, `default` with `Bearer first` and `second` with
/// `Bearer second`, and one that is polled, with the given `push.endpoints`.
fn two_transmitters(endpoints: &str) -> (TestTransmitter, TestTransmitter, SsfReceiverConfig) {
    let first = TestTransmitter::with_metadata(MetadataLocation::Ssf, Some("first.example"));
    let second = TestTransmitter::with_metadata(MetadataLocation::Ssf, Some("second.example"));
    let config = toml::from_str(&format!(
        r#"
        transmitter-issuer = "{}"
        expected-audience = "{aud}"
        [push]
        expected-auth-header = "Bearer first"
        endpoints = "{endpoints}"
        [transmitters.second]
        transmitter-issuer = "{}"
        expected-audience = "{aud}"
        [transmitters.second.push]
        expected-auth-header = "Bearer second"
        [transmitters.polled]
        transmitter-issuer = "https://polled.example"
        expected-audience = "{aud}"
        delivery-method = "poll"
        [transmitters.polled.poll]
        endpoint-url = "https://polled.example/poll"
        auto-startup = false
        "#,
        first.issuer(),
        second.issuer(),
        aud = TestTransmitter::AUDIENCE
    ))
    .unwrap();
    (first, second, config)
}

// ---- easyssf 0.9.0

#[test]
fn config_parses_the_settings_of_0_9_0() {
    let config: SsfReceiverConfig = toml::from_str(
        r#"
        transmitter-issuer = "https://ssf.example"
        expected-audience = "https://app.example"
        subject-issuers = ["https://idp.example"]
        [push]
        endpoints = "per-transmitter"
        [poll]
        allow-empty-response = true
        [oauth2]
        token-uri = "https://idp.example/token"
        client-id = "receiver"
        client-authentication-method = "private-key-jwt"
        [oauth2.private-key-jwt]
        private-key = "/etc/easyssf/client-key.pem"
        key-id = "key-1"
        algorithm = "PS256"
        audience = "https://idp.example"
        [oauth2.client-assertion]
        file = "/var/run/secrets/tokens/ssf"
        [transmitters.okta]
        transmitter-issuer = "https://okta.example"
        expected-audience = "https://app.example"
        subject-issuers = ["https://tokens.example", "https://more.example"]
        [transmitters.okta.oauth2]
        client-authentication-method = "tls-client-auth"
        [transmitters.k8s.oauth2]
        client-authentication-method = "client-assertion"
        "#,
    )
    .unwrap();
    assert_eq!(config.transmitter.subject_issuers, ["https://idp.example"]);
    assert_eq!(config.transmitter.push.endpoints, SsfPushEndpoints::PerTransmitter);
    assert!(config.transmitter.poll.allow_empty_response);
    let oauth2 = &config.transmitter.oauth2;
    assert_eq!(
        oauth2.client_authentication_method,
        SsfClientAuthenticationMethod::PrivateKeyJwt
    );
    assert_eq!(
        oauth2.private_key_jwt.private_key.as_deref(),
        Some("/etc/easyssf/client-key.pem")
    );
    assert_eq!(oauth2.private_key_jwt.key_id.as_deref(), Some("key-1"));
    assert_eq!(oauth2.private_key_jwt.algorithm.as_deref(), Some("PS256"));
    assert_eq!(oauth2.private_key_jwt.audience.as_deref(), Some("https://idp.example"));
    assert_eq!(
        oauth2.client_assertion.file.as_deref(),
        Some(std::path::Path::new("/var/run/secrets/tokens/ssf"))
    );
    // the key may be configured as its PEM: it does not show in the debug output
    assert!(!format!("{config:?}").contains("client-key.pem"));
    let okta = &config.transmitters["okta"];
    assert_eq!(okta.subject_issuers.len(), 2);
    assert_eq!(
        okta.oauth2.client_authentication_method,
        SsfClientAuthenticationMethod::TlsClientAuth
    );
    assert_eq!(
        config.transmitters["k8s"].oauth2.client_authentication_method,
        SsfClientAuthenticationMethod::ClientAssertion
    );
    // the defaults
    let defaults = SsfReceiverConfig::default();
    assert!(defaults.transmitter.subject_issuers.is_empty());
    assert_eq!(defaults.transmitter.push.endpoints, SsfPushEndpoints::Shared);
    assert!(!defaults.transmitter.poll.allow_empty_response);
    assert_eq!(
        defaults.transmitter.set_validation.effective_accepted_algorithms(),
        ["RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ES384"]
    );
}

/// The credentials of the client go to the token endpoint.
#[test]
fn token_endpoint_without_tls_is_refused_unless_insecure_http_is_allowed() {
    let config = |token_uri: &str, insecure: bool| -> SsfReceiverConfig {
        toml::from_str(&format!(
            r#"
            transmitter-issuer = "https://idp.example"
            expected-audience = "a"
            allow-insecure-http = {insecure}
            [oauth2]
            token-uri = "{token_uri}"
            client-id = "receiver"
            client-secret = "secret"
            "#
        ))
        .unwrap()
    };
    let error = config("http://idp.example/token", false).validate().unwrap_err();
    assert!(
        error
            .failures()
            .iter()
            .any(|f| f.contains("oauth2.token-uri") && f.contains("must use https")),
        "{error}"
    );
    config("https://idp.example/token", false).validate().unwrap();
    config("http://localhost:8080/token", false).validate().unwrap();
    config("http://idp.example/token", true).validate().unwrap();
}

#[test]
fn client_authentication_methods_need_what_they_authenticate_with() {
    let failures = |oauth2: &str| -> Vec<String> {
        let config: SsfReceiverConfig = toml::from_str(&format!(
            r#"
            transmitter-issuer = "https://idp.example"
            expected-audience = "a"
            [oauth2]
            token-uri = "https://idp.example/token"
            {oauth2}
            "#
        ))
        .unwrap();
        match config.validate() {
            Ok(()) => Vec::new(),
            Err(error) => error.failures().to_vec(),
        }
    };
    // a secret method needs the secret
    assert!(failures(r#"client-id = "receiver""#)[0].contains("oauth2.client-secret"));
    let post = failures("client-id = \"receiver\"\nclient-authentication-method = \"post\"");
    assert!(post[0].contains("oauth2.client-secret"), "{post:?}");
    // the certificate needs none
    assert!(failures("client-id = \"receiver\"\nclient-authentication-method = \"tls-client-auth\"").is_empty());
    assert!(failures(r#"client-authentication-method = "tls-client-auth""#)[0].contains("oauth2.client-id"));
    // private_key_jwt needs the key
    let without_key = failures("client-id = \"receiver\"\nclient-authentication-method = \"private-key-jwt\"");
    assert!(
        without_key[0].contains("oauth2.private-key-jwt.private-key"),
        "{without_key:?}"
    );
    let with_algorithm = failures(
        "client-id = \"receiver\"\nclient-authentication-method = \"private-key-jwt\"\n[oauth2.private-key-jwt]\nprivate-key = \"key.pem\"\nalgorithm = \"HS256\"",
    );
    assert!(
        with_algorithm[0].contains("oauth2.private-key-jwt.algorithm"),
        "{with_algorithm:?}"
    );
    // an assertion needs neither id nor secret; its source is checked when the receiver is built
    assert!(failures(r#"client-authentication-method = "client-assertion""#).is_empty());
}

fn polling_config(transmitter: &TestTransmitter, oauth2: &str) -> SsfReceiverConfig {
    toml::from_str(&format!(
        r#"
        transmitter-issuer = "{}"
        delivery-method = "poll"
        [stream]
        management = "receiver"
        events-requested = ["CaepSessionRevoked"]
        [poll]
        auto-startup = false
        [oauth2]
        token-uri = "{}"
        {oauth2}
        "#,
        transmitter.issuer(),
        transmitter.token_uri()
    ))
    .unwrap()
}

async fn registers_its_stream_and_polls(transmitter: &TestTransmitter, receiver: &SsfReceiver) {
    receiver.start();
    let registered = receiver.transmitters().primary().unwrap().clone();
    eventually(Duration::from_secs(2), "the stream", || {
        registered.receiver_stream().stream_id().is_some()
    })
    .await;
    let stream_id = registered.receiver_stream().stream_id().unwrap();
    let mut claims = transmitter.set_claims("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    claims.insert(
        "aud".to_owned(),
        json!(format!("{}/{stream_id}", TestTransmitter::CLIENT_ID)),
    );
    transmitter.queue_set(&transmitter.sign_set(&claims));
    assert_eq!(registered.poller().unwrap().poll_now().await.unwrap(), 1);
    assert_eq!(transmitter.acknowledged_sets().len(), 1);
    assert_eq!(transmitter.client_authentication_failures(), Vec::<String>::new());
    receiver.shutdown().await;
}

/// A TOML multi-line literal string with the PEM of the key.
fn pem_literal(key: &easyssf_test::TestSigningKey) -> String {
    let quotes = "'".repeat(3);
    format!("{quotes}\n{}{quotes}", key.private_key_pem())
}

#[tokio::test]
async fn receiver_authenticates_with_private_key_jwt_from_its_configuration() {
    let transmitter = TestTransmitter::new();
    let key = easyssf_test::TestSigningKey::generate_ec(easyssf_test::TestCurve::P384, "client-key");
    transmitter.require_private_key_jwt(&[&key]);
    // the key as its PEM
    let config = polling_config(
        &transmitter,
        &format!(
            "client-id = \"{}\"\nclient-authentication-method = \"private-key-jwt\"\n[oauth2.private-key-jwt]\nkey-id = \"client-key\"\nprivate-key = {}",
            TestTransmitter::CLIENT_ID,
            pem_literal(&key)
        ),
    );
    let receiver = SsfReceiver::builder(config)
        .http_client(transmitter.clone())
        .build()
        .unwrap();
    registers_its_stream_and_polls(&transmitter, &receiver).await;
    let assertion = transmitter.last_client_assertion().expect("an assertion");
    assert_eq!(TestTransmitter::claims_of(&assertion)["aud"], transmitter.token_uri());

    // the key as a file, with the audience and the algorithm set
    let rsa = easyssf_test::TestSigningKey::generate(2048, "rsa-key");
    transmitter.reset();
    transmitter.require_private_key_jwt(&[&rsa]);
    let directory = std::env::temp_dir().join(format!("easyssf-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    let file = directory.join("client-key.pem");
    std::fs::write(&file, rsa.private_key_pem()).unwrap();
    let config = polling_config(
        &transmitter,
        &format!(
            "client-id = \"{}\"\nclient-authentication-method = \"private-key-jwt\"\n[oauth2.private-key-jwt]\nprivate-key = '{}'\nalgorithm = \"PS384\"\naudience = \"{}\"",
            TestTransmitter::CLIENT_ID,
            file.display(),
            transmitter.issuer()
        ),
    );
    let receiver = SsfReceiver::builder(config)
        .http_client(transmitter.clone())
        .build()
        .unwrap();
    registers_its_stream_and_polls(&transmitter, &receiver).await;
    let assertion = transmitter.last_client_assertion().expect("an assertion");
    assert_eq!(TestTransmitter::claims_of(&assertion)["aud"], transmitter.issuer());
    let _ = std::fs::remove_dir_all(&directory);
}

#[test]
fn private_key_that_cannot_be_used_fails_the_build() {
    let transmitter = TestTransmitter::new();
    let build = |private_key_jwt: &str| {
        let config = polling_config(
            &transmitter,
            &format!(
                "client-id = \"receiver\"\nclient-authentication-method = \"private-key-jwt\"\n[oauth2.private-key-jwt]\n{private_key_jwt}"
            ),
        );
        SsfReceiver::builder(config)
            .http_client(transmitter.clone())
            .build()
            .unwrap_err()
            .to_string()
    };
    let error = build("private-key = '/does/not/exist.pem'");
    assert!(
        error.contains("oauth2.private-key-jwt.private-key") && error.contains("/does/not/exist.pem"),
        "{error}"
    );
    let error = build("private-key = \"-----BEGIN PRIVATE KEY-----\\nAAAA\\n-----END PRIVATE KEY-----\"");
    assert!(error.contains("oauth2.private-key-jwt.private-key"), "{error}");
    // the key does not show in the message
    assert!(!error.contains("AAAA"), "{error}");
    let ec = easyssf_test::TestSigningKey::generate_ec(easyssf_test::TestCurve::P384, "k");
    let error = build(&format!("algorithm = \"RS256\"\nprivate-key = {}", pem_literal(&ec)));
    assert!(error.contains("oauth2.private-key-jwt.algorithm"), "{error}");
}

#[tokio::test]
async fn receiver_authenticates_with_a_client_assertion_from_a_file_or_a_provider() {
    const PLATFORM: &str = "https://kubernetes.default.svc";
    const SERVICE_ACCOUNT: &str = "system:serviceaccount:apps:receiver";
    let transmitter = TestTransmitter::new();
    let platform = easyssf_test::TestSigningKey::generate(2048, "platform");
    transmitter.require_client_assertion(PLATFORM, SERVICE_ACCOUNT, &[&platform]);
    let assertion = transmitter.sign_client_assertion(
        &platform,
        PLATFORM,
        SERVICE_ACCOUNT,
        SystemTime::now() + Duration::from_secs(60),
    );
    // without a source the receiver is not built
    let method = "client-authentication-method = \"client-assertion\"";
    let error = SsfReceiver::builder(polling_config(&transmitter, method))
        .http_client(transmitter.clone())
        .build()
        .unwrap_err()
        .to_string();
    assert!(error.contains("oauth2.client-assertion.file"), "{error}");

    // a file
    let directory = std::env::temp_dir().join(format!("easyssf-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir_all(&directory).unwrap();
    let file = directory.join("token");
    std::fs::write(&file, &assertion).unwrap();
    let config = polling_config(
        &transmitter,
        &format!("{method}\n[oauth2.client-assertion]\nfile = '{}'", file.display()),
    );
    let receiver = SsfReceiver::builder(config)
        .http_client(transmitter.clone())
        .build()
        .unwrap();
    registers_its_stream_and_polls(&transmitter, &receiver).await;
    let _ = std::fs::remove_dir_all(&directory);

    // a provider of the application
    struct Platform(String);
    #[async_trait::async_trait]
    impl easyssf_receiver::transmitter::SsfClientAssertionProvider for Platform {
        async fn client_assertion(&self) -> Result<String, easyssf_receiver::BoxError> {
            Ok(self.0.clone())
        }
    }
    transmitter.reset();
    let receiver = SsfReceiver::builder(polling_config(&transmitter, method))
        .http_client(transmitter.clone())
        .client_assertion_provider(Platform(assertion))
        .build()
        .unwrap();
    registers_its_stream_and_polls(&transmitter, &receiver).await;
}

/// An SSF service next to the identity provider: its events take effect on the tokens of the
/// identity provider only when the receiver is told that the service is responsible for them.
#[tokio::test]
async fn transmitter_that_is_not_the_issuer_of_the_tokens_has_to_be_given_that_issuer() {
    const IDP: &str = "https://idp.example";
    let transmitter = TestTransmitter::new();
    let revoked = |receiver: &SsfReceiver| {
        let store = receiver.token_revocation_store();
        async move {
            store
                .is_revoked(&SsfTokenClaims {
                    issuer: Some(IDP.to_owned()),
                    subject: Some("alice".to_owned()),
                    session_id: Some("session-1".to_owned()),
                    issued_at: None,
                })
                .await
                .unwrap()
        }
    };
    let set = || {
        transmitter.set(
            "CaepSessionRevoked",
            Some(complex(Some(iss_sub(IDP, "alice")), Some(opaque("session-1")))),
        )
    };
    let receiver = SsfReceiver::builder(push_config(&transmitter))
        .http_client(transmitter.clone())
        .build()
        .unwrap();
    assert_eq!(
        receiver.transmitters().primary().unwrap().subject_issuers(),
        [transmitter.issuer()]
    );
    let push = receiver.push_handler();
    // accepted, as the SET is valid, and ignored
    assert_eq!(push.handle(Some("Bearer s3cr3t"), set().as_bytes()).await.status, 202);
    assert!(!revoked(&receiver).await);

    let mut config = push_config(&transmitter);
    config.transmitter.subject_issuers = vec![IDP.to_owned()];
    let receiver = SsfReceiver::builder(config)
        .http_client(transmitter.clone())
        .build()
        .unwrap();
    assert_eq!(
        receiver.transmitters().primary().unwrap().subject_issuers(),
        [transmitter.issuer(), IDP]
    );
    let push = receiver.push_handler();
    assert_eq!(push.handle(Some("Bearer s3cr3t"), set().as_bytes()).await.status, 202);
    assert!(revoked(&receiver).await);
}

/// Two tenants with an identity provider each: the one of a tenant cannot revoke the tokens of
/// the users of the other.
#[tokio::test]
async fn transmitter_of_one_tenant_cannot_revoke_the_tokens_of_another() {
    let (first, second, config) = two_transmitters("shared");
    let receiver = SsfReceiver::builder(config)
        .http_client(TwoTransmitters(first.clone(), second.clone()))
        .build()
        .unwrap();
    let push = receiver.push_handler();
    let store = receiver.token_revocation_store();
    // signed by the second, about a user of the first
    let set = second.set("CaepSessionRevoked", Some(iss_sub(first.issuer(), "alice")));
    assert_eq!(push.handle(Some("Bearer second"), set.as_bytes()).await.status, 202);
    assert!(
        store
            .subject_revoked_at(first.issuer(), "alice")
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        store
            .subject_revoked_at(second.issuer(), "alice")
            .await
            .unwrap()
            .is_none()
    );
    // about a user of its own
    let set = second.set("CaepSessionRevoked", Some(iss_sub(second.issuer(), "alice")));
    assert_eq!(push.handle(Some("Bearer second"), set.as_bytes()).await.status, 202);
    assert!(
        store
            .subject_revoked_at(second.issuer(), "alice")
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        store
            .subject_revoked_at(first.issuer(), "alice")
            .await
            .unwrap()
            .is_none()
    );
}

#[test]
fn push_endpoints_are_the_shared_one_one_per_pushing_transmitter_or_both() {
    let endpoints = |endpoints: &str| {
        let (first, second, config) = two_transmitters(endpoints);
        let receiver = SsfReceiver::builder(config)
            .http_client(TwoTransmitters(first.clone(), second.clone()))
            .build()
            .unwrap();
        (first, second, receiver.push_endpoints())
    };
    let shared = SsfPushEndpoint {
        path: "/ssf/push".to_owned(),
        transmitter_issuer: None,
    };
    let (_, _, endpoints_of_shared) = endpoints("shared");
    assert_eq!(endpoints_of_shared, std::slice::from_ref(&shared));
    // the transmitter that is polled has no endpoint
    let (first, second, per_transmitter) = endpoints("per-transmitter");
    let own = |first: &TestTransmitter, second: &TestTransmitter| {
        [
            SsfPushEndpoint {
                path: "/ssf/push/default".to_owned(),
                transmitter_issuer: Some(first.issuer().to_owned()),
            },
            SsfPushEndpoint {
                path: "/ssf/push/second".to_owned(),
                transmitter_issuer: Some(second.issuer().to_owned()),
            },
        ]
    };
    assert_eq!(per_transmitter, own(&first, &second));
    let (first, second, both) = endpoints("both");
    assert_eq!(both[0], shared);
    assert_eq!(both[1..], own(&first, &second));
}

#[test]
fn name_of_a_transmitter_with_an_endpoint_of_its_own_has_to_fit_into_a_path() {
    let config = |endpoints: &str| -> SsfReceiverConfig {
        toml::from_str(&format!(
            r#"
            [push]
            endpoints = "{endpoints}"
            [transmitters."tenant/a"]
            transmitter-issuer = "https://a.example"
            expected-audience = "a"
            "#
        ))
        .unwrap()
    };
    config("shared").validate().unwrap();
    let error = config("per-transmitter").validate().unwrap_err().to_string();
    assert!(
        error.contains("transmitters.tenant/a") && error.contains("path"),
        "{error}"
    );
    // dot segments (RFC 3986, section 5.2.4): /ssf/push/.. is /ssf/ for clients and proxies
    let named = |name: &str| -> SsfReceiverConfig {
        toml::from_str(&format!(
            r#"
            [push]
            endpoints = "both"
            [transmitters."{name}"]
            transmitter-issuer = "https://a.example"
            expected-audience = "a"
            "#
        ))
        .unwrap()
    };
    for name in [".", ".."] {
        let error = named(name).validate().unwrap_err().to_string();
        assert!(error.contains("'.' or '..'"), "{name}: {error}");
    }
    // a period inside a name is an ordinary character
    for name in ["tenant.a", "a..b", ".hidden", "..."] {
        named(name).validate().unwrap();
    }
}

fn aged_set(transmitter: &TestTransmitter, event_type: &str, age: Duration) -> String {
    let mut claims = transmitter.set_claims(event_type, Some(iss_sub(transmitter.issuer(), "alice")));
    let issued_at = (SystemTime::now() - age)
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    claims.insert("iat".to_owned(), json!(issued_at));
    transmitter.sign_set(&claims)
}

fn max_age_config(transmitter: &TestTransmitter, set_validation: &str) -> Result<SsfReceiverConfig, toml::de::Error> {
    toml::from_str(&format!(
        r#"
        transmitter-issuer = "{}"
        expected-audience = "{}"
        [push]
        expected-auth-header = "Bearer s3cr3t"
        [set-validation]
        {set_validation}
        "#,
        transmitter.issuer(),
        TestTransmitter::AUDIENCE
    ))
}

#[test]
fn age_limit_for_a_name_that_is_no_event_type_stops_the_start() {
    let transmitter = TestTransmitter::new();
    for (limit, named) in [
        (r#"event-max-age = { CaepSesionRevoked = "5m" }"#, "CaepSesionRevoked"),
        (
            r#"event-max-age = { wise-not-registered = "5m" }"#,
            "wise-not-registered",
        ),
        // ends like a namespace and is the start of no URI
        (r#"event-max-age = { "foo/" = "5m" }"#, "foo/"),
        (r#"event-max-age = { caep = "0s" }"#, "positive"),
        (r#"max-age = "0s""#, "positive"),
    ] {
        let config = max_age_config(&transmitter, limit).unwrap();
        let error = SsfReceiver::builder(config)
            .http_client(transmitter.clone())
            .build()
            .err()
            .unwrap_or_else(|| panic!("{limit} was accepted"));
        let message = error.to_string();
        assert!(message.contains("set-validation.event-max-age"), "{message}");
        assert!(message.contains(named), "{message}");
    }
    // what is no duration is no configuration at all
    assert!(max_age_config(&transmitter, r#"max-age = "soon""#).is_err());
}

/// What an application has at `easyssf`, next to the `receiver` table, which is left aside.
fn shared_config(toml: &str) -> SsfConfig {
    #[derive(serde::Deserialize)]
    struct Document {
        easyssf: SsfConfig,
    }
    toml::from_str::<Document>(toml).unwrap().easyssf
}

#[test]
fn event_family_that_takes_the_namespace_of_another_stops_the_start() {
    let transmitter = TestTransmitter::new();
    let shared = shared_config(
        r#"
        [easyssf]
        event-families = { mine = "https://schemas.openid.net/secevent/caep/event-type/" }
        [easyssf.receiver]
        transmitter-issuer = "https://idp.example"
        "#,
    );
    let error = SsfReceiver::builder(push_config(&transmitter))
        .shared_config(shared)
        .http_client(transmitter.clone())
        .build()
        .expect_err("the family was accepted");
    let message = error.to_string();
    assert!(message.contains("easyssf.event-families.mine"), "{message}");
    assert!(message.contains("CAEP"), "{message}");
}

#[test]
fn rejects_event_type_alias_that_redefines_a_built_in_one() {
    let transmitter = TestTransmitter::new();
    let shared = shared_config(
        r#"
        [easyssf.event-aliases]
        CaepSessionRevoked = "https://events.acme.example/x"
        "#,
    );
    let error = SsfReceiver::builder(push_config(&transmitter))
        .shared_config(shared)
        .http_client(transmitter.clone())
        .build()
        .expect_err("the alias was accepted");
    let message = error.to_string();
    assert!(
        message.contains("easyssf.event-aliases.CaepSessionRevoked"),
        "{message}"
    );
    assert!(!message.contains("easyssf.receiver.event-aliases"), "{message}");
}

#[test]
fn rejects_event_type_alias_of_the_deprecated_setting_that_redefines_a_built_in_one() {
    let transmitter = TestTransmitter::new();
    let mut config = push_config(&transmitter);
    config.event_aliases.insert(
        "CaepSessionRevoked".to_owned(),
        "https://events.acme.example/x".to_owned(),
    );
    let error = SsfReceiver::builder(config)
        .http_client(transmitter.clone())
        .build()
        .expect_err("the alias was accepted");
    let message = error.to_string();
    assert!(
        message.contains("easyssf.receiver.event-aliases.CaepSessionRevoked"),
        "{message}"
    );
}

#[test]
fn event_family_at_the_receiver_is_no_family() {
    // the families were at easyssf.receiver for a while before 0.10.0 was released: what names
    // one that is only there stops the start, instead of a limit that holds for nothing
    let transmitter = TestTransmitter::new();
    let config: SsfReceiverConfig = toml::from_str(&format!(
        r#"
        transmitter-issuer = "{}"
        expected-audience = "{}"
        event-families = {{ acme-misplaced = "https://events.acme.example/misplaced/" }}
        [set-validation.event-max-age]
        acme-misplaced = "1m"
        "#,
        transmitter.issuer(),
        TestTransmitter::AUDIENCE
    ))
    .unwrap();
    let error = SsfReceiver::builder(config)
        .http_client(transmitter.clone())
        .build()
        .expect_err("the limit was accepted");
    assert!(error.to_string().contains("acme-misplaced"), "{error}");
}

#[test]
fn refuses_an_event_type_of_a_family_whose_alias_is_taken() {
    let transmitter = TestTransmitter::new();
    // its event type "revoked" would be CaepSessionRevoked, which CAEP has
    let shared = shared_config(
        r#"
        [easyssf.event-families.caep-session]
        namespace = "urn:acme:receiver:caep-session:"
        event-types = ["revoked"]
        "#,
    );
    let error = SsfReceiver::builder(push_config(&transmitter))
        .shared_config(shared)
        .http_client(transmitter.clone())
        .build()
        .expect_err("the event type was accepted");
    let message = error.to_string();
    assert!(message.contains("easyssf.event-families.caep-session"), "{message}");
    assert!(message.contains("CaepSessionRevoked"), "{message}");
}

#[test]
fn family_without_event_types_cannot_be_asked_for() {
    let transmitter = TestTransmitter::new();
    let shared = shared_config(
        r#"
        [easyssf]
        event-families = { acme-nothing = "https://events.acme.example/receiver-nothing/" }
        "#,
    );
    let mut config = push_config(&transmitter);
    config.transmitter.stream.events_requested = vec!["acme-nothing".to_owned()];
    let error = SsfReceiver::builder(config)
        .shared_config(shared)
        .http_client(transmitter.clone())
        .build()
        .expect_err("the family was accepted");
    let message = error.to_string();
    assert!(
        message.contains("easyssf.receiver.stream.events-requested"),
        "{message}"
    );
    assert!(message.contains("acme-nothing"), "{message}");
}

#[test]
fn family_table_with_a_member_that_is_none_is_no_configuration() {
    #[derive(Debug, serde::Deserialize)]
    struct Document {
        #[allow(dead_code)]
        easyssf: SsfConfig,
    }
    for refused in [
        // a namespace is what makes a family
        "[easyssf.event-families.acme]\nevent-types = [\"a\"]",
        "[easyssf.event-families.acme]\nnamespace = \"urn:acme:\"\nevent-type = [\"a\"]",
        "[easyssf.event-families]\nacme = 1",
    ] {
        assert!(toml::from_str::<Document>(refused).is_err(), "{refused}");
    }
}

#[tokio::test]
async fn event_types_of_a_family_are_asked_for_by_the_name_of_the_family() {
    let transmitter = TestTransmitter::new();
    let namespace = "https://events.acme.example/receiver-fleet/";
    let shared = shared_config(&format!(
        r#"
        [easyssf.event-families]
        acme-plain = "https://events.acme.example/receiver-plain/"
        [easyssf.event-families.acme-fleet]
        namespace = "{namespace}"
        event-types = "vehicle-parked, vehicle-moved"
        "#
    ));
    let fleet = shared.event_families.iter().find(|(name, _)| name == "acme-fleet");
    assert_eq!(fleet.unwrap().1.event_types, ["vehicle-parked", "vehicle-moved"]);
    let config: SsfReceiverConfig = toml::from_str(&format!(
        r#"
        transmitter-issuer = "{}"
        delivery-method = "poll"
        [oauth2]
        token-uri = "{}"
        client-id = "{}"
        client-secret = "{}"
        [stream]
        management = "receiver"
        events-requested = ["acme-fleet", "CaepSessionRevoked"]
        [poll]
        interval = "100ms"
        initial-delay = "0s"
        "#,
        transmitter.issuer(),
        transmitter.token_uri(),
        TestTransmitter::CLIENT_ID,
        TestTransmitter::CLIENT_SECRET
    ))
    .unwrap();
    let receiver = SsfReceiver::builder(config)
        .shared_config(shared)
        .http_client(transmitter.clone())
        .build()
        .unwrap();
    assert_eq!(
        easyssf_core::event_types::resolve("AcmeFleetVehicleParked"),
        format!("{namespace}vehicle-parked")
    );
    receiver.start();
    eventually(Duration::from_secs(5), "the stream", || {
        !transmitter.streams().is_empty()
    })
    .await;
    receiver.shutdown().await;
    assert_eq!(
        transmitter.streams()[0]["events_requested"],
        json!([
            format!("{namespace}vehicle-moved"),
            format!("{namespace}vehicle-parked"),
            easyssf_core::event_types::CAEP_SESSION_REVOKED
        ])
    );
}

#[test]
fn registers_configured_event_type_aliases() {
    let transmitter = TestTransmitter::new();
    let shared = shared_config(
        r#"
        [easyssf.event-aliases]
        AcmeLoginShared = "https://events.acme.example/shared/login"
        [easyssf.receiver]
        transmitter-issuer = "https://idp.example"
        "#,
    );
    let mut config = push_config(&transmitter);
    config.transmitter.stream.events_requested = vec!["AcmeLoginShared".to_owned()];
    SsfReceiver::builder(config)
        .shared_config(shared)
        .http_client(transmitter.clone())
        .build()
        .unwrap();
    assert_eq!(
        easyssf_core::event_types::resolve("AcmeLoginShared"),
        "https://events.acme.example/shared/login"
    );
}

#[test]
fn registers_event_type_aliases_of_the_deprecated_setting_of_the_receiver() {
    let transmitter = TestTransmitter::new();
    let mut config = push_config(&transmitter);
    config.event_aliases.insert(
        "AcmeLogoutDeprecated".to_owned(),
        "https://events.acme.example/deprecated/logout".to_owned(),
    );
    config.transmitter.stream.events_requested = vec!["AcmeLogoutDeprecated".to_owned()];
    SsfReceiver::builder(config)
        .http_client(transmitter.clone())
        .build()
        .unwrap();
    assert_eq!(
        easyssf_core::event_types::resolve("AcmeLogoutDeprecated"),
        "https://events.acme.example/deprecated/logout"
    );
}

#[test]
fn takes_an_event_type_alias_that_is_at_both_settings_with_the_same_uri() {
    let transmitter = TestTransmitter::new();
    let shared = shared_config(
        r#"
        [easyssf.event-aliases]
        AcmeMoved = "https://events.acme.example/moved"
        "#,
    );
    let mut config = push_config(&transmitter);
    config
        .event_aliases
        .insert("AcmeMoved".to_owned(), "https://events.acme.example/moved".to_owned());
    SsfReceiver::builder(config)
        .shared_config(shared)
        .http_client(transmitter.clone())
        .build()
        .unwrap();
}

#[tokio::test]
async fn set_older_than_the_configuration_allows_is_refused() {
    let transmitter = TestTransmitter::new();
    let config = max_age_config(
        &transmitter,
        r#"
        max-age = "6h"
        [set-validation.event-max-age]
        caepsessionrevoked = "5m"
        acme-cfg = "1m"
        risc = "1h"
        "#,
    )
    .unwrap();
    let recorder = Recorder::default();
    let receiver = SsfReceiver::builder(config)
        .shared_config(SsfConfig {
            event_families: vec![(
                "acme-cfg".to_owned(),
                SsfEventFamilyConfig::of("https://events.acme.example/cfg/"),
            )],
            ..Default::default()
        })
        .http_client(transmitter.clone())
        .handler(recorder.handler())
        .build()
        .unwrap();
    let push = receiver.push_handler();
    let auth = Some("Bearer s3cr3t");
    let minutes = |n: u64| Duration::from_secs(n * 60);
    // refused: older than the event type, the family and the default allow
    for (event_type, age) in [
        ("CaepSessionRevoked", minutes(6)),
        ("https://events.acme.example/cfg/thing", minutes(2)),
        ("RiscAccountDisabled", minutes(61)),
        ("CaepCredentialChange", minutes(361)),
    ] {
        let response = push
            .handle(auth, aged_set(&transmitter, event_type, age).as_bytes())
            .await;
        assert_eq!(response.status, 400, "{event_type}");
        assert!(response.body.as_deref().unwrap_or_default().contains("invalid_request"));
    }
    assert_eq!(recorder.count(), 0);
    // accepted within them
    for (event_type, age) in [
        ("CaepSessionRevoked", minutes(4)),
        ("RiscAccountDisabled", minutes(59)),
        ("CaepCredentialChange", minutes(61)),
    ] {
        let response = push
            .handle(auth, aged_set(&transmitter, event_type, age).as_bytes())
            .await;
        assert_eq!(response.status, 202, "{event_type}");
    }
    assert_eq!(recorder.count(), 3);
}

/// A verifier the application puts in place of the one of the configuration: it passes on, as
/// one that adds a check of its own would.
struct Around(Arc<dyn easyssf_receiver::set::SsfSetVerifier>);

#[async_trait::async_trait]
impl easyssf_receiver::set::SsfSetVerifier for Around {
    async fn verify(
        &self,
        encoded_set: &str,
    ) -> Result<easyssf_core::SsfEventToken, easyssf_receiver::set::SsfSetVerificationError> {
        self.0.verify(encoded_set).await
    }

    fn knows_issuer(&self, issuer: &str) -> bool {
        self.0.knows_issuer(issuer)
    }
}

/// What the application says last does not take away what the receiver demands of a SET.
#[tokio::test]
async fn verifier_a_customizer_puts_in_is_held_to_the_policies_of_the_receiver() {
    use easyssf_receiver::set::{HttpSsfJwkSetSource, JwtSsfSetVerifier, SsfSetVerifierOptions};
    let transmitter = TestTransmitter::new();
    for wrap in [true, false] {
        let config = max_age_config(&transmitter, r#"max-age = "5m""#).unwrap();
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = asked.clone();
        let source = transmitter.clone();
        let receiver = SsfReceiver::builder(config)
            .http_client(transmitter.clone())
            .set_policy(move |_: &easyssf_core::SsfEventToken| {
                counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(())
            })
            .customize_transmitter(move |builder| {
                builder.verifier = Some(if wrap {
                    // around the verifier of the configuration
                    Arc::new(Around(builder.verifier.clone().unwrap()))
                } else {
                    // one of the library the application made itself, without any policy
                    let keys = HttpSsfJwkSetSource::new(source.clone(), url::Url::parse(&source.jwks_uri()).unwrap());
                    let options = SsfSetVerifierOptions {
                        expected_audiences: vec![TestTransmitter::AUDIENCE.to_owned()],
                        ..SsfSetVerifierOptions::default()
                    };
                    Arc::new(JwtSsfSetVerifier::new(source.issuer(), keys, options))
                });
            })
            .build()
            .unwrap();
        let push = receiver.push_handler();
        let old = aged_set(&transmitter, "CaepSessionRevoked", Duration::from_secs(600));
        assert_eq!(
            push.handle(Some("Bearer s3cr3t"), old.as_bytes()).await.status,
            400,
            "{wrap}"
        );
        // refused by the age limit, which comes first: the policy of the application is not asked
        // where the limit is the verifier's own, and around the verifier it is not reached either
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0, "{wrap}");
        let fresh = aged_set(&transmitter, "CaepSessionRevoked", Duration::from_secs(10));
        assert_eq!(
            push.handle(Some("Bearer s3cr3t"), fresh.as_bytes()).await.status,
            202,
            "{wrap}"
        );
        assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1, "{wrap}");
    }
}

/// `oauth2.private-key-jwt.certificate`: for an authorization server that finds the key of the
/// client by its certificate, Microsoft Entra ID for instance.
#[tokio::test]
async fn receiver_names_the_certificate_of_its_key_from_its_configuration() {
    let transmitter = TestTransmitter::new();
    let key = easyssf_test::TestSigningKey::generate(2048, "client-key");
    let other = easyssf_test::TestSigningKey::generate(2048, "other-key");
    let literal = |pem: &str| format!("'''\n{pem}'''");
    let config = |certificate: &str| {
        polling_config(
            &transmitter,
            &format!(
                "client-id = \"{}\"\nclient-authentication-method = \"private-key-jwt\"\n[oauth2.private-key-jwt]\nalgorithm = \"PS256\"\nprivate-key = {}\ncertificate = {certificate}",
                TestTransmitter::CLIENT_ID,
                pem_literal(&key)
            ),
        )
    };
    // refused: the certificate of another key, and a file that is not there
    for (certificate, named) in [
        (literal(&other.certificate_pem()), "not the one of the private key"),
        ("'/no/such/certificate.pem'".to_owned(), "Could not read the file"),
    ] {
        let message = SsfReceiver::builder(config(&certificate))
            .http_client(transmitter.clone())
            .build()
            .err()
            .unwrap()
            .to_string();
        assert!(message.contains("oauth2.private-key-jwt.certificate"), "{message}");
        assert!(message.contains(named), "{message}");
    }
    transmitter.require_private_key_jwt_with_certificates(&[&key]);
    let receiver = SsfReceiver::builder(config(&literal(&key.certificate_pem())))
        .http_client(transmitter.clone())
        .build()
        .unwrap();
    registers_its_stream_and_polls(&transmitter, &receiver).await;
    let assertion = transmitter.last_client_assertion().expect("an assertion");
    let header = assertion.split('.').next().unwrap();
    let header: serde_json::Value = serde_json::from_slice(
        &base64::Engine::decode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, header).unwrap(),
    )
    .unwrap();
    assert_eq!(header["x5t#S256"], key.certificate_thumbprint());
    assert_eq!(header["alg"], "PS256");
}
