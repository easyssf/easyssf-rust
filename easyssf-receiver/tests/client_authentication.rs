//! The tests of `ClientCredentialsSsfTransmitterTokenProviderTests` for a client without a secret
//! and `ClientAuthenticationEndToEndTests` of the Java library: `private_key_jwt` (RFC 7523), an
//! assertion the platform issued for the client, and the token request of `tls_client_auth`
//! (RFC 8705). The `TestTransmitter` verifies the assertions. It is in-process, so there is no
//! TLS handshake: of mutual TLS only the token request is tested here.

mod common;

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use base64::Engine;
use common::{Capturing, Recorder, processor};
use easyssf_core::stream::SsfStreamRequest;
use easyssf_receiver::BoxError;
use easyssf_receiver::poll::{SsfPoller, SsfPollerOptions};
use easyssf_receiver::stream::{SsfReceiverStream, SsfStreamClient, SsfStreamRegistrar};
use easyssf_receiver::transmitter::{
    ClientCredentialsSsfTransmitterTokenProvider, FileSsfClientAssertionProvider, SsfClientAssertionKey,
    SsfClientAssertionProvider, SsfClientCredentialsOptions, SsfTransmitterTokenProvider,
};
use easyssf_test::subjects::iss_sub;
use easyssf_test::{TestCurve, TestSigningKey, TestTransmitter};
use jsonwebtoken::Algorithm;
use serde_json::{Map, Value};
use url::Url;

const PLATFORM: &str = "https://kubernetes.default.svc";
const SERVICE_ACCOUNT: &str = "system:serviceaccount:apps:receiver";

fn token_uri(transmitter: &TestTransmitter) -> Url {
    Url::parse(&transmitter.token_uri()).unwrap()
}

fn assertion_key(key: &TestSigningKey) -> SsfClientAssertionKey {
    SsfClientAssertionKey::from_pem(key.private_key_pem().as_bytes())
        .unwrap()
        .with_key_id(Some(key.key_id()))
}

fn private_key_jwt(
    http: impl easyssf_receiver::http::SsfHttpClient,
    transmitter: &TestTransmitter,
    key: SsfClientAssertionKey,
) -> ClientCredentialsSsfTransmitterTokenProvider {
    ClientCredentialsSsfTransmitterTokenProvider::with_private_key_jwt(
        http,
        token_uri(transmitter),
        TestTransmitter::CLIENT_ID,
        key,
        SsfClientCredentialsOptions::default(),
    )
}

fn header_of(jws: &str) -> Map<String, Value> {
    let header = jws.split('.').next().unwrap();
    let header = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(header).unwrap();
    serde_json::from_slice(&header).unwrap()
}

/// A file in a directory of its own, removed when the test is done.
struct TempFile(PathBuf);

impl TempFile {
    fn new() -> Self {
        let directory = std::env::temp_dir().join(format!("easyssf-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&directory).unwrap();
        Self(directory.join("token"))
    }

    fn write(&self, content: &str) {
        std::fs::write(&self.0, content).unwrap();
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
    }
}

/// What a receiver does with its access token: creates its stream, polls the endpoint the
/// transmitter names, verifies the SET with the keys of the transmitter and acknowledges it.
async fn registers_its_stream_and_polls(transmitter: &TestTransmitter, provider: impl SsfTransmitterTokenProvider) {
    let provider: Arc<dyn SsfTransmitterTokenProvider> = Arc::new(provider);
    let stream = Arc::new(SsfReceiverStream::new());
    let client = Arc::new(SsfStreamClient::new(
        transmitter.clone(),
        provider.clone(),
        common::metadata_resolver(transmitter),
    ));
    let registrar = SsfStreamRegistrar::for_managed_stream(
        client,
        stream.clone(),
        SsfStreamRequest::poll(&["CaepSessionRevoked".to_owned()], None).unwrap(),
    );
    registrar.register().await.unwrap();
    let recorder = Recorder::default();
    let endpoint_of = stream.clone();
    let poller = SsfPoller::new(
        transmitter.clone(),
        provider,
        Arc::new(move || endpoint_of.configuration().and_then(|c| c.delivery_endpoint_url())),
        Arc::new(processor(transmitter).handler(recorder.handler())),
        SsfPollerOptions::default(),
    );
    let set = transmitter.set("CaepSessionRevoked", Some(iss_sub(transmitter.issuer(), "alice")));
    transmitter.queue_set(&set);
    assert_eq!(poller.poll_now().await.unwrap(), 1);
    assert_eq!(recorder.count(), 1);
    assert_eq!(transmitter.acknowledged_sets().len(), 1);
    assert_eq!(transmitter.client_authentication_failures(), Vec::<String>::new());
}

// ---- client_secret_basic

/// RFC 6749, section 2.3.1: a server that decodes the credentials would otherwise read another
/// secret.
#[tokio::test]
async fn basic_credentials_are_form_encoded_before_they_are_joined() {
    let transmitter = TestTransmitter::new();
    let http = Capturing::new(&transmitter);
    let provider = ClientCredentialsSsfTransmitterTokenProvider::new(
        http.clone(),
        token_uri(&transmitter),
        "client:1",
        "s3cr3t+/% &=",
        SsfClientCredentialsOptions::default(),
    );
    // not the client of the transmitter, the request is what matters
    assert!(provider.access_token().await.is_err());
    let request = &http.requests()[0];
    let credentials = request.header("Authorization").unwrap().strip_prefix("Basic ").unwrap();
    let credentials = base64::engine::general_purpose::STANDARD.decode(credentials).unwrap();
    assert_eq!(
        String::from_utf8(credentials).unwrap(),
        "client%3A1:s3cr3t%2B%2F%25+%26%3D"
    );
    assert!(!http.last_form().contains_key("client_secret"));

    // nothing changes for credentials of letters, digits, '-', '_', '.' and '*'
    let provider = ClientCredentialsSsfTransmitterTokenProvider::new(
        http.clone(),
        token_uri(&transmitter),
        TestTransmitter::CLIENT_ID,
        TestTransmitter::CLIENT_SECRET,
        SsfClientCredentialsOptions::default(),
    );
    assert!(provider.access_token().await.unwrap().is_some());
}

#[tokio::test]
async fn token_request_with_another_grant_is_answered_with_unsupported_grant_type() {
    let transmitter = TestTransmitter::new();
    let request = easyssf_receiver::http::SsfHttpRequest::of("POST", token_uri(&transmitter)).with_body(
        "application/x-www-form-urlencoded",
        format!(
            "grant_type=password&client_id={}&client_secret={}",
            TestTransmitter::CLIENT_ID,
            TestTransmitter::CLIENT_SECRET
        ),
    );
    let response = easyssf_receiver::http::SsfHttpClient::execute(&transmitter, request)
        .await
        .unwrap();
    assert_eq!(response.status, 400);
    assert!(response.body.contains("unsupported_grant_type"), "{}", response.body);
}

// ---- tls_client_auth

/// RFC 8705, section 2: `client_id` in the request, the certificate in the handshake.
#[tokio::test]
async fn client_authenticating_with_its_certificate_sends_its_id_and_no_secret() {
    let transmitter = TestTransmitter::new();
    let http = Capturing::new(&transmitter);
    let provider = ClientCredentialsSsfTransmitterTokenProvider::with_tls_client_authentication(
        http.clone(),
        token_uri(&transmitter),
        TestTransmitter::CLIENT_ID,
        SsfClientCredentialsOptions {
            // the secret methods do not apply, whatever is asked for
            authenticate_with_request_body: true,
            scopes: vec!["ssf.read".to_owned()],
            ..SsfClientCredentialsOptions::default()
        },
    );
    // the transmitter of the tests asks for the secret: the request is what matters
    assert!(provider.access_token().await.is_err());
    let request = &http.requests()[0];
    assert_eq!(request.header("Authorization"), None);
    let form = http.last_form();
    assert_eq!(form["client_id"], TestTransmitter::CLIENT_ID);
    assert_eq!(form["grant_type"], "client_credentials");
    assert_eq!(form["scope"], "ssf.read");
    assert!(!form.contains_key("client_secret"));
    assert!(!form.contains_key("client_assertion"));
}

// ---- private_key_jwt

#[test]
fn private_key_jwt_needs_a_key_and_an_algorithm_that_fits_it() {
    assert!(SsfClientAssertionKey::from_pem(b"not a key").is_err());
    let rsa = assertion_key(&TestSigningKey::generate(2048, "rsa"));
    assert_eq!(rsa.algorithm(), Algorithm::RS256);
    for algorithm in [Algorithm::RS384, Algorithm::RS512, Algorithm::PS256, Algorithm::PS512] {
        assert_eq!(rsa.clone().with_algorithm(algorithm).unwrap().algorithm(), algorithm);
    }
    assert!(rsa.clone().with_algorithm(Algorithm::ES384).is_err());
    assert!(rsa.with_algorithm(Algorithm::HS256).is_err());
    let p384 = assertion_key(&TestSigningKey::generate_ec(TestCurve::P384, "p-384"));
    assert_eq!(p384.algorithm(), Algorithm::ES384);
    assert!(p384.clone().with_algorithm(Algorithm::ES256).is_err());
    assert!(p384.with_algorithm(Algorithm::RS256).is_err());
    let p256 = assertion_key(&TestSigningKey::generate_ec(TestCurve::P256, "p-256"));
    assert_eq!(p256.algorithm(), Algorithm::ES256);
    assert_eq!(p256.key_id(), Some("p-256"));
    assert_eq!(p256.with_key_id(Some(" ")).key_id(), None);
}

/// RFC 7523, section 3.
#[tokio::test]
async fn private_key_jwt_sends_a_new_signed_assertion_with_every_token_request() {
    let transmitter = TestTransmitter::new();
    let key = TestSigningKey::generate(2048, "client-key");
    transmitter.require_private_key_jwt(&[&key]);
    let http = Capturing::new(&transmitter);
    let provider = private_key_jwt(http.clone(), &transmitter, assertion_key(&key));
    assert_eq!(
        provider.access_token().await.unwrap().as_deref(),
        Some(TestTransmitter::ACCESS_TOKEN)
    );
    let request = &http.requests()[0];
    assert_eq!(request.header("Authorization"), None);
    let form = http.last_form();
    assert_eq!(form["client_id"], TestTransmitter::CLIENT_ID);
    assert_eq!(
        form["client_assertion_type"],
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    );
    assert!(!form.contains_key("client_secret"));
    let first = form["client_assertion"].clone();
    let header = header_of(&first);
    assert_eq!(
        (header["alg"].as_str(), header["kid"].as_str()),
        (Some("RS256"), Some("client-key"))
    );
    let claims = TestTransmitter::claims_of(&first);
    assert_eq!(claims["iss"], TestTransmitter::CLIENT_ID);
    assert_eq!(claims["sub"], TestTransmitter::CLIENT_ID);
    assert_eq!(claims["aud"], transmitter.token_uri());
    assert_eq!(claims["exp"].as_i64().unwrap() - claims["iat"].as_i64().unwrap(), 60);
    assert!(claims["jti"].as_str().is_some_and(|jti| !jti.is_empty()));

    // cached like any token; the transmitter takes every assertion once, so a new one is signed
    // for a new token
    provider.access_token().await.unwrap();
    assert_eq!(http.requests().len(), 1);
    provider.invalidate().await;
    provider.access_token().await.unwrap();
    let second = http.last_form()["client_assertion"].clone();
    assert_ne!(
        TestTransmitter::claims_of(&first)["jti"],
        TestTransmitter::claims_of(&second)["jti"]
    );
    assert_eq!(transmitter.token_requests(), 2);
    assert!(transmitter.client_authentication_failures().is_empty());
}

#[tokio::test]
async fn private_key_jwt_algorithm_follows_the_key_and_audience_and_algorithm_are_configurable() {
    let transmitter = TestTransmitter::new();
    let ec = TestSigningKey::generate_ec(TestCurve::P384, "ec-key");
    let rsa = TestSigningKey::generate(2048, "rsa-key");
    transmitter.require_private_key_jwt(&[&ec, &rsa]);
    let http = Capturing::new(&transmitter);
    private_key_jwt(http.clone(), &transmitter, assertion_key(&ec))
        .access_token()
        .await
        .unwrap();
    assert_eq!(header_of(&http.last_form()["client_assertion"])["alg"], "ES384");

    let provider = ClientCredentialsSsfTransmitterTokenProvider::with_private_key_jwt(
        http.clone(),
        token_uri(&transmitter),
        TestTransmitter::CLIENT_ID,
        assertion_key(&rsa)
            .with_algorithm(Algorithm::PS256)
            .unwrap()
            .with_key_id(None),
        SsfClientCredentialsOptions {
            // an authorization server that expects its issuer identifier
            client_assertion_audience: Some(transmitter.issuer().to_owned()),
            ..SsfClientCredentialsOptions::default()
        },
    );
    provider.access_token().await.unwrap();
    let assertion = http.last_form()["client_assertion"].clone();
    let header = header_of(&assertion);
    assert_eq!(header["alg"], "PS256");
    assert!(!header.contains_key("kid"));
    assert_eq!(TestTransmitter::claims_of(&assertion)["aud"], transmitter.issuer());
    assert!(transmitter.client_authentication_failures().is_empty());
}

#[tokio::test]
async fn assertion_signed_with_another_key_than_the_one_of_the_client_is_refused() {
    let transmitter = TestTransmitter::new();
    let key = TestSigningKey::generate(2048, "client-key");
    transmitter.require_private_key_jwt(&[&key]);
    let stranger = TestSigningKey::generate(2048, "client-key");
    let provider = private_key_jwt(transmitter.clone(), &transmitter, assertion_key(&stranger));
    assert!(provider.access_token().await.is_err());
    assert_eq!(
        transmitter.client_authentication_failures(),
        ["The client assertion is not signed with a key of the client"]
    );
    assert_eq!(transmitter.token_requests(), 0);
}

#[tokio::test]
async fn assertion_for_another_audience_is_refused() {
    let transmitter = TestTransmitter::new();
    let key = TestSigningKey::generate(2048, "client-key");
    transmitter.require_private_key_jwt(&[&key]);
    let provider = ClientCredentialsSsfTransmitterTokenProvider::with_private_key_jwt(
        transmitter.clone(),
        token_uri(&transmitter),
        TestTransmitter::CLIENT_ID,
        assertion_key(&key),
        SsfClientCredentialsOptions {
            client_assertion_audience: Some("https://another.example".to_owned()),
            ..SsfClientCredentialsOptions::default()
        },
    );
    assert!(provider.access_token().await.is_err());
    assert_eq!(
        transmitter.client_authentication_failures(),
        ["aud of the client assertion must be the token endpoint or the issuer"]
    );
}

#[tokio::test]
async fn client_with_a_secret_is_refused_where_an_assertion_is_required() {
    let transmitter = TestTransmitter::new();
    let key = TestSigningKey::generate(2048, "client-key");
    transmitter.require_private_key_jwt(&[&key]);
    let provider = ClientCredentialsSsfTransmitterTokenProvider::new(
        transmitter.clone(),
        token_uri(&transmitter),
        TestTransmitter::CLIENT_ID,
        TestTransmitter::CLIENT_SECRET,
        SsfClientCredentialsOptions::default(),
    );
    assert!(provider.access_token().await.is_err());
    assert_eq!(
        transmitter.client_authentication_failures(),
        ["client_assertion_type and client_assertion are required"]
    );
    transmitter.require_client_secret();
    assert!(provider.access_token().await.is_ok());
}

#[tokio::test]
async fn receiver_with_an_rsa_key_registers_its_stream_and_polls() {
    let transmitter = TestTransmitter::new();
    let key = TestSigningKey::generate(2048, "client-key");
    transmitter.require_private_key_jwt(&[&key]);
    let provider = private_key_jwt(transmitter.clone(), &transmitter, assertion_key(&key));
    registers_its_stream_and_polls(&transmitter, provider).await;
    assert_eq!(transmitter.token_requests(), 1);
}

#[tokio::test]
async fn receiver_with_an_ec_key_registers_its_stream_and_polls() {
    let transmitter = TestTransmitter::new();
    let key = TestSigningKey::generate_ec(TestCurve::P384, "client-key");
    transmitter.require_private_key_jwt(&[&key]);
    let provider = private_key_jwt(transmitter.clone(), &transmitter, assertion_key(&key));
    registers_its_stream_and_polls(&transmitter, provider).await;
}

// ---- an assertion of the platform, such as a Kubernetes service account token

fn with_assertion_file(
    http: impl easyssf_receiver::http::SsfHttpClient,
    transmitter: &TestTransmitter,
    file: &TempFile,
) -> ClientCredentialsSsfTransmitterTokenProvider {
    ClientCredentialsSsfTransmitterTokenProvider::with_client_assertion(
        http,
        token_uri(transmitter),
        None,
        FileSsfClientAssertionProvider::new(file.0.clone()),
        SsfClientCredentialsOptions::default(),
    )
}

fn in_a_minute() -> SystemTime {
    SystemTime::now() + Duration::from_secs(60)
}

struct NoAssertion;

#[async_trait]
impl SsfClientAssertionProvider for NoAssertion {
    async fn client_assertion(&self) -> Result<String, BoxError> {
        Ok(" ".to_owned())
    }
}

/// No file yet, an empty one, a provider without an assertion: no token request.
#[tokio::test]
async fn fails_without_client_assertion_and_asks_for_it_again() {
    let transmitter = TestTransmitter::new();
    let platform = TestSigningKey::generate(2048, "platform");
    transmitter.require_client_assertion(PLATFORM, SERVICE_ACCOUNT, &[&platform]);
    let file = TempFile::new();
    let http = Capturing::new(&transmitter);
    let provider = with_assertion_file(http.clone(), &transmitter, &file);
    let error = provider.access_token().await.unwrap_err();
    assert!(
        error.to_string().contains("Could not obtain the client assertion"),
        "{error}"
    );
    file.write("  \n");
    assert!(provider.access_token().await.is_err());
    let none = ClientCredentialsSsfTransmitterTokenProvider::with_client_assertion(
        http.clone(),
        token_uri(&transmitter),
        None,
        NoAssertion,
        SsfClientCredentialsOptions::default(),
    );
    let error = none.access_token().await.unwrap_err();
    assert!(error.to_string().contains("There is no client assertion"), "{error}");
    assert!(http.requests().is_empty());
    // the platform wrote the token meanwhile
    file.write(&transmitter.sign_client_assertion(&platform, PLATFORM, SERVICE_ACCOUNT, in_a_minute()));
    assert!(provider.access_token().await.unwrap().is_some());
}

#[tokio::test]
async fn client_assertion_is_read_from_the_file_for_every_token_request() {
    let transmitter = TestTransmitter::new();
    let platform = TestSigningKey::generate(2048, "platform");
    transmitter.require_client_assertion(PLATFORM, SERVICE_ACCOUNT, &[&platform]);
    let file = TempFile::new();
    let first = transmitter.sign_client_assertion(&platform, PLATFORM, SERVICE_ACCOUNT, in_a_minute());
    file.write(&format!("{first}\n"));
    let http = Capturing::new(&transmitter);
    let provider = with_assertion_file(http.clone(), &transmitter, &file);
    provider.access_token().await.unwrap();
    let form = http.last_form();
    assert_eq!(form["client_assertion"], first);
    assert_eq!(
        form["client_assertion_type"],
        "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"
    );
    // RFC 7523, section 2.2; no client id was given, so none is sent
    assert!(!form.contains_key("client_id"));
    assert_eq!(http.requests()[0].header("Authorization"), None);
    // the platform replaced the token
    let second = transmitter.sign_client_assertion(&platform, PLATFORM, SERVICE_ACCOUNT, in_a_minute());
    file.write(&second);
    provider.invalidate().await;
    provider.access_token().await.unwrap();
    assert_eq!(http.last_form()["client_assertion"], second);
}

#[tokio::test]
async fn client_assertion_of_a_provider_is_sent_with_the_client_id() {
    let transmitter = TestTransmitter::new();
    let platform = TestSigningKey::generate(2048, "platform");
    transmitter.require_client_assertion(PLATFORM, SERVICE_ACCOUNT, &[&platform]);
    let assertion = transmitter.sign_client_assertion(&platform, PLATFORM, SERVICE_ACCOUNT, in_a_minute());
    let asked = Arc::new(Mutex::new(0));

    struct Counting(String, Arc<Mutex<usize>>);
    #[async_trait]
    impl SsfClientAssertionProvider for Counting {
        async fn client_assertion(&self) -> Result<String, BoxError> {
            *self.1.lock().unwrap() += 1;
            Ok(self.0.clone())
        }
    }

    let http = Capturing::new(&transmitter);
    let provider = ClientCredentialsSsfTransmitterTokenProvider::with_client_assertion(
        http.clone(),
        token_uri(&transmitter),
        Some(TestTransmitter::CLIENT_ID),
        Counting(assertion.clone(), asked.clone()),
        SsfClientCredentialsOptions::default(),
    );
    provider.access_token().await.unwrap();
    let form = http.last_form();
    assert_eq!(form["client_id"], TestTransmitter::CLIENT_ID);
    assert_eq!(form["client_assertion"], assertion);
    assert_eq!(*asked.lock().unwrap(), 1);
}

#[tokio::test]
async fn assertion_of_another_workload_or_another_platform_is_refused() {
    let transmitter = TestTransmitter::new();
    let platform = TestSigningKey::generate(2048, "platform");
    transmitter.require_client_assertion(PLATFORM, SERVICE_ACCOUNT, &[&platform]);
    let file = TempFile::new();
    let provider = with_assertion_file(transmitter.clone(), &transmitter, &file);
    // the token of another service account of the cluster
    file.write(&transmitter.sign_client_assertion(
        &platform,
        PLATFORM,
        "system:serviceaccount:apps:other",
        in_a_minute(),
    ));
    assert!(provider.access_token().await.is_err());
    // the right names, signed by another cluster
    let other_cluster = TestSigningKey::generate(2048, "platform");
    file.write(&transmitter.sign_client_assertion(&other_cluster, PLATFORM, SERVICE_ACCOUNT, in_a_minute()));
    assert!(provider.access_token().await.is_err());
    // a token the platform issued for another audience than the transmitter
    let mut claims = TestTransmitter::claims_of(&transmitter.sign_client_assertion(
        &platform,
        PLATFORM,
        SERVICE_ACCOUNT,
        in_a_minute(),
    ));
    claims.insert("aud".to_owned(), "https://kubernetes.default.svc".into());
    file.write(&TestTransmitter::sign(
        &platform,
        Some(TestTransmitter::JWT_TYPE),
        &claims,
    ));
    assert!(provider.access_token().await.is_err());
    assert_eq!(
        transmitter.client_authentication_failures(),
        [
            format!("iss and sub of the client assertion must be {PLATFORM} and {SERVICE_ACCOUNT}"),
            format!("The client assertion is not signed with a key of {PLATFORM}"),
            "aud of the client assertion must be the token endpoint or the issuer".to_owned(),
        ]
    );
    assert_eq!(transmitter.token_requests(), 0);
}

#[tokio::test]
async fn expired_assertion_of_the_platform_is_refused_until_the_platform_replaces_it() {
    let transmitter = TestTransmitter::new();
    let platform = TestSigningKey::generate(2048, "platform");
    transmitter.require_client_assertion(PLATFORM, SERVICE_ACCOUNT, &[&platform]);
    let file = TempFile::new();
    let provider = with_assertion_file(transmitter.clone(), &transmitter, &file);
    file.write(&transmitter.sign_client_assertion(
        &platform,
        PLATFORM,
        SERVICE_ACCOUNT,
        SystemTime::now() - Duration::from_secs(1),
    ));
    assert!(provider.access_token().await.is_err());
    assert_eq!(
        transmitter.client_authentication_failures(),
        ["The client assertion is expired"]
    );
    // the kubelet writes a new token into the file, the receiver reads it for the next request
    file.write(&transmitter.sign_client_assertion(&platform, PLATFORM, SERVICE_ACCOUNT, in_a_minute()));
    assert!(provider.access_token().await.unwrap().is_some());
}

#[tokio::test]
async fn receiver_with_an_assertion_of_the_platform_registers_its_stream_and_polls() {
    let transmitter = TestTransmitter::new();
    let platform = TestSigningKey::generate(2048, "platform");
    transmitter.require_client_assertion(PLATFORM, SERVICE_ACCOUNT, &[&platform]);
    let file = TempFile::new();
    file.write(&transmitter.sign_client_assertion(&platform, PLATFORM, SERVICE_ACCOUNT, in_a_minute()));
    // no client id: the assertion tells the client
    let provider = Arc::new(with_assertion_file(transmitter.clone(), &transmitter, &file));
    registers_its_stream_and_polls(&transmitter, provider.clone()).await;
    // the token of the platform is presented again until the platform replaces it
    provider.invalidate().await;
    assert!(provider.access_token().await.unwrap().is_some());
    assert_eq!(transmitter.token_requests(), 2);
}

// ---- private_key_jwt with a certificate (RFC 7515, section 4.1.8), as Microsoft Entra ID has it

#[test]
fn certificate_of_the_client_assertion_has_to_be_the_one_of_the_key() {
    let rsa = TestSigningKey::generate(2048, "client-rsa");
    let other_rsa = TestSigningKey::generate(2048, "other-rsa");
    let ec = TestSigningKey::generate_ec(TestCurve::P384, "client-ec");
    let other_ec = TestSigningKey::generate_ec(TestCurve::P384, "other-ec");
    let p256 = TestSigningKey::generate_ec(TestCurve::P256, "client-p256");
    // of another key of the same type, of a key of another type, of another curve
    for (key, certificate) in [
        (&rsa, &other_rsa),
        (&ec, &other_ec),
        (&rsa, &ec),
        (&ec, &rsa),
        (&ec, &p256),
    ] {
        let error = assertion_key(key)
            .with_certificate(certificate.certificate_pem().as_bytes())
            .unwrap_err();
        assert!(error.contains("not the one of the private key"), "{error}");
    }
    // what is no certificate
    for no_certificate in [
        &b"-----BEGIN CERTIFICATE-----\nnot base64\n-----END CERTIFICATE-----"[..],
        b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----",
        b"",
        rsa.private_key_pem().as_bytes(),
        &rsa.certificate_der()[..40],
    ] {
        assert!(assertion_key(&rsa).with_certificate(no_certificate).is_err());
    }
    // its own, in PEM and in DER, for every type of key and with the algorithm Entra asks for
    for key in [&rsa, &ec, &p256] {
        let named = assertion_key(key)
            .with_certificate(key.certificate_pem().as_bytes())
            .unwrap();
        assert_eq!(
            named.certificate_thumbprint(),
            Some(key.certificate_thumbprint().as_str())
        );
        assert!(assertion_key(key).with_certificate(key.certificate_der()).is_ok());
    }
    let ps256 = assertion_key(&rsa)
        .with_algorithm(jsonwebtoken::Algorithm::PS256)
        .unwrap();
    assert!(ps256.with_certificate(rsa.certificate_der()).is_ok());
    assert_eq!(assertion_key(&rsa).certificate_thumbprint(), None);
}

#[tokio::test]
async fn assertion_that_names_no_certificate_or_another_one_is_refused_where_the_certificate_finds_the_key() {
    let transmitter = TestTransmitter::new();
    let key = TestSigningKey::generate_ec(TestCurve::P384, "client-key");
    let other = TestSigningKey::generate_ec(TestCurve::P384, "other-key");
    transmitter.require_private_key_jwt_with_certificates(&[&key]);
    // a kid does not find a certificate
    let provider = private_key_jwt(transmitter.clone(), &transmitter, assertion_key(&key));
    assert!(provider.access_token().await.is_err());
    // the certificate of a key the server does not have for the client
    let named = assertion_key(&other).with_certificate(other.certificate_der()).unwrap();
    let provider = private_key_jwt(transmitter.clone(), &transmitter, named);
    assert!(provider.access_token().await.is_err());
    let failures = transmitter.client_authentication_failures();
    assert!(failures[0].contains("names no certificate"), "{failures:?}");
    assert!(failures[1].contains("not one of the client"), "{failures:?}");
}

#[tokio::test]
async fn private_key_jwt_names_the_certificate_of_its_key_by_its_thumbprint() {
    let transmitter = TestTransmitter::new();
    let key = TestSigningKey::generate_ec(TestCurve::P384, "client-key");
    transmitter.require_private_key_jwt_with_certificates(&[&key]);
    let http = Capturing::new(&transmitter);
    let named = assertion_key(&key)
        .with_certificate(key.certificate_pem().as_bytes())
        .unwrap();
    let provider = private_key_jwt(http.clone(), &transmitter, named);
    assert_eq!(
        provider.access_token().await.unwrap().as_deref(),
        Some(TestTransmitter::ACCESS_TOKEN)
    );
    let assertion = http.last_form()["client_assertion"].clone();
    let header = header_of(&assertion);
    assert_eq!(header["x5t#S256"], key.certificate_thumbprint());
    // the thumbprint is of the DER encoding, 32 bytes
    let thumbprint = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(header["x5t#S256"].as_str().unwrap())
        .unwrap();
    assert_eq!(thumbprint.len(), 32);
    // next to the kid, and typed
    assert_eq!(header["kid"], "client-key");
    assert_eq!(header["typ"], "JWT");
    assert_eq!(header["alg"], "ES384");
    let claims = TestTransmitter::claims_of(&assertion);
    assert_eq!(claims["nbf"], claims["iat"]);
    assert!(transmitter.client_authentication_failures().is_empty());

    // without a certificate the header names none
    let plain = TestTransmitter::new();
    plain.require_private_key_jwt(&[&key]);
    let http = Capturing::new(&plain);
    let provider = private_key_jwt(http.clone(), &plain, assertion_key(&key));
    provider.access_token().await.unwrap();
    let header = header_of(&http.last_form()["client_assertion"]);
    assert!(!header.contains_key("x5t#S256"));
    assert_eq!(header["typ"], "JWT");
}

#[tokio::test]
async fn receiver_that_names_its_certificate_registers_its_stream_and_polls() {
    let transmitter = TestTransmitter::new();
    let key = TestSigningKey::generate(2048, "client-key");
    transmitter.require_private_key_jwt_with_certificates(&[&key]);
    let named = assertion_key(&key)
        .with_algorithm(jsonwebtoken::Algorithm::PS256)
        .unwrap()
        .with_certificate(key.certificate_pem().as_bytes())
        .unwrap();
    registers_its_stream_and_polls(&transmitter, private_key_jwt(transmitter.clone(), &transmitter, named)).await;
}

/// The message of a token request that failed is what a poll that needed the token fails with,
/// and what the health of an application shows: the token endpoint, which is of the
/// configuration, without what may be a secret, and nothing the HTTP client said.
#[tokio::test]
async fn failed_token_request_does_not_name_the_query_of_the_token_endpoint() {
    let with_key = Url::parse("https://user:pw0rd@auth.example/token?key=token-secret").unwrap();
    let provider = |http: Arc<dyn easyssf_receiver::http::SsfHttpClient>| {
        ClientCredentialsSsfTransmitterTokenProvider::new(
            http,
            with_key.clone(),
            "receiver",
            "secret",
            SsfClientCredentialsOptions::default(),
        )
    };
    for (http, said) in [
        (
            Arc::new(common::Answering(503, "")) as Arc<dyn easyssf_receiver::http::SsfHttpClient>,
            "the token endpoint answered with status 503",
        ),
        (Arc::new(common::Answering(200, "{}")), "has no access_token"),
        (
            Arc::new(common::Answering(200, "\"token-secret\"")),
            "the token response is not a JSON object",
        ),
        (Arc::new(common::QuotingItsUrl), "The request failed"),
        (Arc::new(common::Saying("the proxy is away")), "the proxy is away"),
    ] {
        let provider = provider(http);
        let error = provider.access_token().await.unwrap_err();
        let described = error.to_string();
        assert!(described.contains(said), "{said}: {described}");
        assert!(described.contains("https://auth.example/token"), "{said}: {described}");
        for secret in ["token-secret", "pw0rd", "connection refused"] {
            assert!(!described.contains(secret), "{said}: {described}");
        }
        // the provider of easyssf says its failure in its own words
        assert_eq!(provider.reason_of(&error), described);
    }
}
