//! The walk through the README section "Several tenants": each tenant is a transmitter of its
//! own, and an event of one is no event of another.

use base64::Engine;
use serde_json::{Value, json};

struct Started {
    base_url: String,
    http: reqwest::Client,
}

/// Starts the application on a port of its own, with the tenants of `config.toml`.
async fn start() -> Started {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("port");
    let base_url = format!("http://{}", listener.local_addr().expect("address"));
    let mut config = example_multi_tenant_transmitter::configuration().expect("configuration");
    config.base_url = base_url.clone();
    let application = example_multi_tenant_transmitter::build(&config).expect("application");
    tokio::spawn(axum::serve(listener, application.router.clone()).into_future());
    Started {
        base_url,
        http: reqwest::Client::new(),
    }
}

impl Started {
    async fn post(&self, url: &str, token: Option<&str>, body: Value) -> reqwest::Response {
        let mut request = self.http.post(url).json(&body);
        if let Some(token) = token {
            request = request.bearer_auth(token);
        }
        request.send().await.expect("a response")
    }

    async fn get(&self, url: &str) -> reqwest::Response {
        self.http.get(url).send().await.expect("a response")
    }

    /// A polled stream of the receiver of a tenant; its poll endpoint.
    async fn stream_of(&self, tenant: &str, token: &str) -> String {
        let url = format!("{}/tenants/{tenant}/streams", self.base_url);
        let created = self
            .post(
                &url,
                Some(token),
                json!({ "delivery": { "method": "urn:ietf:rfc:8936" } }),
            )
            .await;
        assert_eq!(created.status(), 201);
        let stream: Value = created.json().await.unwrap();
        stream["delivery"]["endpoint_url"].as_str().unwrap().to_owned()
    }

    /// The claims of the SETs a poll hands out.
    async fn poll(&self, poll: &str, token: &str) -> Vec<Value> {
        let polled: Value = self.post(poll, Some(token), json!({})).await.json().await.unwrap();
        polled["sets"]
            .as_object()
            .unwrap()
            .values()
            .map(|set| {
                let payload = set.as_str().unwrap().split('.').nth(1).expect("a JWS");
                let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(payload)
                    .expect("base64url");
                serde_json::from_slice(&payload).expect("claims")
            })
            .collect()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn token_of_one_tenant_is_none_of_another() {
    let app = start().await;
    let stream = json!({ "delivery": { "method": "urn:ietf:rfc:8936" } });
    let globex = format!("{}/tenants/globex/streams", app.base_url);
    assert_eq!(
        app.post(&globex, Some("acme-token"), stream.clone()).await.status(),
        401
    );
    assert_eq!(app.post(&globex, None, stream.clone()).await.status(), 401);
    // and a tenant nobody has is no transmitter at all
    let nobody = format!("{}/tenants/initech/streams", app.base_url);
    assert_eq!(app.post(&nobody, Some("acme-token"), stream).await.status(), 404);
    let metadata = format!("{}/.well-known/ssf-configuration/tenants/initech", app.base_url);
    assert_eq!(app.get(&metadata).await.status(), 404);
    // a name that is none
    let named = format!("{}/admin/tenants/Not_A_Name", app.base_url);
    assert_eq!(app.post(&named, None, json!({})).await.status(), 400);
    let again = format!("{}/admin/tenants/acme", app.base_url);
    assert_eq!(app.post(&again, None, json!({})).await.status(), 409);
}

#[tokio::test(flavor = "multi_thread")]
async fn each_tenant_is_a_transmitter_of_its_own() {
    let app = start().await;
    let tenants: Value = app
        .get(&format!("{}/admin/tenants", app.base_url))
        .await
        .json()
        .await
        .unwrap();
    let names: Vec<&str> = tenants
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["acme", "globex"]);

    // each with its issuer, its metadata and its key
    let mut keys = Vec::new();
    for tenant in tenants.as_array().unwrap() {
        let issuer = tenant["issuer"].as_str().unwrap();
        assert_eq!(
            issuer,
            format!("{}/tenants/{}", app.base_url, tenant["name"].as_str().unwrap())
        );
        let metadata: Value = app
            .get(tenant["ssf_configuration"].as_str().unwrap())
            .await
            .json()
            .await
            .unwrap();
        assert_eq!(metadata["issuer"], issuer);
        let jwks: Value = app
            .get(metadata["jwks_uri"].as_str().unwrap())
            .await
            .json()
            .await
            .unwrap();
        keys.push(jwks["keys"][0]["kid"].clone());
    }
    assert_ne!(keys[0], keys[1]);

    let acme = app.stream_of("acme", "acme-token").await;
    let globex = app.stream_of("globex", "globex-token").await;

    // something happens to a user of acme
    let revoke = format!("{}/admin/tenants/acme/users/alice/revoke-sessions", app.base_url);
    let published: Value = app.post(&revoke, None, json!({})).await.json().await.unwrap();
    assert_eq!(published["sets"].as_array().unwrap().len(), 1);
    let sets = app.poll(&acme, "acme-token").await;
    assert_eq!(sets.len(), 1);
    let issuer = format!("{}/tenants/acme", app.base_url);
    assert_eq!(sets[0]["iss"], issuer);
    assert_eq!(sets[0]["aud"], format!("{issuer}/receivers/receiver"));
    assert_eq!(
        sets[0]["sub_id"],
        json!({ "format": "iss_sub", "iss": issuer, "sub": "alice" })
    );
    // which the receiver of globex does not hear of
    assert!(app.poll(&globex, "globex-token").await.is_empty());

    // a tenant is added while the application runs, with a token of its own
    let added = app
        .post(&format!("{}/admin/tenants/initech", app.base_url), None, json!({}))
        .await;
    assert_eq!(added.status(), 201);
    let initech: Value = added.json().await.unwrap();
    let token = initech["receiver_token"].as_str().unwrap();
    let poll = app.stream_of("initech", token).await;
    assert!(app.poll(&poll, token).await.is_empty());

    // and removed, with its streams
    let removed = app
        .http
        .delete(format!("{}/admin/tenants/acme", app.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(removed.status(), 204);
    assert_eq!(app.post(&acme, Some("acme-token"), json!({})).await.status(), 404);
    let again = app
        .http
        .delete(format!("{}/admin/tenants/acme", app.base_url))
        .send()
        .await
        .unwrap();
    assert_eq!(again.status(), 404);
    // a tenant of that name again starts without them
    assert_eq!(
        app.post(&format!("{}/admin/tenants/acme", app.base_url), None, json!({}))
            .await
            .status(),
        201
    );
    let listed: Value = app
        .get(&format!("{}/admin/tenants", app.base_url))
        .await
        .json()
        .await
        .unwrap();
    assert_eq!(listed[0]["streams"], 0);
}
