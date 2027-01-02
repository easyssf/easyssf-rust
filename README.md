# easyssf-rust

Building blocks for the
[OpenID Shared Signals Framework (SSF)](https://openid.net/specs/openid-sharedsignals-framework-1_0.html)
in Rust, for applications that receive security events: a framework independent **receiver**
library, a crate for **axum** (and through tower for tonic, Loco and Leptos), a crate for
**actix-web**, and database stores on **sqlx**. A port of [easyssf for Java](https://github.com/easyssf/easyssf),
following the layout of the Java modules and of [easyssf-dotnet](https://github.com/easyssf/easyssf-dotnet);
the three share their test suites, their database tables and their configuration keys.

**Turn a Rust application into an SSF receiver without implementing SET validation, metadata
discovery, PUSH and POLL delivery, stream management and replay protection yourself.** Reacting to
a security event is a closure:

```rust
let receiver = SsfReceiver::builder(config)
    .handler(for_event("CaepSessionRevoked", |context: SsfEventContext| async move {
        let subject = context.subject();
        // end what you hold for subject.session_id() or subject.subject()
        Ok(())
    }))
    .build()?;
receiver.start();                                // registers the stream, starts polling
let app = Router::new().merge(push_router_for(&receiver)); // POST /ssf/push
```

## Crates

| Crate | Holds |
|---|---|
| `easyssf-core` | The vocabulary: SETs, subjects, event types with aliases and families, the typed CAEP, RISC and SCIM events, stream requests and configurations, transmitter metadata, the HTTP client trait both sides call with |
| `easyssf-receiver` | The receiver without a web framework: verification, de-duplication with a lease, push and poll, stream management, typed handlers, token revocation, session termination, metrics; the configuration types and `SsfReceiver`, which assembles a receiver from them |
| `easyssf-receiver-axum` | `push_router_for()`, `SsfRevocationLayer` for resource servers, `SsfSessionRevocationLayer` for tower-sessions |
| `easyssf-receiver-actix-web` | `configure_push_for()`, `SsfRevocation` middleware, `SsfSessionRevocation` for actix-session |
| `easyssf-receiver-sqlx` | The three tables shared with Java and .NET, on SQLite, PostgreSQL, MySQL and MariaDB |
| `easyssf-test` | `TestTransmitter`: signs SETs, serves metadata and the JWK Set, issues access tokens, emulates stream management and polling, in-process through the receiver's HTTP client trait |
| [`easyssf-transmitter`](easyssf-transmitter) | **Not published, a proof of concept:** a minimal transmitter, to use the types of `easyssf-core` from the producing side and to test the receiver against something real; with [`easyssf-transmitter-sqlx`](easyssf-transmitter-sqlx) for its stores on a database and [`easyssf-transmitter-axum`](easyssf-transmitter-axum) for its endpoints |

Rocket, Poem, Salvo and warp need no crate: read the `Authorization` header and the body, call
`SsfPushHandler::handle`, answer with its status and body (see [Plain Rust](#plain-rust)).

## What it does

- **Verifies a SET** (RFC 8417): signature against the transmitter's JWK Set, `typ`, `iss`,
  `aud`, `jti`, `iat`, `events` and the top-level `sub_id` SSF 1.0 requires. Rejections carry the
  error codes of RFC 8935 (`invalid_request`, `invalid_key`, `invalid_issuer`, `invalid_audience`).
  `jsonwebtoken` checks the signature only; every claim rule is the library's, because a SET has
  no `exp` and jsonwebtoken's defaults would reject every SET. Also refused, as `invalid_request`:
  text that is not Unicode anywhere in the header or the claims (an escaped surrogate without its
  pair, RFC 8259, section 8.2), a `jti` that holds U+0000 or is longer than 255 UTF-16 code units,
  which are limits of the receiver and of no specification, and an event whose name in `events`
  is empty or blank (RFC 8417, section 2.2).
- **Holds a SET to what the receiver demands of it** beyond its validity, with policies
  (`SsfSetPolicy`): they are asked after verification, in order, and a SET one of them refuses is
  answered like an invalid one. The policy of the library is the age of a SET, see
  [What a receiver demands of a SET](#what-a-receiver-demands-of-a-set).
- **Caches the JWK Set** and fetches it again when a SET names a key it does not know, rate
  limited so that bogus SETs cannot make the receiver flood the transmitter.
- Accepts only asymmetric signature algorithms (`RS256` to `RS512`, `PS256` to `PS512` and `ES384`
  by default; `ES256` and `EdDSA` when asked for, with a warning), RSA keys of at least 2048 bits
  and EC keys on the curve of the algorithm only.
- Resolves **subjects** (RFC 9493): every simple format, complex subjects, aliases, the `scim`
  format, and the conventions of early SSF drafts and of Keycloak behind explicit modes.
- Knows the **event types** of SSF, CAEP, RISC and SCIM Events (RFC 9967) by URI and by alias
  (`CaepSessionRevoked`), and lets you register aliases for vendor specific types and **families**
  for the event types of an application or of a profile that is still a draft
  (`SsfEventFamily::register`, `easyssf.event-families`).
- **Receives pushed SETs** (RFC 8935): checks the transmitter's `Authorization` header in constant
  time, verifies, **skips SETs it has already processed** (`jti` de-duplication with a lease and
  claim renewal, so a SET another instance is handling is left alone and one abandoned by a crash
  is taken over), hands verified events to the handlers, answers `202`, `400` with an error
  document, `401`, `413`, `500` or `503`. The web framework crates check the header before they
  read the body and run the processing in a spawned task, so a transmitter that disconnects does
  not cancel the handlers. One endpoint serves all transmitters, or every transmitter gets
  [an endpoint of its own](#an-endpoint-per-transmitter).
- **Discovers the transmitter** from its `.well-known/ssf-configuration`, at the SSF location and
  at the one OpenID providers tend to use, and holds its issuer and endpoints, the poll endpoint
  included, to `https` unless a loopback address (`localhost`, `127.0.0.0/8`, `::1`) or
  `allow-insecure-http` says otherwise. Responses of the transmitter are bounded,
  `http.max-response-size` (4 MiB by default).
- **Manages its stream**: looks a stream up by id, or reuses, updates or creates the stream the
  receiver wants, in the background with retries; `SsfStreamClient` for the management API, which
  refuses every stream with another issuer than the transmitter. What a receiver asks of a stream
  is an `SsfStreamRequest`; properties a transmitter defines for itself (`property`,
  `SsfStreamDelivery::with_property`) are sent as they are and compared, numbers as JSON numbers,
  when the registrar decides whether an existing stream is what is asked for. The delivery method
  names of the SSE drafts are read as push and poll. `stop()` lets a call in progress
  complete (`stop_with_timeout` sets how long) and deletes a stream created on the way if the
  stream is deleted on shutdown.
- **Polls** (RFC 8936) with short or long polling, acknowledges handled SETs and reports invalid
  ones, and ones listed under a key other than their `jti`, with the next request, keeps
  acknowledgements in an `SsfPollAckStore`, and the ones a store cannot keep (a `jti` that is too
  long, holds U+0000 or is not Unicode) in memory until a request carried them, bounded and by the
  transmitter or endpoint they belong to; backs off on `Retry-After`, also when it stops, and takes only a poll
  response for one: an answer without a `sets` object fails the poll instead of passing for "no
  SETs" (`poll.allow-empty-response` for the transmitters that answer so).
- **Authenticates at the transmitter** with a configured access token or the client credentials
  grant, [with a client secret, `private_key_jwt`, a client assertion of the platform or the TLS
  client certificate](#authenticating-at-the-token-endpoint).
- **Revokes access tokens and sessions**: `session-revoked` events fill an
  `SsfTokenRevocationStore`; the axum layer and the actix middleware reject tokens with that `sid`
  or that `sub` issued up to the event, and the session layers end sessions on their next request.
  An `SsfSessionTerminator` ends server-side sessions as the event arrives. The events of a
  transmitter only take effect on the tokens and sessions of
  [the issuers it is responsible for](#issuers-a-transmitter-is-responsible-for).
- **Typed events** with handler traits: `SsfCaepEventHandler`, `SsfRiscEventHandler`,
  `SsfScimEventHandler`, each adapted with `caep(...)`, `risc(...)` or `scim(...)`. The events of
  a SET as the types of their families (`context.events()`, `events_of::<SsfCaepEvent>()`), with
  `SsfStreamEvent` for the events about a stream and `SsfGenericEvent` for event types the library
  has no model of, and a handler per type: `for_events(|event: SsfCaepEvent, context| ...)`.
- **Maps event types to what they do** (`event-actions`), in any application, see
  [What an event does](#what-an-event-does).
- Records **metrics** with the `metrics` facade under the Java names (feature `metrics`) and
  reports its **health** (`receiver.health()`). A URL of the transmitter is not named there, in
  messages or in the log, as a transmitter may put a token into the URL of its poll endpoint: a
  poll that failed reads "Poll request failed with status 503". A URL of the configuration is
  named without its query, its fragment and its user information. What somebody else says is
  not quoted either, see [What a message says](#what-a-message-says).

## Getting started

```toml
[dependencies]
easyssf-receiver = "0.9.0"
easyssf-receiver-axum = "0.9.0"
```

The configuration keys are those of the Spring Boot starter and the .NET options, in kebab-case,
deserialized with serde from TOML, YAML, JSON or the environment through the configuration crate of
your choice (figment, config-rs, ...), under `easyssf.receiver`:

```toml
[easyssf.receiver]
transmitter-issuer = "https://idp.example/realms/demo"   # required
expected-audience = "https://my-app.example"             # or let the receiver register the stream
[easyssf.receiver.push]
expected-auth-header = "Bearer ${SSF_PUSH_SECRET}"       # recommended
```

```rust
use easyssf_receiver::{SsfReceiver, config::SsfReceiverConfig, event::for_event};
use easyssf_receiver_axum::{SsfRevocationLayer, push_router_for};

let config: SsfReceiverConfig = figment.extract_inner("easyssf.receiver")?;
let receiver = SsfReceiver::builder(config)
    .handler(for_event("CaepCredentialChange", credentials_changed))
    .build()?;                                   // validates the configuration
receiver.start();                                // registers the stream, starts polling

let app = Router::new()
    .route("/api/orders", get(orders))
    // after the layer that validates the access token and leaves its claims on the request
    .layer(SsfRevocationLayer::new(receiver.token_revocation_store(), |parts| {
        parts.extensions.get::<SsfTokenClaims>().cloned()
    }))
    .merge(push_router_for(&receiver));          // POST /ssf/push
axum::serve(listener, app).with_graceful_shutdown(shutdown_signal()).await?;
receiver.shutdown().await;                       // sends the acknowledgements it owes
```

To poll instead of being pushed to, and to let the receiver register its own stream:

```toml
[easyssf.receiver]
transmitter-issuer = "https://idp.example/realms/demo"
delivery-method = "poll"
[easyssf.receiver.stream]
management = "receiver"
events-requested = ["CaepSessionRevoked", "CaepCredentialChange"]
[easyssf.receiver.poll]
long-polling = true
[easyssf.receiver.oauth2]
token-uri = "https://idp.example/realms/demo/protocol/openid-connect/token"
client-id = "my-app"
client-secret = "..."
```

The audience of the stream is learned from the registration, so `expected-audience` is not needed.
Several transmitters go under `easyssf.receiver.transmitters.<name>`, each with the same settings;
the one at `easyssf.receiver` is named `default`. A customizer replaces parts of any transmitter
before it is built: `.customize_transmitter(|builder| if builder.name == "okta" { ... })`.

Every setting, with its default, is documented on `SsfReceiverConfig` and its sub-structs
(`cargo doc`); the keys are those of the
[.NET configuration table](https://github.com/easyssf/easyssf-dotnet#configuration) in
kebab-case, with durations as strings such as `"30s"` or `"24h"`.

### Issuers a transmitter is responsible for

The signature of a SET proves who sent it, not that the sender is responsible for the subject. The
events of a transmitter therefore take effect on the sessions and access tokens of its own issuer,
the `iss` of its SETs, and of the issuers listed in `subject-issuers`, nothing else. That matters as
soon as a receiver has more than one transmitter, the identity providers of the tenants of an
application for instance: the one of a tenant cannot end the sessions or revoke the tokens of the
users of another, whatever it writes into the subject of an event.

An identity provider that sends its own events needs no setting. **A transmitter that is not the
issuer of the tokens and sessions, an SSF service next to the identity provider for instance, has
to be given that issuer; its events are ignored otherwise, with a warning:**

```toml
[easyssf.receiver]
transmitter-issuer = "https://ssf.acme.example"
subject-issuers = ["https://login.acme.example"]     # the iss of the access and ID tokens
```

`SsfTokenRevocationEventHandler` and `SsfSessionTerminationEventHandler` apply the rule. A handler
of your own finds the issuers in `context.subject_issuers()`, the one of the SET first, and an
`SsfSessionTerminator` gets them in `terminate_sessions_within(subject, issuers)`: implement it
where users of several issuers log in, and match with `subject_claims_matcher::matches_within`, so
that a subject that names no issuer, an email address or a session identifier, only ends sessions
whose `iss` is one of them. Without the configured receiver, the issuers go to
`SsfTransmitterBuilder::subject_issuers` and `SsfSetProcessorOptions::subject_issuers`.

### Event types of your own

Vendor specific event types get aliases of your own, which then work in `events-requested`, the
handler configuration and your handlers like the built-in ones; an alias cannot redefine a built-in
or an earlier one. The event types of an application, or of a profile that is still a draft, are
named together by a family, which can then be named where `caep` or `risc` can, in the age a SET
may have for instance. easyssf has no constant for a draft, as its namespace may still change; for
the Workload Identity Shared Events profile (OpenID WISE) that is:

```toml
[easyssf.event-families.wise]
namespace = "https://schemas.openid.net/secevent/wise/event-type/"
event-types = ["workload-disabled", "credential-revoked"]
[easyssf.event-aliases]
AcmeLogin = "https://events.acme.example/login"
```

An event type of a family is named by what follows the namespace in its URI and gets an alias as
the built-in ones have theirs, `WiseWorkloadDisabled`. The name of the family stands for all its
event types where several are listed: `events-requested = ["wise", "CaepSessionRevoked"]` asks for
the two above and one of CAEP, and `caep` for every CAEP event type easyssf has a constant for. A
family without event types is given by its namespace alone
(`event-families = { wise = "https://..." }`) and can be named for the age of its SETs, but not
in a list. An event of such a type is an `SsfGenericEvent`, which a transmitter builds with
`SsfGenericEvent::builder("WiseWorkloadDisabled").event_timestamp(...).member(...)`.

```rust
use easyssf_receiver::config::{SsfConfig, SsfReceiverConfig};

let shared: SsfConfig = figment.extract_inner("easyssf")?;       // leaves the receiver table aside
let config: SsfReceiverConfig = figment.extract_inner("easyssf.receiver")?;
let receiver = SsfReceiver::builder(config)
    .shared_config(shared)                       // registered when the receiver is built
    .build()?;
```

Both are at `easyssf` and not at `easyssf.receiver`: aliases and families are kept once for the
application, so an application that is receiver and transmitter names them once for both.
`easyssf.receiver.event-aliases`, where the aliases were before 0.10.0, still works, is deprecated
and will be removed in 0.11.0. Without the configured receiver, `SsfSettings` of `easyssf-core`
takes both and registers them, the families first:

```rust
use easyssf_core::settings::SsfSettings;

SsfSettings::builder()
    .event_family_with_event_types(
        "wise",
        "https://schemas.openid.net/secevent/wise/event-type/",
        ["workload-disabled", "credential-revoked"],
    )
    .event_alias("AcmeLogin", "https://events.acme.example/login")
    .build()
    .apply()?;   // before anything resolves an event type
```

A name is a family or an alias of an event type, never both, whatever its case, and the name of a
family has no `:` or `/`: where a configuration takes either, the name tells which one is meant.

### What a receiver demands of a SET

RFC 8417 does not limit the age of a SET, and nothing is refused for its age unless a limit is
configured:

```toml
[easyssf]
event-families = { wise = "https://schemas.openid.net/secevent/wise/event-type/" }
[easyssf.receiver.set-validation]
max-age = "6h"                        # every SET, by its iat; no clock skew is added
[easyssf.receiver.set-validation.event-max-age]
CaepSessionRevoked = "5m"             # an event type, by alias or URI
"https://events.example/billing/" = "20m"   # what the URIs of some event types start with
caep = "1h"                           # a family: caep, risc, scim, ssf or one of event-families
wise = "30m"
```

The limit of the event type comes before the one of the longest matching namespace, that before
the one of its family, and that before `max-age`; a SET with several events is held to the
shortest. A transmitter delivers a SET again that could not be delivered, with the `iat` it had,
so a limit has to be longer than the transmitter keeps trying. An alias is found whatever its
case is, as an environment variable does not keep it. A name that is no event type, family or
namespace stops the start, so that a limit is never one for nothing; a namespace is what absolute
URIs start with, a scheme at least, so `foo/` is none. A name is a family or an alias and never
both.

What else an application demands, by event type, family or transmitter, is a policy of its own:
`SsfReceiver::builder(config).set_policy(|token: &SsfEventToken| ...)`, which refuses with one of
the error codes of RFC 8935, section 2.4 (`SsfErrorCode`, with `AccessDenied` and
`AuthenticationFailed`). The policies hold for the verifier a transmitter has in the end, also one
a customizer puts in: a `JwtSsfSetVerifier` is given each policy it does not have yet, any other
verifier is wrapped (`set::apply_policies`), and no verifier loses a policy by it.

### What an event does

```toml
[easyssf.receiver.event-actions]
CaepSessionRevoked = "terminate-session"   # the default: the session the event names, or all of the user
CaepCredentialChange = "logout-user"       # the default: the session it names and all sessions of the user
CaepAssuranceLevelChange = "require-authentication"   # the login is taken out of the session, which stays
CaepTokenClaimsChange = "log"              # logged with its subject, nothing changed
RiscAccountDisabled = "lock-account"       # an action of the application
```

`terminate-session`, `logout-user` and `require-authentication` act on the sessions of an
application that gives the receiver an `SsfSessionTerminator`
(`SsfSessionTerminator::require_authentication` ends the session unless a terminator implements
it); where there is none they are not applied, and a warning says so at the start. `log`,
`ignore`, which takes a default away, and the actions of the application
(`SsfEventAction`, `.event_action(...)` on the builder) apply in any application. A key that is no
event type, and the name of an action nobody has, stop the start. Tokens are revoked on
`CaepSessionRevoked` whatever the event is mapped to. `session-termination.session-event-types`
and `user-event-types` are deprecated, still work and replace the events mapped to their action.

### Authenticating at the token endpoint

The receiver calls the stream management and poll endpoints with `transmitter-access-token`, or
with an access token of the client credentials grant from `oauth2.token-uri`, which has to be
`https` like the other endpoints. `oauth2.client-authentication-method` says how the client
authenticates there:

| Method | The client authenticates with | Settings under `oauth2` |
|---|---|---|
| `basic` (default) | `client_secret_basic`, id and secret form-urlencoded as RFC 6749, section 2.3.1 requires | `client-id`, `client-secret` |
| `post` | `client_secret_post` | `client-id`, `client-secret` |
| `private-key-jwt` | `private_key_jwt` (OpenID Connect Core 1.0, section 9; RFC 7523): a JWT signed with the private key of the receiver, new for every token request and valid for a minute, with the client id as `iss` and `sub`, the token endpoint as `aud`, the `typ` header `JWT` and an `nbf` | `client-id`, `private-key-jwt.private-key` (an RSA key, or an EC key of the curve P-256 or P-384 as PKCS #8, in PEM format: the path of the file or the content, not encrypted), and where needed `private-key-jwt.key-id`, `.algorithm`, `.audience`, `.certificate` |
| `client-assertion` | A JWT the platform issued for the workload (RFC 7523, section 2.2), such as the projected service account token of a Kubernetes pod, read for every token request | `client-assertion.file`, or `SsfReceiverBuilder::client_assertion_provider`; `client-id` is optional |
| `tls-client-auth` | Its TLS client certificate, `tls_client_auth` or `self_signed_tls_client_auth` (RFC 8705) | `client-id`; the certificate belongs to the HTTP client |

```toml
[easyssf.receiver.oauth2]
token-uri = "https://idp.example/realms/demo/protocol/openid-connect/token"
client-id = "my-app"
client-authentication-method = "private-key-jwt"
[easyssf.receiver.oauth2.private-key-jwt]
private-key = "/etc/ssf/receiver.key"
key-id = "receiver-2026"
```

An RSA key signs with `RS256` unless `algorithm` names another RSA algorithm, an EC key with the
algorithm of its curve; a key of the curve P-256 is used with a warning, as `ES256` is being
deprecated for JOSE. For an authorization server that finds the key of a client by its
certificate, Microsoft Entra ID for instance, `private-key-jwt.certificate` names the certificate
of the key (PEM, as a path or as content): the assertion carries its SHA-256 thumbprint as
`x5t#S256` (RFC 7515, section 4.1.8), next to the `kid` if one is set, and with
`algorithm = "PS256"` that is what Entra documents for its certificate credentials. A certificate
that is not the one of the private key stops the start. Not yet tried against an Entra tenant. For mutual TLS, give the receiver an HTTP client with the certificate; the
same client calls the transmitter, so access tokens bound to the certificate (RFC 8705, section 3)
work at the stream management and poll endpoints:

```rust
let identity = reqwest::Identity::from_pem(&std::fs::read("/etc/ssf/receiver-cert-and-key.pem")?)?;
let client = reqwest::Client::builder().identity(identity).build()?;
let receiver = SsfReceiver::builder(config)
    .http_client(ReqwestSsfHttpClient::from_client(client, Duration::from_secs(5)))
    .build()?;
```

### What a message says

The messages of the receiver end up in logs and in `receiver.health()`, so they hold nothing the
other side or another library chose:

- **Of an error response of the transmitter** the error code is taken if it is a known one
  (`easyssf_core::protocol::known_error_code`), and not its description.
- **An HTTP client of your own** says what went wrong with an `SsfHttpError` from `execute`:
  `Err(SsfHttpError::new("The proxy is away").into())`. Its words are shown, "Poll request
  failed: The proxy is away". Any other error reads "The request failed" and is the `source()` of
  the `SsfPollError` or `SsfStreamError`. `ReqwestSsfHttpClient` says what kind of failure it
  was, "Could not connect: connection refused", without the URL reqwest names.
- **A token provider of your own** reads "the token provider failed" unless it implements
  `SsfTransmitterTokenProvider::reason_of` and returns what may be shown.
- **A handler** that fails is logged by its name, and a store by what it is ("the
  acknowledgement store failed"), without what they returned: log it where it happens. The error
  is the `source()` of the `SsfSetProcessingError`.
- **User information in a URL** (`https://user:password@host/`) is refused: in
  `transmitter-issuer`, in every endpoint of a transmitter and in `push.delivery-endpoint-url`.

### An endpoint per transmitter

By default one endpoint, `push.endpoint-path`, receives the SETs of all transmitters: the `iss` of
a SET tells its transmitter, and with it the `expected-auth-header` to check, so the body is read
before the caller is authenticated. With `push.endpoints` set to `per-transmitter`,
`push_router_for` and `configure_push_for` give every transmitter that delivers by push an endpoint
at the endpoint path followed by its name, as an OAuth 2.0 client has a callback per registration:

```toml
[easyssf.receiver.push]
endpoints = "per-transmitter"            # or "both", to keep /ssf/push as well; "shared" by default
expected-auth-header = "Bearer ${SSF_PUSH_SECRET}"                 # POST /ssf/push/default
[easyssf.receiver.transmitters.okta.push]
expected-auth-header = "Bearer ${OKTA_PUSH_SECRET}"                # POST /ssf/push/okta
```

The endpoint of a transmitter checks the header of that transmitter before it reads the body and
rejects a valid SET of another transmitter of the receiver with `invalid_issuer`; a name that is not
the one of a transmitter that pushes is answered with `404`. Tell each transmitter its own URL: for
a stream the receiver manages that is `push.delivery-endpoint-url` of the transmitter. A route of
your own calls `SsfPushHandler::authenticate_for` and `handle_for` with the issuer of the
transmitter; `SsfReceiver::push_endpoints` lists the paths.

### actix-web

actix-web builds the `App` once per worker thread. Build the receiver once, outside the
`HttpServer::new` closure, and share it; built inside, every worker would register the stream and
poll on its own.

```rust
let receiver = Arc::new(SsfReceiver::builder(config).build()?);
receiver.start();
HttpServer::new(move || {
    App::new()
        .configure(configure_push_for(&receiver))
        .service(web::scope("/api")
            .wrap(SsfRevocation::new(receiver.token_revocation_store(), |request| {
                request.extensions().get::<SsfTokenClaims>().cloned()
            }))
            .route("/orders", web::get().to(orders)))
})
```

### Plain Rust

Every framework integrates the library the same way: `SsfPushHandler::handle(authorization_header,
body)` returns a status and an optional JSON body. `authenticate(authorization_header)` before the
body is read answers a caller without the expected header early. Run the handling in a spawned task
so that a transmitter that disconnects does not cancel the handlers:

```rust
if let Some(response) = push_handler.authenticate(authorization.as_deref()) {
    return response;                     // 401, the body was not read
}
let response = tokio::spawn(async move { push_handler.handle(authorization.as_deref(), &body).await }).await?;
// send response.status and, if Some, response.body as application/json with Content-Language: en
```

Assembling the parts by hand reads like the plain Java section of the Java README, see
`examples/resource_server.rs` of the axum crate and the documentation of `SsfSetProcessor`,
`SsfPoller` and `SsfStreamRegistrar`.

### Sharing state between instances

A SET is pushed to one instance of an application. `easyssf-receiver-sqlx` keeps the processed
SETs, the revocations and the acknowledgements a poller owes in the database of the application,
in the tables of the Java library (`EASYSSF_PROCESSED_SET`, `EASYSSF_REVOCATION`,
`EASYSSF_POLL_ACK`):

```rust
let stores = SsfSqlStores::from_config(SqlxSsfSqlOperations::postgres(pool), &config);
stores.prepare_tables().await?;          // migrates or checks the tables (data.initialize-schema)
stores.cleanup().start();                // purges expired rows every data.cleanup-interval
let receiver = stores.apply(SsfReceiver::builder(config)).build()?;
```

`sql/schema.sql` and `sql/migration/` ship byte for byte with the Java library and are embedded as
`SsfSqlSchema::SCHEMA_SQL` and `SsfSqlSchema::MIGRATIONS` for a migration tool. The stores use `?`
placeholders; sqlx does not rewrite them for PostgreSQL, so the `postgres` implementation does.
An application on Diesel, SeaORM or tokio-postgres implements `SsfSqlOperations` over its own data
access.

**The schema has versions.** Where the receiver may change the tables
(`data.initialize-schema` `embedded` on SQLite, or `always`), `prepare_tables` applies numbered
migrations (`SsfSqlSchema::migrate`) and notes them in the table `EASYSSF_SCHEMA_VERSION` (with
your table prefix), as the component `receiver`: `V1__baseline.sql` is the schema of 0.9.0 and
`V2__exact_identifiers` the change below. It creates all three tables, also the one of a store
the application does not use; tables of an earlier release are brought to the baseline first. Of
several instances that start together one applies a migration and the others wait for it. A
migration that fails stays noted as started, and every later start refuses with its number until
somebody has looked at the tables and removed its row. With `initialize-schema = "never"` nothing
changes, unless the version table says that the tables are behind: then `prepare_tables` fails.
An installation with its own migration tool runs the numbered scripts from `V2` on; `V1` creates
what it has. `SsfSqlMigrator` is the migrator itself, for the tables of an application as well.

The tables compare the identifiers they keep (`ISSUER`, `JTI`, `ID`) exactly: a `jti` is
case-sensitive (RFC 7519, section 4.1.7). The default collations of MySQL and MariaDB compare
without regard to case or accents, so that `order-A` and `order-a` would be one SET and a
revocation could meet the wrong session. Migration 2 gives the tables on MySQL and MariaDB the
statements of `sql/schema-mysql.sql` or `sql/schema-mariadb.sql`
(`SsfSqlSchema::MYSQL_SCHEMA_SQL`, `MARIADB_SCHEMA_SQL`): it rebuilds them, which takes as long as
they are large, and fails on rows that are the same once compared exactly. **An installation on
MySQL or MariaDB that does not let the receiver change its tables runs the script once before it
starts 0.10.0**, with its table prefix (`SsfSqlSchema::exact_identifier_statements`), and a manual
installation runs it after `schema.sql`. `prepare_tables` refuses a table that takes two
identifiers for one, on any database, with the statements to run; an application that does not
call it calls `SsfSqlSchema::require_exact_identifiers` for its tables.
`SqlxSsfSqlOperations::mysql` serves both servers and asks which one it is.

An issuer of more than 255 characters, or a poll endpoint a poller is known by, is refused by the
stores for processed SETs and acknowledgements with a message that says so and does not quote it,
and by `prepare_tables` for the issuers of the configuration at the start: such a transmitter
cannot use these stores. A character outside of the Basic Multilingual Plane counts as one on
PostgreSQL, MySQL and MariaDB, as they count it, and as two elsewhere.

The revocation store keeps an issuer, a session id or a subject that is longer than 255 characters
or holds U+0000 as its SHA-256, as the Java library does, so that it is revoked like any other.

## Testing your receiver

`easyssf-test` contains `TestTransmitter`, a transmitter that signs SETs, serves its metadata and
JWK Set, hands out access tokens and emulates the stream management and poll endpoints, all
in-process through the receiver's `SsfHttpClient` trait: give it to the receiver as its HTTP
client, no socket is involved.

```rust
let transmitter = TestTransmitter::new();
let receiver = SsfReceiver::builder(config_for(transmitter.issuer()))
    .http_client(transmitter.clone())
    .build()?;
let set = transmitter.set("CaepSessionRevoked", Some(complex(Some(iss_sub(transmitter.issuer(), "alice")), Some(opaque("session-1")))));
// POST set to /ssf/push, or transmitter.queue_set(&set) for a polling receiver
```

`transmitter.sign_set_json(text)` signs the claims of a SET given as JSON text as they are, for
a SET no JSON writer produces, one with an escaped surrogate without its pair for instance.
`transmitter.set_available(false)` simulates an outage, `transmitter.acknowledged_sets()` and
`transmitter.reported_errors()` show what a polling receiver acknowledged, `transmitter.streams()`
the streams a receiver registered. `TestSigningKey::generate(1024, "weak")` makes keys a receiver
has to reject, `TestSigningKey::generate_ec(TestCurve::P384, "ec")` the key of a transmitter that
does not sign with RSA. `transmitter.require_private_key_jwt(&[&client_key])` and
`require_client_assertion(issuer, subject, &[&platform_key])` make the token endpoint verify the
assertion of a client without a secret, `require_private_key_jwt_with_certificates(&[&client_key])`
finds the key by the certificate the assertion names (`TestSigningKey::certificate_pem`), and `client_authentication_failures()` tells why a client
was refused.

## Features

| Crate | Feature | Default | |
|---|---|---|---|
| `easyssf-receiver` | `rust-crypto` | yes | The pure-Rust crypto backend of jsonwebtoken. It pulls in the `rsa` crate, whose advisory RUSTSEC-2023-0071 concerns private-key operations a receiver never performs; `deny.toml` ignores it for that reason. |
| `easyssf-receiver` | `aws-lc-rs` | | The aws-lc-rs backend instead; needs a C toolchain. Exactly one backend. |
| `easyssf-receiver` | `reqwest` | yes | The HTTP client that calls the transmitter, rustls with aws-lc-rs (`easyssf-core/reqwest`, where the client is since 0.10.0). Without it, give the builder an `SsfHttpClient`. |
| `easyssf-receiver` | `metrics` | | `easyssf.receiver.sets`, `.events`, `.poll` and `.poll.pending-acks` with the `metrics` facade. |
| `easyssf-receiver-axum` | `tower-sessions` | | The session revocation layer. |
| `easyssf-receiver-actix-web` | `actix-session` | | The session revocation middleware. |
| `easyssf-receiver-sqlx` | `sqlite`, `postgres`, `mysql` | `sqlite` | The databases. |
| `easyssf-test`, `easyssf-receiver-sqlx`, `easyssf-receiver-axum`, `easyssf-receiver-actix-web` | `rust-crypto`, `aws-lc-rs` | `rust-crypto` | The backend of `easyssf-receiver`, forwarded so that each crate builds on its own. For aws-lc-rs, turn the default features off on every easyssf crate you depend on and name `aws-lc-rs` on each; one `rust-crypto` left on anywhere brings both backends in, which is a compile error. |

## Not included (yet)

- The conformance harness (`easyssf-test-conformance` of Java): the suite in Testcontainers, its
  plans and scenarios. The receiver is tested by the ported unit and integration tests; the four
  OpenID plans are the next step.
- OpenTelemetry metrics: the `metrics` facade is in, an OTel exporter bridges onto it.
- A transmitter that is published. [`easyssf-transmitter`](easyssf-transmitter) is a proof of
  concept in this repository: built and tested with it, not released to crates.io.
- Builders for events (`SsfCaepEvent::builder` of Java), a strict `SsfEventToken::parse`, and the
  legacy profile of the SSE drafts on the producing side (`SsfProfile` names it).
- `ES512` for SETs, the curve P-521 and encrypted private keys for `private_key_jwt`: jsonwebtoken
  implements none of them. A `ReqwestSsfHttpClient` built from the configuration has no client
  certificate either, see [Authenticating at the token endpoint](#authenticating-at-the-token-endpoint).

## Examples

[`examples-receiver/`](examples-receiver) has the port of the Spring Boot examples: a resource server and an OIDC
client on axum that receive events from a Keycloak transmitter (with the Docker Compose setup for
Keycloak), and a SCIM provisioning example that mirrors `Users` from SCIM Events against the
in-process `TestTransmitter`. See [`examples-receiver/README.md`](examples-receiver/README.md).

[`examples-transmitter/`](examples-transmitter) has applications on the unpublished
`easyssf-transmitter`: a transmitter and nothing else, a transmitter for the events of the OpenID
WISE profile (a draft), and a relay that is a receiver and a transmitter in one. See
[`examples-transmitter/README.md`](examples-transmitter/README.md).

## Build

```sh
cargo test-all                                   # every feature that can be on at once, see .cargo/config.toml
cargo clippy-all
cargo run -p easyssf-receiver-axum --example resource_server
cargo run -p example-scim-provisioning            # the SCIM example, no Keycloak needed
```

The sqlx tests run on SQLite always and on PostgreSQL, MySQL and MariaDB when
`EASYSSF_DATABASE_TESTS=true` and `EASYSSF_POSTGRES_URL` / `EASYSSF_MYSQL_URL` /
`EASYSSF_MARIADB_URL` name the databases (CI does this in the `database` job). The `schema` job
compares the SQL files with the Java repository.
