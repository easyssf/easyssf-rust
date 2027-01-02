# easyssf-transmitter

A minimal SSF transmitter. It is a proof of concept and **not published**: its purpose is to use
the types of `easyssf-core` from the producing side before easyssf 1.0 fixes them, and to be
something the receiver can be tested against without Keycloak. It is built and tested with the
workspace (`publish = false`); nothing about it is stable, and `easyssf-core` and the receiver
crates do not depend on it. It follows `easyssf-transmitter` of
[easyssf for Java](https://github.com/easyssf/easyssf), which is not released either.

What it does:

- publishes the transmitter metadata (SSF 1.0, section 7) and its JWK Set, for an issuer with and
  without a path;
- lets a receiver create, read, update, replace and delete its stream, read and set its status,
  add and remove subjects, and ask for a verification event (section 8.1). Requests are read
  with the strict parser of the core, `SsfStreamRequest::parse`, which names the member it
  refuses;
- authenticates receivers by a fixed bearer token, by a JWT access token (RFC 9068) or by asking
  their authorization server about the token (RFC 7662), also one that is bound to a certificate
  or a key (RFC 8705, DPoP of RFC 9449), with read or manage access (`ssf.read`, `ssf.manage`,
  CAEP Interoperability Profile 1.0, section 2.7);
- knows what a receiver may get, how and where, by its registration, and which subjects stand for
  another, a trust domain for its workloads;
- keeps its streams, their subjects and its outbox in memory or, with
  [`easyssf-transmitter-sqlx`](../easyssf-transmitter-sqlx), in a database;
- signs one SET per event and stream (RFC 8417), typed `secevent+jwt`, and delivers it **polled**
  (RFC 8936) or **pushed** (RFC 8935) through an outbox;
- speaks the legacy profile of the SSE drafts with the receivers that need it;
- is put together from a configuration at `easyssf.transmitter` (`config`), and served by axum
  with [`easyssf-transmitter-axum`](../easyssf-transmitter-axum).

## Using it

```rust
let settings = SsfTransmitterSettings {
    events_supported: vec!["CaepSessionRevoked".to_owned(), "CaepCredentialChange".to_owned()],
    ..SsfTransmitterSettings::new("https://idp.example")
};
let transmitter = SsfTransmitter::builder(settings, JwtSsfSetSigner::generate())
    .http_client(http)                       // what the SETs are pushed with
    .build()?;
let endpoints = SsfTransmitterEndpoints::new(
    transmitter.clone(),
    FixedTokenSsfReceiverAuthenticator::new("receiver", access_token),
);
transmitter.start();                         // delivers in the background

// when a session ends
let event = SsfGenericEvent::builder("CaepSessionRevoked").build();
let subject = SsfSubject::from(Some(&subjects::iss_sub("https://idp.example", user_id)));
transmitter.publish(&event, &subject).await?;
```

`SsfTransmitterSettings` is what makes one transmitter differ from another: its issuer, the events
it supports (by alias, by URI, or by the name of an event family for all its event types), the delivery methods it offers, which subjects a stream gets by default, the audience
of its SETs. Both the metadata it publishes and how it behaves follow from them.

`SsfTransmitterEndpoints::handle` takes a request (method, URL, `Authorization`, body) and returns
status, headers and body; whatever serves HTTP hands it every request below the issuer and the one
for `/.well-known/ssf-configuration`, or asks `handles(url)` whether a request is one for the
transmitter at all. It is an `SsfHttpClient` as well: a receiver that is given it as its HTTP
client calls the transmitter in the same process, which is how `tests/receiver.rs` runs the
receiver of easyssf against it.

| Endpoint, below the issuer | |
|---|---|
| `/.well-known/ssf-configuration` (before the path of the issuer) | transmitter metadata |
| `/.well-known/sse-configuration` (before the path of the issuer) | the metadata of the legacy profile, if the transmitter speaks it |
| `/jwks` | JWK Set |
| `/streams` | stream configuration: `POST`, `GET`, `PATCH`, `PUT`, `DELETE` |
| `/status` | stream status: `GET`, `POST` |
| `/subjects/add`, `/subjects/remove` | subjects of a stream, unless the transmitter has them switched off (`subject_management_enabled`); without the colon the examples of the specification have, which some HTTP clients and proxies send percent-encoded. A receiver has the endpoints from the metadata |
| `/verify` | verification request |
| `/poll/{stream_id}` | poll delivery |

### From a configuration

`config::SsfTransmitterConfig` is the table `easyssf.transmitter` of an application, with the
names the Spring Boot starter of the Java library has, and `config::SsfConfig` what a receiver
and a transmitter share at `easyssf` (`event-families`, `event-aliases`):

```toml
[easyssf.transmitter]
issuer = "https://idp.example"
events-supported = ["caep", "RiscAccountDisabled"]
# delivery-methods = ["push", "poll"]        profiles = ["ssf-1-0", "sse-caep"]
# default-subjects = "all"                   subject-management-enabled = true
# match-subjects-by-origin = false           stream-per-delivery-method = false
# max-poll-events = 100                      max-set-size = "64KB"
# min-verification-interval = "1m"           verify-stream-after-creation = false
# inactivity-timeout = "30d"                 inactivity-action = "pause"
# insecure-push-endpoint-urls = ["http://localhost:*"]
# public-push-endpoints-only = false

# known by a token
[easyssf.transmitter.receivers.acme]
access-token = "${ACME_TOKEN}"
events = ["CaepSessionRevoked"]
push-endpoint-urls = ["https://acme.example/*"]
access = "read"
# trace-propagation = false                  its pushes carry traceparent and tracestate

# a client of an authorization server, whose keys are read from its metadata
[easyssf.transmitter.receivers.ops]
issuer-uri = "https://login.example/realms/demo"
client-id = "ops-client"

[easyssf.transmitter.outbox]
max-attempts = 4
backoff = ["2s", "10s", "1m"]
# claim-lease = "5m"                         pending-max-age = "3d"
# delivered-retention = "1h"                 dead-letter-retention = "7d"

# what a receiver fetches waits and is kept for longer
[easyssf.transmitter.outbox.poll]
# pending-max-age = "7d"                     delivered-retention = "1h"
# dead-letter-retention = "14d"

[easyssf.transmitter.oauth2]
# audiences = ["ssf-api"]                    introspection-cache-duration = "30s"
# client-token-claims = { preferred_username = "service-account-{client_id:lowercase}" }
# manage-scope = "ssf.manage"                read-scope = "ssf.read"
# client-id-claims = ["client_id", "azp"]

# the key that signs, or the keys; without either the application has a signer of its own
[easyssf.transmitter.signing]
# jwk-location = "/run/secrets/ssf-signing-key.json"
# jwk-set-location = "/run/secrets/ssf-signing-keys.json"

[easyssf.transmitter.endpoints]
# max-request-size = "256KB"                 cors.enabled = true
```

```rust
shared.apply()?;                                            // SsfConfig: families and aliases first
let signer = config.signer()?.unwrap_or_else(JwtSsfSetSigner::generate);   // `signing`, or a key for this run
let transmitter = config
    .builder(signer)?                                       // settings, registrations, subject matcher
    .http_client(http.clone())
    .build()?;
let endpoints = config.endpoints(transmitter.clone(), http)?;   // who may call, CORS
let app = axum::Router::new().merge(easyssf_transmitter_axum::router(endpoints));
```

What the transmitter cannot work with is refused with the key of its setting
(`easyssf.transmitter.receivers.acme.events`), and never with its value, which may be a secret.
**A key the configuration does not know is refused**, not passed over: a setting that is
misspelled, or one the Java starter has and this transmitter has not, would otherwise look as if
it held. A name among `events-supported` or the `events` of a receiver that is no event type is
refused as well.

A receiver has an `access-token` or is the client of an authorization server (`issuer-uri`, with
`client-id`, `jwk-set-uri` or `introspection.uri`, `.client-id`, `.client-secret`,
`.client-authentication`): there is no authorization server in the transmitter, so it is one or
the other. Two receivers with the same token or the same client are refused; so are two things
said of one authorization server, a URL without TLS that `oauth2.insecure-urls` does not name,
and two authorization servers that are to be introspected, as an opaque token would be shown to
both (RFC 7662, section 4). Nothing is called when the transmitter starts: the metadata and the
keys of an authorization server are read when its first token comes.

`signing` names the private key as a JWK (RFC 7517) in a JSON file, RSA with its primes or EC
of the curve P-256 or P-384, with its `kid` and, to sign with another algorithm than RS256 or
the one of its curve, its `alg` (`JwtSsfSetSigner::of_jwk`). `jwk-set-location` names a JWK Set
in its place: the first private key signs and all keys are published, so that a key is changed
by putting the new one first and leaving the one before in the set until the SETs signed with
it are delivered (`of_jwk_set`). A key whose public part does not verify what it signs is
refused, and neither the file nor anything in it is repeated in a message. ES512 is not signed
with: the JWT library has no P-521.

An authorization server that names its scopes or the client of its tokens in its own way is
told with `oauth2.manage-scope`, `read-scope` and `client-id-claims`
(`with_scopes`, `with_client_id_claims` of the two authenticators); the scopes of the default
allow nothing then.

Not in the configuration: the stores (`easyssf-transmitter-sqlx` applies them to the builder),
and of the Java starter `administration`, `authorization-server`, `metrics`, `observations`,
`client-registration` of a receiver, and of its outbox `per-stream-batch-size`,
`delivery-concurrency`, `parallel` and `poll.cleanup-interval`: SETs are pushed one after
another, by one instance at a time for each SET.

## Who may call

An `SsfReceiverAuthenticator` says who is calling and with what access: `Read` (`ssf.read`) for
reading the configuration and the status of its streams and for polling them, `Manage`
(`ssf.manage`) for everything. A request that needs more is answered with 403 and
`insufficient_scope` (RFC 6750, section 3.1), credentials nobody knows with 401.

- `FixedTokenSsfReceiverAuthenticator`: one receiver with one token, compared in constant time.
- `JwtSsfReceiverAuthenticator`: the access tokens of one authorization server. A token is signed
  with one of its keys and an asymmetric algorithm, typed `at+jwt` or `application/at+jwt` (`JWT`
  or no type as older authorization servers have it), has its issuer and an `exp`, which is
  required, is for the transmitter, and names its client, which is the receiver. Only a token the
  client got for itself is taken unless told otherwise. **For the transmitter** means that its
  `aud` names the issuer of the transmitter that is called, or one of `with_audiences`: a token
  for another resource server, or for none, is refused (RFC 9068, section 4). The keys are given,
  read from a JWK Set (`with_jwk_set_uri`) or found by the metadata of the issuer when the first
  token comes (`with_issuer_metadata`).
- `IntrospectionSsfReceiverAuthenticator`: the authorization server is asked about every token
  (RFC 7662), which allows opaque tokens and refuses revoked ones. A token that names another
  issuer is not shown to it, a fault of the call refuses the token, and
  `with_cache_duration` keeps the answer for an active token, which is also how long a revoked
  token is still taken. `HttpSsfTokenIntrospector` calls the endpoint as a client with
  `client_secret_basic`, `client_secret_post` or, with `with_client_assertion`,
  `client_secret_jwt` (RFC 7523): a JWT signed with the secret, for a minute and for one use,
  so that the secret is not sent. The secret has 32 bytes or more then (RFC 7518, section 3.2),
  and the JWT is for the issuer of the authorization server unless
  `introspection.client-assertion-audience` names it otherwise.
- `AnyOfSsfReceiverAuthenticator` for several.

**A client identifier is unique for its authorization server only.** Where receivers are clients
of more than one, each authenticator is told its own clients (`with_receivers`, the client and
the name of the receiver): the client `x` of one authorization server is then not the receiver
that is the client `x` of another, and a token of a client that is not named is refused. The
configuration does that.

**Bound tokens.** A token that names its holder in `cnf` is taken from that holder only. One that
is bound to a client certificate (RFC 8705, `cnf.x5t#S256`) comes with that certificate in the TLS
handshake: whatever ends TLS hands it over in `SsfEndpointRequest::with_client_certificate`, in
DER, and only from where the application trusts it, not from a header any caller can send. One
that is bound to a key (DPoP, RFC 9449, `cnf.jkt`) comes with the `DPoP` scheme and a proof for
the request in `SsfEndpointRequest::with_dpop`, which
`JwtSsfReceiverAuthenticator::with_dpop_proof_verifier(JwtSsfDpopProofVerifier::new())` verifies:
a `dpop+jwt` signed with the RSA or EC key it names, for the method and the URL of the request,
made in the last minute, for this token (`ath`), and not seen before. Without a verifier a token
that is bound to a key is refused. A member of `cnf` that is no confirmation method is left aside
(Keycloak writes `kc-jkt-type`); a token that names another method of RFC 7800 (`jwk`, `jwe`,
`kid`, `jku`, `osc`) is refused. The transmitter gives out no nonce, and the proofs it has seen
are remembered in memory, for one instance.

**Receivers that are known.** A `SsfReceiverRegistration` says what a receiver may have: the
client it is, the audience of its SETs, the event types it may get of the ones the transmitter
supports, the delivery methods it may ask for, where it may be pushed to (`https://rx.example/*`),
how often it may ask for a verification, the status its streams start with, whether they are
verified when they are created and whatever their status is, and the most it may do. The transmitter reads it from an
`SsfReceiverRegistrationStore` (`SsfTransmitterBuilder::receiver_registration_store`) when a
stream is created or changed and again before every push; a receiver without one gets what every
receiver gets. `JwtSsfReceiverAuthenticator::with_receiver_registrations` makes a client the
receiver of its registration, with the less of what its token and its registration allow, and
`configured_clients_only()` leaves the others with a good token that is not for the transmitter.

**Subjects that stand for another.** SSF 1.0 matches a subject with itself, and a complex subject
with its members. `SsfTransmitterBuilder::subject_matcher(SsfUriOriginSubjectMatcher)` lets a
`uri` subject without a path, a trust domain, stand for every `uri` subject under it:
a receiver that added `wimse://trust.example.com` gets the events of
`wimse://trust.example.com/workload/payment`. A closure names other subjects, a tenant for its
users for instance.

**Pages of another origin.** The metadata and the JWK Set are public documents, and a page of
another origin may read them: they are answered with `Access-Control-Allow-Origin: *`, and a
preflight request for them is answered (CORS). OpenID Connect Discovery recommends that, and so
does the draft of SSF 1.1 (section 7.2), so that a client in a browser can find a transmitter and
verify a SET. `SsfTransmitterEndpoints::with_cors_enabled(false)` turns it off. The other
endpoints need a token and never permit a request of another origin. Whatever serves HTTP passes
the headers `Origin`, `Access-Control-Request-Method` and `Access-Control-Request-Headers` on
with the request (`SsfEndpointRequest::with_header`), and a framework that answers preflight
requests itself can ask `permits_cross_origin(url)`.

**The signing key.** `JwtSsfSetSigner::new` takes a key with its JWK and refuses one that says it
is for encryption (`use`), or whose `key_ops` have neither `sign` nor `verify`. A key that signs
is published as one that verifies, and without its private part: a receiver that goes by
`key_ops`, Web Crypto for instance, refuses to verify with a key that says `sign`.
`with_published_keys` publishes further keys by their `kid`, one that signed until lately or one
that is going to, and `rotate` signs with another key from now on: the key that signed until then
stays published, so that the SETs it signed are still verified, until `retire(kid)` takes it out.

**Secrets.** The `Authorization` header a receiver wants on its pushes is a credential the
transmitter has to send again and again. An `SsfSecretStore`
(`SsfTransmitterBuilder::secret_store`) keeps it away from the streams: a stream is stored with
what `store` returns in its place, the path of the secret in a vault for example, and the header
itself is asked for with `resolve` right before a push. A receiver that reads its stream is shown
the reference. By default the header stays with the stream, in clear text.

**How a push is authorized.** SSF knows one way, the `Authorization` header a receiver names for
its stream, and that is what is sent. RFC 8935, section 3 leaves the rest to the two sides, so an
`SsfPushAuthorizer` (`SsfTransmitterBuilder::push_authorizer`) is handed the whole exchange: the
request without any authorization, the stream it is for with the registration of its receiver
and the header of the stream (`SsfPushContext`), and the HTTP client. It may add an access token
the transmitter gets for itself, send with another client (one that presents a certificate for
this receiver), and send again when the first answer asks for something, a DPoP nonce for
instance; the push is judged by the answer it returns. An error it returns is a push that
failed and is tried again; an `SsfHttpError` is kept with the entry of the outbox in its words,
any other error as "The request failed".

**Several instances.** Streams are changed under an `SsfTransmitterLock`
(`SsfTransmitterBuilder::lock`), so that a receiver has one stream whichever instance it asks. The
default is a lock of the process; `easyssf-transmitter-sqlx` has one on a database table, with a
lease that ends it if its holder went away. A change that waits more than ten seconds for another
is answered with 409, to be tried again.

## Delivery

A signed SET is written into the outbox for its stream, and an entry is in one of four states:
`Pending` (waits to be pushed, or fetched with the next poll), `Held` (its stream is paused),
`Delivered` (kept for an hour so that the same SET is not queued twice) and `DeadLetter` (given
up, kept for a week for whoever operates the transmitter, with the cause). A SET that waits
longer than `pending_max_age` is given up: 3 days for one that is pushed, and a week for one
that is fetched, which is kept for two weeks once it is given up (`outbox.poll`).

A look through the outbox takes the SETs that are due with a claim, for `claim_lease` (5
minutes, longer than a push may take). What it says of a SET holds only while the SET is still
held by that claim: if the lease ran out and another instance took the SET, or its stream
changed meanwhile, the entry is left as the other has it (`SsfOutboxStore::update`).

A look through the outbox pushes one SET per request, the SETs of one stream in the order they
were queued unless a push failed (see
[Limits](#limits-and-what-the-java-transmitter-has-that-this-one-has-not)). It runs when a SET is queued and every five seconds (`start()`), or when the
application calls `drain_now()`.

| The receiver | The entry |
|---|---|
| accepts the SET | is delivered |
| refuses it with 400 (RFC 8935, section 2.3) | is given up, as it would be refused again |
| answers 429 or 503 with `Retry-After` in seconds | is put off until then, an hour at most; no attempt is counted |
| fails in another way, cannot be reached or does not answer in time | is tried again after 1 s, 5 s, 30 s, 2 min, 10 min, 1 h, 6 h and 24 h, and given up after the ninth attempt |

After a failure the other SETs of that stream are left for the next look: a receiver that is
down is tried once per look, not once per SET, and what the look took and did not get to it
hands back (`SsfOutboxStore::release_claims`), so that it is due as before. A SET whose stream is
gone or disabled is given up as orphaned. A SET whose stream is polled by now is not given up:
the stream was changed while the SET was being queued, and it is handed over to the poll with
what else waits for the stream, or put off for 5 s while the streams are being changed or if
that fails, without counting an attempt. A push that is under way when its stream becomes a
polled one is finished first: if the receiver accepts the SET it is delivered and not offered
to the poll as well, and if the push fails the stream is read once more and the SET is handed
over then, without an attempt counted; the same if the stream cannot be read just then.
What a push says of a SET that was handed over meanwhile changes nothing. A stream that is
paused while a push is under way leaves that push to finish as well: a SET the receiver accepts
is delivered and not pushed again when the stream is enabled, and one whose push fails is held
with the others by the next look at it and tried again when the stream is enabled, or given up
if that was its last attempt: the push was made while the stream was enabled, and it counts
(`SsfOutboxStore::hold` leaves what is held by a claim). Delivery is at least once.

A poll is answered at once, also with `returnImmediately: false`. The whole request is read
before any of it is acted on, so a request that is refused has acknowledged nothing. A SET the
receiver reports an error for (`setErrs`) is given up and not sent again.

### The status of a stream

A paused stream holds what waits and what comes; a disabled stream drops both (SSF 1.0, section
8.1.2), and so does one that is deleted. The stream updated event, which tells the receiver of a
status the application set (`set_stream_status`, section 8.1.5), is not held or dropped with the
rest, and neither is a verification event if the transmitter sends those whatever the status
(`verification_regardless_of_status`).

**A stream that is disabled and enabled again.** A publisher that read its stream before it was
disabled queues a SET for it; if the stream is enabled again by then, the SET would be delivered
although a disabled stream keeps nothing for later. A stream counts how often it was disabled, its
generation, and a SET is queued with the generation of the stream its publisher read. A SET of an
earlier generation than its stream has is not pushed and not handed out to a poll. A poll that
drops such SETs reads again for the places they took, four times at most, and its answer is of
the last read only: the stream may have changed again between two reads.

A publisher looks at its stream again once its SET is queued, under the lock the streams are
changed under, and has the delivery put right what waits if the status or the delivery changed in
that moment. If it cannot have the lock within two seconds it returns all the same, and the look
is made in the background. `start()` does the same for all streams (`reconcile_streams()`).

### Where the transmitter calls out

- **Push endpoints are https** (RFC 8935, section 5.1), also for a transmitter whose issuer is an
  http URL of a loopback address: where it pushes without TLS is not concluded from its issuer.
  `insecure_push_endpoint_patterns` names the http URLs it pushes to, none by default:
  `http://localhost:9001/ssf/*` for one receiver, `http://*` for any, for development. A URL with
  user information is refused whatever its scheme, when a stream names it and before every push:
  a push is authorized with the `authorization_header` of the stream (SSF 1.0, section 6.1.1). A
  stream that was kept with such an endpoint is read without it. A URL with a fragment, dot
  segments or an encoded dot fits no pattern. A pattern no URL
  fits is refused with the settings: one with a query before its `*`, as it is the path that is
  compared with such a beginning, and one whose path no URL may have.
- `push_endpoint_policy` on the builder is a rule of the application on top: asked with the URL
  and the receiver when a stream is created or its delivery changed, and again right before
  every push. A SET for an endpoint that is refused at that point is given up at once.
- **`public_push_endpoints_only`** (`public-push-endpoints-only`) keeps the transmitter from
  calling into its own network: an endpoint whose host is, or leads to, an address that is not
  public is refused with "delivery.endpoint_url must not lead into a private network". Not
  public are loopback, private (RFC 1918, RFC 4193), link-local (where the metadata services of
  cloud providers are) and site-local addresses, the shared address space of RFC 6598, "this
  network", the unspecified address and multicast (`is_public_address`). A host with several
  addresses is refused if one of them is not public; one that cannot be looked up is not
  refused, as there is nothing to call. The host is looked up when a stream is created and
  before every push, with the resolver of the system or `push_host_resolver` of the builder.
  What is left open is a name that changes between that look and the connection, which looks
  the name up once more: an HTTP client that connects to the address it was handed closes that.
  Off by default, as a transmitter may well push to receivers next to it.
- **The metadata of an authorization server** is read over https, from this machine, or from a URL
  that is allowed for development (`SsfAuthorizationServerMetadata::jwk_set_uri`): every URL that
  is called, and the `jwks_uri` it returns. An issuer without a host
  (`https:/login.example/realm`), or with a query, a fragment or user information, is refused
  before any URL is made of it (RFC 8414, section 2), also where its keys are named or its tokens
  are introspected; and a URL with user information is never called. The issuer of the
  transmitter itself has none either.
- **What is kept and logged of a call that failed** names no URL of a receiver and quotes
  nothing a receiver or an HTTP client said. A push that failed is kept in the outbox by what an
  `SsfHttpError` says ("Could not connect: connection refused" from `ReqwestSsfHttpClient`), or
  as "The request failed". A SET a receiver refuses with 400 is kept by its error code if it is
  one that is known (`easyssf_core::protocol::known_error_code`), `invalid_request` otherwise,
  and without its description. What a store or the secret store returned is not logged.

## Publishing an event more than once

`publish` makes a new SET every time. `SsfPublication::of(&event, &subject).idempotency_key(key)`
names what happened: the SET of a stream gets a `jti` made of the key, the event type and the
stream, the SHA-256 of the three in hexadecimal, so the same event is the same SET every time, and
a stream that has it is passed over. `.transaction_id(txn)` gives the SETs of one occurrence one
`txn` (RFC 8417, section 2.2).

A SET the outbox has taken for a stream is published, stream by stream: an event for several
streams is not published to all or none, and publishing it again under its key reaches the
streams that were missed.

## Two streams for one receiver

A receiver has one stream (SSF 1.0, section 8.1.1.1), and a second `POST` is answered with 409.
With `stream_per_delivery_method` it may have two, one that is pushed to and one it polls, which
deliver different event types: an event type a receiver asks for with a change of the one stream
moves there from the other, so that no event reaches it twice.

## What a stream gets

- An `SsfStreamEventFilter` (`SsfTransmitterBuilder::event_filter`) keeps an event from a stream
  that asked for it and follows its subject: an event of a tenant the receiver is not of.
- An `SsfSubjectMapper` (`subject_mapper`) says how a receiver knows a subject, the user by the
  identifier the receiver has for it, in both directions: what goes into the SET, and what a
  subject the receiver adds or removes is for the transmitter. A subject it has no name for is
  not sent.
- An `SsfEventMapper` (`event_mapper`) changes the members of an event for a stream, to leave out
  what the receiver is not to see.

## The legacy profile of the SSE drafts

Receivers that were built against the drafts published as the Shared Signals and Events Framework
and never moved on need them: Apple Business Manager and Apple School Manager do. A transmitter
whose `profiles` name `SsfProfile::SseCaep` next to `SsfProfile::Ssf10` publishes the metadata
of the drafts at `/.well-known/sse-configuration`: the same endpoints, without `spec_version`,
`status_endpoint`, `authorization_schemes` and `default_subjects`, and with the delivery methods
named as the drafts did. A receiver whose registration says `profile(SsfProfile::SseCaep)` may
name its delivery that way, and gets SETs without `sub_id` and `txn` that have a `subject` in
their event: a simple subject as its `user`, the members of a complex one side by side.

Both have to say so. A legacy delivery method from a receiver that is not registered with the
profile is refused, and a transmitter that does not speak it sends SETs of SSF 1.0 whatever a
registration says. The Java transmitter goes by the registration alone for the shape of a SET.

## Several transmitters, one per tenant

A transmitter is one issuer. An application with tenants has a transmitter for each, with its own
settings, signing key and streams, reached under a host or a path of its own (SSF 1.0, section
7.2), while the stores, the outbox and what pushes may be shared: every operation of a store
names the issuer. `SsfTransmitters` holds them by issuer and takes them in and out of service
while the application runs (`register`, `unregister`), and `SsfTransmittersEndpoints` finds the
transmitter a request is for by the issuer its URL is below and hands it to the endpoints of
that transmitter. One authenticator says who calls for all of them: it is asked with the issuer
of the transmitter that is called. An application that keeps its tenants elsewhere implements
`SsfTransmitterResolver`, a closure for instance, and builds the transmitter of a tenant when it
is first asked for. See
[`example-multi-tenant-transmitter`](../examples-transmitter/example-multi-tenant-transmitter).

## Operating it

What the application itself does with a transmitter, as opposed to what a receiver does with its
own stream, is not behind the endpoints:

- **Streams.** `event_streams()` and `event_stream(id)` look at them, `set_stream_status` pauses,
  disables and enables one and tells its receiver with a stream updated event,
  `send_verification` sends a verification nobody asked for, and `delete_event_stream` deletes
  one, which its receiver is not told.
- **Receivers that went quiet.** With `inactivity_timeout` in the settings, or in the registration
  of a receiver, a stream whose receiver neither polled nor called the stream management API for
  that long is paused, disabled or deleted, as `inactivity_action` says
  (`expire_inactive_streams()`, which the background task runs). The receiver is told the timeout
  in its stream configuration (SSF 1.0, section 8.1.1).
- **The outbox.** `transmitter.outbox()` counts the SETs by status, lists the ones that were given
  up with the error of their last attempt, queues entries anew (`retry`) and removes them
  (`delete`). An entry is a signed SET, which may hold personal data.
- **Who may.** All of the above is for whoever operates the transmitter, so an
  `SsfTransmitterAuthorizer` (`SsfTransmitterBuilder::authorizer`) is asked before anything is
  done or returned, with the operation (`SsfTransmitterOperation`, `stream:read`,
  `stream:status`, `stream:delete`, `stream:verify`, `stream:expire`, `outbox:read`,
  `outbox:retry`, `outbox:delete`), the issuer of the transmitter and, where the operation is
  about one stream, its receiver and its identifier. What it refuses is answered with
  `SsfTransmitterErrorReason::AccessDenied`, also for a stream that is not there: whoever may
  not look does not learn whether it is. The caller is not handed over: the authorizer reads it
  from where the application keeps it for the request it serves, a `tokio::task_local!` for
  instance. `as_system(future)` runs something as the application itself, a job that tidies up,
  without asking; what such a future hands to another task is checked there. A receiver at its
  endpoints, publishing, and what the transmitter does by itself in the background are not
  asked. Without an authorizer everything is allowed.
- **Metrics.** An `SsfTransmitterMetrics` (`SsfTransmitterBuilder::metrics`) is told what the
  transmitter does. With the feature `metrics`, `MetricsSsfTransmitterMetrics` records it with
  the `metrics` facade under the names of the Java library, each with the tag `transmitter`:

  | Metric | Counts | Tags |
  |---|---|---|
  | `easyssf.transmitter.events` | SETs made for a stream | `receiver`, `delivery`, `event` |
  | `easyssf.transmitter.events.suppressed` | events a stream did not get | `receiver`, `reason` |
  | `easyssf.transmitter.push` (histogram, seconds) | push requests and how long receivers took | `receiver`, `outcome` |
  | `easyssf.transmitter.dead.letters` | SETs that were given up | `receiver`, `delivery`, `cause` |
  | `easyssf.transmitter.poll.requests`, `.served`, `.acknowledged`, `.rejected` | poll requests and their SETs | `receiver` |
  | `easyssf.transmitter.verifications` | verification events, and requests that were refused | `receiver`, `outcome` |
  | `easyssf.transmitter.outbox.entries` (gauge) | entries of the outbox | `delivery`, `status` |

  A SET that is given up for having waited too long is not counted among the dead letters: the
  store does that by itself.

- **Tracing.** An `SsfTransmitterObservations` (`SsfTransmitterBuilder::observations`) lets a
  tracer follow an event from its publication over the SET that is queued for each stream to the
  push that delivers it, which may happen later and in another process: `publication` and `push`
  return the `tracing` span the work runs in, `queued` returns what links a push to that moment
  (`traceparent` and `tracestate` for most tracers), which is kept with the SET in the outbox
  (`SsfOutboxEntry::carried`, the member `trace` of the `METADATA` column on a database, as the
  Java library keeps it) and handed to `push`, and `pushed` is told the outcome (`delivered`,
  `retry`, `defer`, `dead_letter`). The trait knows the spans of `tracing` and no tracer, and
  nothing ships that implements it: an application that traces with OpenTelemetry writes the
  few lines with its propagator. A receiver is told nothing of a trace unless its registration
  says so (`trace_propagation`, `trace-propagation`): then `send` is asked for the headers of
  the request. A header the transmitter sets is not replaced by one of them, and a name or a
  value no header may have is left out.

## Limits, and what the Java transmitter has that this one has not

- **In memory unless it is given stores**: `SsfStreamStore`, `SsfStreamSubjectStore`,
  `SsfOutboxStore` and `SsfReceiverRegistrationStore` are in memory by default, and streams and
  undelivered SETs are gone with the process then.
  [`easyssf-transmitter-sqlx`](../easyssf-transmitter-sqlx) has them on a database, with the
  schema and the migrations of the Java library. A store that fails makes the transmitter answer
  503 and leave what it was delivering for its next look. The signing key is not kept: a
  transmitter that is to keep its key over a restart is given one, from a file with
  `signing.jwk-location` or `JwtSsfSetSigner::of_jwk`.
- **Publishing inside a transaction of the application** is not there: a store does not take
  part in a transaction of the caller, so there is no push after a commit to wait for. The SET
  is queued before it is pushed, and what a failure leaves behind is picked up by
  `reconcile_streams()`.
- No authorization server of its own: a receiver is known by a token or is the client of one
  that is named.
- SETs are pushed one after another by the instance that claimed them: no pushes to several
  streams at the same time, and no share of a batch for each stream
  (`delivery-concurrency`, `parallel`, `per-stream-batch-size` of the Java library).
- No nonce for DPoP proofs, as in the Java library.
- A failed push is tried again by the clock, not by the order: SETs may arrive out of order after
  a failure.
- The event is not checked against its subject, and the `verified` member of an add-subject
  request is ignored.

## Tests

```sh
cargo test -p easyssf-transmitter
```

`tests/endpoints.rs` has the metadata, who may call and the stream management, `tests/auth.rs`
the access tokens and the metadata of authorization servers, `tests/introspection.rs` the tokens
an authorization server is asked about, `tests/config.rs` the configuration,
`tests/legacy_profile.rs` the profile of the drafts, `tests/delivery.rs` publishing, poll
and push, the status of a stream and its generation, and `tests/receiver.rs` the receiver of
easyssf against the transmitter in one process. The transmitter plans of the OpenID conformance
suite have not been run: this repository has no conformance harness.
