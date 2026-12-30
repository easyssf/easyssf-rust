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
- authenticates receivers by a fixed bearer token or by a JWT access token (RFC 9068), with read
  or manage access (`ssf.read`, `ssf.manage`, CAEP Interoperability Profile 1.0, section 2.7);
- signs one SET per event and stream (RFC 8417), typed `secevent+jwt`, and delivers it **polled**
  (RFC 8936) or **pushed** (RFC 8935) through an outbox.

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
| `/jwks` | JWK Set |
| `/streams` | stream configuration: `POST`, `GET`, `PATCH`, `PUT`, `DELETE` |
| `/status` | stream status: `GET`, `POST` |
| `/subjects/add`, `/subjects/remove` | subjects of a stream, unless the transmitter has them switched off (`subject_management_enabled`); without the colon the examples of the specification have, which some HTTP clients and proxies send percent-encoded. A receiver has the endpoints from the metadata |
| `/verify` | verification request |
| `/poll/{stream_id}` | poll delivery |

## Who may call

An `SsfReceiverAuthenticator` says who is calling and with what access: `Read` (`ssf.read`) for
reading the configuration and the status of its streams and for polling them, `Manage`
(`ssf.manage`) for everything. A request that needs more is answered with 403 and
`insufficient_scope` (RFC 6750, section 3.1), credentials nobody knows with 401.

- `FixedTokenSsfReceiverAuthenticator`: one receiver with one token, compared in constant time.
- `JwtSsfReceiverAuthenticator`: the access tokens of one authorization server. A token is signed
  with one of its keys and an asymmetric algorithm, typed `at+jwt` or `application/at+jwt` (`JWT`
  or no type as older authorization servers have it), has its issuer and an `exp`, which is
  required, and names its client, which is the receiver. Only a token the client got for itself
  is taken unless told otherwise, and a token that is bound to a certificate or a key (`cnf`) is
  refused, as this authenticator cannot tell that its holder presents it.
- `AnyOfSsfReceiverAuthenticator` for several.

## Delivery

A signed SET is written into the outbox for its stream, and an entry is in one of four states:
`Pending` (waits to be pushed, or fetched with the next poll), `Held` (its stream is paused),
`Delivered` (kept for an hour so that the same SET is not queued twice) and `DeadLetter` (given
up, kept for a week for whoever operates the transmitter, with the cause).

A look through the outbox pushes one SET per request, the SETs of one stream in the order they
were queued. It runs when a SET is queued and every five seconds (`start()`), or when the
application calls `drain_now()`.

| The receiver | The entry |
|---|---|
| accepts the SET | is delivered |
| refuses it with 400 (RFC 8935, section 2.3) | is given up, as it would be refused again |
| answers 429 or 503 with `Retry-After` in seconds | is put off until then, an hour at most; no attempt is counted |
| fails in another way, cannot be reached or does not answer in time | is tried again after 1 s, 5 s, 30 s, 2 min, 10 min, 1 h, 6 h and 24 h, and given up after the ninth attempt |

After a failure the other SETs of that stream are left for the next look. A SET whose stream is
gone or no longer pushed to is given up as orphaned. Delivery is at least once.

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
  user information, a fragment, dot segments or an encoded dot fits no pattern. A pattern no URL
  fits is refused with the settings: one with a query before its `*`, as it is the path that is
  compared with such a beginning, and one whose path no URL may have.
- `push_endpoint_policy` on the builder is a rule of the application on top: asked with the URL
  and the receiver when a stream is created or its delivery changed, and again right before
  every push. A SET for an endpoint that is refused at that point is given up at once.
- **The metadata of an authorization server** is read over https, from this machine, or from a URL
  that is allowed for development (`SsfAuthorizationServerMetadata::jwk_set_uri`): every URL that
  is called, and the `jwks_uri` it returns. An issuer without a host
  (`https:/login.example/realm`), or with a query or fragment, is refused before any URL is made of
  it (RFC 8414, section 2).

## Publishing an event more than once

`publish` makes a new SET every time. `SsfPublication::of(&event, &subject).idempotency_key(key)`
names what happened: the SET of a stream gets a `jti` made of the key, the event type and the
stream, the SHA-256 of the three in hexadecimal, so the same event is the same SET every time, and
a stream that has it is passed over. `.transaction_id(txn)` gives the SETs of one occurrence one
`txn` (RFC 8417, section 2.2).

A SET the outbox has taken for a stream is published, stream by stream: an event for several
streams is not published to all or none, and publishing it again under its key reaches the
streams that were missed.

## Limits, and what the Java transmitter has that this one has not

- **Everything is in memory**: streams and undelivered SETs are gone with the process. There are
  no store traits yet, and no stores for a database; that is the second step.
- **Publishing inside a transaction of the application** is not there for that reason: nothing is
  queued with a transaction, so there is no push after a commit to wait for. What it needs is in
  place: the SET is queued before it is pushed, and what a failure leaves behind is picked up by
  `reconcile_streams()`.
- **One stream per receiver**, a second `POST` is answered with 409.
- No registrations of receivers (what a receiver may get, where it may be pushed to, how its
  stream starts), no legacy profile of the SSE drafts: a delivery method named as the drafts did
  is refused.
- No access tokens bound to a certificate or a key (RFC 8705, RFC 9449), no token introspection.
- No mappers for subjects and payloads, no event filter, no subject matcher: a stream gets the
  subject and the payload as they are published.
- No inactivity timeout, no verification after creation, no metrics, no tracing, no operator API
  beyond `outbox_entries`, no change of the signing key while SETs are on their way.
- A `Retry-After` that is a date is not read; the push is tried again with the backoff.
- A failed push is tried again by the clock, not by the order: SETs may arrive out of order after
  a failure.
- The event is not checked against its subject, and the `verified` member of an add-subject
  request is ignored.

## Tests

```sh
cargo test -p easyssf-transmitter
```

`tests/endpoints.rs` has the metadata, who may call and the stream management, `tests/auth.rs`
the access tokens and the metadata of authorization servers, `tests/delivery.rs` publishing, poll
and push, the status of a stream and its generation, and `tests/receiver.rs` the receiver of
easyssf against the transmitter in one process. The transmitter plans of the OpenID conformance
suite have not been run: this repository has no conformance harness.
