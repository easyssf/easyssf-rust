# Transmitter examples

An application that is an SSF transmitter and nothing else; a trust domain authority that tells
its relying parties what happens to its workloads, with the events of the OpenID WISE profile; and
an application that hears from its identity provider and passes the events on to the services
behind it, as a transmitter of its own. Three of the examples of
[easyssf for Java](https://github.com/easyssf/easyssf) (`easyssf-transmitter-spring-boot-examples`),
on axum. Not published, like the [transmitter](../easyssf-transmitter) they show.

| | Port | |
|---|---|---|
| [`example-transmitter/`](example-transmitter) | 9003 | The place to start: an issuer, the events it supports and one receiver. Stands on its own, see [Just a transmitter](#just-a-transmitter). |
| [`example-wise-transmitter/`](example-wise-transmitter) | 9005 | A transmitter for workload identity events, as the OpenID WISE profile (a draft) has them: all its event types, workloads and trust domains as subjects. Stands on its own, see [Workload identity events](#workload-identity-events). |
| [`example-relay/`](example-relay) | 8082 | A receiver and a transmitter in one: it hears from Keycloak and tells the services behind it. See [Receiver and transmitter in one](#receiver-and-transmitter-in-one). |
| [`example-multi-tenant-transmitter/`](example-multi-tenant-transmitter) | 9002 | One application, a transmitter for each tenant, added and removed while it runs. Stands on its own, see [Several tenants](#several-tenants). |

`easyssf-transmitter` is a proof of concept. The examples are configured at `[easyssf.transmitter]`
(`easyssf_transmitter::config`) and served by
[`easyssf-transmitter-axum`](../easyssf-transmitter-axum), and they keep streams, SETs and their
signing key in memory: all of it is gone when an application stops
([`easyssf-transmitter-sqlx`](../easyssf-transmitter-sqlx) has stores for a database, which the
examples do not use). The Java examples that are not here need what there is no counterpart of: an
authorization server with its client.

## Just a transmitter

`example-transmitter` is an issuer, the events it supports and one receiver under `[easyssf.transmitter]`
in [`config.toml`](example-transmitter/config.toml), and two routes in
[`lib.rs`](example-transmitter/src/lib.rs), which stand for whatever in an application knows that
something happened to a user and calls `SsfTransmitter::publish`.

```sh
cargo run -p example-transmitter
```

A receiver finds the transmitter, creates a stream it will poll, and fetches what happens:

```sh
T=http://localhost:9003
curl -s $T/.well-known/ssf-configuration | jq '{issuer, configuration_endpoint, delivery_methods_supported}'

# the receiver "demo" of the configuration, with its token
STREAM=$(curl -s -X POST $T/streams -H 'Authorization: Bearer demo-token' -H 'Content-Type: application/json' \
  -d '{"delivery":{"method":"urn:ietf:rfc:8936"},"events_requested":["https://schemas.openid.net/secevent/caep/event-type/session-revoked"]}')
POLL=$(echo "$STREAM" | jq -r .delivery.endpoint_url)

# something happens to a user
curl -s -X POST $T/users/alice/revoke-sessions | jq

# the receiver fetches the SET and looks into it
SETS=$(curl -s -X POST "$POLL" -H 'Authorization: Bearer demo-token' -H 'Content-Type: application/json' -d '{}')
echo "$SETS" | jq -r '.sets[]' | cut -d. -f2 | jq -R 'gsub("-";"+") | gsub("_";"/") | @base64d | fromjson'

# and acknowledges it
JTI=$(echo "$SETS" | jq -r '.sets | keys[0]')
curl -s -X POST "$POLL" -H 'Authorization: Bearer demo-token' -H 'Content-Type: application/json' \
  -d "{\"ack\":[\"$JTI\"]}" | jq
```

For a stream that is pushed to, give `delivery` the method `urn:ietf:rfc:8935` and an
`endpoint_url`. A transmitter pushes over https only; this example lets it push to any `http` URL
(`insecure-push-endpoint-urls = ["http://*"]`), which is for trying things out. A push that failed
is tried again after 2 s, 10 s and a minute, as `[easyssf.transmitter.outbox]` says.

## Workload identity events

`example-wise-transmitter` is a trust domain authority. The Workload Identity Shared Events
profile (OpenID WISE) is a draft, so easyssf has no constants for its event types: the family
`wise` and its 26 event types are in [`config.toml`](example-wise-transmitter/config.toml), each
named by what follows the namespace in its URI. Each gets an alias (`WiseWorkloadDisabled`), and
`events-supported = ["wise"]` names them all. [`wise.rs`](example-wise-transmitter/src/wise.rs)
says what each is about, a workload or the trust domain, and which members it has to have; the
events are built member by member with `SsfGenericEvent::builder`.

```sh
cargo run -p example-wise-transmitter
```

A stream gets nothing until its receiver has added a subject (`default-subjects = "none"`):

```sh
T=http://localhost:9005
STREAM=$(curl -s -X POST $T/streams -H 'Authorization: Bearer demo-token' -H 'Content-Type: application/json' \
  -d '{"delivery":{"method":"urn:ietf:rfc:8936"}}')
ID=$(echo "$STREAM" | jq -r .stream_id); POLL=$(echo "$STREAM" | jq -r .delivery.endpoint_url)

# the relying party follows the trust domain, and with it every workload of the trust domain
curl -s -X POST $T/subjects/add -H 'Authorization: Bearer demo-token' -H 'Content-Type: application/json' \
  -d "{\"stream_id\":\"$ID\",\"subject\":{\"format\":\"uri\",\"uri\":\"wimse://trust.example.com\"}}"

# the workload is disabled and its credential revoked with it: two SETs with one txn
curl -s -X POST "$T/workloads/payment-service/disable?reason=compromise" | jq

# any event of the profile by its name, with the members it has
curl -s -X POST "$T/events/credential-rotated?workload=payment-service" -H 'Content-Type: application/json' \
  -d '{"credential_type":"wit"}' | jq
curl -s -X POST $T/events/trust-anchor-rotated -H 'Content-Type: application/json' \
  -d '{"anchor_type":"jwks","trust_domain":"trust.example.com"}' | jq

curl -s -X POST "$POLL" -H 'Authorization: Bearer demo-token' -H 'Content-Type: application/json' -d '{}' \
  | jq -r '.sets[]' | cut -d. -f2 | jq -R 'gsub("-";"+") | gsub("_";"/") | @base64d | fromjson'
```

The relying party follows the trust domain and gets the events of every workload under it
(`match-subjects-by-origin = true`): `wimse://trust.example.com` stands for
`wimse://trust.example.com/workload/...`.

## Several tenants

`example-multi-tenant-transmitter` is one application with a transmitter for each tenant. A tenant
is an issuer of its own below `/tenants/<name>`, with its signing key, its receiver and its
streams; the stores are shared. [`TenantDirectory`](example-multi-tenant-transmitter/src/lib.rs)
is what finds the transmitter of an issuer and what says who calls it, and
[`config.toml`](example-multi-tenant-transmitter/config.toml) has no `[easyssf.transmitter]` table, which
would describe one transmitter.

```sh
cargo run -p example-multi-tenant-transmitter

A=http://localhost:9002
curl -s $A/admin/tenants | jq
curl -s $A/.well-known/ssf-configuration/tenants/acme | jq '{issuer, jwks_uri}'

# the receiver of acme creates its stream, with the token of acme
STREAM=$(curl -s -X POST $A/tenants/acme/streams -H 'Authorization: Bearer acme-token' \
  -H 'Content-Type: application/json' -d '{"delivery":{"method":"urn:ietf:rfc:8936"}}')
POLL=$(echo "$STREAM" | jq -r .delivery.endpoint_url)

# something happens to a user of acme, which the receiver of globex does not hear of
curl -s -X POST $A/admin/tenants/acme/users/alice/revoke-sessions | jq
curl -s -X POST "$POLL" -H 'Authorization: Bearer acme-token' -H 'Content-Type: application/json' -d '{}' \
  | jq -r '.sets[]' | cut -d. -f2 | jq -R 'gsub("-";"+") | gsub("_";"/") | @base64d | fromjson'

# a tenant is added while the application runs, and removed with its streams
curl -s -X POST $A/admin/tenants/initech | jq
curl -s -X DELETE $A/admin/tenants/acme -o /dev/null -w '%{http_code}\n'
```

The token of the receiver of `acme` is refused at `globex`, and a tenant nobody has is no
transmitter at all: its metadata is answered with 404.

## Receiver and transmitter in one

`example-relay` is an application between an identity provider and the services it calls. Towards
the identity provider it is a receiver with a stream there. Towards its services it is a
transmitter with an issuer of its own, and they are its receivers:

```
 Keycloak ── SETs, pushed ──▶ example-relay ── SETs, pushed or polled ──▶ services
   iss: :8080/realms/ssf-demo    receiver and transmitter     iss: :8082
```

That is for services the identity provider does not know as clients, cannot reach, or is not to be
asked for a stream each. [`config.toml`](example-relay/config.toml) has a half for each,
`[easyssf.receiver]` for upstream and `[easyssf.transmitter]` for downstream, and the one piece of SSF code
is `relay` in [`lib.rs`](example-relay/src/lib.rs), a handler that publishes every event of a
verified SET again, under the idempotency key of the SET it received:

```rust
let publication = SsfPublication::new(&event_type, subject.raw(), payload)
    .idempotency_key(&context.idempotency_key());
transmitter.publish_with(publication).await?;
```

A service gets a new SET: issued and signed by the application, with a `jti` of its own, about the
subject the identity provider named. Unlike the Java example the application logs nobody in.

It runs behind the Keycloak of [`examples-receiver/keycloak`](../examples-receiver/keycloak), in
place of `example-oidc-client`: as the client of that name and on its port, so that the realm needs
no change. Do not run the two at the same time.

```sh
cargo run -p example-relay

R=http://localhost:8082
STREAM=$(curl -s -X POST $R/streams -H 'Authorization: Bearer example-resource-server-token' \
  -H 'Content-Type: application/json' -d '{"delivery":{"method":"urn:ietf:rfc:8936"}}')
POLL=$(echo "$STREAM" | jq -r .delivery.endpoint_url)
# end a session of a user in Keycloak, then:
curl -s -X POST "$POLL" -H 'Authorization: Bearer example-resource-server-token' \
  -H 'Content-Type: application/json' -d '{}' | jq
```

The test of the example plays the identity provider with the in-process `TestTransmitter`; the
walk above against Keycloak was not run when the example was written.
