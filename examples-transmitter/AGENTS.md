# examples-transmitter

Three of the examples of `easyssf-transmitter-spring-boot-examples` of the Java library, on axum:
a transmitter and nothing else (`example-transmitter`, port 9003), a transmitter for the events of
the OpenID WISE profile (`example-wise-transmitter`, port 9005) and an application that is a
receiver and a transmitter (`example-relay`, port 8082), and one with a transmitter for each
tenant (`example-multi-tenant-transmitter`, port 9002). Workspace members, `publish = false`. The README walks through running them.

- The examples are configured at `[easyssf.transmitter]` (`easyssf_transmitter::config`, which
  refuses a key it does not know) and served by `easyssf-transmitter-axum`. They bring neither
  a configuration nor a router of their own: what one of them needs and the two do not have
  goes into the library, with its tests.
- Left out: `example-authorization-server` with `example-oauth2-client` (there is no
  authorization server here). Do not fake it.
- `example-multi-tenant-transmitter` (port 9002) has no `[easyssf.transmitter]` table on purpose: the
  table describes one transmitter. Its `TenantDirectory` is the `SsfTransmitterResolver` and the
  `SsfReceiverAuthenticator`, and every answer of it depends on the issuer. Keep it without
  anything the other examples show, so that it shows tenants and nothing else. The examples keep their state in memory; `easyssf-transmitter-sqlx`
  has the stores for a database, which an example may use when it is to show a restart.
- Each example is a library with `build`, so that its test starts it on a port of its own, and a
  `main.rs`. The test is the walk through its README section; change the two together.
- `example-transmitter` is the simplest thing: configuration and two routes that publish. Keep
  it without anything the other examples show.
- `example-wise-transmitter` shows a profile that is a draft: easyssf has no constants for its
  event types, and the example is how an application does without. The event types are in two
  places that have to agree, `config.toml` (the family `wise` with its event types) and `wise.rs`
  (subject and required members): when the draft changes, change both. Keep the event types out
  of `easyssf-core` until the profile is final. Like the Java example it matches subjects by
  their origin (`match-subjects-by-origin`), so its test follows the trust domain.
- `example-relay` is the one application with a receiver and a transmitter. Its `relay` handler
  is its only SSF code. It takes the place of `example-oidc-client` of `examples-receiver` behind
  Keycloak (that client, port 8082): a change to that client in the realm export is a change to
  its `config.toml`. Its test plays the identity provider with a `TestTransmitter` and a service
  with HTTP requests; against Keycloak it is verified by hand, see `examples-receiver/AGENTS.md`
  before starting the compose setup.
- Changing a port or a token means changing `config.toml`, the test and the README together.
