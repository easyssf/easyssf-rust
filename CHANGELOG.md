# Changelog

All notable changes to this project will be documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the version follows the Java library.

The versions follow [easyssf for Java](https://github.com/easyssf/easyssf), of which this library
is a port, as the [.NET](https://github.com/easyssf/easyssf-dotnet) and
[Go](https://github.com/easyssf/easyssf-go) ports do: the same version means the same feature
level, which is why the line starts at 0.6.0. Below 1.0 a minor version may break the API.

## [Unreleased]

Brings the port to easyssf for Java 0.10.0, which is not released yet (its branch
`poc/transmitter`).

### Security

- **URLs that the other side provides are no longer named in messages and logs, and what
  somebody else says is not quoted.** A transmitter may put a token into the URL of its poll
  endpoint, and the message of a poll that failed had the whole URL: it was logged and shown as
  `poll_error` of the health.
  - The messages about a failed poll, a failed stream management request, a response that is too
    large, an endpoint that is refused and the JWK Set say what failed and not where: "Poll
    request failed with status 503". The line about the stream that is used has no delivery
    endpoint, and `SsfTransmitterHealth` has no `jwks_uri` any more, see Breaking changes.
  - A URL from the configuration of the application, the issuer, the metadata locations derived
    from it and the token endpoint, is still named, without query, fragment and user information
    (`easyssf_core::uris::for_message`, `for_message_text`).
  - What an HTTP client says of a call that failed is not quoted: its message may quote the URL
    it called, as the one of reqwest does. The library calls the new `SsfHttpClient::send`, which
    hands on the words of an `SsfHttpError` and of no other error; `ReqwestSsfHttpClient` says
    what kind of failure it was in one ("Could not connect: connection refused"), and an
    `SsfHttpClient` of an application can do the same. Any other error reads "The request
    failed" and is the `source()` of what is returned, for whoever handles it. The same goes for
    what a parser says, which quotes what it stumbled over.
  - Of an error response of the transmitter the error code is taken if it is one of RFC 8935,
    RFC 6749 or RFC 6750, or one of the transmitter of easyssf
    (`easyssf_core::protocol::known_error_code`), and not the description, which was quoted
    until now. The issuer a transmitter returns for a stream is not quoted either
    (`SsfStreamError::IssuerMismatch` still has the stream), nor the issuer its metadata names.
  - What a store, a handler or a token provider of the application returns is not part of a
    message or a log line: a store is asked under a key that may be the poll endpoint, and a
    handler may quote what it called. `SsfSetProcessingError::Handling` and `Store` say that a
    handler or the dedup store failed and have the error as their `source()`; the line the
    processor logs names the handler. Rust has no name of the type of such an error to show in
    its place, as the Java library does. A token provider says what may be shown of its
    failures with the new `SsfTransmitterTokenProvider::reason_of`:
    `ClientCredentialsSsfTransmitterTokenProvider` answers with its message, which names the
    token endpoint without what may be a secret, and any other provider reads "the token
    provider failed" unless it implements the method.
  - **The issuer of a transmitter, its endpoints and the push endpoint of a stream are refused
    with user information** (`https://user:password@host/`): `transmitter-issuer`,
    `transmitter-metadata-url`, `transmitter-jwks-url`, `poll.endpoint-url`, the endpoints of the
    metadata, the poll endpoint of a stream, `push.delivery-endpoint-url`, `SsfStreamDelivery::push`
    and `SsfStreamRequest::push`. An issuer names a transmitter, a push is authorized with the
    `authorization_header` of the stream and a poll with an access token: nothing of SSF needs a
    password in a URL, and RFC 9110, section 4.2.4 deprecates it. A URL is checked as it is
    written as well: `https://@host/` has user information that a parser drops.
    `SsfStreamRequest::from` and `SsfStreamConfiguration::request` read a push endpoint with
    user information as one that is not named, rather than failing: what a peer sent is read
    leniently.
  - `SsfHttpRequest` is shown (`Debug`) with the names of its headers and without their values,
    its body and the query of its URL.
- `SsfStreamConfiguration::satisfies` compares the `authorization_header` of a push delivery in
  constant time, as the push endpoint does with the header of a request. The receiver asks it
  whether the stream a transmitter returned is the one it wants, with the header it expects.
  Found in the JavaScript port. `easyssf-core` depends on `subtle` for it.
- `SqlSsfTokenRevocationStore` kept the older of two revocations of the same session or subject
  that two instances recorded at the same moment: the instance with the more recent time found no
  row, the other one wrote its row, and the first then took that row for recorded. A token issued
  between the two times was not rejected. An instance that began earlier could also set the time
  until which the row of the other is kept to its own, earlier one. The store asks for a more
  recent row where it means one, keeps the later of two times, reads the row when no statement
  changed one, as MySQL counts no row for a revocation that is the same, and goes through update
  and insert again when another instance got in between, ten times at most: after that the
  revocation fails and the SET is delivered again.
- **MySQL and MariaDB can treat distinct event IDs as duplicates.** Their default collations match
  `order-A` and `order-a`, so that the receiver acknowledged the second event without running its
  handlers, and a revocation could apply to the wrong session. `SsfSqlSchema::prepare_table`, and
  with it `prepare_table` of the three stores and `SsfSqlStores::prepare_tables`, now checks how a
  table compares identifiers and whether it keeps all of Unicode, and refuses a table that does
  not, on any database. As in easyssf for Java after 0.9.0. The stores are now tested on MariaDB as
  well.
- `InMemorySsfJtiDedupStore` kept a SET under the issuer and the `jti` joined with `::`, which is
  the same text for the issuer `https://a` with the `jti` `b::c` and the issuer `https://a::b`
  with the `jti` `c`: with both as transmitters of one receiver the second SET was skipped as a
  duplicate. The store keeps the two apart now, as the database store does.
  `SsfEventToken::idempotency_key` is unchanged, its documentation says what it cannot tell apart.

### Breaking changes

- `SsfStreamDelivery::push` and `SsfStreamDelivery::with_endpoint_url` return a `Result`: an
  endpoint with user information is refused, see Security. `SsfStreamRequest::delivery` and the
  deprecated `SsfStreamConfiguration::push` leave such an endpoint out.
- `SsfTransmitterHealth` has no `jwks_uri`: the JWK Set URL is one the transmitter names, and a
  status is shown.
- The helpers that cut the URLs out of a text, `easyssf_core::uris::without_secrets_of`,
  `without_url_secrets` and `describe`, which were never released, are gone with what they were
  for: finding a URL in the text of somebody else was a guess. `SsfTransmitterUriPolicy` no
  longer names the URL it refuses, and the messages of `SsfPollError`, `SsfStreamError` and
  `SsfTransmitterUnavailable` changed as Security says; `SsfSetProcessingError` no longer has the
  error of a handler or of the dedup store in its message.
- **A name that is no event type is refused where an application lists event types**:
  `event_types::resolve_all`, and with it `SsfStreamRequest::events_requested` and
  `stream.events-requested`, return an error for a name that is not an absolute URI, no alias
  and not the name of an event family. It was passed on as it is, so a misspelled alias was
  requested of the transmitter as an event type that is no URI (RFC 8417, section 2.2). An alias
  is found in any case. What a transmitter sends is not read that way. For the same reason an
  alias is registered for an absolute URI only (`event_types::register_alias`,
  `easyssf.event-aliases`): a text with a colon that is no URI was taken. An application with
  such a name in its configuration no longer starts.
- **What a receiver asks of a stream is a type of its own, `SsfStreamRequest`.** Until now
  `SsfStreamConfiguration` was both the request of a receiver and the answer of a transmitter.
  `SsfStreamClient::create_stream` and `replace_stream` and `SsfStreamRegistrar::for_managed_stream`
  take an `SsfStreamRequest` (`SsfStreamRequest::push(...)` and `poll(...)`, with the arguments
  `SsfStreamConfiguration::push` and `poll` had), and `update_stream` takes one in place of a map:
  `SsfStreamRequest::builder().description("...")`. `SsfStreamRequest::push`, `poll` and
  `events_requested` return a `Result`: the name of an event family stands for all its event
  types there, and a family that has none known by name is refused. `SsfStreamConfiguration::push` and `poll` are
  deprecated and removed in a release after this one. `SsfStreamConfiguration` no longer derives
  `Debug` with all its members: the `Authorization` header of a push delivery is left out.
- **The HTTP types are in `easyssf-core`** (`easyssf_core::http`), so that a transmitter can push
  with them without depending on the receiver: `SsfHttpClient`, `SsfHttpRequest`,
  `SsfHttpResponse` and `ReqwestSsfHttpClient`. `easyssf_receiver::http` re-exports them, and
  `easyssf_receiver::BoxError` is `easyssf_core::BoxError`, so code written for 0.9.0 compiles as
  it is. The feature `reqwest` of `easyssf-receiver` turns on the one of `easyssf-core`.
- The `jti` of a SET may have 255 UTF-16 code units, as in the Java library, where it had 255
  characters: a `jti` with characters outside of the Basic Multilingual Plane is refused sooner.
- **Existing MySQL and MariaDB installations** need a migration that rebuilds the tables of the
  receiver, so that identifiers are compared exactly. With `data.initialize-schema = "always"` the
  receiver applies it on startup, as migration 2 of its schema, which takes as long as the tables
  are large and fails on rows that are the same once compared exactly. Otherwise, and to choose
  the moment, run [`schema-mysql.sql`](easyssf-receiver-sqlx/sql/schema-mysql.sql) or
  [`schema-mariadb.sql`](easyssf-receiver-sqlx/sql/schema-mariadb.sql) with your table prefix
  before startup; the error of a refused table names the statements for it. A manual installation
  runs the script after `schema.sql`.
- **The schema of the database stores has versions.** Where the receiver may change the tables
  (`data.initialize-schema` `embedded` or `always`) `SsfSqlStores::prepare_tables` creates a table
  `EASYSSF_SCHEMA_VERSION` (with your table prefix), creates all three tables of the stores, also
  the one of a store the application does not use, and applies numbered migrations:
  `V1__baseline.sql` is the schema of 0.9.0 and `V2__exact_identifiers` the change above. Tables of
  an earlier release are brought to the baseline first. With `initialize-schema = "never"` nothing
  changes, unless the version table says the tables are behind: then `prepare_tables` fails. An
  installation with its own migration tool runs the numbered scripts from `V2` on.
- **Revocations of 0.9.0 and earlier on SQLite** no longer match if the issuer or the id is longer
  than 255 UTF-16 code units or holds U+0000: such text is now kept as its SHA-256. Revoke again
  where that matters. PostgreSQL, MySQL and MariaDB never kept such a row.
- `SsfSessionTerminationEventHandler`: an event that logs the user out and names a session ends
  that session by itself, and then the sessions of the user if it names one. Until now the
  session stayed open where the event named no user, or where the receiver did not find the user
  in it. An `SsfSessionTerminator` is called twice for such an event. An event type of both lists
  is handled as one that logs the user out.

### Added

- `easyssf_core::http::SsfHttpError`, the error an HTTP client says something with, and
  `SsfHttpClient::send`, a provided method that calls `execute` and returns one, see Security.
- `easyssf_core::protocol` groups the members it names by the message they belong to:
  `POLL_REQUEST_MEMBERS` and `POLL_RESPONSE_MEMBERS` (RFC 8936, sections 2.2 and 2.3) and
  `ERROR_MEMBERS` (RFC 8935, section 2.3). `ERROR_INVALID_STATE` is the code the receiver refuses
  a verification event with whose state it did not ask with; it is among the codes
  `known_error_code` takes.
- `easyssf_core::uris::has_user_information` and `has_user_information_text`.

- **Families of event types can be registered.** `SsfEventFamily` names the event types of a
  specification, or of an application, by what their URIs begin with: `SSF`, `CAEP`, `RISC` and
  `SCIM` are its constants, and `SsfEventFamily::register(name, namespace)` adds one, which is then
  found like the others (`of(uri)`, `named(name)`, `event_types::family_of`) and named where a
  configuration names a family. That is how the event types of a profile that is still a draft
  are named together, the Workload Identity Shared Events profile (OpenID WISE) for instance,
  whose namespace may still change and which easyssf therefore has no constant for. A name or a
  namespace that another family has is refused, and a name is a family or an alias of an event
  type and never both, whatever its case: both are compared in the same way, character by
  character as `String.equalsIgnoreCase` of Java does, for which the dotted capital I (U+0130) is
  an `i`.
  A family names its event types with `register_event_types(&["workload-disabled", ...])`, each by
  what follows the namespace in its URI. Each gets the alias the event types of the specifications
  have, the name of the family and its own in Pascal case (`WiseWorkloadDisabled`, see
  `alias_of`), so no URI is written twice; a name that makes no URI with the namespace
  (`broken%zz`) is refused. And the name of a family stands for all its event types where several
  are listed: the event types a stream asks for (`SsfStreamRequest::builder()
  .events_requested(&["wise"])`, `easyssf.receiver.stream.events-requested`) and the ones a
  transmitter supports. `event_types::resolve_all` does that; `caep` is every CAEP event type
  easyssf has a constant for, and a family nobody named event types of is refused, as it would be
  a list of nothing. What a peer sends is not read that way.
  In the configuration: `easyssf.event-families.<name>` with `namespace` and `event-types`, or the
  namespace alone as its value. It is not at `easyssf.receiver`, as the families are kept once for
  an application and are the same for its receiver and its transmitter.
- `SsfGenericEvent::builder(event_type)` builds an event of a type easyssf has no model of, member
  by member, with a method for each of the members CAEP 1.0, section 2 has for all its events and
  other profiles take over: `event_timestamp(SystemTime)`, which is written in seconds,
  `initiating_entity`, and `reason_admin` and `reason_user` by language.
- `SsfSettings` in `easyssf-core` (`easyssf_core::settings`) is what an application settles once
  for all of easyssf in it, for its receiver and its transmitter alike: so far the event families
  and aliases. `SsfSettings::builder()...build().apply()` registers the families, then the
  aliases, and an `SsfSettingsError` names the setting and the entry that was refused
  (`setting()`, `name()`, `value()`); a family takes its event types with
  `event_family_with_event_types`. `SsfConfig` in `easyssf_receiver::config` is its
  configuration at `easyssf`, with `event-families` and `event-aliases`;
  `SsfReceiverBuilder::shared_config` takes it and applies it when the receiver is built.
- `SsfSetPolicy` is what a receiver demands of a SET beyond what makes it a valid SET of its
  transmitter: `JwtSsfSetVerifier::add_policy` adds one, it is asked about every SET that is
  verified, in order, and a SET it refuses is answered like one that is not valid. A closure is a
  policy. `SsfErrorCode` has `AccessDenied` and `AuthenticationFailed` of RFC 8935, section 2.4 for
  them. `SsfSetMaxAgePolicy` is the one for the age of a SET (`iat`): for all events, by family, by
  what the URIs of the event types of an application start with, and by event type; of several
  events the strictest limit applies, and no clock skew is added. Its builder reads the names a
  configuration has with `max_age_of(name, max_age)`: an alias is found whatever its case is, and
  a name that is no event type, family or start of URIs is refused, so that a limit is never one
  for nothing; what URIs start with begins with a scheme, so `foo/` is refused as well, also by
  `max_age_of_namespace`. In the configuration: `set-validation.max-age` and `set-validation.event-max-age`,
  per transmitter; nothing is refused by default. `SsfReceiverBuilder::set_policy` adds the
  policies of the application.
- `set::apply_policies(verifier, policies)` gives the verifier a transmitter ends up with the
  policies of the configuration and of the application: a verifier that takes policies itself
  (`SsfSetVerifier::take_policies`, which `JwtSsfSetVerifier` does) each policy it does not have
  yet, and any other verifier around it (`set::with_policies`). No verifier loses a policy by it.
  Two `SsfSetMaxAgePolicy` with the same limits are the same (`SsfSetPolicy::same_as`). The
  receiver calls it after the customizers.
- `event_types::resolve_name` finds the event type a configuration names: a URI, an alias, or an
  alias in another case if exactly one alias is written that way, as an environment variable has
  it, and `None` for a name that is no event type. Also `event_types::family_of`,
  `event_types_of(family)` and `deliverable_event_types()`.
- **`event-actions` maps an event type to what it does.** To the local sessions of an application
  that gives the receiver an `SsfSessionTerminator`: `terminate-session`, `logout-user` or
  `require-authentication` (`SsfSessionTerminator::require_authentication`, which ends the session
  for a terminator that does not implement it). In any application: `log`
  (`SsfLoggingEventAction`), `ignore`, or the name of an action of the application
  (`SsfEventAction`, `SsfReceiverBuilder::event_action`). A key that is no event type stops the
  start, and so does the name of an action nobody has. It replaces
  `session-termination.session-event-types` and `user-event-types`, which are deprecated, still
  work, and are removed in 0.11.0: a list that is set replaces the events mapped to its action.
  `SsfEventActionHandler::resolve_action_names` reads such a map of a configuration, and
  `SsfSessionTerminationEventHandler` has `reauthentication_event_types` and `logged_event_types`.
- `SsfEvent` in `easyssf-core` is what the events of all families have in common: type, alias and
  payload, with `initiator()` as `SsfInitiatingEntity`. `SsfCaepEvent`, `SsfRiscEvent` and
  `SsfScimEvent` implement it, and there are two new ones: `SsfStreamEvent` for the verification
  and the stream updated event, and `SsfGenericEvent` for event types easyssf has no model of.
  `SsfAnyEvent` is one of them, and `SsfEventContext::events()` gives the events of a SET that
  way, `events_of::<SsfCaepEvent>()` those of one type; `event::for_events` makes a handler that
  is called for each event of a type.
- `SsfStreamRequest`, `SsfStreamDelivery` and a builder for `SsfStreamConfiguration` in
  `easyssf-core`, for both sides of the stream management API (SSF 1.0, section 8.1.1): a receiver
  builds a request, a transmitter reads one strictly with `SsfStreamRequest::parse`, which names
  the member it refuses (`SsfStreamRequestError`), and completes it to a configuration with
  `SsfStreamConfiguration::builder`. A member a transmitter defines for itself is said with
  `SsfStreamRequest::property(name, value)` and `SsfStreamDelivery::with_property`, sent as it is
  with a create, an update and a replace, and compared by `SsfStreamConfiguration::satisfies`,
  numbers as JSON numbers, so the registrar updates a stream whose transmitter has another value,
  or returns none, for one that is asked for. A property whose value is `null` is one that is not
  there, of a stream and of a delivery alike. `SsfStreamConfiguration` gained `delivery()`,
  `request()`, `min_verification_interval()`, `inactivity_timeout()`, `satisfies(request)` and
  `mismatch_of_transmitter_supplied`.
- `SsfStreamState`, the three values of a stream status in SSF 1.0, section 8.1.2, and on
  `SsfStreamStatus` `state()`, `is_enabled()`, `is_paused()`, `is_disabled()`, `from_claims` and
  `claims()`. `status` stays text, so that a status that is none of the three can still be read.
- `SsfProfile` names the version of the protocol two sides speak, and `SsfDeliveryMethod::legacy_uri`
  and `from_uri` know the names the SSE drafts had for push and poll: a stream configuration with
  a legacy name was neither push nor poll before.
- `SsfVersion` names the versions of the specification, and `SsfTransmitterMetadata::version()`
  reads the `spec_version` of a transmitter as one of them. `SsfTransmitterMetadata::builder(issuer)`
  writes the metadata of a transmitter and `from_claims` reads it.
- `easyssf_core::protocol` holds the names of the delivery methods as constants: the media type
  and the `typ` of a SET, the members of a poll request and response (RFC 8936), the members of an
  error and the error codes (RFC 8935), named `ERROR_INVALID_REQUEST` and so on. `easyssf_core::uris::is_loopback` is the loopback check
  of `SsfTransmitterUriPolicy`, which still has it. `easyssf_core::unicode` tells a JSON document
  with text that is not Unicode from one that is malformed otherwise.
- `private_key_jwt` for an authorization server that finds the key of the client by its
  certificate, Microsoft Entra ID for instance: with `SsfClientAssertionKey::with_certificate` the
  client assertion names the certificate in its `x5t#S256` header, the SHA-256 thumbprint of its
  DER encoding (RFC 7515, section 4.1.8), next to the `kid` if one is set. A certificate that is
  not the one of the private key is refused. In the configuration:
  `oauth2.private-key-jwt.certificate`, the certificate in PEM format as a path or as content.
  Not yet tried against an Entra tenant.
- **What a store runs its SQL with is in `easyssf-core`**, `easyssf_core::sql`, behind the feature
  `sql`, as the Java library has it in `org.easyssf.core.jdbc`: `SsfSqlOperations` with
  `SsfSqlValue`, `SsfSqlRow` and `SsfSqlError`, `SsfSqlMigrator`, and new `SsfSqlScripts`, which
  reads the scripts of a schema, and `SsfSqlKeys`, the SHA-256 keys rows are looked up by.
  `SqlxSsfSqlOperations` is there as well, with the features `sqlite`, `postgres` and `mysql`,
  which `easyssf-receiver-sqlx` forwards. So the stores of a transmitter need no crate of the
  receiver. `easyssf-receiver-sqlx` exports all of them under the names they had; only its
  modules moved, and `SsfSqlError` is no `thiserror` type any more. `Clock` and `system_clock`
  are in `easyssf-core` too, and `easyssf-receiver` exports them as before.
- `SsfSqlMigrator` applies numbered schema migrations and notes them in
  a version table, by component (`receiver`, `transmitter`, `common`): each once, in order, with
  one of several instances that start together doing the work. `SsfSqlSchema::migrate` applies the
  ones of the receiver, `mismatch` says whether the tables are behind, and `migrations` lists them.
- `SsfSqlSchema::compares_identifiers_exactly` and `require_exact_identifiers` check a table,
  `exact_identifier_statements` gives the migration statements of MySQL and MariaDB for a table
  prefix, `MYSQL_SCHEMA_SQL` and `MARIADB_SCHEMA_SQL` are the two scripts.
  `SsfSqlOperations::database_product_name` is a new method with a default (`None`);
  `SqlxSsfSqlOperations` answers it and tells MariaDB from MySQL by the version of the server.
- `TestTransmitter::sign_set_json` signs the claims of a SET given as JSON text as they are, for a
  SET no JSON writer produces, and `sign_json` a header as well.
  `require_private_key_jwt_with_certificates` authenticates a client like a server that finds its
  key by the certificate: the assertion has to name one of the certificates in `x5t#S256` and to
  be signed with its key. `TestSigningKey::certificate_der`, `certificate_pem` and
  `certificate_thumbprint` give a self-signed certificate of a key.
- **A minimal transmitter, not published.** The crate
  [`easyssf-transmitter`](easyssf-transmitter) is a proof of concept: transmitter metadata, stream
  management, verification, receivers with a fixed token or a JWT access token, and poll and push
  delivery of signed SETs through an outbox, everything in memory. It exists to use the types of
  `easyssf-core` from the producing side before 1.0, and the receiver is tested against it. It is
  built with the workspace and not released to crates.io; nothing published changes. The
  transmitter plans of the OpenID conformance suite were not run.
  It takes access tokens that are bound to a client certificate (RFC 8705) or to a key (DPoP,
  RFC 9449, `JwtSsfDpopProofVerifier`), knows what a receiver may get, how and where by its
  `SsfReceiverRegistration`, and lets a subject stand for others (`SsfSubjectMatcher`, a trust
  domain for its workloads). Its streams, their subjects, its outbox and the registrations are
  behind store traits, in memory by default; the crate
  [`easyssf-transmitter-sqlx`](easyssf-transmitter-sqlx), not published either, has them on
  SQLite, PostgreSQL, MySQL and MariaDB, with the schema and the numbered migrations of
  `easyssf-transmitter-jdbc` of the Java library.
  Its metadata and its JWK Set can be read from a page of another origin (CORS), and its signer
  refuses a key that is for encryption or whose `key_ops` lack `sign`, and publishes a key that
  signs as one that verifies. The key that signs can be changed while SETs are on their way
  (`rotate`, `retire`, `with_published_keys`). Streams are changed under an `SsfTransmitterLock`,
  which the instances of an application share on a database, the `Authorization` header of the
  pushes can be kept in an `SsfSecretStore`, a registration says how the streams of its receiver
  start and whether they are verified, and a `Retry-After` that is a date is read
  (`easyssf_core::http::parse_http_date`). Whoever operates it looks at its outbox and queues
  what was given up anew (`SsfOutboxAdministration`), a stream whose receiver went quiet expires
  (`inactivity_timeout`), and what it does is counted (`SsfTransmitterMetrics`, with the feature
  `metrics` under `easyssf.transmitter.*`). An application with tenants has a transmitter for each
  (`SsfTransmitters`, `SsfTransmittersEndpoints`).
  A stream can be kept from an event and given the subject and the payload its receiver knows
  (`SsfStreamEventFilter`, `SsfSubjectMapper`, `SsfEventMapper`), a receiver can have a stream
  that is pushed to and one it polls (`stream_per_delivery_method`), and an authorization server
  can be asked about every access token (`IntrospectionSsfReceiverAuthenticator`, RFC 7662). An
  access token that is a JWT has to be for the transmitter that is called (`aud`), unless other
  audiences are named, its keys can be found by the metadata of its issuer when the first token
  comes (`with_issuer_metadata`), and an authenticator can be told its own clients
  (`with_receivers`), so that the client of one authorization server is not the receiver that is
  a client of that name at another. Receivers of the SSE drafts are spoken with in their profile
  (`SsfProfile::SseCaep`: the metadata at `/.well-known/sse-configuration`, the delivery methods
  by their old names, the subject in the event). The transmitter is put together from a
  configuration at `easyssf.transmitter` (`easyssf_transmitter::config`), which refuses a key it
  does not know, and the crate [`easyssf-transmitter-axum`](easyssf-transmitter-axum), not
  published either, serves its endpoints with axum, for one transmitter or one for each tenant.
  Its metadata names `urn:ietf:rfc:6750` as its authorization scheme by default, as the Java
  transmitter does.
  With `public-push-endpoints-only` it pushes to public addresses only: an endpoint whose host
  is, or leads to, a loopback, private, link-local or otherwise not public address is refused
  when a stream names it and again before every push (`is_public_address`,
  `SsfTransmitterBuilder::push_host_resolver`). An `SsfTransmitterAuthorizer` says whether
  whoever calls may do what the application operates a transmitter with
  (`SsfTransmitterOperation`, `as_system`, `SsfTransmitterErrorReason::AccessDenied`), an
  `SsfPushAuthorizer` sends a push in the way its receiver takes it for authorized, and the
  introspection endpoint is called with `client_secret_jwt` where that is asked for
  (`HttpSsfTokenIntrospector::with_client_assertion`, `introspection.client-assertion-audience`).
  An `SsfTransmitterObservations` lets a tracer follow an event from its publication to its
  push across the outbox, and the pushes to a receiver carry the trace context where its
  registration says so (`trace_propagation`).
  A SET that waits to be pushed for a stream that is polled by now is handed over to the poll
  and not given up as orphaned, and what a push says of an entry of the outbox that is polled
  meanwhile changes nothing (`SsfOutboxStore::update`).
  An authorization server that names its scopes or the client of its tokens in its own way is
  told (`with_scopes`, `with_client_id_claims`, `oauth2.manage-scope`, `read-scope`,
  `client-id-claims`).
  Its signing key can be given as a private JWK or a JWK Set in a file
  (`JwtSsfSetSigner::of_jwk`, `of_jwk_set`, `signing.jwk-location`, `signing.jwk-set-location`).
  A look through the outbox holds a SET by a claim, for `outbox.claim-lease`, and what it says
  of a SET another instance has by now changes nothing (`SsfOutboxEntry::claim`;
  `SsfOutboxStore::update` takes the claim). A SET that is being pushed when its stream becomes
  a polled one stays with its push, and is delivered or handed over afterwards, not both
  (`SsfOutboxStore::change_delivery` leaves what is held, `hand_over` takes it); a push that
  failed for a stream that is polled by now counts no attempt, and an entry is taken to be
  pushed only while it still is to be pushed and still due: one that another instance put off
  meanwhile was pushed again at once, against the backoff or the `Retry-After` of the receiver.
  A stream that is paused while a push is under way leaves that push to finish, so that a SET the
  receiver accepted is not pushed again when the stream is enabled (`SsfOutboxStore::hold` takes
  the time and leaves what is held by a claim). After a push that failed a look hands back the
  other SETs of the stream it took (`SsfOutboxStore::release_claims`): on a database they
  waited for the claim to run out, five minutes, and not for the next look. The store on a
  database keeps the kind of an entry as the Java library does, `ssf-push` and `ssf-poll`
  instead of `push` and `poll`: entries written before are not found any more. A SET that is
  fetched waits and is kept for a time of its own (`outbox.poll`), and one that is pushed is
  given up after 3 days and no longer after a week, as in the Java library.
  What it says, logs and keeps names no URL of a receiver and quotes nothing a receiver, an
  HTTP client or a store said: a push that failed is kept in the outbox by what an
  `SsfHttpError` says, a SET that is refused by its error code if it is a known one and without
  its description. Its request types are shown without their credentials (`SsfEndpointRequest`,
  `SsfAuthenticationRequest`). User information is refused in its issuer, in the issuer and the
  URLs of an authorization server and in the push endpoint of a stream.
- **Examples of a transmitter**, in [`examples-transmitter/`](examples-transmitter), not
  published: an application that is a transmitter and nothing else, a transmitter for the
  workload identity events of the OpenID WISE profile (a draft), whose event types are a family
  of the configuration, and an application that is a receiver of its identity provider and a
  transmitter for the services behind it, and an application with a transmitter for each of its
  tenants. Each has a test that is the walk through its README, and they are configured at
  `easyssf.transmitter`.

### Changed

- The aliases of event types are configured at `easyssf.event-aliases` (`SsfConfig`), next to
  `easyssf.event-families` and no longer below `easyssf.receiver`. Aliases are kept once for an
  application, so the ones of a receiver were the ones of a transmitter in the same application
  already, and one setting now says so for both. `easyssf.receiver.event-aliases`
  (`SsfReceiverConfig::event_aliases`) is deprecated, still works, is registered after the ones of
  `easyssf.event-aliases`, and will be removed in 0.11.0; an alias may be at both with the same
  URI.
- The client assertion of `private_key_jwt` has the claim `nbf`, the time it was issued at, and
  names its `typ` header `JWT` itself. An authorization server that validates `nbf` and whose
  clock is behind the receiver's by more than it tolerates refuses the assertion as not yet valid,
  where it took it before.
- A SET that holds text that is not Unicode, an escaped surrogate without its pair such as
  `"\uD800"` (RFC 8259, section 8.2), in its header or anywhere in its claims, is rejected as
  `invalid_request`, as before: `serde_json` reads no such document. The rejection now says why,
  and tests pin it for the header and for claims the verifier does not read.
- A SET whose `jti` holds the character U+0000 is rejected as `invalid_request`. It is Unicode and
  JSON writes it as `\u0000` (RFC 8259, section 7), so this is a limit of the receiver like the
  255 characters of a `jti`, not a rule of a specification.
- A SET with an event whose name in `events` is empty or blank is rejected as `invalid_request`
  (RFC 8417, section 2.2: the name of an event is a URI). It was accepted before, and the event
  without a type was handed to the handlers next to the real ones.
- `sql/migration` of `easyssf-receiver-sqlx` holds the baseline migrations of the Java library
  for Oracle Database and Microsoft SQL Server (`V1__baseline.oracle.sql`,
  `V1__baseline.sqlserver.sql`) as copies, so that the directory stays the one of the Java
  library. They are not embedded and not run: sqlx has no driver for either database.
- The directory `examples/` is `examples-receiver/`, to make room for the examples of a
  transmitter. The crates in it keep their names.

### Fixed

- A poller that stops does not send its pending acknowledgements while the transmitter asked it
  to wait with `Retry-After`; they stay pending, as after any flush that does not get through.
- A polled SET whose `jti` holds U+0000 was delivered again for good with the stores on
  PostgreSQL, which keeps that character in no text column. It is rejected now, see Changed, and
  the poller keeps the report in memory like the one of a `jti` that is too long.
- A polled SET listed under an empty key is reported from memory as well and never given to the
  acknowledgement store: Oracle Database takes an empty string for NULL, which the column of the
  `jti` does not allow, and the Java stores took that refusal for an entry that is there already.
  The stores on sqlx keep an empty key; the poller is the same on every database.
- A poll response that listed a SET under a `jti` that is not Unicode failed as a whole, with
  every SET next to it, poll after poll. The response is read all the same now, the SET is
  rejected, and the poller reports it under the `jti` it came with, escaped in the request, from
  memory.
- The reports the poller keeps in memory are bounded for all transmitters and endpoints together:
  when the bound of 100 is reached, a report for the endpoint polled now takes the place of the
  oldest one that waits for another.
- The stores for processed SETs and for poll acknowledgements refuse an issuer, or a poll
  endpoint a poller is known by, of more than 255 characters with a message that says so and does
  not quote it, where the database refused the row with an error of its own or kept the start of
  it only. `SsfSqlStores::prepare_tables` asks for the issuers of the configuration at the start.
  `SsfSqlSchema::require_storable_issuer` is the check itself.
- `SsfSqlSchema::compares_identifiers_exactly` compares its probe with one more text, the one with
  only its accented letter in upper case.
- A session, a subject or an issuer that the revocation table cannot keep, longer than 255
  characters or with U+0000, is revoked like any other: the store keeps its SHA-256, in rows of a
  kind of their own (`SESSION/ID`, `SUBJECT/ISS`, ...) that the Java library reads and writes the
  same way. Before, the revocation failed on PostgreSQL and MySQL and its SET was delivered again
  and again.
- U+0000 in the description of an error no longer keeps an acknowledgement out of the table on
  PostgreSQL; it is stored as U+FFFD, in the poller as well as in the store.

## [0.9.0] - 2026-12-21

A release for receivers with several transmitters, and for authorization servers that take no
client secret, matching easyssf 0.9.0 for Java. The events of a transmitter only take effect on the
sessions and access tokens of the issuers it is responsible for: **a transmitter that is not the
issuer of the tokens and sessions has to be given that issuer with `subject-issuers`, its events
are ignored otherwise.** Every transmitter can have a push endpoint of its own. The receiver
authenticates at the token endpoint with `private_key_jwt`, with a client assertion of its platform
or with its TLS client certificate. SETs may be signed with more algorithms than `RS256` by
default, and a poll response has to be one (RFC 8936, section 2.3). Most of Fixed comes from the
code reviews of the Java receiver: stopping and acknowledgements of the poller, verification
requests that were never answered, and an `Authorization` header that could reach the log. One fix
is ahead of easyssf 0.9.0 for Java, as in easyssf-dotnet 0.9.0: the report of a polled SET whose
`jti` the acknowledgement table cannot keep.

Not in this release, as Rust has no counterpart: the session terminator for Spring Session, the
index of the HTTP session terminator and the SSL bundles of the Java Spring Boot starter, and
`TestTlsIdentity`, as the `TestTransmitter` answers in-process and no TLS handshake takes place.
`ES512` is not among the accepted algorithms and the curve P-521 not among the keys of
`private_key_jwt`, an encrypted private key is not read: jsonwebtoken implements none of them.
Java's fixes for the timeout of its HTTP client and for SETs rejected with `invalid_key` during an
outage of the JWK Set needed none either: reqwest holds the whole response to the timeout, and a
JWK Set that cannot be fetched was never taken for a missing key; a test pins the latter.

### Upgrading from 0.8.0

0.9.0 breaks the API where a struct with public fields has a new one, where an enum has a new
variant and in one function:

- New fields: `SsfSetProcessorOptions::subject_issuers`, `SsfPollerOptions::flush_timeout` and
  `allow_empty_response`, `SsfClientCredentialsOptions::client_assertion_audience`, and in the
  configuration `SsfTransmitterConfig::subject_issuers`, `SsfPollConfig::allow_empty_response`,
  `SsfPushConfig::endpoints`, `SsfOAuth2Config::private_key_jwt` and `client_assertion`. A struct
  literal of one of these types without `..Default::default()` no longer compiles; add it, or set
  the field. A configuration that is deserialized is not affected.
- `SsfClientAuthenticationMethod` has the variants `PrivateKeyJwt`, `ClientAssertion` and
  `TlsClientAuth`: a `match` over it needs them.
- `receiver::transmitter_builder` takes a seventh argument, the `SsfClientAssertionProvider` for
  `client-authentication-method = "client-assertion"`; pass `None` where no transmitter uses it.

Changed behaviour, without a compile error:

- A transmitter that is not the issuer of the tokens and sessions has its events ignored until it
  is given that issuer with `subject-issuers`, see Security.
- A poll endpoint that answers a poll without SETs with an empty body or without `sets` fails the
  poll; set `poll.allow-empty-response = true` for it.
- `oauth2.token-uri` with plain `http` on a host other than a loopback address fails `validate()`.
- A client id or secret with characters form-urlencoding changes is sent encoded with
  `client_secret_basic`; use `client-authentication-method = "post"` for an authorization server
  that does not decode the credentials.
- A SET whose `jti` is longer than 255 characters is rejected.
- SETs signed with `RS384`, `RS512`, `PS256`, `PS384`, `PS512` and `ES384` are accepted by default;
  set `set-validation.accepted-algorithms = ["RS256"]` for the former behaviour.
- An application that implements `SsfSessionTerminator` for sessions of users of several issuers
  should implement `terminate_sessions_within`, see Security.

### Security

- The events of a transmitter only take effect on the sessions and access tokens of the issuers it
  is responsible for: its own, the `iss` of its SETs, and the ones the receiver is told besides. The
  signature of a SET proves who sent it, not that the sender is responsible for the subject, and
  before a transmitter was trusted for every subject it named. Where an application has several
  transmitters, the identity providers of its tenants for instance, the one of a tenant could end
  the sessions and revoke the tokens of the users of another: with an `iss_sub` identifier that
  names the other issuer, or, for sessions an `SsfSessionTerminator` ends, with an identifier that
  names none (`email`, `phone_number`, `opaque`, `scim`, a session without issuer). As in easyssf
  0.9.0 for Java.
  - `SsfSessionTerminationEventHandler` and `SsfTokenRevocationEventHandler` ignore an event whose
    subject names an issuer the transmitter is not responsible for, with a warning.
  - Subjects that name no issuer are matched within the issuers of the transmitter: the
    `SsfSessionTerminator` is given them, and `subject_claims_matcher::matches_within` only matches
    claims whose `iss` is one of them.
  - **Changed behaviour:** a transmitter that is not the issuer of the tokens and sessions, an SSF
    service next to the identity provider for instance, has to be given that issuer:
    `easyssf.receiver.subject-issuers` (`easyssf.receiver.transmitters.<name>.subject-issuers`),
    `SsfTransmitterBuilder::subject_issuers` or `SsfSetProcessorOptions::subject_issuers`. Its
    events were applied without before and are ignored otherwise.
  - New API: `SsfEventContext::subject_issuers`, `is_subject_issuer` and `with_subject_issuers`,
    `SsfSetProcessorOptions::subject_issuers`, `SsfTransmitter::subject_issuers`,
    `SsfTransmitters::subject_issuers(issuer)`, the provided method
    `SsfSessionTerminator::terminate_sessions_within(subject, issuers)`, which
    `SsfSessionTerminationEventHandler` calls now, and `subject_claims_matcher::matches_within`.
    An `SsfSessionTerminator` that implements only `terminate_sessions` keeps working and is
    protected against subjects that name another issuer, but still matches subjects without issuer
    across issuers; it should implement the new method and pass the issuers to the matcher. The
    session layers of `easyssf-receiver-axum` and `easyssf-receiver-actix-web` check the
    revocation store with the issuer of the login and need no change.

### Changed

- The default of the JWS algorithms accepted for SETs is `RS256`, `RS384`, `RS512`, `PS256`,
  `PS384`, `PS512` and `ES384` (was `RS256` only): the CAEP Interoperability Profile no longer asks
  for `RS256` and 2048-bit keys, so a transmitter may sign with another algorithm. The keys still
  come from the JWK Set of the transmitter only. The default is the new constant
  `set::DEFAULT_ACCEPTED_ALGORITHMS`; `ES512`, which the Java library accepts as well, is missing
  from it, as jsonwebtoken does not implement it. Set
  `set-validation.accepted-algorithms = ["RS256"]` (`SsfSetVerifierOptions::accepted_algorithms`)
  for the former behaviour. The minimum RSA key size stays at 2048 bits.
- `ES256` and `EdDSA`, on 256-bit elliptic curves, which
  draft-jones-jose-update-alg-recommendations deprecates for JOSE, still have to be configured and
  are logged with a warning where they are used: when a `JwtSsfSetVerifier` is created that accepts
  them, and for a client assertion (`private_key_jwt`) signed with a key of the curve P-256.
- A SET signed with an ECDSA algorithm is only verified with a key on the curve of that algorithm
  (RFC 7518, section 3.4): `ES256` with P-256, `ES384` with P-384. A key on another curve is no key
  for the SET, `invalid_key`; before, the signature library decided.
- A SET whose `jti` is longer than 255 characters is rejected as `invalid_request`
  (`set::MAX_JTI_LENGTH`). The database stores keep the `jti` in a column of that length, so such a
  SET could neither be remembered nor acknowledged and was delivered again for good.
- A rejected SET counts in `easyssf.receiver.sets` with the `transmitter` tag `unknown` unless its
  `iss` is a transmitter of the receiver, see Fixed. `SsfReceiverMetrics::set_received` is called
  with `None` for the transmitter then. `SsfSetVerifier` has a new provided method
  `knows_issuer(issuer)`, which `JwtSsfSetVerifier` and `IssuerRoutingSsfSetVerifier` implement; a
  verifier of one's own that wraps one of them should pass it on, or all rejected SETs count as
  `unknown`. New: `SsfSetProcessor::verifier`.
- A stream the receiver manages with PUSH delivery and an `Authorization` header
  (`push.expected-auth-header`) is updated at the transmitter on every start, unless the
  transmitter returns that very header in the stream configuration, see Fixed. Transmitters keep
  the header to themselves as a rule, so expect one `PATCH` of the stream per start where the stream
  was only looked up before.
- The message of an `SsfStreamError::Call` for a call the transmitter refused no longer ends with
  the response body as it is, only with the error code and description of an error document (`err`,
  `error`, `description`, `error_description`), see Fixed.
- A `401` from the stream management or poll endpoint is answered with a second request only when
  `SsfTransmitterTokenProvider::access_token` returns another token after `invalidate()`. A
  configured access token was sent twice before, to be refused twice.
- `client_secret_basic`: client id and secret are form-urlencoded before they are joined and
  Base64-encoded, as RFC 6749, section 2.3.1 requires, see Fixed. Nothing changes for credentials of
  letters, digits, `-`, `_`, `.` and `*`. An authorization server that does not decode the
  credentials, against the RFC, no longer accepts others; use
  `client-authentication-method = "post"` there.
- `oauth2.token-uri` has to pass the URI policy of the transmitter like the other endpoints:
  `https`, or `http` on a loopback address, unless `allow-insecure-http` is set. `validate()` fails
  otherwise, and with it `SsfReceiverBuilder::build`.
- A user event (`revocation.user-event-types`) whose subject names only a session revokes the
  tokens of that session; it revoked nothing before, with a warning.
- `InMemorySsfTokenRevocationStore` removes expired revocations at most once a minute, see Fixed.
  What the store keeps for a subject that is revoked again is decided by
  `InMemorySsfTokenRevocationStore::merge`, which `with_merge` replaces for another rule; an
  expired revocation that was not removed yet does not count for it. `len` and `is_empty` tell the
  number of revocations in memory. New type: `SsfSubjectRevocation`.
- A SET of a poll response that fails for another reason than the expected ones, a store that
  fails for instance, no longer goes unnoticed: it is logged, left unacknowledged and shown by
  `SsfPoller::last_poll_error` (`poll_error` of the health, which is `Unhealthy` for it), and the
  SETs that came with it are processed as before. `SsfPoller::poll_now` still returns the number of
  SETs fetched in that case.
- A poll response has to be one: a JSON object with a `sets` member that is a JSON object, empty if
  there are no SETs (RFC 8936, section 2.3), see Fixed. An answer with status `200` and an empty
  body, another document, no `sets` or a `sets` that is an array or a string fails the poll like a
  failed request, where it was taken for "no SETs" before. For a transmitter that answers a poll
  without SETs with an empty body or without `sets`, against the RFC, set
  `poll.allow-empty-response = true` (`SsfPollerOptions::allow_empty_response`); the first such
  answer is logged with a warning. A `sets` that is not a JSON object fails the poll in any case.
- The push routes of `easyssf-receiver-axum` and `easyssf-receiver-actix-web` check the
  `Authorization` header before they read the body, see Added, and answer a body larger than a SET
  may be with the `413` error document of `SsfPushHandler` (`SsfPushResponse::too_large`) where
  the framework answered before.
- `TestTransmitter` answers a token request with another grant than `client_credentials` with
  `400 unsupported_grant_type` (was `401`), decodes the credentials of `client_secret_basic` as an
  authorization server does, and tells why it refused a client in the `error_description`.
  `TestTransmitter::sign` signs with the algorithm of the key, `RS256` for an RSA key as before.
- The Keycloak of the examples is 26.8.4 (was 26.8.2-3).
- `deny.toml` no longer ignores RUSTSEC-2026-0387 (crypto-bigint 0.5): no crate of the workspace
  depends on that version any more.
- `easyssf-receiver` turns on the `use_pem` feature of jsonwebtoken, for the private key of
  `private_key_jwt`; `easyssf-test` depends on `p256` and `p384` 0.14, for the EC keys.

### Added

- The receiver can authenticate at the token endpoint with a JWT signed with its private key,
  `private_key_jwt` (OpenID Connect Core 1.0, section 9; RFC 7523). New API:
  `ClientCredentialsSsfTransmitterTokenProvider::with_private_key_jwt` with an
  `SsfClientAssertionKey`, which reads an RSA key or an EC key of the curve P-256 or P-384 from PEM
  (`from_pem`) or takes a jsonwebtoken `EncodingKey` (`new`), with `with_key_id` and
  `with_algorithm`, and `SsfClientCredentialsOptions::client_assertion_audience`. In the
  configuration: `oauth2.client-authentication-method = "private-key-jwt"` and
  `oauth2.private-key-jwt.*` (`private-key`, `key-id`, `algorithm`, `audience`); the key is PEM, as
  the path of a file or as content. `private-key-password` of the Java starter has no counterpart,
  an encrypted key is not read.
- The receiver can authenticate at the token endpoint with a JWT it is given instead of one it
  signs (RFC 7523, section 2.2), for platforms that issue a token for the workload, such as the
  projected service account token of a Kubernetes pod. New API: `SsfClientAssertionProvider`, the
  trait to obtain the assertion, `FileSsfClientAssertionProvider`, which reads it from a file for
  every token request, and `ClientCredentialsSsfTransmitterTokenProvider::with_client_assertion`,
  where the client id is optional. In the configuration:
  `oauth2.client-authentication-method = "client-assertion"` with `oauth2.client-assertion.file`
  or `SsfReceiverBuilder::client_assertion_provider`.
- The receiver can authenticate at the token endpoint with its TLS client certificate instead of a
  secret, OAuth 2.0 Mutual-TLS Client Authentication (RFC 8705, `tls_client_auth` and
  `self_signed_tls_client_auth`):
  `ClientCredentialsSsfTransmitterTokenProvider::with_tls_client_authentication` sends `client_id`
  and no secret, and `oauth2.client-authentication-method = "tls-client-auth"` needs no
  `client-secret`. The certificate belongs to the HTTP client: give the builder a
  `ReqwestSsfHttpClient::from_client` whose `reqwest::Client` has the identity, see the README. The
  same client calls the transmitter, so certificate-bound access tokens (RFC 8705, section 3) work
  at the stream management and poll endpoints. The Java starter's `http.ssl.bundle` has no
  counterpart.
- A push endpoint per transmitter, next to the one for all of them.
  `easyssf.receiver.push.endpoints = "per-transmitter"` makes `push_router_for` and
  `configure_push_for` give every transmitter that delivers by push an endpoint at the endpoint
  path followed by its name, `/ssf/push/default` and `/ssf/push/<name>`; `both` keeps the shared
  endpoint as well, and `shared`, the default, changes nothing. The endpoint of a transmitter checks
  the `expected-auth-header` of that transmitter before it reads the body, which the shared endpoint
  of a receiver with several transmitters cannot, and rejects a valid SET of another transmitter of
  the receiver with `invalid_issuer`. A name that is not the one of a transmitter that pushes is
  answered with `404`. In `easyssf-receiver` this is
  `SsfPushHandler::authenticate_for(transmitter_issuer, authorization_header)` and
  `handle_for(transmitter_issuer, authorization_header, body)`, and `SsfReceiver::push_endpoints`
  lists the endpoints (`SsfPushEndpoint`); `push_route_for_transmitter` of the axum crate and
  `configure_push_for_transmitter` of the actix-web crate mount one at a path of your own. With
  endpoints per transmitter the name of a transmitter that pushes may only consist of letters,
  digits, `-`, `_` and `.`, and not be `.` or `..`, which are dot segments of a path (RFC 3986,
  section 5.2.4) that clients and proxies remove.
- `SsfPushHandler::authenticate(authorization_header)` checks the `Authorization` header of a push
  request before its body is read. The push routes of the framework crates call it first, so a
  caller without the expected header no longer makes them read a body of up to 256 KiB. `handle`
  checks the header as before, nothing changes for an endpoint that does not call the new method.
  With several transmitters the expected header depends on the issuer of the SET and the body is
  still read first.
- `SsfStreamVerification::with_pending_state_lifetime`, 5 minutes by default: how long the answer
  to a verification request is waited for, see Fixed, and `with_clock`, the clock it is measured
  by. No setting of the configuration.
- `SsfPollerOptions::flush_timeout`, 5 seconds by default: how long `SsfPoller::stop` goes on
  sending pending acknowledgements, and the most one of its requests waits for the response, see
  Fixed. The flush as a whole is cut off after it, also where it waits for the acknowledgement
  store or for a new access token, which the Java library does not bound. No setting of the
  configuration.
- `TestTransmitter::push_authorization_header(stream_id)` returns the `Authorization` header the
  receiver set for a stream, which the stream configurations the test transmitter returns do not
  contain.
- `TestTransmitter` authenticates clients without a secret: `require_private_key_jwt(keys)` makes
  the token endpoint verify the assertion of `private_key_jwt` (signature, `iss`, `sub`, `aud`,
  `exp`, a `jti` it has not seen), `require_client_assertion(issuer, subject, keys)` one the
  platform issued for the client, which `sign_client_assertion` makes, and
  `client_authentication_failures` tells why a client was refused; `last_client_assertion` shows
  the assertion a client sent, `require_client_secret` returns to the default. With them the
  receiver is tested from the token request to an acknowledged SET with both methods. Of mutual TLS
  the token request is tested: the transmitter is in-process, without a TLS handshake.
- `TestSigningKey::generate_ec(curve, key_id)` generates a key on P-256 or P-384 (`TestCurve`),
  and `TestTransmitter::sign_with` signs with `ES256` and `ES384`, for tests with a transmitter that
  does not sign with RSA. `TestSigningKey::algorithm`, `curve` and `private_key_pem` describe a key.

### Fixed

- A polled SET whose `jti` is longer than 255 characters was delivered again for good with the
  database stores on PostgreSQL or MySQL: the SET is rejected, but the report of the rejection could
  not be kept in the acknowledgement table, whose column for the `jti` has that length, so the
  transmitter was never told. The same held for a SET listed under another key than its `jti`,
  which is reported under that key, as long as the transmitter likes. `SsfPoller` now keeps such a
  report in memory until a request carried it, whatever the acknowledgement store, for at most 100
  SETs and a `jti` of up to 8192 characters; these reports count for `max_ack_batch` like the
  others, go first, and are sent by the flush on stop. A SET beyond those bounds is not reported
  and not settled: it is logged with a warning, and a long poll waits the interval before it asks
  for it again. Log messages and error descriptions show the first 64 characters of such a `jti`.
  The reports are kept by transmitter like the ones in the store, by poll endpoint where the poller
  is given no transmitter, so a report for one endpoint is not sent to another.
  SQLite does not enforce the length of a column and was not affected. Not yet in a release of
  easyssf for Java.
- `SsfPoller::stop` sends all pending acknowledgements, not only the first batch. A request carries
  at most `max_ack_batch` of them, 1000 by default, and the flush on stop made one request, so with
  more pending the rest was lost with an in-memory store and the transmitter delivered those SETs
  again. The poller now sends batch after batch, for `flush_timeout` at most, and stops when a
  request fails or leaves as many pending as before.
- The requests `SsfPoller::stop` sends for the pending acknowledgements are given the rest of its
  `flush_timeout` as their timeout and are cut off after it whatever the HTTP client does. They
  waited for the timeout of the client before, so one request a transmitter did not answer held the
  shutdown up for as long as that is.
- A poll endpoint that answers with something else than a poll response no longer looks healthy. A
  `200` with `{"sets": []}`, with `{}` or without a body counted as a poll that found no SETs: the
  time of the last successful poll moved on, the health stayed `Healthy` and the metrics counted a
  success, while the transmitter delivered nothing. Such an answer now fails the poll with a
  message that names RFC 8936, shows in `SsfPoller::last_poll_error` and counts as a failure. The
  acknowledgements the request carried stay pending and are sent again, as nothing tells that the
  transmitter took them. See Changed for the setting that accepts an answer without `sets`.
- A SET whose acknowledgement the store failed to record was logged and nothing else: the poll
  counted as a success although the transmitter returns that SET with every poll. It now shows in
  `SsfPoller::last_poll_error`, see Changed.
- With long polling, a SET that could not be handled (a failing handler, another instance at work
  on it) made the poller send the next request at once, again and again, as the transmitter returns
  such a SET immediately. The poller now waits the interval unless a SET was acknowledged or
  reported.
- A poll whose response held only SETs that could not be handled asked for more all the same when
  the transmitter said that there was more, up to 100 requests in a row that each returned the
  same SETs. A poll now goes on fetching only after a response of which a SET was acknowledged or
  reported.
- `InMemorySsfTokenRevocationStore` no longer goes through all revocations with every new one,
  which made a burst of revocations take quadratic time, seconds for some ten thousand. Expired
  revocations are removed at most once a minute, or once per `ttl` if that is shorter; they are no
  longer answered from the moment they expire, as before, and do not count for a revocation of the
  same subject that follows.
- The `Authorization` header of the push endpoint could end up in the log and in the health
  (`stream_registration_error`): the message of an `SsfStreamError` carried the response body of
  the transmitter, and a transmitter that echoes the rejected stream configuration returns the
  `authorization_header` with it.
- A changed `push.expected-auth-header` did not reach an existing stream: the registrar reused a
  stream with the desired delivery and events without sending the header, the transmitter went on
  sending the former one and every push was answered with `401`.
- The `transmitter` tag of `easyssf.receiver.sets` took the `iss` of a rejected SET as it was, which
  is not verified at that point: whoever could reach the push endpoint could create a time series
  per request with made-up issuers.
- A verification SET that was delivered again, after a handler failed on it or as a duplicate, was
  rejected with `invalid_state` when another verification was pending or
  `with_reject_unrequested_state` was set: its state was used up by the first delivery. An answered
  state is now accepted again for the lifetime of a verification request.
- `client_secret_basic` failed with a client id or secret that contains characters form-urlencoding
  changes (`+`, `%`, `/`, `:`, a space, ...) against servers that decode the credentials as RFC 6749
  requires, Keycloak among them.
- A verification request that was never answered made `SsfStreamVerification` reject every later
  verification event with another `state` as `invalid_state`, until the application was restarted.
  With several instances that is the rule rather than the exception, as the answer may be pushed to
  another instance than the one that asked. A request is now forgotten after 5 minutes, and at most
  100 are waited for at a time.

## [0.8.0] - 2026-12-05

The move to jsonwebtoken 12, and with it to rsa 0.10 and p256 0.14: the `rust-crypto` backend no
longer carries the advisories against rsa 0.9 and crypto-bigint 0.5. The protocol behaviour, the
options and the database tables are those of 0.7.0, as in easyssf 0.8.0 for Java, whose feature
level this release has; the minor version is raised because types of jsonwebtoken and actix-session
are part of the API. `easyssf-receiver-actix-web` moves to actix-session 0.12.

### Upgrading from 0.7.0

0.8.0 breaks the API in two places, both through a dependency whose types the crates expose:

- `set::supported_algorithm`, `set::rsa_key_bits` and `TestTransmitter::jwk_set` take and return
  the types of jsonwebtoken 12 (`Algorithm`, `Jwk`, `JwkSet`). An application that names these
  types raises its own jsonwebtoken dependency to 12; one that does not is not affected. The crypto
  backend features `rust-crypto` and `aws-lc-rs` are unchanged.
- `easyssf-receiver-actix-web` with the `actix-session` feature is built on actix-session 0.12:
  `SsfSessionRevocation`, `sessions::record_login` and `sessions::login` work on its `Session`. An
  application raises its own actix-session dependency, and with it its `SessionMiddleware`, to 0.12.

### Changed

- `easyssf-receiver` and `easyssf-test` use jsonwebtoken 12, which builds on rsa 0.10 and p256
  0.14. Its types are part of the API (`supported_algorithm`, `rsa_key_bits`,
  `TestTransmitter::jwk_set`): an application that names them moves to jsonwebtoken 12 as well.
  With it the `rust-crypto` backend no longer carries RUSTSEC-2023-0071 (rsa, Marvin attack) and
  RUSTSEC-2026-0387 (crypto-bigint 0.5).
- `easyssf-test` generates its keys with rsa 0.10 and the `SysRng` of `getrandom`, on which it now
  depends: `rand_core` 0.10 has no `OsRng` any more.
- `easyssf-receiver-actix-web` uses actix-session 0.12 for the `actix-session` feature, whose
  `Session` is part of the API (`sessions::record_login`, `sessions::login`).
- The Keycloak of the examples is 26.8.2-3 (was 26.8.1).

## [0.7.0] - 2026-11-02

The hardening of easyssf 0.7.0 for Java. A host name like `127.attacker.example` no longer passes
for loopback, the poll endpoint is held to the same URI policy as the metadata endpoints before the
access token goes to it, and responses from the transmitter are bounded, 4 MiB by default. Every
stream configuration the transmitter returns has its issuer checked, not only a created one.
Stopping the registrar lets a call in progress complete and no longer leaves a stream behind.
`easyssf-test` no longer depends on `rand`, and base64 moves to 0.23.

### Upgrading from 0.6.0

0.7.0 breaks the API in one place: `SsfPollerOptions` has the new field `uri_policy` and
`SsfHttpConfig` the new field `max_response_size`. A struct literal of either type without
`..Default::default()` no longer compiles; add it, or set the field.

Stricter by default, without a compile error:

- A configured `poll.endpoint-url` with plain `http` on a host other than a loopback address fails
  `validate()`, as do issuer and metadata URLs on a host name that merely starts with `127.`. Use
  `https`, or set `allow-insecure-http` in a test setup.
- A response of the transmitter larger than 4 MiB fails the call; `http.max-response-size` (or
  `ReqwestSsfHttpClient::with_max_response_size`) raises the limit.
- `SsfStreamClient::stream`, `streams`, `update_stream` and `replace_stream` return
  `SsfStreamError::IssuerMismatch` for a stream with another issuer than the transmitter.
- `SsfStreamRegistrar::stop` waits up to 5 seconds for a call to the transmitter in progress;
  `stop_with_timeout` sets another limit.

### Security

- A host name that merely starts with `127.`, such as `127.attacker.example`, counted as a loopback
  address and was allowed to use plain `http` under the default URI policy.
  `SsfTransmitterUriPolicy::is_loopback` now takes only `localhost` and names under it, IPv4
  addresses in `127.0.0.0/8` and `::1` (also as the IPv4-mapped `::ffff:127.0.0.1`), the rule of
  the Java and Go libraries. Hosts are parsed as the url crate does, so the shorthand `127.1` is
  `127.0.0.1` and counts as loopback, where the Java and Go libraries refuse it.
- The poll endpoint is held to the URI policy of the transmitter's metadata endpoints before the
  access token is sent to it, whether it was configured (`poll.endpoint-url`, checked by
  `validate()`) or taken from the stream configuration the transmitter returned: `https`, or
  `http` on loopback addresses only, unless `allow-insecure-http` is set. New option:
  `SsfPollerOptions::uri_policy`, which `SsfReceiver` sets from `allow-insecure-http`.
- Response bodies `ReqwestSsfHttpClient` reads from the transmitter (metadata, JWK Set, stream
  configurations, poll responses) are bounded, 4 MiB by default; a larger response fails the call
  as if the transmitter were unavailable instead of being buffered. New API:
  `ReqwestSsfHttpClient::with_max_response_size`, `SsfHttpResponse::DEFAULT_MAX_BODY_SIZE` for
  other `SsfHttpClient` implementations, and the setting `http.max-response-size`. The body is
  decoded in the charset of its `Content-Type`, UTF-8 by default.

### Changed

- `SsfStreamClient` checks the issuer of every stream configuration the transmitter returns, not
  only of a created one: `stream`, `streams`, `update_stream` and `replace_stream` return
  `SsfStreamError::IssuerMismatch` as `create_stream` did, as the SETs of a stream with another
  issuer would not verify. `SsfStreamRegistrar` deletes a stream it created with the wrong issuer,
  as before, and leaves an existing one alone; it fails without retrying either way.
- `SsfStreamRegistrar::stop` lets a call to the transmitter in progress complete, for up to
  `DEFAULT_STOP_TIMEOUT` (5 seconds), instead of dropping it; `stop_with_timeout` sets another
  limit, `Duration::MAX` none. A call that takes longer is abandoned as before.
- `easyssf-test` generates its keys with the `OsRng` that rsa re-exports instead of
  `rand::thread_rng`, and no longer depends on `rand`: rsa 0.9 is built on `rand_core` 0.6, which
  rand 0.10 does not implement.
- `easyssf-receiver` and `easyssf-test` use base64 0.23; `easyssf-receiver` with the `reqwest`
  feature also depends on `encoding_rs`, for the charset of the responses.

### Fixed

- A SET the poll response lists under a key other than its `jti` (RFC 8936, section 2.4) is
  reported to the transmitter as `invalid_request` under that key instead of being handled and
  acknowledged under a key that is not its own. New: `set::unverified_jti`.
- A registration that `SsfStreamRegistrar::stop` ends after the transmitter created its stream
  publishes nothing and deletes that stream if the registrar deletes on shutdown, where it left the
  stream behind. A `start()` while `stop()` is in progress waits for it, so two registrations never
  run at once. `stop()` deletes only a stream published since the last `stop()`, not again the one
  a previous `stop()` deleted, nor one when the registrar never ran.
- `SsfPoller::stop` logs when the polling task is still busy after five seconds.
- The `SsfStreamError::IssuerMismatch` the registrar reported named an empty expected issuer.

## [0.6.0] - 2026-10-16

The first release: the complete port, at feature parity with easyssf 0.6.0 for Java and .NET.
Six crates on Rust 1.94 or later, with exactly one crypto backend of jsonwebtoken per build,
`rust-crypto` by default or `aws-lc-rs`.

### Added

- `easyssf-core`: the vocabulary of SSF 1.0 ported from `easyssf-core` of the Java library:
  `SsfEventToken`, `SsfSubject` and `SsfSubjectIdentifier` with the `subjects` builders, the
  event type registry with aliases, `SsfCaepEvent`, `SsfRiscEvent`, `SsfScimEvent` and
  `SsfScimSubject`, `SsfStreamConfiguration`, `SsfStreamStatus`, `SsfTransmitterMetadata`.
- `easyssf-receiver`: the receiver ported from `easyssf-receiver`: `JwtSsfSetVerifier` with the
  JWK Set cache `HttpSsfJwkSetSource`, `IssuerRoutingSsfSetVerifier`, `SsfJtiDedupStore` with the
  lease and claim renewal, `SsfSetProcessor` with critical subject members and stream verification,
  `SsfPushHandler`, `SsfPoller` with short and long polling and `SsfPollAckStore`,
  `SsfStreamClient`, `SsfStreamRegistrar`, `SsfStreamVerification`, `SsfTransmitterMetadataResolver`
  with `SsfTransmitterUriPolicy`, `ClientCredentialsSsfTransmitterTokenProvider`, `SsfTransmitter`
  and `SsfTransmitters`, `SsfTokenRevocationStore` and its handler, `SsfSessionTerminator`,
  `SsfSessionTerminationEventHandler` and `subject_claims_matcher`, the typed handler traits
  `SsfCaepEventHandler`, `SsfRiscEventHandler` and `SsfScimEventHandler`, `SsfReceiverMetrics` with
  the `metrics` facade behind a feature.
- `easyssf-receiver`: `config::SsfReceiverConfig`, the options of the Spring Boot starter and the
  .NET port in kebab-case for serde, with the validation of `SsfReceiverOptionsValidator`, and
  `SsfReceiver`, which assembles the transmitters, the processor, the push handler and the stores
  from it, starts and stops the background work and reports its health.
- `easyssf-receiver-axum`: `push_router_for`, `SsfRevocationLayer` and, behind the
  `tower-sessions` feature, `SsfSessionRevocationLayer`. The push route runs the processing in a
  spawned task, so a transmitter that disconnects does not cancel the handlers.
- `easyssf-receiver-actix-web`: `configure_push_for`, the `SsfRevocation` middleware and, behind the
  `actix-session` feature, `SsfSessionRevocation`.
- `easyssf-receiver-sqlx`: `SqlSsfJtiDedupStore`, `SqlSsfTokenRevocationStore` and
  `SqlSsfPollAckStore` over `SsfSqlOperations`, with `SqlxSsfSqlOperations` for SQLite, PostgreSQL
  and MySQL, `SsfSqlSchema` with the schema and migration scripts of the Java library, the
  cleanup of expired rows and `SsfSqlStores` from the configuration.
- `easyssf-test`: `TestTransmitter` with metadata, JWK Set, token endpoint, stream management and
  poll endpoint in-process, and `eventually` / `during` for tests of background behaviour.
- `examples/`: the port of the Spring Boot examples, not published: `example-resource-server`
  (access tokens of revoked Keycloak sessions are rejected, `poll` profile, Prometheus metrics),
  `example-oidc-client` (OIDC login on tower-sessions, local sessions end on `session-revoked` and
  `credential-change`), `example-scim-provisioning` (SCIM `Users` mirrored from SCIM Events of the
  in-process `TestTransmitter`, with the demo service provider under `/demo/scim` and its tests),
  the Keycloak compose setup and `example-support` for `config.toml` with `${VAR:default}`
  placeholders and profiles.
