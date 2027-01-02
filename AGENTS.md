# easyssf-rust for coding agents

Read this first, then the [README](README.md) for what the library does. This file holds what is
not obvious from the code: what the repository is, how it relates to the Java original and the
.NET port, the conventions it follows, and the commands that matter.

## What this is

Rust building blocks for the OpenID Shared Signals Framework (SSF 1.0) with CAEP, RISC and SCIM
Events (RFC 9967): a framework independent **receiver** library, crates for axum and actix-web, and
database stores on sqlx. The code sits in the authentication path of its users, so correctness of
verification beats convenience everywhere. What is published is the receiver; `easyssf-transmitter`
is a proof of concept that is built and tested here and not published (`publish = false`), as its
Java model is. Apache-2.0. Status: experimental, pre-1.0, breaking changes are acceptable when the
CHANGELOG says so.

This is a port of [easyssf for Java](https://github.com/easyssf/easyssf), following the playbook of
[easyssf-dotnet](https://github.com/easyssf/easyssf-dotnet). The Java code is the reference for
protocol behaviour, names and tests; the .NET code for options, the transmitter factory, the
hosting integration and the data stores. Local checkouts are expected at `../easyssf` and
`../easyssf-dotnet`. On a protocol matter the Java code and the specification win; on a Rust
matter this file wins.

Cargo workspace, edition 2024. Crates, in dependency order:

| Crate | Holds | Depends on |
|---|---|---|
| `easyssf-core` | The vocabulary: SETs, subjects, event types and families, the typed CAEP, RISC and SCIM events, stream request, configuration and status, transmitter metadata, over `serde_json::Value`; what a receiver and a transmitter of an application share (`settings`, configured at `easyssf.*` by `SsfConfig` of the receiver); the HTTP client trait and types both sides call with (`http`), the names of the delivery methods (`protocol`); what a store on a database runs its SQL with (`sql`: operations, migrator, scripts, keys, and the sqlx implementation), behind features | `serde_json`, `url`, `async-trait`; `reqwest`, `tokio`, `sha2` and `sqlx` behind features |
| `easyssf-receiver` | The receiver without a framework: verification and policies, de-duplication, push and poll, stream management, handlers and event actions, revocation and session termination, metrics; `config` and `receiver` (the .NET Hosting project) | core, `jsonwebtoken`, `tokio`, `tracing`; `reqwest` (of core) and `metrics` behind features |
| `easyssf-test` | `TestTransmitter`, in-process over `SsfHttpClient` | core, receiver (and receiver dev-depends on it: cargo allows the cycle) |
| `easyssf-receiver-sqlx` | The three database stores, the schema and migrations, `SsfSqlStores`; exports the SQL types of core | receiver, core with `sql` |
| `easyssf-receiver-axum` | Push route, `SsfRevocationLayer`, the tower-sessions layer | receiver, `axum`, `tower` |
| `easyssf-receiver-actix-web` | `configure_push`, `SsfRevocation`, the actix-session middleware | receiver, `actix-web` |
| `easyssf-transmitter` | **Not published.** A minimal transmitter: metadata, stream management, receiver authentication (also bound tokens, introspection), registrations of receivers, signing, outbox with push and poll, behind store traits that are in memory by default, the legacy profile of the SSE drafts, a transmitter per tenant, an authorizer for what the application operates it with, hooks for a tracer; `config` binds it from `easyssf.transmitter` and refuses a key it does not know; its README says what it leaves out | core, `jsonwebtoken`, `tokio`, `serde` (dev-depends on receiver and test, which do not depend on it) |
| `easyssf-transmitter-sqlx` | **Not published.** The stores of the transmitter on a database, with the schema and the migrations of `easyssf-transmitter-jdbc` of the Java library | transmitter, core with `sql` |
| `easyssf-transmitter-axum` | **Not published.** The endpoints of a transmitter, or of one for each tenant, as an axum router | transmitter, `axum` |
| `examples-receiver/*` | The port of the Spring Boot examples (resource server, OIDC client, SCIM provisioning, Keycloak compose), not published; see `examples-receiver/AGENTS.md` | receiver, axum crate, test |
| `examples-transmitter/*` | Four of the transmitter examples of the Java library (plain transmitter, WISE transmitter, relay, a transmitter per tenant), not published; see `examples-transmitter/AGENTS.md` | transmitter, its axum crate, core; the relay also receiver and its axum crate |

New protocol behaviour goes into `easyssf-receiver`, new vocabulary into `easyssf-core`, framework
code only into the framework crates. Nothing that is published depends on `easyssf-transmitter`:
tests of the receiver against it live in `easyssf-transmitter/tests/receiver.rs`.

## Build and test

```sh
cargo test-all                                   # everything, in-process, no network, no Docker
cargo test -p easyssf-receiver --test poller     # one test file
cargo clippy-all                                 # warnings are errors in CI
cargo fmt --all                                  # max_width = 120, see rustfmt.toml
RUSTDOCFLAGS="-D warnings" cargo doc-all
```

- **Never `--all-features`.** `easyssf-receiver` has two crypto backends, `rust-crypto` and
  `aws-lc-rs`, of which exactly one may be on: jsonwebtoken panics at runtime with both, which the
  crate turns into a compile error. The `test-all`, `clippy-all` and `doc-all` aliases in
  `.cargo/config.toml` enable every feature that can be on at once. Features unify across the
  dependency graph: `easyssf-test`, `easyssf-receiver-sqlx`, `easyssf-receiver-axum` and
  `easyssf-receiver-actix-web` forward both backends and default to `rust-crypto`, so that each
  crate builds on its own (`cargo package` verifies every crate standalone); switching to
  `aws-lc-rs` means turning the defaults off on every easyssf crate at once.

- The examples are workspace members and build with everything else; `example-scim-provisioning`
  and the four of `examples-transmitter` have tests, and they run in-process. The two Keycloak examples are
  verified by hand against the compose setup in `examples-receiver/keycloak`, see
  `examples-receiver/AGENTS.md` before starting it.
- The tests need no network and no Docker: `TestTransmitter` answers in-process and the sqlx tests
  run on SQLite in memory. `EASYSSF_DATABASE_TESTS=true` with `EASYSSF_POSTGRES_URL`,
  `EASYSSF_MYSQL_URL` and `EASYSSF_MARIADB_URL` runs the store tests on those databases as well (CI does, in the `database`
  job), those of `easyssf-receiver-sqlx` and of `easyssf-transmitter-sqlx`. Run them when the SQL or the schema changes, and say so.
- `TestTransmitter::new()` shares one 2048 bit key per process: generating one takes long enough
  that the tests would crawl otherwise. `TestSigningKey::generate` always makes a fresh key, for
  SETs the receiver must reject.
- `scratch/` is ignored by git: put plans, notes and throwaway scripts there, not into the tree.
- Do not commit, push, tag or publish unless asked.

## Porting

- The Java module maps to the crate, the Java package to the module: `org.easyssf.receiver.set` is
  `easyssf_receiver::set`. Vendor names of the Java code are replaced by what the type does
  (`NimbusSsfSetVerifier` is `JwtSsfSetVerifier`).
- Port a Java type with its tests, the negative tests (the SET that must be rejected) before the
  positive ones, and keep the test names as sentences in snake_case
  (`rejects_set_signed_with_unknown_key`) so that the three suites can be compared.
- `schema.sql`, `schema-mysql.sql`, `schema-mariadb.sql` and `migration/*.sql` of
  `easyssf-receiver-sqlx` are copies of the Java files, byte for byte, the numbered migrations
  among them (`V1__baseline.sql`, `V2__...sql` with a variant per database), which
  `SsfSqlSchema::migrations` embeds by name: a new one in Java is a new entry there. The variants for
  Oracle Database and Microsoft SQL Server (`V1__baseline.oracle.sql`, `.sqlserver.sql`) are copied
  and not embedded, as sqlx has no driver for either. CI compares them with the
  `main` branch of the Java repository, so the `schema` job fails when Java changes them: port the
  change then. Change them in the Java repository first. The same holds for `sql/schema.sql` and
  `sql/migration/*.sql` of `easyssf-transmitter-sqlx`, the copies of `easyssf-transmitter-jdbc`:
  a new migration there is a new entry in `SsfTransmitterSqlSchema`.
- Identifier columns (`ISSUER`, `JTI`, `ID`) are compared exactly. `schema.sql` cannot say so in
  standard SQL, so `SsfSqlSchema::exact_identifier_statements` holds the statements MySQL and
  MariaDB need on top (the two scripts, checked against it by a test). `SsfSqlSchema::prepare_table`
  runs them when it creates a table, leaves an existing one alone and ends with
  `require_exact_identifiers` (the Java stores check in their constructor; the Rust constructors do
  not touch the database). A new table with an identifier column gets all of it, and a row for the
  probe in `compares_identifiers_exactly`.

## Code conventions

- **Names.** Public types keep the `Ssf` prefix of the Java code (`SsfSubject`, `SsfEventHandler`),
  without the `I` of .NET interfaces. Without the prefix `Stream` and `ReceiverStream` read as
  async stream types, and the three code bases stop being greppable side by side.
- **Raw claims are `serde_json` values**, typed accessors sit on top. `serde_json` runs with
  `preserve_order`, so collections keep the order received. `SsfEventToken` and `SsfEventContext`
  hold an `Arc` and clone cheaply; handlers take the context by value.
- **Lenient factories return `Option`**, no panics in library code for input that does not fit.
  Errors are enums with `thiserror`; enums the specification may extend (`SsfCaepEventKind`,
  `SsfErrorCode`, ...) are `#[non_exhaustive]`: do not match them exhaustively, implement the
  typed handler traits instead.
- **Traits the processor holds as `Arc<dyn ...>`** (stores, verifier, HTTP client, token provider)
  are written with `#[async_trait]`; `async fn` in a trait is not dyn compatible. Every such trait
  is also implemented for `Arc<T>` and `Arc<dyn ...>`, so a caller can keep a handle.
  `SsfEventHandler` and the typed handler traits use `impl Future` and are type-erased once.
- **Options structs with public fields and `Default`**, filled with `..Default::default()`, read
  when the work is done. `SsfReceiverConfig` derives `serde::Deserialize` with kebab-case keys and
  `humantime` durations; lists mean their default while empty (`effective_*` resolves it).
- **jsonwebtoken checks the signature only.** Its `Validation` requires `exp`, which a SET has not:
  `required_spec_claims` is cleared and `exp`, `nbf`, `aud` are off. Every claim rule and every
  error code of RFC 8935 is in `JwtSsfSetVerifier`. The JWK Set cache with its rate-limited refresh
  is `HttpSsfJwkSetSource`.
- **A dropped request must not cancel the handlers.** The push routes of the framework crates run
  `SsfPushHandler::handle` in `tokio::spawn`; a panic becomes a 500 and the lease of the dedup store
  releases the claim.
- **Background work runs on tokio tasks** with a `CancellationToken`: `start()` is synchronous and
  needs a runtime, `stop().await` cancels and joins. Tests of background behaviour use
  `easyssf_test::eventually` / `during` with short waits; stores take a `Clock` closure the tests
  move by hand.
- **Logging** is `tracing` with fields (`jti`, `transmitter`, `event` as alias). Metrics are the
  `metrics` facade under the Java names.
- **Protocol facts carry their source.** Doc comments and comments cite the specification and
  section (`SSF 1.0 8.1.4.1`, `RFC 9967, section 2.4`) and name the real-world deviation they
  tolerate. Keep that habit.
- **A URL is checked as it is written, not only as it is parsed.** The `url` crate follows the
  WHATWG URL Standard: it reads `https:/host/path` as `https://host/path`, removes dot segments
  and writes `https://host` as `https://host/`. Where a rule is about the text, an issuer that
  needs a host (RFC 8414, section 2), a push endpoint that names no other place than it looks
  like, the text is looked at next to the `Url`, and what a peer sent goes back as it came
  (`SsfStreamDelivery` keeps the `endpoint_url` it was given).
- **A Rust `String` is Unicode.** A JSON document with an escaped surrogate without its pair
  (RFC 8259, section 8.2) is refused by `serde_json` as a whole. Where its other members are
  wanted all the same, a poll response, `easyssf_core::unicode::readable_json` makes it readable
  and `json_string` writes the text back as it came.
- **Strict by default, lenient by configuration.** The receiver rejects what the specification
  forbids and tolerates older drafts or known transmitter quirks only behind an explicit mode
  (`SubjectCompatibilityMode::Legacy`, `allow-insecure-http`, `poll.allow-empty-response`).
- **A transmitter speaks for its own issuer only.** Handlers that act on users, sessions or tokens
  check `SsfEventContext::subject_issuers()` before they act: the signature of a SET proves who
  sent it, not that the sender is responsible for the subject. Further issuers come from
  `subject-issuers`, never from the SET.
- **Nothing a caller chooses becomes a metric tag or a log line as it is.** The `iss` of a SET
  that was not verified is only used once `SsfSetVerifier::knows_issuer` says it is a transmitter
  of the receiver, and the body of a transmitter's error response is reduced to its error code, if
  it is one that is known (it may echo the `authorization_header` of the push endpoint).
- **A URL of the other side is not named, and what somebody else says is not quoted,** in a
  message, a log line or a status. A transmitter may put a token into the URL of its poll
  endpoint, a receiver into the URL it is pushed to: such a message says what failed and not
  where. A URL of the configuration (issuer, metadata location, token endpoint) is named with
  `easyssf_core::uris::for_message` or `for_message_text`, without query, fragment and user
  information. The error of an HTTP client, a parser, a store, a handler or a token provider is
  the `source()` of what is returned and never part of its message: HTTP calls go through
  `SsfHttpClient::send`, whose `SsfHttpError` is the one error whose words are shown, and of an
  error response of a peer only `protocol::known_error_code` is taken. Do not look for URLs in a
  text to cut them: that was tried and was a guess. A type that holds a request has a `Debug`
  written by hand.
- **No user information in a URL.** An issuer, an endpoint of a transmitter or of an
  authorization server and a push endpoint are refused with it, as parsed
  (`uris::has_user_information`) and as written (`has_user_information_text`); what a peer sent
  and is read leniently counts as not named.
- **Handlers are idempotent** and a SET that any handler fails on is delivered again. State that
  must survive a restart belongs in a store trait with an in-memory and a sqlx implementation.
- `#![forbid(unsafe_code)]` and `missing_docs` are workspace lints; every public item has a doc
  comment.

## Documentation that changes with the code

- `README.md` is the user document. A new setting, alias, subject format or handler is documented
  there in the same change.
- `CHANGELOG.md` follows Keep a Changelog; add to the `Unreleased` section in the voice of the
  existing entries.
