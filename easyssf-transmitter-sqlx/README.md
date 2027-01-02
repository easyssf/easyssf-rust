# easyssf-transmitter-sqlx

Database stores for [`easyssf-transmitter`](../easyssf-transmitter) on sqlx: the streams, the
subjects of the streams, the outbox and the registrations of receivers survive a restart, and
several instances of an application share them. A proof of concept like the transmitter and **not
published** (`publish = false`); it follows `easyssf-transmitter-jdbc` of
[easyssf for Java](https://github.com/easyssf/easyssf).

```rust
let stores = SsfTransmitterSqlStores::new(SqlxSsfSqlOperations::sqlite(pool), "EASYSSF_")?;
stores.migrate().await?;                       // creates the tables or brings them up to date
let transmitter = stores
    .apply(SsfTransmitter::builder(settings, signer))
    .http_client(http)
    .build()?;
// the same registrations for what authenticates the receivers
let authenticator = JwtSsfReceiverAuthenticator::new(issuer, keys)
    .with_receiver_registrations(stores.receiver_registrations());
```

It runs the SQL through `SsfSqlOperations` of `easyssf-core` (`easyssf_core::sql`), as the stores
of the receiver do, and is tested on SQLite,
PostgreSQL, MySQL and MariaDB (features `sqlite`, `postgres`, `mysql`).

## Schema

[`sql/schema.sql`](sql/schema.sql) and the numbered scripts in [`sql/migration/`](sql/migration)
are copies of the files of the Java library, byte for byte:

| Version | |
|---|---|
| 1 | The tables: `OUTBOX`, `LOCK`, `STREAM`, `STREAM_SUBJECT`, `RECEIVER`, under the prefix `EASYSSF_` or one of your own. |
| 2 | How often a stream was disabled, its generation. |
| 3 | An index for the entries of the outbox that were settled long enough ago to be removed. |
| 4 | An index for the entries of one issuer. |

`SsfTransmitterSqlStores::migrate()` applies the ones that were not applied yet, each once, with
one of several instances that start together, and notes them in the version table
(`EASYSSF_SCHEMA_VERSION`, component `transmitter`), where the receiver has rows of its own.
`mismatch()` says whether the tables are the ones of this release, for an application that changes
its schema by other means. The variants for Oracle Database and Microsoft SQL Server are copied
and not embedded, as sqlx has no driver for either.

Everything that is looked up is looked up by a column ending in `_KEY`, the SHA-256 of what it
stands for: an issuer is a URL of any length, and the default collations of MySQL and MariaDB take
`A` for `a`, which a `jti` or the name of a receiver must not be.

## What it does not do

- The rows are written for this transmitter. The tables are the ones of the Java library, but a
  Java transmitter and this one do not share an outbox.
- The `Authorization` header a receiver wants its pushes to carry is kept in the `REQUEST` column
  of a stream as the transmitter hands it over: as it was sent, unless the transmitter has an
  `SsfSecretStore`, which puts a reference in its place. There is no secret store on a database
  here.
- The signing key is not kept.
- An entry of the outbox has the kind the Java library gives it, `ssf-push` or `ssf-poll`
  (`SsfOutboxKinds`). The store knows no other kind: an application has no entries of its own in
  this outbox.
- A SET that is due is handed to one of the instances that share the tables: it is claimed for
  `claim_lease`, and given back with what became of the push, or by not doing so in time. It is
  claimed only while it is still due and still to be pushed: another instance may have pushed
  it, failed and put it off between the read of what is due and the claim. What
  an instance says of a SET another instance has claimed by now changes nothing. Streams are
  changed under `SqlSsfTransmitterLock`, a row of the table `EASYSSF_LOCK` with a holder and a
  lease, which `apply` gives the transmitter: a receiver has one stream whichever instance it
  asks.
- A time of a stream is kept in seconds, as the schema has it.
- A store does not take part in a transaction of the application.
