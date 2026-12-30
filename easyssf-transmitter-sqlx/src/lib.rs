//! Database stores for [`easyssf_transmitter`], on the SQL operations and the migrator of
//! `easyssf-core` ([`easyssf_core::sql`]): the streams, the subjects of the streams, the outbox and the
//! registrations of receivers survive a restart, and several instances of an application share
//! them. A proof of concept like the transmitter, built and tested with the workspace and not
//! published.
//!
//! ```no_run
//! # use std::sync::Arc;
//! # use easyssf_core::sql::SqlxSsfSqlOperations;
//! # use easyssf_transmitter::{JwtSsfSetSigner, SsfTransmitter, SsfTransmitterSettings};
//! # use easyssf_transmitter_sqlx::SsfTransmitterSqlStores;
//! # async fn run(pool: sqlx::SqlitePool) -> Result<(), easyssf_core::BoxError> {
//! let stores = SsfTransmitterSqlStores::new(SqlxSsfSqlOperations::sqlite(pool), "EASYSSF_")?;
//! stores.migrate().await?;                       // creates the tables or brings them up to date
//! let transmitter = stores
//!     .apply(SsfTransmitter::builder(
//!         SsfTransmitterSettings::new("https://idp.example"),
//!         JwtSsfSetSigner::generate(),
//!     ))
//!     .build()?;
//! # Ok(()) }
//! ```
//!
//! The tables are the ones of the JDBC stores of the Java library, `sql/schema.sql`, and the
//! numbered scripts in `sql/migration/` are copies of its migrations, which
//! [`SsfTransmitterSqlSchema`] applies and notes in the version table the receiver has its own
//! rows in. The rows are written for this transmitter: a Java transmitter and this one do not
//! share an outbox.
//!
//! What it does not do: the signing key is not kept, so a transmitter that is to keep its key
//! over a restart is given one ([`JwtSsfSetSigner::new`](easyssf_transmitter::JwtSsfSetSigner::new));
//! the `Authorization` header a receiver wants its pushes to carry is kept as it was sent, in the
//! `REQUEST` column, so the database is to be protected as a secret is; and instances that share
//! the tables hand each SET that is due to one of them, but do not keep each other from changing
//! the same stream at the same moment (the table `EASYSSF_LOCK` of the Java library is created
//! and not used).

mod schema;
mod stores;

pub use schema::SsfTransmitterSqlSchema;
pub use stores::{
    SqlSsfOutboxStore, SqlSsfReceiverRegistrationStore, SqlSsfStreamStore, SqlSsfStreamSubjectStore,
    SsfTransmitterSqlStores,
};
