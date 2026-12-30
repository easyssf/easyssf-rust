//! What a store on a database runs its SQL with, for the stores of a receiver and of a
//! transmitter alike: the operations a store needs ([`SsfSqlOperations`]), the migrator that
//! brings a schema to its version ([`SsfSqlMigrator`]), what reads the scripts of a schema
//! ([`SsfSqlScripts`]) and the keys rows are looked up by ([`SsfSqlKeys`]). The
//! `org.easyssf.core.jdbc` of the Java library. Feature `sql`.
//!
//! [`SqlxSsfSqlOperations`] runs the statements on a pool of sqlx, with the features `sqlite`,
//! `postgres` and `mysql`; an application with another database layer implements
//! [`SsfSqlOperations`] on it.

mod keys;
mod migrator;
mod ops;
mod scripts;
#[cfg(any(feature = "sqlite", feature = "postgres", feature = "mysql"))]
mod sqlx_ops;

pub use keys::SsfSqlKeys;
pub use migrator::{SsfSqlMigrationApplier, SsfSqlMigrationStep, SsfSqlMigrator};
pub use ops::{SsfSqlError, SsfSqlOperations, SsfSqlRow, SsfSqlValue};
pub use scripts::SsfSqlScripts;
#[cfg(any(feature = "sqlite", feature = "postgres", feature = "mysql"))]
pub use sqlx_ops::{SqlxSsfSqlOperations, placeholders};
