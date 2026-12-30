//! The tables of the stores and the migrations that lead to them.

use std::sync::Arc;

use easyssf_core::sql::{SsfSqlError, SsfSqlMigrationStep, SsfSqlMigrator, SsfSqlOperations, SsfSqlScripts};

/// The numbered migrations of the schema, each with the script for all databases and the
/// variants for the ones whose SQL differs, as Flyway names them. Copies of the scripts of the
/// Java library; the variants for Oracle Database and Microsoft SQL Server are copied and not
/// embedded, as sqlx has no driver for either.
const VERSIONED_SCRIPTS: [(&str, &str); 4] = [
    ("V1__baseline", include_str!("../sql/migration/V1__baseline.sql")),
    (
        "V2__stream_generation",
        include_str!("../sql/migration/V2__stream_generation.sql"),
    ),
    (
        "V3__outbox_settled_index",
        include_str!("../sql/migration/V3__outbox_settled_index.sql"),
    ),
    (
        "V4__outbox_issuer_index",
        include_str!("../sql/migration/V4__outbox_issuer_index.sql"),
    ),
];

/// The schema of the stores of the transmitter: `sql/schema.sql` is what a database that is new
/// gets, and the numbered scripts in `sql/migration/` lead there from any release since the
/// schema got its versions.
pub struct SsfTransmitterSqlSchema;

impl SsfTransmitterSqlSchema {
    /// The schema all migrations lead to, for the default table prefix: for an installation
    /// that creates its tables by hand.
    pub const SCHEMA_SQL: &'static str = include_str!("../sql/schema.sql");

    /// The component the migrations are noted under in the version table.
    pub const COMPONENT: &'static str = SsfSqlMigrator::TRANSMITTER;

    /// The names of the tables without their prefix.
    pub const TABLES: [&'static str; 5] = ["OUTBOX", "LOCK", "STREAM", "STREAM_SUBJECT", "RECEIVER"];

    /// The name of a table with the prefix.
    pub fn table(table_prefix: &str, table: &str) -> String {
        format!("{table_prefix}{table}")
    }

    /// The migrations of this release in their order, read from the numbered scripts in
    /// `sql/migration/`:
    ///
    /// 1. The tables as they were when the schema got its versions.
    /// 2. How often a stream was disabled, its generation.
    /// 3. An index for the entries of the outbox that were settled long enough ago to be removed.
    /// 4. An index for the entries of one issuer.
    ///
    /// A migration is never changed once it is released: what changes later is one more.
    pub fn migrations(table_prefix: &str) -> Vec<SsfSqlMigrationStep> {
        VERSIONED_SCRIPTS
            .iter()
            .map(|(name, script)| {
                let (version, words) = name[1..].split_once("__").unwrap_or(("0", name));
                SsfSqlMigrationStep {
                    version: version.parse().unwrap_or_default(),
                    description: words.replace('_', " "),
                    statements: SsfSqlScripts::statements(script)
                        .iter()
                        .map(|statement| {
                            SsfSqlScripts::with_prefix(statement, SsfSqlScripts::DEFAULT_TABLE_PREFIX, table_prefix)
                        })
                        .collect(),
                    patience: None,
                }
            })
            .collect()
    }

    fn migrator(db: Arc<dyn SsfSqlOperations>, table_prefix: &str) -> Result<SsfSqlMigrator, SsfSqlError> {
        let prefix = SsfSqlScripts::valid_prefix(table_prefix).map_err(|e| SsfSqlError::failed("", e, None))?;
        // the version table of the receiver: each component has its own rows there
        SsfSqlMigrator::new(db, &SsfSqlScripts::schema_version_table(prefix), Self::COMPONENT)
    }

    /// Creates the tables, or brings them to the schema of this release: applies the migrations
    /// that were not applied yet, each once, with one of several instances that start together,
    /// and notes them in the version table. Returns the migrations this call applied.
    ///
    /// # Errors
    ///
    /// If a migration fails or one that was started has not finished.
    pub async fn migrate(
        db: Arc<dyn SsfSqlOperations>,
        table_prefix: &str,
    ) -> Result<Vec<SsfSqlMigrationStep>, SsfSqlError> {
        Self::migrator(db, table_prefix)?
            .migrate(&Self::migrations(table_prefix))
            .await
    }

    /// Why the tables are not the ones of this release, `None` if they are: for an application
    /// that does not let the stores change its database and stops when they are behind.
    ///
    /// # Errors
    ///
    /// If the version table cannot be read.
    pub async fn mismatch(db: Arc<dyn SsfSqlOperations>, table_prefix: &str) -> Result<Option<String>, SsfSqlError> {
        Self::migrator(db, table_prefix)?
            .mismatch(&Self::migrations(table_prefix))
            .await
    }
}
