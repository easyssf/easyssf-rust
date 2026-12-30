//! The tables of the stores: their DDL, the upgrades of older releases, and the scripts that ship
//! for a migration tool.

use std::sync::Arc;
use std::time::Duration;

use crate::migrator::{SsfSqlMigrationStep, SsfSqlMigrator};
use crate::ops::{SsfSqlError, SsfSqlOperations, SsfSqlValue};

/// A column a current table has and the statement that adds it to a table of an older release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfSqlSchemaUpgrade {
    /// The name of the column.
    pub column: String,
    /// The `ALTER TABLE` that adds it, with a default for the rows that exist.
    pub statement: String,
}

/// A migration script: the schema changes of one release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfSqlMigration {
    /// The file name, `V<release>__<topic>.sql` as Flyway expects it.
    pub name: &'static str,
    /// The script, see [`SsfSqlSchema::statements`].
    pub sql: &'static str,
}

/// The tables of the stores. The same statements, with the default table prefix, are in
/// [`SCHEMA_SQL`](Self::SCHEMA_SQL) to create the tables with a migration tool, and the changes
/// release by release are in [`MIGRATIONS`](Self::MIGRATIONS). The tables are those of the Java
/// library easyssf, byte for byte: an application of any of the three libraries can share them.
///
/// The tables keep identifiers: the issuer and the `jti` of a SET, the id of a session, a
/// subject. These are compared exactly, a `jti` is case-sensitive (RFC 7519, section 4.1.7). A
/// database whose default collation compares without regard to case or accents, as MySQL's
/// does, would take two of them for one, see
/// [`compares_identifiers_exactly`](Self::compares_identifiers_exactly);
/// [`exact_identifier_statements`](Self::exact_identifier_statements) are the statements that
/// change that on MySQL and on MariaDB, which [`MYSQL_SCHEMA_SQL`](Self::MYSQL_SCHEMA_SQL) and
/// [`MARIADB_SCHEMA_SQL`](Self::MARIADB_SCHEMA_SQL) hold for the default table prefix.
pub struct SsfSqlSchema;

const PROCESSED_SET: &str = "PROCESSED_SET";
const REVOCATION: &str = "REVOCATION";
const POLL_ACK: &str = "POLL_ACK";
const SCHEMA_VERSION: &str = "SCHEMA_VERSION";

/// The numbered migrations of the schema, each with the script for all databases and the
/// variants for the ones whose SQL differs, as Flyway names them.
const VERSIONED_SCRIPTS: [(&str, &[(&str, &str)]); 2] = [
    (
        "V1__baseline",
        &[("", include_str!("../sql/migration/V1__baseline.sql"))],
    ),
    (
        "V2__exact_identifiers",
        &[
            ("", include_str!("../sql/migration/V2__exact_identifiers.sql")),
            (
                "mysql",
                include_str!("../sql/migration/V2__exact_identifiers.mysql.sql"),
            ),
            (
                "mariadb",
                include_str!("../sql/migration/V2__exact_identifiers.mariadb.sql"),
            ),
        ],
    ),
];

impl SsfSqlSchema {
    /// The default prefix of the table names.
    pub const DEFAULT_TABLE_PREFIX: &'static str = "EASYSSF_";

    /// The statements that create the tables of this release, with the default table prefix, as
    /// a script: `schema.sql` of the crate.
    pub const SCHEMA_SQL: &'static str = include_str!("../sql/schema.sql");

    /// The statements that make MySQL compare the identifiers exactly, to run after those of
    /// [`SCHEMA_SQL`](Self::SCHEMA_SQL) and on the tables of an installation that exists:
    /// `schema-mysql.sql` of the crate.
    pub const MYSQL_SCHEMA_SQL: &'static str = include_str!("../sql/schema-mysql.sql");

    /// The statements that make MariaDB compare the identifiers exactly, to run after those of
    /// [`SCHEMA_SQL`](Self::SCHEMA_SQL) and on the tables of an installation that exists:
    /// `schema-mariadb.sql` of the crate.
    pub const MARIADB_SCHEMA_SQL: &'static str = include_str!("../sql/schema-mariadb.sql");

    /// The migration scripts, oldest first: a fresh installation runs all of them, or
    /// [`SCHEMA_SQL`](Self::SCHEMA_SQL); an installation of an older release runs those it has
    /// not run yet.
    pub const MIGRATIONS: [SsfSqlMigration; 3] = [
        SsfSqlMigration {
            name: "V0_1_0__processed_sets_and_revocations.sql",
            sql: include_str!("../sql/migration/V0_1_0__processed_sets_and_revocations.sql"),
        },
        SsfSqlMigration {
            name: "V0_3_0__dedup_state_and_poll_acks.sql",
            sql: include_str!("../sql/migration/V0_3_0__dedup_state_and_poll_acks.sql"),
        },
        SsfSqlMigration {
            name: "V0_4_0__state_changed_at.sql",
            sql: include_str!("../sql/migration/V0_4_0__state_changed_at.sql"),
        },
    ];

    /// Where the statements are, for messages.
    pub const SCHEMA_LOCATION: &'static str = "sql/schema.sql of easyssf-receiver-sqlx (SsfSqlSchema::SCHEMA_SQL)";

    /// Where the versioned migration scripts are, for messages.
    pub const MIGRATION_LOCATION: &'static str = "sql/migration/ of easyssf-receiver-sqlx (SsfSqlSchema::MIGRATIONS)";

    /// Where the statements for MySQL are, for messages.
    pub const MYSQL_SCHEMA_LOCATION: &'static str =
        "sql/schema-mysql.sql of easyssf-receiver-sqlx (SsfSqlSchema::MYSQL_SCHEMA_SQL)";

    /// Where the statements for MariaDB are, for messages.
    pub const MARIADB_SCHEMA_LOCATION: &'static str =
        "sql/schema-mariadb.sql of easyssf-receiver-sqlx (SsfSqlSchema::MARIADB_SCHEMA_SQL)";

    /// The table prefix, checked: letters, digits, `_` and `.` only.
    pub fn valid_prefix(table_prefix: &str) -> Result<&str, String> {
        if table_prefix
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        {
            Ok(table_prefix)
        } else {
            Err("The table prefix may only consist of letters, digits, '_' and '.'".to_owned())
        }
    }

    fn prefixed(table_prefix: &str, table: &str) -> String {
        format!(
            "{}{table}",
            Self::valid_prefix(table_prefix).unwrap_or_else(|e| panic!("{e}"))
        )
    }

    /// The name of the table of the [`SqlSsfJtiDedupStore`](crate::SqlSsfJtiDedupStore).
    ///
    /// # Panics
    ///
    /// If the prefix is not valid, see [`valid_prefix`](Self::valid_prefix).
    pub fn processed_set_table(table_prefix: &str) -> String {
        Self::prefixed(table_prefix, PROCESSED_SET)
    }

    /// The name of the table of the [`SqlSsfTokenRevocationStore`](crate::SqlSsfTokenRevocationStore).
    pub fn revocation_table(table_prefix: &str) -> String {
        Self::prefixed(table_prefix, REVOCATION)
    }

    /// The name of the table of the [`SqlSsfPollAckStore`](crate::SqlSsfPollAckStore).
    pub fn poll_ack_table(table_prefix: &str) -> String {
        Self::prefixed(table_prefix, POLL_ACK)
    }

    /// The statements that create the table of the dedup store.
    pub fn create_processed_set_table(table_prefix: &str) -> Vec<String> {
        let table = Self::processed_set_table(table_prefix);
        let name = table.replace('.', "_");
        vec![
            format!(
                "CREATE TABLE {table} (\n    ISSUER VARCHAR(255) NOT NULL,\n    JTI VARCHAR(255) NOT NULL,\n    STATE VARCHAR(16) NOT NULL,\n    STATE_CHANGED_AT BIGINT NOT NULL,\n    CONSTRAINT {name}_PK PRIMARY KEY (ISSUER, JTI)\n)"
            ),
            format!("CREATE INDEX {name}_IX1 ON {table} (STATE_CHANGED_AT)"),
        ]
    }

    /// The columns later releases added to the table of the dedup store: `STATE` in 0.3.0, and
    /// `STATE_CHANGED_AT` in 0.4.0, which is `PROCESSED_AT` renamed because it records the claim
    /// as well as the completion.
    pub fn processed_set_upgrades(table_prefix: &str) -> Vec<SsfSqlSchemaUpgrade> {
        let table = Self::processed_set_table(table_prefix);
        vec![
            SsfSqlSchemaUpgrade {
                column: "STATE".to_owned(),
                statement: format!("ALTER TABLE {table} ADD STATE VARCHAR(16) DEFAULT 'PROCESSED' NOT NULL"),
            },
            SsfSqlSchemaUpgrade {
                column: "STATE_CHANGED_AT".to_owned(),
                statement: format!("ALTER TABLE {table} RENAME COLUMN PROCESSED_AT TO STATE_CHANGED_AT"),
            },
        ]
    }

    /// The statements that create the table of the revocation store.
    pub fn create_revocation_table(table_prefix: &str) -> Vec<String> {
        let table = Self::revocation_table(table_prefix);
        let name = table.replace('.', "_");
        vec![
            format!(
                "CREATE TABLE {table} (\n    KIND VARCHAR(16) NOT NULL,\n    ISSUER VARCHAR(255) NOT NULL,\n    ID VARCHAR(255) NOT NULL,\n    REVOKED_AT BIGINT NOT NULL,\n    EXPIRES_AT BIGINT NOT NULL,\n    CONSTRAINT {name}_PK PRIMARY KEY (KIND, ISSUER, ID)\n)"
            ),
            format!("CREATE INDEX {name}_IX1 ON {table} (EXPIRES_AT)"),
        ]
    }

    /// The statements that create the table of the poll acknowledgement store.
    pub fn create_poll_ack_table(table_prefix: &str) -> Vec<String> {
        let table = Self::poll_ack_table(table_prefix);
        let name = table.replace('.', "_");
        vec![
            format!(
                "CREATE TABLE {table} (\n    ISSUER VARCHAR(255) NOT NULL,\n    JTI VARCHAR(255) NOT NULL,\n    ERROR_CODE VARCHAR(64),\n    ERROR_DESCRIPTION VARCHAR(1024),\n    RECORDED_AT BIGINT NOT NULL,\n    CONSTRAINT {name}_PK PRIMARY KEY (ISSUER, JTI)\n)"
            ),
            format!("CREATE INDEX {name}_IX1 ON {table} (RECORDED_AT)"),
        ]
    }

    /// Makes sure a table exists, has the columns of this release and compares its identifiers
    /// exactly. `create` says whether to create a missing table and to add missing columns to
    /// an existing one; `hint` is what else the application could do, appended to the message
    /// of the error. A table it creates gets the statements of
    /// [`exact_identifier_statements`](Self::exact_identifier_statements) as well; one that
    /// exists is not rebuilt, whatever `create` says: it is reported, see
    /// [`require_exact_identifiers`](Self::require_exact_identifiers).
    ///
    /// # Errors
    ///
    /// If the table does not exist or lacks a column and is not to be changed, or if it takes
    /// two identifiers for one; the message carries the statements to run.
    pub async fn prepare_table(
        db: &dyn SsfSqlOperations,
        table: &str,
        create_statements: &[String],
        upgrades: &[SsfSqlSchemaUpgrade],
        create: bool,
        hint: Option<&str>,
    ) -> Result<(), SsfSqlError> {
        Self::create_or_upgrade(db, table, create_statements, upgrades, create, hint).await?;
        Self::require_exact_identifiers(db, table).await
    }

    /// [`prepare_table`](Self::prepare_table) without the look at how the table compares
    /// identifiers: for tables of an earlier release that a migration brings there afterwards.
    async fn create_or_upgrade(
        db: &dyn SsfSqlOperations,
        table: &str,
        create_statements: &[String],
        upgrades: &[SsfSqlSchemaUpgrade],
        create: bool,
        hint: Option<&str>,
    ) -> Result<(), SsfSqlError> {
        let or_else = hint
            .filter(|h| !h.trim().is_empty())
            .map(|h| format!(", {h}"))
            .unwrap_or_default();
        if !db.table_exists(table).await? {
            if !create {
                return Err(SsfSqlError::failed(
                    "",
                    format!(
                        "The table {table} of the easyssf receiver does not exist. Create it with the statements in {}{or_else}.",
                        Self::SCHEMA_LOCATION
                    ),
                    None,
                ));
            }
            for statement in create_statements {
                db.execute(statement).await?;
            }
            let product = db.database_product_name().await?;
            for statement in Self::exact_identifier_statements(table, product.as_deref()) {
                db.execute(&statement).await?;
            }
            return Ok(());
        }
        let missing = Self::missing_upgrades(db, table, upgrades).await;
        if missing.is_empty() {
            return Ok(());
        }
        if !create {
            return Err(SsfSqlError::failed(
                "",
                format!("{}{or_else}.", Self::predates_message(table, &missing)),
                None,
            ));
        }
        for upgrade in missing {
            if let Err(error) = db.execute(&upgrade.statement).await {
                // another instance starting at the same time may have added the column
                if !Self::column_exists(db, table, &upgrade.column).await {
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    /// The component of the rows of the receiver in the version table.
    pub const COMPONENT: &'static str = SsfSqlMigrator::RECEIVER;

    /// The most characters the columns `ISSUER`, `JTI` and `ID` keep.
    pub const MAX_IDENTIFIER_LENGTH: usize = 255;

    /// The name of the table that says which migrations a database has seen. The rows of the
    /// receiver in it are the ones of the component [`COMPONENT`](Self::COMPONENT): a
    /// transmitter in the same database, under the same prefix, has its own rows there, and
    /// neither applies a migration of the other.
    pub fn schema_version_table(table_prefix: &str) -> String {
        Self::prefixed(table_prefix, SCHEMA_VERSION)
    }

    /// The migrations of this release in their order, read from the numbered scripts in
    /// `sql/migration/`:
    ///
    /// 1. The tables as release 0.9.0 has them.
    /// 2. The identifiers are compared exactly: the statements of
    ///    [`exact_identifier_statements`](Self::exact_identifier_statements) for MySQL and
    ///    MariaDB, which rebuild the tables; nothing for a database that compares exactly by
    ///    default.
    ///
    /// A migration is never changed once it is released: what changes later is one more.
    /// `database_product_name` is what [`SsfSqlOperations::database_product_name`] returns and
    /// chooses the statements where they differ.
    pub fn migrations(table_prefix: &str, database_product_name: Option<&str>) -> Vec<SsfSqlMigrationStep> {
        let database = Self::database(database_product_name);
        VERSIONED_SCRIPTS
            .iter()
            .map(|(name, scripts)| {
                // the script for this database, or the one for all
                let script = scripts
                    .iter()
                    .find(|(variant, _)| *variant == database)
                    .or_else(|| scripts.iter().find(|(variant, _)| variant.is_empty()))
                    .map(|(_, script)| *script)
                    .unwrap_or_default();
                let (version, words) = name[1..].split_once("__").unwrap_or(("0", name));
                SsfSqlMigrationStep {
                    version: version.parse().unwrap_or_default(),
                    description: words.replace('_', " "),
                    statements: Self::statements(script)
                        .iter()
                        .map(|statement| Self::with_prefix(statement, Self::DEFAULT_TABLE_PREFIX, table_prefix))
                        .collect(),
                    patience: Self::patience(script),
                }
            })
            .collect()
    }

    /// The name the variant of a script carries for a database: `postgresql`, `mysql`, `mariadb`,
    /// `oracle`, `sqlserver` or `h2` by what the name of the database holds; `unknown` for any
    /// other, SQLite among them.
    pub fn database(database_product_name: Option<&str>) -> &'static str {
        let name = database_product_name.unwrap_or_default().to_lowercase();
        if name.contains("sql server") {
            return "sqlserver";
        }
        ["oracle", "postgresql", "mariadb", "mysql", "h2"]
            .into_iter()
            .find(|known| name.contains(known))
            .unwrap_or("unknown")
    }

    /// How long other instances wait for a script that takes long: its comment line
    /// `-- patience: PT30M`, an ISO 8601 duration of hours, minutes and seconds.
    fn patience(script: &str) -> Option<Duration> {
        let value = script
            .lines()
            .find_map(|line| line.strip_prefix("--")?.trim().strip_prefix("patience:"))?
            .trim();
        let mut rest = value.strip_prefix("PT")?;
        let mut seconds = 0u64;
        while !rest.is_empty() {
            let digits = rest.find(|c: char| !c.is_ascii_digit())?;
            let amount: u64 = rest[..digits].parse().ok()?;
            seconds += amount
                * match rest.as_bytes()[digits] {
                    b'H' => 3600,
                    b'M' => 60,
                    b'S' => 1,
                    _ => return None,
                };
            rest = &rest[digits + 1..];
        }
        Some(Duration::from_secs(seconds))
    }

    /// Gives the names in a statement of a script the prefix of an installation. A script names
    /// everything with the default prefix; a prefix may carry a schema (`ssf.EASYSSF_`), which a
    /// table takes and the name of a constraint or an index does not: PostgreSQL and others
    /// refuse a qualified name there, and an index is in the schema of its table anyway. Such a
    /// name gets the prefix with `_` in place of the dot, which keeps it apart from the same
    /// name in another schema where the database wants that.
    pub fn with_prefix(statement: &str, default_prefix: &str, table_prefix: &str) -> String {
        if default_prefix.is_empty() {
            return statement.to_owned();
        }
        let name_prefix = table_prefix.replace('.', "_");
        let upper = statement.to_ascii_uppercase();
        let default_upper = default_prefix.to_ascii_uppercase();
        let mut prefixed = String::with_capacity(statement.len());
        let mut from = 0;
        while let Some(found) = upper[from..].find(&default_upper) {
            let at = from + found;
            prefixed.push_str(&statement[from..at]);
            // the name of a constraint or an index: CONSTRAINT <name>, INDEX [IF [NOT] EXISTS] <name>
            let before = &upper[..at];
            let mut words = before.split_whitespace().rev().peekable();
            if words.peek() == Some(&"EXISTS") {
                words.next();
                if words.peek() == Some(&"NOT") {
                    words.next();
                }
                if words.peek() == Some(&"IF") {
                    words.next();
                }
            }
            let names = before.ends_with(char::is_whitespace) && matches!(words.next(), Some("CONSTRAINT" | "INDEX"));
            prefixed.push_str(if names { &name_prefix } else { table_prefix });
            from = at + default_prefix.len();
        }
        prefixed.push_str(&statement[from..]);
        prefixed
    }

    /// Brings the tables of the stores to the schema of this release: creates them in a
    /// database that is new, all three, also the one of a store the application does not use,
    /// and applies the migrations a database has not seen. Safe to call from every instance on
    /// every start; of several that call it at once, one does the work, see [`SsfSqlMigrator`].
    ///
    /// Tables that are there without rows of the receiver in the version table are from a
    /// release before the schema had versions. They are brought to where release 0.9.0 left
    /// them, which is version 1: a table that is missing is created and a column an older
    /// release lacks is added. What came after that is applied as for any other database. On
    /// MySQL and MariaDB that is the migration that makes the tables compare identifiers
    /// exactly: it rebuilds them, which takes as long as they are large, and fails on a table
    /// whose rows are the same once they are compared exactly.
    ///
    /// Returns the migrations that were applied by this call.
    ///
    /// # Errors
    ///
    /// If a migration fails or one that was started has not finished.
    pub async fn migrate(
        db: Arc<dyn SsfSqlOperations>,
        table_prefix: &str,
    ) -> Result<Vec<SsfSqlMigrationStep>, SsfSqlError> {
        let prefix = Self::valid_prefix(table_prefix)
            .map_err(|e| SsfSqlError::failed("", e, None))?
            .to_owned();
        let product = db.database_product_name().await?;
        let migrations = Self::migrations(&prefix, product.as_deref());
        let migrator = SsfSqlMigrator::new(db.clone(), &Self::schema_version_table(&prefix), Self::COMPONENT)?;
        // decided by the instance that applies version 1 and by no other: one that looked before
        // would take the tables another instance is just creating for old ones
        let existing = db.clone();
        migrator
            .migrate_with(&migrations, &move |migration| {
                let db = existing.clone();
                let prefix = prefix.clone();
                Box::pin(async move {
                    let tables = [
                        Self::processed_set_table(&prefix),
                        Self::revocation_table(&prefix),
                        Self::poll_ack_table(&prefix),
                    ];
                    let mut any = false;
                    for table in &tables {
                        any |= db.table_exists(table).await?;
                    }
                    if migration.version != 1 || !any {
                        return Ok(false);
                    }
                    Self::create_or_upgrade(
                        &*db,
                        &tables[0],
                        &Self::create_processed_set_table(&prefix),
                        &Self::processed_set_upgrades(&prefix),
                        true,
                        None,
                    )
                    .await?;
                    Self::create_or_upgrade(
                        &*db,
                        &tables[1],
                        &Self::create_revocation_table(&prefix),
                        &[],
                        true,
                        None,
                    )
                    .await?;
                    Self::create_or_upgrade(&*db, &tables[2], &Self::create_poll_ack_table(&prefix), &[], true, None)
                        .await?;
                    Ok(true)
                })
            })
            .await
    }

    /// Says whether the tables are at the schema of this release, without changing anything: for
    /// an installation that applies the scripts by other means. Returns what is wrong, in a
    /// sentence; `None` if nothing is, and also if the version table has no row of the receiver,
    /// as a migration tool keeps the versions in a table of its own.
    pub async fn mismatch(db: Arc<dyn SsfSqlOperations>, table_prefix: &str) -> Result<Option<String>, SsfSqlError> {
        let prefix = Self::valid_prefix(table_prefix).map_err(|e| SsfSqlError::failed("", e, None))?;
        let migrator = SsfSqlMigrator::new(db.clone(), &Self::schema_version_table(prefix), Self::COMPONENT)?;
        if !migrator.started().await? {
            return Ok(None);
        }
        let product = db.database_product_name().await?;
        migrator.mismatch(&Self::migrations(prefix, product.as_deref())).await
    }

    /// Refuses an issuer, or what a poller is known by in its place, that the column `ISSUER`
    /// cannot keep, and says so: the database would refuse the row with an error that names
    /// neither the limit nor the table, or keep the start of it only, as MySQL does outside of
    /// its strict mode, which would be the issuer of another row.
    ///
    /// PostgreSQL, MySQL and MariaDB count a character outside of the Basic Multilingual Plane
    /// as one for a `VARCHAR`, which the Java library has as two: an issuer of 255 characters
    /// with such a character is kept by them and not refused. Any other database is taken to
    /// count as Java does, in UTF-16 code units, so that both libraries refuse the same issuers;
    /// the database is asked which it is only for an issuer between the two counts.
    ///
    /// The message does not quote the issuer: for a poller it may be its poll endpoint, a URL
    /// that may hold a secret in its query, and the message is logged and kept as the last error
    /// of the poller.
    ///
    /// The stores ask this with every access, and [`SsfSqlStores::prepare_tables`](crate::SsfSqlStores::prepare_tables)
    /// for the issuer of every transmitter of the configuration, at the start.
    ///
    /// # Errors
    ///
    /// If the issuer has more than 255 characters as the database counts them.
    pub async fn require_storable_issuer(
        db: &dyn SsfSqlOperations,
        issuer: &str,
        table: &str,
    ) -> Result<(), SsfSqlError> {
        let units = issuer.encode_utf16().count();
        if units <= Self::MAX_IDENTIFIER_LENGTH {
            return Ok(());
        }
        let characters = issuer.chars().count();
        if characters <= Self::MAX_IDENTIFIER_LENGTH {
            let product = db.database_product_name().await?.unwrap_or_default();
            if ["PostgreSQL", "MySQL", "MariaDB"]
                .iter()
                .any(|counting| counting.eq_ignore_ascii_case(&product))
            {
                return Ok(());
            }
        }
        let as_utf16 = if characters == units {
            String::new()
        } else {
            format!(", {units} in UTF-16 code units,")
        };
        Err(SsfSqlError::failed(
            "",
            format!(
                "An issuer of {characters} characters{as_utf16} cannot be kept in the table {table}, which keeps {}: a \
                 transmitter with such an issuer, or a poller that is known by such a poll endpoint, cannot use the \
                 database stores of the receiver",
                Self::MAX_IDENTIFIER_LENGTH
            ),
            None,
        ))
    }

    /// The statements that make a table compare its identifiers exactly, for a database that
    /// does not by default. `table` is the name of a table of the stores, see
    /// [`processed_set_table`](Self::processed_set_table),
    /// [`revocation_table`](Self::revocation_table) and [`poll_ack_table`](Self::poll_ack_table);
    /// `database_product_name` is what
    /// [`SsfSqlOperations::database_product_name`] returns.
    ///
    /// The statement gives the identifier columns the character set `utf8mb4`, which keeps all
    /// of Unicode, and a collation that compares by code point and does not ignore trailing
    /// spaces, and the description of an error in the table of the acknowledgements the same
    /// character set; it rebuilds the table. For `MySQL` the collation is `utf8mb4_0900_bin`
    /// (MySQL 8.0 or newer), for `MariaDB` `utf8mb4_nopad_bin` (MariaDB 10.2 or newer). None
    /// for any other database, and none for a table that is not one of the stores.
    pub fn exact_identifier_statements(table: &str, database_product_name: Option<&str>) -> Vec<String> {
        let (Some(collation), Some(id)) = (
            Self::identifier_collation(database_product_name),
            Self::id_column(table),
        ) else {
            return Vec::new();
        };
        let characters = format!(" CHARACTER SET utf8mb4 COLLATE {collation}");
        let column = format!("VARCHAR(255){characters} NOT NULL");
        // a table of an installation whose default character set is not Unicode keeps neither a
        // jti outside of it nor a description that quotes one
        let description = if table.ends_with(POLL_ACK) {
            format!(", MODIFY ERROR_DESCRIPTION VARCHAR(1024){characters}")
        } else {
            String::new()
        };
        vec![format!(
            "ALTER TABLE {table} MODIFY ISSUER {column}, MODIFY {id} {column}{description}"
        )]
    }

    fn identifier_collation(database_product_name: Option<&str>) -> Option<&'static str> {
        let name = database_product_name?;
        if name.eq_ignore_ascii_case("MySQL") {
            Some("utf8mb4_0900_bin")
        } else if name.eq_ignore_ascii_case("MariaDB") {
            Some("utf8mb4_nopad_bin")
        } else {
            None
        }
    }

    /// The column that holds the identifier next to the issuer, `None` if the table is not one
    /// of the stores.
    fn id_column(table: &str) -> Option<&'static str> {
        if table.ends_with(REVOCATION) {
            Some("ID")
        } else if table.ends_with(PROCESSED_SET) || table.ends_with(POLL_ACK) {
            Some("JTI")
        } else {
            None
        }
    }

    /// Checks that a table tells two identifiers apart, see
    /// [`compares_identifiers_exactly`](Self::compares_identifiers_exactly).
    /// [`prepare_table`](Self::prepare_table) calls it; an application that does not prepare
    /// the tables calls it on startup for each of the three. A table is never rebuilt on the
    /// way: an installation that exists schedules that itself.
    ///
    /// # Errors
    ///
    /// If the table treats distinct identifiers as equal, with the statements that change it
    /// on MySQL and MariaDB, or if the probe fails, as it does on a character set that does
    /// not keep its characters.
    pub async fn require_exact_identifiers(db: &dyn SsfSqlOperations, table: &str) -> Result<(), SsfSqlError> {
        match Self::compares_identifiers_exactly(db, table).await {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(error) => {
                let (message, sqlstate) = match &error {
                    SsfSqlError::Failed { message, sqlstate, .. } => (message.clone(), sqlstate.clone()),
                    SsfSqlError::DuplicateKey { .. } => (error.to_string(), None),
                };
                return Err(SsfSqlError::failed(
                    "",
                    format!(
                        "Could not check Unicode support in {table}. {message} For character set errors see {} or {}.",
                        Self::MYSQL_SCHEMA_LOCATION,
                        Self::MARIADB_SCHEMA_LOCATION
                    ),
                    sqlstate,
                ));
            }
        }
        // the statements for this table, which the scripts hold for the default prefix
        let product = db.database_product_name().await?;
        let statements = Self::exact_identifier_statements(table, product.as_deref());
        let run = if statements.is_empty() {
            String::new()
        } else {
            format!("Run: {}; ", statements.join("; "))
        };
        Err(SsfSqlError::failed(
            "",
            format!(
                "The table {table} must compare ISSUER and {} exactly, including case, accents and trailing spaces. {run}See {} or {}.",
                Self::id_column(table).unwrap_or("its identifier"),
                Self::MYSQL_SCHEMA_LOCATION,
                Self::MARIADB_SCHEMA_LOCATION
            ),
            None,
        ))
    }

    /// Inserts a temporary row to find out how the database compares both keys of a table. A
    /// `jti` is case-sensitive (RFC 7519, section 4.1.7) and compared code point for code
    /// point, without Unicode Normalization (section 7.1): the probe is looked for under names
    /// that differ in case, in an accent, in the way the accent is written, in a trailing
    /// space and in a zero-width space. It holds a character outside of the Basic Multilingual
    /// Plane, to check that the columns keep it, the description of an error included.
    ///
    /// Returns whether the database tells the probe from every variant.
    ///
    /// # Errors
    ///
    /// If the table is not one of the stores, or if the probe cannot be stored or queried.
    pub async fn compares_identifiers_exactly(db: &dyn SsfSqlOperations, table: &str) -> Result<bool, SsfSqlError> {
        let Some(id) = Self::id_column(table) else {
            return Err(SsfSqlError::failed(
                "",
                format!("Not a table of the easyssf receiver: {table}"),
                None,
            ));
        };
        // with an accent, written as one character, and a character outside of the Basic
        // Multilingual Plane, which utf8mb3 of MySQL and MariaDB does not keep
        let tail = format!("-\u{1F511}-{}", uuid::Uuid::new_v4());
        let probe = format!("easyssf-prob\u{e9}{tail}");
        let others = [
            probe.to_uppercase(),
            // NOCASE of SQLite folds the letters of ASCII only, and leaves the accent
            probe.to_ascii_uppercase(),
            // and with only that letter in upper case
            format!("easyssf-prob\u{c9}{tail}"),
            format!("easyssf-probe{tail}"),
            format!("easyssf-probe\u{301}{tail}"),
            format!("{probe} "),
            format!("easyssf-\u{200B}prob\u{e9}{tail}"),
        ];
        let result = async {
            Self::insert_probe(db, table, &probe).await?;
            let count = format!("SELECT COUNT(*) FROM {table} WHERE ");
            let found = db
                .query(
                    &format!("{count}ISSUER = ? AND {id} = ?"),
                    Some(1),
                    &[probe.as_str().into(), probe.as_str().into()],
                )
                .await?;
            if found.first().and_then(|row| row.i64(0)) != Some(1) {
                return Err(SsfSqlError::failed(
                    "",
                    format!(
                        "Could not tell how the table {table} of the easyssf receiver compares identifiers: the row inserted to find out is gone"
                    ),
                    None,
                ));
            }
            let among = format!(" IN ({})", vec!["?"; others.len()].join(", "));
            let mut args: Vec<SsfSqlValue> = vec![probe.as_str().into()];
            args.extend(others.iter().map(|other| SsfSqlValue::from(other.as_str())));
            args.extend(others.iter().map(|other| SsfSqlValue::from(other.as_str())));
            args.push(probe.as_str().into());
            let taken = db
                .query(
                    &format!("{count}(ISSUER = ? AND {id}{among}) OR (ISSUER{among} AND {id} = ?)"),
                    Some(1),
                    &args,
                )
                .await?;
            Ok(taken.first().and_then(|row| row.i64(0)) == Some(0))
        }
        .await;
        // the probe leaves no row behind, whatever became of it
        let _ = db
            .update(
                &format!("DELETE FROM {table} WHERE ISSUER = ? AND {id} = ?"),
                &[probe.as_str().into(), probe.as_str().into()],
            )
            .await;
        result
    }

    async fn insert_probe(db: &dyn SsfSqlOperations, table: &str, probe: &str) -> Result<(), SsfSqlError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_millis() as i64);
        if table.ends_with(PROCESSED_SET) {
            db.update(
                &format!("INSERT INTO {table} (ISSUER, JTI, STATE, STATE_CHANGED_AT) VALUES (?, ?, 'PROCESSED', ?)"),
                &[probe.into(), probe.into(), now.into()],
            )
            .await?;
        } else if table.ends_with(REVOCATION) {
            db.update(
                &format!("INSERT INTO {table} (KIND, ISSUER, ID, REVOKED_AT, EXPIRES_AT) VALUES ('PROBE', ?, ?, ?, ?)"),
                &[probe.into(), probe.into(), now.into(), (now + 60_000).into()],
            )
            .await?;
        } else {
            db.update(
                &format!(
                    "INSERT INTO {table} (ISSUER, JTI, ERROR_CODE, ERROR_DESCRIPTION, RECORDED_AT) VALUES (?, ?, 'invalid_request', ?, ?)"
                ),
                &[probe.into(), probe.into(), probe.into(), now.into()],
            )
            .await?;
        }
        Ok(())
    }

    /// The upgrades whose column the existing table lacks.
    pub async fn missing_upgrades(
        db: &dyn SsfSqlOperations,
        table: &str,
        upgrades: &[SsfSqlSchemaUpgrade],
    ) -> Vec<SsfSqlSchemaUpgrade> {
        let mut missing = Vec::new();
        for upgrade in upgrades {
            if !Self::column_exists(db, table, &upgrade.column).await {
                missing.push(upgrade.clone());
            }
        }
        missing
    }

    /// The message that a table predates this release, with the statements to run.
    pub fn predates_message(table: &str, missing: &[SsfSqlSchemaUpgrade]) -> String {
        format!(
            "The table {table} of the easyssf receiver predates this release and lacks the column(s) [{}]. Run [{}] or the migration scripts in {}",
            missing.iter().map(|u| u.column.as_str()).collect::<Vec<_>>().join(", "),
            missing
                .iter()
                .map(|u| u.statement.as_str())
                .collect::<Vec<_>>()
                .join(", "),
            Self::MIGRATION_LOCATION
        )
    }

    /// Splits a script ([`SCHEMA_SQL`](Self::SCHEMA_SQL), a migration) into its statements:
    /// comments removed, separated at `;`, whitespace normalised.
    pub fn statements(script: &str) -> Vec<String> {
        let without_comments: String = script
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .map(|line| format!("{line}\n"))
            .collect();
        without_comments
            .split(';')
            .map(|statement| statement.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|statement| !statement.is_empty())
            .collect()
    }

    async fn column_exists(db: &dyn SsfSqlOperations, table: &str, column: &str) -> bool {
        db.query(&format!("SELECT {column} FROM {table} WHERE 1 = 0"), Some(1), &[])
            .await
            .is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn schema_file_matches_the_statements_that_create_the_tables() {
        let mut expected = Vec::new();
        expected.extend(SsfSqlSchema::create_processed_set_table(
            SsfSqlSchema::DEFAULT_TABLE_PREFIX,
        ));
        expected.extend(SsfSqlSchema::create_revocation_table(
            SsfSqlSchema::DEFAULT_TABLE_PREFIX,
        ));
        expected.extend(SsfSqlSchema::create_poll_ack_table(SsfSqlSchema::DEFAULT_TABLE_PREFIX));
        let expected: Vec<String> = expected
            .iter()
            .map(|s| s.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect();
        assert_eq!(SsfSqlSchema::statements(SsfSqlSchema::SCHEMA_SQL), expected);
    }

    #[test]
    fn schema_files_for_mysql_and_mariadb_match_the_statements_that_make_them_compare_identifiers_exactly() {
        let tables = [
            SsfSqlSchema::processed_set_table(SsfSqlSchema::DEFAULT_TABLE_PREFIX),
            SsfSqlSchema::revocation_table(SsfSqlSchema::DEFAULT_TABLE_PREFIX),
            SsfSqlSchema::poll_ack_table(SsfSqlSchema::DEFAULT_TABLE_PREFIX),
        ];
        for (database, script, collation) in [
            ("MySQL", SsfSqlSchema::MYSQL_SCHEMA_SQL, "utf8mb4_0900_bin"),
            ("MariaDB", SsfSqlSchema::MARIADB_SCHEMA_SQL, "utf8mb4_nopad_bin"),
        ] {
            let expected: Vec<String> = tables
                .iter()
                .flat_map(|table| SsfSqlSchema::exact_identifier_statements(table, Some(database)))
                .collect();
            assert_eq!(expected.len(), 3, "{database}");
            assert_eq!(SsfSqlSchema::statements(script), expected, "{database}");
            assert!(expected.iter().all(|statement| statement.contains(collation)));
        }
        assert!(SsfSqlSchema::exact_identifier_statements(&tables[0], Some("PostgreSQL")).is_empty());
        assert!(SsfSqlSchema::exact_identifier_statements(&tables[0], Some("SQLite")).is_empty());
        assert!(SsfSqlSchema::exact_identifier_statements(&tables[0], None).is_empty());
        assert!(SsfSqlSchema::exact_identifier_statements("SOME_TABLE", Some("MySQL")).is_empty());
    }

    #[test]
    fn table_prefix_is_configurable_but_restricted() {
        assert_eq!(SsfSqlSchema::processed_set_table("app.ssf_"), "app.ssf_PROCESSED_SET");
        assert_eq!(SsfSqlSchema::revocation_table(""), "REVOCATION");
        assert!(SsfSqlSchema::valid_prefix("bad prefix").is_err());
        assert!(SsfSqlSchema::valid_prefix("x;DROP").is_err());
    }

    #[test]
    fn migrations_are_listed_oldest_first() {
        assert_eq!(
            SsfSqlSchema::MIGRATIONS[0].name,
            "V0_1_0__processed_sets_and_revocations.sql"
        );
        assert!(
            SsfSqlSchema::MIGRATIONS
                .iter()
                .all(|m| !SsfSqlSchema::statements(m.sql).is_empty())
        );
    }
}
