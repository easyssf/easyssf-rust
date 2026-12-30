//! Numbered schema migrations and the version table that notes them.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use easyssf_receiver::{Clock, system_clock};

use crate::ops::{SsfSqlError, SsfSqlOperations};

/// A step from one version of a schema to the next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SsfSqlMigrationStep {
    /// Its number, 1 for the first; a schema is at the version of the highest migration that
    /// finished.
    pub version: u32,
    /// A few words on what it does, kept in the version table.
    pub description: String,
    /// What it runs, in this order.
    pub statements: Vec<String>,
    /// How long an instance waits for another one that applies this migration, for one that
    /// takes long: an index on a large table, a table that is rebuilt. `None` for the patience
    /// of the migrator. The instance that applies the migration is not held to it; its
    /// statements take as long as the database lets them.
    pub patience: Option<Duration>,
}

/// Brings a schema to a migration in another way than by its statements, where the state of the
/// database asks for it: tables that are there from a release before the schema had versions,
/// for example. Called by the instance that applies the migration and by no other, after it
/// noted the migration as started: what it finds in the database is not changed by another
/// instance meanwhile. Returns whether the schema is where the migration leaves it now; `false`
/// to have the statements of the migration run.
pub type SsfSqlMigrationApplier<'a> = &'a (
        dyn for<'m> Fn(&'m SsfSqlMigrationStep) -> Pin<Box<dyn Future<Output = Result<bool, SsfSqlError>> + Send + 'm>>
            + Send
            + Sync
    );

/// Brings the tables of a set of stores to the schema their release needs, one numbered
/// migration after the other, and remembers in a version table which ones ran. The table is
/// shared: each row names the component its migration belongs to, and a migrator is one
/// component's. A slim stand-in for a migration tool, for an application that has none: one that
/// has runs the same scripts with its tool and leaves this aside.
///
/// Migrations are applied in the order of their numbers, each once. Of several instances that
/// start at the same time one applies a migration and the others wait for it: the instance that
/// writes the row of a version first is the one.
///
/// Most databases do not undo the statements of a schema change when a later one fails. So a
/// migration that fails stays noted as started and not finished, and every later start refuses
/// with its number, until somebody has looked at the tables, finished or undone what it did, and
/// removed its row from the version table.
pub struct SsfSqlMigrator {
    db: Arc<dyn SsfSqlOperations>,
    version_table: String,
    component: String,
    clock: Clock,
    patience: Duration,
}

impl SsfSqlMigrator {
    /// The component of what a receiver and a transmitter share.
    pub const COMMON: &'static str = "common";
    /// The component of the stores of a receiver.
    pub const RECEIVER: &'static str = "receiver";
    /// The component of the stores of a transmitter.
    pub const TRANSMITTER: &'static str = "transmitter";

    /// A migrator of one component. `version_table` is the name of the table that says which
    /// migrations ran; it is created when it is missing, and several sets of stores in one
    /// database share it. `component` says whose migrations these are, in lower case: each has
    /// version numbers of its own, and a migrator sees and writes the rows of its component
    /// only, so that a receiver and a transmitter in one database do not take the migrations of
    /// the other for theirs.
    ///
    /// # Errors
    ///
    /// If the name of the table does not consist of letters, digits, `_` and `.`, or the
    /// component is not up to 32 lower-case letters, digits and underscores, starting with a
    /// letter.
    pub fn new(db: Arc<dyn SsfSqlOperations>, version_table: &str, component: &str) -> Result<Self, SsfSqlError> {
        let table_fits = !version_table.is_empty()
            && version_table
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.');
        if !table_fits {
            return Err(SsfSqlError::failed(
                "",
                "The name of the version table may only consist of letters, digits, '_' and '.'",
                None,
            ));
        }
        let component_fits = component.len() <= 32
            && component.starts_with(|c: char| c.is_ascii_lowercase())
            && component
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
        if !component_fits {
            return Err(SsfSqlError::failed(
                "",
                "The component has to be up to 32 lower-case letters, digits and underscores, starting with a letter",
                None,
            ));
        }
        Ok(Self {
            db,
            version_table: version_table.to_owned(),
            component: component.to_owned(),
            clock: system_clock(),
            patience: Duration::from_secs(120),
        })
    }

    /// The clock that says when a migration started and finished.
    pub fn with_clock(mut self, clock: Clock) -> Self {
        self.clock = clock;
        self
    }

    /// How long to wait for a migration another instance has started, 2 minutes by default.
    /// After that the migration counts as failed. A migration that is known to take longer says
    /// so itself, see [`SsfSqlMigrationStep::patience`].
    pub fn with_patience(mut self, patience: Duration) -> Self {
        self.patience = patience;
        self
    }

    /// The version the schema is at: the highest migration that finished. `None` if none did,
    /// or if there is no version table.
    pub async fn version(&self) -> Result<Option<u32>, SsfSqlError> {
        if !self.db.table_exists(&self.version_table).await? {
            return Ok(None);
        }
        let rows = self.rows().await?;
        Ok(rows
            .iter()
            .filter(|(_, finished)| finished.is_some())
            .map(|(version, _)| *version)
            .max())
    }

    /// Whether the version table has a row of this component, finished or not. Without one the
    /// tables of the component are new, or older than their versions, or kept by other means.
    pub async fn started(&self) -> Result<bool, SsfSqlError> {
        Ok(self.db.table_exists(&self.version_table).await? && !self.rows().await?.is_empty())
    }

    /// Says whether the schema is where the given migrations bring it, without changing
    /// anything: for an application that changes its schema by other means and wants to know at
    /// startup that it did. Returns what is wrong, in a sentence; `None` if nothing is.
    pub async fn mismatch(&self, migrations: &[SsfSqlMigrationStep]) -> Result<Option<String>, SsfSqlError> {
        if !self.db.table_exists(&self.version_table).await? {
            return Ok(Some(format!("there is no table {}", self.version_table)));
        }
        let rows = self.rows().await?;
        for migration in Self::ordered(migrations)? {
            match rows.get(&migration.version) {
                None => return Ok(Some(format!("migration {} was not applied", name(migration)))),
                Some(None) => {
                    return Ok(Some(format!(
                        "migration {} was started and did not finish",
                        name(migration)
                    )));
                }
                Some(Some(_)) => {}
            }
        }
        Ok(None)
    }

    /// Notes migrations as applied without running them: for tables that were created before
    /// there was a version table, or by a script that brings a schema to that version at once. A
    /// version that is noted already is left as it is.
    pub async fn baseline(&self, migrations: &[SsfSqlMigrationStep]) -> Result<(), SsfSqlError> {
        self.create_version_table().await?;
        let rows = self.rows().await?;
        for migration in Self::ordered(migrations)? {
            if rows.contains_key(&migration.version) {
                continue;
            }
            let now = self.now();
            let noted = self
                .db
                .update(
                    &format!(
                        "INSERT INTO {} (COMPONENT, VERSION, DESCRIPTION, STARTED_AT, FINISHED_AT) VALUES (?, ?, ?, ?, ?)",
                        self.version_table
                    ),
                    &[
                        self.component.as_str().into(),
                        i64::from(migration.version).into(),
                        description(migration).into(),
                        now.into(),
                        now.into(),
                    ],
                )
                .await;
            match noted {
                // another instance noted it meanwhile
                Err(error) if error.is_duplicate_key() => {}
                other => {
                    other?;
                }
            }
        }
        Ok(())
    }

    /// Applies the migrations that have not run yet, in the order of their versions, and returns
    /// the ones this call applied.
    ///
    /// # Errors
    ///
    /// If a migration fails, or one that was started earlier or elsewhere has not finished:
    /// nothing after it is applied.
    pub async fn migrate(&self, migrations: &[SsfSqlMigrationStep]) -> Result<Vec<SsfSqlMigrationStep>, SsfSqlError> {
        self.migrate_with(migrations, &|_| Box::pin(async { Ok(false) })).await
    }

    /// Applies the migrations that have not run yet, in the order of their versions, each by the
    /// given applier or, where that declines, by its statements. Returns the migrations whose
    /// statements this call ran; not the ones the applier found the schema at.
    ///
    /// What depends on the state of the database belongs into the applier and not before this
    /// call: several instances that look at a database at the same time see the tables one of
    /// them is just creating.
    ///
    /// # Errors
    ///
    /// If a migration fails, or one that was started earlier or elsewhere has not finished:
    /// nothing after it is applied.
    pub async fn migrate_with(
        &self,
        migrations: &[SsfSqlMigrationStep],
        applier: SsfSqlMigrationApplier<'_>,
    ) -> Result<Vec<SsfSqlMigrationStep>, SsfSqlError> {
        let ordered = Self::ordered(migrations)?;
        self.create_version_table().await?;
        let mut applied = Vec::new();
        for migration in ordered {
            let rows = self.rows().await?;
            if let Some(finished) = rows.get(&migration.version) {
                if finished.is_none() {
                    self.await_finished(migration).await?;
                }
                continue;
            }
            if !self.claim(migration).await? {
                self.await_finished(migration).await?;
                continue;
            }
            let there = applier(migration).await.map_err(|error| {
                SsfSqlError::failed(
                    "",
                    format!(
                        "Migration {} failed: {error}. {}",
                        name(migration),
                        self.repair(migration)
                    ),
                    error.sqlstate().map(str::to_owned),
                )
            })?;
            if !there {
                for statement in &migration.statements {
                    self.db.execute(statement).await.map_err(|error| {
                        SsfSqlError::failed(
                            statement,
                            format!(
                                "Migration {} failed at: {}: {error}. {}",
                                name(migration),
                                statement.lines().next().unwrap_or_default().trim(),
                                self.repair(migration)
                            ),
                            error.sqlstate().map(str::to_owned),
                        )
                    })?;
                }
            }
            self.db
                .update(
                    &format!(
                        "UPDATE {} SET FINISHED_AT = ? WHERE COMPONENT = ? AND VERSION = ?",
                        self.version_table
                    ),
                    &[
                        self.now().into(),
                        self.component.as_str().into(),
                        i64::from(migration.version).into(),
                    ],
                )
                .await?;
            if !there {
                applied.push(migration.clone());
            }
        }
        Ok(applied)
    }

    /// Notes the migration as started. The instance that writes the row first applies it.
    async fn claim(&self, migration: &SsfSqlMigrationStep) -> Result<bool, SsfSqlError> {
        let claimed = self
            .db
            .update(
                &format!(
                    "INSERT INTO {} (COMPONENT, VERSION, DESCRIPTION, STARTED_AT) VALUES (?, ?, ?, ?)",
                    self.version_table
                ),
                &[
                    self.component.as_str().into(),
                    i64::from(migration.version).into(),
                    description(migration).into(),
                    self.now().into(),
                ],
            )
            .await;
        match claimed {
            Ok(rows) => Ok(rows == 1),
            Err(error) if error.is_duplicate_key() => Ok(false),
            Err(error) => Err(error),
        }
    }

    async fn await_finished(&self, migration: &SsfSqlMigrationStep) -> Result<(), SsfSqlError> {
        let deadline = tokio::time::Instant::now() + migration.patience.unwrap_or(self.patience);
        loop {
            if self.rows().await?.get(&migration.version).is_some_and(Option::is_some) {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                return Err(SsfSqlError::failed(
                    "",
                    format!(
                        "Migration {} was started and did not finish. {}",
                        name(migration),
                        self.repair(migration)
                    ),
                    None,
                ));
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    fn repair(&self, migration: &SsfSqlMigrationStep) -> String {
        format!(
            "Look at what it left behind, finish or undo it, and remove the row of version {} of the component '{}' \
             from {} to have it applied again, or set its FINISHED_AT if the schema is as the migration leaves it",
            migration.version, self.component, self.version_table
        )
    }

    /// The versions that were started, each with when it finished or `None`.
    async fn rows(&self) -> Result<BTreeMap<u32, Option<i64>>, SsfSqlError> {
        let rows = self
            .db
            .query(
                &format!(
                    "SELECT VERSION, FINISHED_AT FROM {} WHERE COMPONENT = ?",
                    self.version_table
                ),
                None,
                &[self.component.as_str().into()],
            )
            .await?;
        Ok(rows
            .iter()
            .filter_map(|row| Some((u32::try_from(row.i64(0)?).ok()?, row.i64(1))))
            .collect())
    }

    async fn create_version_table(&self) -> Result<(), SsfSqlError> {
        if self.db.table_exists(&self.version_table).await? {
            return Ok(());
        }
        let created = self
            .db
            .execute(&format!(
                "CREATE TABLE {table} (COMPONENT VARCHAR(32) NOT NULL, VERSION INTEGER NOT NULL, DESCRIPTION \
                 VARCHAR(255) NOT NULL, STARTED_AT BIGINT NOT NULL, FINISHED_AT BIGINT, CONSTRAINT {name}_PK PRIMARY KEY \
                 (COMPONENT, VERSION))",
                table = self.version_table,
                name = self.version_table.replace('.', "_")
            ))
            .await;
        match created {
            // another instance starting at the same time may have created it
            Err(error) if !self.db.table_exists(&self.version_table).await? => Err(error),
            _ => Ok(()),
        }
    }

    fn ordered(migrations: &[SsfSqlMigrationStep]) -> Result<Vec<&SsfSqlMigrationStep>, SsfSqlError> {
        let mut ordered: Vec<&SsfSqlMigrationStep> = migrations.iter().collect();
        ordered.sort_by_key(|migration| migration.version);
        for pair in ordered.windows(2) {
            if pair[0].version == pair[1].version {
                return Err(SsfSqlError::failed(
                    "",
                    format!("Two migrations have the version {}", pair[0].version),
                    None,
                ));
            }
        }
        if ordered.first().is_some_and(|first| first.version == 0) {
            return Err(SsfSqlError::failed(
                "",
                "The version of a migration must be positive",
                None,
            ));
        }
        Ok(ordered)
    }

    fn now(&self) -> i64 {
        let now = (self.clock)();
        match now.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(since) => i64::try_from(since.as_millis()).unwrap_or(i64::MAX),
            Err(_) => 0,
        }
    }
}

fn name(migration: &SsfSqlMigrationStep) -> String {
    format!("{} ({})", migration.version, migration.description)
}

/// The description as the column keeps it: 255 characters at most.
fn description(migration: &SsfSqlMigrationStep) -> String {
    migration.description.chars().take(255).collect()
}
