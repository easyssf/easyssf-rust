//! The stores built from the configuration of the receiver.

use std::sync::Arc;

use easyssf_receiver::config::{
    CONFIGURATION_SECTION, SsfDeliveryMethodConfig, SsfReceiverConfig, SsfSchemaInitialization,
};
use easyssf_receiver::receiver::SsfReceiverBuilder;

use crate::cleanup::{SqlSsfStoreCleanup, SsfExpiringStore};
use crate::dedup::SqlSsfJtiDedupStore;
use crate::poll_ack::SqlSsfPollAckStore;
use crate::revocation::SqlSsfTokenRevocationStore;
use crate::schema::SsfSqlSchema;
use easyssf_core::sql::{SsfSqlError, SsfSqlOperations};

/// The database stores of the receiver, built from `easyssf.receiver.data`, `dedup` and
/// `revocation` of its configuration: the counterpart of `AddDatabaseStores()` in .NET and of
/// the JDBC auto-configuration of the Spring Boot starter.
pub struct SsfSqlStores {
    db: Arc<dyn SsfSqlOperations>,
    enabled: bool,
    initialize_schema: SsfSchemaInitialization,
    cleanup_interval: std::time::Duration,
    dedup_store: Arc<SqlSsfJtiDedupStore>,
    revocation_store: Arc<SqlSsfTokenRevocationStore>,
    ack_store: Arc<SqlSsfPollAckStore>,
    table_prefix: String,
    /// The issuers of the configured transmitters, and of those that are polled.
    issuers: Vec<String>,
    polled_issuers: Vec<String>,
}

impl SsfSqlStores {
    const HINT: &'static str = "set easyssf.receiver.data.initialize-schema = \"always\" to have it created on startup, or set easyssf.receiver.data.enabled = false to keep the state of the receiver in memory";

    /// The stores on `db` with the settings of the configuration.
    pub fn from_config(db: impl SsfSqlOperations, config: &SsfReceiverConfig) -> Self {
        let db: Arc<dyn SsfSqlOperations> = Arc::new(db);
        let data = &config.data;
        let mut issuers = Vec::new();
        let mut polled_issuers = Vec::new();
        for (_, transmitter) in config.configured_transmitters().unwrap_or_default() {
            if let Some(issuer) = transmitter.issuer() {
                issuers.push(issuer.to_owned());
                if transmitter.delivery_method == SsfDeliveryMethodConfig::Poll {
                    polled_issuers.push(issuer.to_owned());
                }
            }
        }
        Self {
            table_prefix: data.table_prefix.clone(),
            issuers,
            polled_issuers,
            dedup_store: Arc::new(
                SqlSsfJtiDedupStore::new(db.clone(), &data.table_prefix)
                    .with_retention(config.dedup.retention)
                    .with_lease(config.dedup.lease),
            ),
            revocation_store: Arc::new(SqlSsfTokenRevocationStore::new(
                db.clone(),
                &data.table_prefix,
                config.revocation.ttl,
            )),
            ack_store: Arc::new(
                SqlSsfPollAckStore::new(db.clone(), &data.table_prefix)
                    .with_retention(data.ack_retention)
                    .with_delete_batch_size(data.ack_delete_batch_size),
            ),
            db,
            enabled: data.enabled,
            initialize_schema: data.initialize_schema,
            cleanup_interval: data.cleanup_interval,
        }
    }

    /// What the stores run their statements with.
    pub fn db(&self) -> &Arc<dyn SsfSqlOperations> {
        &self.db
    }

    /// Whether the stores are used, `easyssf.receiver.data.enabled`.
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// The dedup store.
    pub fn dedup_store(&self) -> &Arc<SqlSsfJtiDedupStore> {
        &self.dedup_store
    }

    /// The revocation store.
    pub fn revocation_store(&self) -> &Arc<SqlSsfTokenRevocationStore> {
        &self.revocation_store
    }

    /// The poll acknowledgement store.
    pub fn ack_store(&self) -> &Arc<SqlSsfPollAckStore> {
        &self.ack_store
    }

    /// Whether the tables are to be created, by `easyssf.receiver.data.initialize-schema`.
    pub fn creates_tables(&self) -> bool {
        match self.initialize_schema {
            SsfSchemaInitialization::Always => true,
            SsfSchemaInitialization::Never => false,
            SsfSchemaInitialization::Embedded => self.db.is_embedded_database(),
        }
    }

    /// Brings the three tables to the schema of this release or checks them, per
    /// `easyssf.receiver.data.initialize-schema`, and makes sure that they compare identifiers
    /// exactly and can keep the issuers of the configured transmitters. Does nothing if the
    /// stores are disabled.
    ///
    /// Where the receiver may change the tables it applies the numbered migrations of
    /// [`SsfSqlSchema::migrate`] and notes them in the table `EASYSSF_SCHEMA_VERSION` (with the
    /// table prefix): it creates all three tables, also the one of a store the application does
    /// not use, brings tables of an earlier release to the schema of 0.9.0 first, and on MySQL
    /// and MariaDB rebuilds tables that do not compare identifiers exactly, which takes as long
    /// as they are large. Where it may not, nothing is changed, and the receiver refuses to
    /// start if the version table says that the tables are behind.
    ///
    /// # Errors
    ///
    /// If a table is missing or outdated and is not to be changed, with the statements to run,
    /// if a migration fails, if a table takes two identifiers for one, or if an issuer is longer
    /// than its column: better at startup than on the first event.
    pub async fn prepare_tables(&self) -> Result<(), SsfSqlError> {
        if !self.enabled {
            return Ok(());
        }
        if self.creates_tables() {
            let applied = SsfSqlSchema::migrate(self.db.clone(), &self.table_prefix).await?;
            for migration in &applied {
                tracing::info!(
                    version = migration.version,
                    description = migration.description,
                    "Applied a migration of the schema of the SSF receiver"
                );
            }
        } else if let Some(mismatch) = SsfSqlSchema::mismatch(self.db.clone(), &self.table_prefix).await? {
            return Err(SsfSqlError::failed(
                "",
                format!(
                    "The tables of the easyssf receiver are not at the schema of this release: {mismatch}. Run the \
                     numbered scripts in {}, {}",
                    SsfSqlSchema::MIGRATION_LOCATION,
                    Self::HINT
                ),
                None,
            ));
        }
        // nothing is created or changed here any more: the tables are looked at
        self.dedup_store.prepare_table(false, Some(Self::HINT)).await?;
        self.revocation_store.prepare_table(false, Some(Self::HINT)).await?;
        self.ack_store.prepare_table(false, Some(Self::HINT)).await?;
        for issuer in &self.issuers {
            self.dedup_store.require_storable_issuer(issuer).await?;
        }
        // a poller of the configured receiver keeps its acknowledgements under its issuer
        for issuer in &self.polled_issuers {
            self.ack_store.require_storable_issuer(issuer).await?;
        }
        tracing::info!(
            section = CONFIGURATION_SECTION,
            "The SSF receiver keeps its state in the database"
        );
        Ok(())
    }

    /// A cleanup of the expired rows of the three stores every
    /// `easyssf.receiver.data.cleanup-interval`; start it with [`SqlSsfStoreCleanup::start`].
    pub fn cleanup(&self) -> Arc<SqlSsfStoreCleanup> {
        let stores: Vec<Arc<dyn SsfExpiringStore>> = if self.enabled {
            vec![
                self.dedup_store.clone(),
                self.revocation_store.clone(),
                self.ack_store.clone(),
            ]
        } else {
            Vec::new()
        };
        SqlSsfStoreCleanup::new(stores, self.cleanup_interval)
    }

    /// Gives the receiver the three stores instead of its in-memory ones, unless the stores are
    /// disabled.
    pub fn apply(&self, builder: SsfReceiverBuilder) -> SsfReceiverBuilder {
        if !self.enabled {
            return builder;
        }
        builder
            .jti_dedup_store(self.dedup_store.clone())
            .token_revocation_store(self.revocation_store.clone())
            .poll_ack_store(self.ack_store.clone())
    }
}
